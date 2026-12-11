/*
 * Alvo do libFuzzer: o leitor de ELF e as quatro operações do verificador sobre
 * entradas arbitrárias. Compilado com -DEVP_PKEY_verify=fuzz_aceita, então toda
 * assinatura ML-DSA vale e o fuzzer chega às regras de R3 a R7.
 *
 * Entrada: operação:u8, e então, para as operações 1 a 4,
 * contexto:u8 || componente:u32 || geração:u64 || agora:u64 || kernel:32 ||
 * política || estado || objeto || módulo || nome do arquivo || prova (o resto), com cada campo
 * menos a prova prefixado por tamanho:u32. tools/fuzzing.py gera as sementes.
 */
#undef EVP_PKEY_verify
#include <openssl/evp.h>
#include <stdlib.h>

#include "elf.h"
#include "formatos.h"
#include "mrauth.h"

int fuzz_aceita(EVP_PKEY_CTX *contexto, const unsigned char *assinatura, size_t tamanho_assinatura,
                const unsigned char *mensagem, size_t tamanho_mensagem)
{
    (void)contexto;
    (void)assinatura;
    (void)tamanho_assinatura;
    (void)mensagem;
    (void)tamanho_mensagem;
    return 1;
}

enum { CABECALHO = 1 + 1 + 4 + 8 + 8 + HASH_BYTES };

static int campo(struct bytes *resto, struct bytes *saida)
{
    if (resto->tamanho < 4)
        return 0;
    uint32_t tamanho = ler_u32(resto->dados);
    if (tamanho > resto->tamanho - 4)
        return 0;
    *saida = (struct bytes){ resto->dados + 4, tamanho };
    resto->dados += 4 + (size_t)tamanho;
    resto->tamanho -= 4 + (size_t)tamanho;
    return 1;
}

/* O verificador nunca pode gravar um estado que ele mesmo não consegue ler. */
static void conferir_estado(struct bytes politica_bruta, struct buffer *novo)
{
    if (novo->dados) {
        struct politica_mrauth politica;
        struct estado_mrauth estado;
        if (!ler_politica(politica_bruta, 0, 0, 0, &politica) ||
            !ler_estado((struct bytes){ novo->dados, novo->tamanho }, politica.conjunto->assinatura_bytes, &estado))
            abort();
    }
    free(novo->dados);
}

int LLVMFuzzerTestOneInput(const uint8_t *dados, size_t tamanho)
{
    if (tamanho == 0)
        return 0;
    const unsigned operacao = dados[0] % 5;
    if (operacao == 0) {
        struct metadados_elf elf;
        if (ler_metadados_elf((struct bytes){ dados + 1, tamanho - 1 }, &elf) &&
            (!nome_canonico_valido((const unsigned char *)elf.nome, elf.tamanho_nome) ||
             elf.nome[elf.tamanho_nome] != '\0'))
            abort();
        return 0;
    }
    if (tamanho < CABECALHO)
        return 0;

    const uint8_t *cabecalho = dados + 1;
    const uint8_t contexto = cabecalho[0];
    const uint32_t componente = ler_u32(cabecalho + 1);
    const uint64_t geracao = ler_u64(cabecalho + 5);
    const uint64_t agora = ler_u64(cabecalho + 13);
    const unsigned char *kernel = cabecalho + 21;
    struct bytes resto = { dados + CABECALHO, tamanho - CABECALHO };
    struct bytes politica, estado, objeto, modulo, arquivo;
    if (!campo(&resto, &politica) || !campo(&resto, &estado) || !campo(&resto, &objeto) || !campo(&resto, &modulo) ||
        !campo(&resto, &arquivo))
        return 0;

    struct buffer novo = {0};
    if (operacao == 1) {
        const struct entrada_mrauth entrada = { kernel, objeto, modulo, resto, componente, geracao, agora, contexto,
                                                arquivo };
        verificar_complementar(politica, estado, &entrada, &novo);
    } else if (operacao == 2) {
        verificar_modulo_assinado(politica, estado, kernel, objeto, modulo, arquivo, agora, contexto, &novo);
    } else if (operacao == 3) {
        registrar_manifesto(politica, estado, kernel, objeto, agora, &novo);
    } else if (estado.tamanho == 0) {
        iniciar_estado(politica, objeto, agora, &novo);
    } else {
        atualizar_revogacao(politica, estado, objeto, agora, &novo);
    }
    conferir_estado(politica, &novo);
    return 0;
}
