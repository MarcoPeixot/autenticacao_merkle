/*
 * Mede o verificador em C (verifier/) em lotes pareados: rota `pacote`
 * (manifesto assinado + provas de Merkle) contra rota `assinado` (declaração
 * ML-DSA por módulo), com o mesmo kernel fixo, política AMPO v2, revogação
 * AMRV e relógio confiável.
 *
 * Uso: medir <pasta da configuração> <44|65|87> <rodadas> <pacote|assinado> [agora] [contexto]
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "arquivos.h"
#include "elf.h"
#include "formatos.h"
#include "mrauth.h"

#define MAX_RODADAS 1000
#define MAX_ARVORES 64
#define AGORA_PADRAO 1765000000ULL

struct caso {
    uint32_t arvore;
    uint32_t componente;
    uint64_t geracao;
    struct bytes modulo;
    struct bytes autenticacao;
    char nome[NOME_MODULO_MAX + 1]; /* nome do ELF, usado como nome do arquivo */
    struct bytes nome_arquivo;
};

struct arvore {
    uint32_t id;
    struct buffer bruto;
    struct manifesto manifesto;
};

static struct caso *casos;
static size_t total_casos;
static size_t *principais, *complementares;
static size_t total_principais, total_complementares;
static struct arvore arvores[MAX_ARVORES];
static size_t total_arvores;

static struct raiz_merkle raiz_principal;
static struct buffer kernel, politica, revogacao;
static uint64_t agora_medicao = AGORA_PADRAO;
static uint8_t contexto_medicao = 0;

static void falhou(const char *formato, const char *detalhe)
{
    fprintf(stderr, "medir: ");
    fprintf(stderr, formato, detalhe);
    fprintf(stderr, "\n");
    exit(1);
}

static struct bytes bytes_de(const struct buffer *buffer)
{
    return (struct bytes){ buffer->dados, buffer->tamanho };
}

static struct buffer ler(const char *pasta, const char *nome)
{
    char caminho[4096];
    struct buffer saida = {0};
    if ((size_t)snprintf(caminho, sizeof(caminho), "%s/%s", pasta, nome) >= sizeof(caminho) ||
        !ler_arquivo(caminho, &saida))
        falhou("não consegui ler %s", caminho);
    return saida;
}

static const unsigned char *pedaco(const struct buffer *dados, size_t *posicao, size_t tamanho)
{
    if (tamanho > dados->tamanho - *posicao)
        falhou("%s", "casos.bin cortado");
    const unsigned char *inicio = dados->dados + *posicao;
    *posicao += tamanho;
    return inicio;
}

static struct arvore *arvore_de(uint32_t id)
{
    for (size_t i = 0; i < total_arvores; i++) {
        if (arvores[i].id == id)
            return &arvores[i];
    }
    return NULL;
}

static void carregar(const char *pasta, int conjunto, bool assinados)
{
    struct buffer raiz = ler(pasta, "raiz.bin");
    if (raiz.tamanho != 4 + HASH_BYTES)
        falhou("%s", "raiz.bin deveria ter 36 bytes");
    raiz_principal.niveis = ler_u32(raiz.dados);
    memcpy(raiz_principal.hash, raiz.dados + 4, HASH_BYTES);
    free(raiz.dados);

    kernel = ler(pasta, "kernel.bin");
    if (kernel.tamanho != HASH_BYTES)
        falhou("%s", "kernel.bin deveria ter 32 bytes");

    static struct buffer dados;
    dados = ler(pasta, "casos.bin");
    size_t capacidade = 1024, posicao = 0;
    casos = malloc(capacidade * sizeof(*casos));
    while (casos && posicao < dados.tamanho) {
        if (total_casos == capacidade)
            casos = realloc(casos, (capacidade *= 2) * sizeof(*casos));
        if (casos == NULL)
            break;
        struct caso *c = &casos[total_casos++];
        const unsigned char *cabecalho = pedaco(&dados, &posicao, 20);
        c->arvore = ler_u32(cabecalho);
        c->componente = ler_u32(cabecalho + 4);
        c->geracao = ler_u64(cabecalho + 8);
        c->modulo.tamanho = ler_u32(cabecalho + 16);
        c->modulo.dados = pedaco(&dados, &posicao, c->modulo.tamanho);
        c->autenticacao.tamanho = ler_u32(pedaco(&dados, &posicao, 4));
        c->autenticacao.dados = pedaco(&dados, &posicao, c->autenticacao.tamanho);
        struct metadados_elf elf;
        if (c->arvore != 0 && ler_metadados_elf(c->modulo, &elf)) {
            memcpy(c->nome, elf.nome, elf.tamanho_nome + 1);
            c->nome_arquivo = (struct bytes){ (const unsigned char *)c->nome, elf.tamanho_nome };
        }
    }
    principais = malloc((total_casos + 1) * sizeof(size_t));
    complementares = malloc((total_casos + 1) * sizeof(size_t));
    if (casos == NULL || principais == NULL || complementares == NULL)
        falhou("%s", "sem memória");

    char subpasta[4096];
    snprintf(subpasta, sizeof(subpasta), "%s/ml-dsa-%d", pasta, conjunto);
    for (size_t i = 0; i < total_casos; i++) {
        if (casos[i].arvore == 0) {
            principais[total_principais++] = i;
            continue;
        }
        complementares[total_complementares++] = i;
        if (assinados || arvore_de(casos[i].arvore) != NULL)
            continue;
        if (total_arvores == MAX_ARVORES)
            falhou("%s", "árvores demais");
        char nome[64];
        snprintf(nome, sizeof(nome), "manifesto-%" PRIu32 ".bin", casos[i].arvore);
        struct arvore *a = &arvores[total_arvores++];
        a->id = casos[i].arvore;
        a->bruto = ler(subpasta, nome);
        if (!ler_manifesto(bytes_de(&a->bruto), &a->manifesto))
            falhou("manifesto %s inválido para esta compilação", nome);
    }

    if (total_complementares == 0)
        return;
    politica = ler(subpasta, "politica.bin");
    revogacao = ler(subpasta, "revogacao.bin");
}

static double agora_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static void conferir_principais(void)
{
    for (size_t i = 0; i < total_principais; i++) {
        const struct caso *c = &casos[principais[i]];
        enum resultado_merkle motivo = verificar_raiz_unica(
            &raiz_principal, c->modulo.dados, c->modulo.tamanho,
            c->autenticacao.dados, c->autenticacao.tamanho);
        if (motivo != MERKLE_OK) {
            fprintf(stderr, "medir: principal recusou o item %zu (motivo %d)\n", i, (int)motivo);
            exit(1);
        }
    }
}

static struct decisao_mrauth verificar_um_complementar(size_t i, struct bytes estado_lido, struct buffer *novo)
{
    const struct caso *c = &casos[complementares[i]];
    const struct arvore *a = arvore_de(c->arvore);
    const struct entrada_mrauth entrada = {
        .kernel = kernel.dados,
        .manifesto = bytes_de(&a->bruto),
        .modulo = c->modulo,
        .prova = c->autenticacao,
        .componente = c->componente,
        .geracao = c->geracao,
        .agora = agora_medicao,
        .contexto_carga = contexto_medicao,
        .nome_arquivo = c->nome_arquivo,
    };
    return verificar_complementar(bytes_de(&politica), estado_lido, &entrada, novo);
}

static size_t pico_de_memoria(void)
{
#ifdef __linux__
    FILE *status = fopen("/proc/self/status", "r");
    if (status != NULL) {
        char linha[256];
        size_t kb = 0;
        while (fgets(linha, sizeof(linha), status) != NULL) {
            if (sscanf(linha, "VmHWM: %zu kB", &kb) == 1)
                break;
        }
        fclose(status);
        if (kb > 0)
            return kb * 1024;
    }
#endif
    struct rusage uso;
    getrusage(RUSAGE_SELF, &uso);
#ifdef __APPLE__
    return (size_t)uso.ru_maxrss;
#else
    return (size_t)uso.ru_maxrss * 1024;
#endif
}

static size_t conferir_lote(bool assinados, const struct buffer *inicial, double *inicio_complementares)
{
    struct buffer atualizado = {0};
    conferir_principais();
    *inicio_complementares = agora_us();
    for (size_t i = 0; i < total_complementares; i++) {
        const struct caso *c = &casos[complementares[i]];
        const struct bytes estado_lido = bytes_de(atualizado.dados ? &atualizado : inicial);
        struct buffer novo;
        struct decisao_mrauth decisao = assinados
            ? verificar_modulo_assinado(bytes_de(&politica), estado_lido, kernel.dados, c->autenticacao,
                                        c->modulo, c->nome_arquivo, agora_medicao, contexto_medicao, &novo)
            : verificar_um_complementar(i, estado_lido, &novo);
        if (decisao.motivo != MERKLE_OK) {
            fprintf(stderr, "medir: lote recusou o módulo complementar %zu (motivo %d)\n",
                    i, (int)decisao.motivo);
            exit(1);
        }
        if (novo.dados != NULL) {
            free(atualizado.dados);
            atualizado = novo;
        }
    }
    size_t tamanho = atualizado.dados ? atualizado.tamanho : inicial->tamanho;
    free(atualizado.dados);
    return tamanho;
}

static int medir_lotes(int rodadas, bool assinados)
{
    struct buffer inicial;
    if (total_complementares == 0 ||
        iniciar_estado(bytes_de(&politica), bytes_de(&revogacao), agora_medicao, &inicial) != MERKLE_OK)
        falhou("%s", "lote sem módulos complementares ou com revogação inválida");

    double inicio_complementares;
    size_t estado_bytes = conferir_lote(assinados, &inicial, &inicio_complementares);
    double lote_us[MAX_RODADAS], complementares_us[MAX_RODADAS];
    for (int r = 0; r < rodadas; r++) {
        double inicio = agora_us();
        conferir_lote(assinados, &inicial, &inicio_complementares);
        double fim = agora_us();
        lote_us[r] = fim - inicio;
        complementares_us[r] = fim - inicio_complementares;
    }
    free(inicial.dados);
    size_t memoria = pico_de_memoria();
    printf("casos %zu %zu\n", total_principais, total_complementares);
    for (int r = 0; r < rodadas; r++)
        printf("%.4f %.4f %zu %zu\n", lote_us[r], complementares_us[r], memoria, estado_bytes);
    return fflush(stdout) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc < 5 || argc > 7 || (strcmp(argv[4], "pacote") != 0 && strcmp(argv[4], "assinado") != 0)) {
        fprintf(stderr, "Uso: %s <pasta da configuração> <44|65|87> <rodadas> <pacote|assinado> [agora] [contexto]\n",
                argv[0]);
        return 1;
    }
    bool assinados = strcmp(argv[4], "assinado") == 0;
    int conjunto = atoi(argv[2]);
    int rodadas = atoi(argv[3]);
    if ((conjunto != 44 && conjunto != 65 && conjunto != 87) || rodadas < 1 || rodadas > MAX_RODADAS) {
        fprintf(stderr, "medir: conjunto 44, 65 ou 87 e de 1 a %d rodadas\n", MAX_RODADAS);
        return 1;
    }
    if (argc >= 6)
        agora_medicao = strtoull(argv[5], NULL, 10);
    if (argc == 7)
        contexto_medicao = (uint8_t)strtoul(argv[6], NULL, 10);

    carregar(argv[1], conjunto, assinados);
    return medir_lotes(rodadas, assinados);
}
