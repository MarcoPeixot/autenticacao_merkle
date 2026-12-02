#include "mrauth.h"

#include <string.h>

#include <openssl/evp.h>

#include "formatos.h"

static enum resultado_merkle verificar_assinatura(const struct conjunto_ml_dsa *conjunto,
                                                  const unsigned char *publica, struct bytes objeto)
{
    EVP_PKEY *chave = EVP_PKEY_new_raw_public_key_ex(NULL, conjunto->nome, NULL,
                                                    publica, conjunto->chave_bytes);
    EVP_PKEY_CTX *ctx = chave ? EVP_PKEY_CTX_new_from_pkey(NULL, chave, NULL) : NULL;
    EVP_SIGNATURE *algoritmo = EVP_SIGNATURE_fetch(NULL, conjunto->nome, NULL);
    int verificou = -1;
    if (ctx && algoritmo && EVP_PKEY_verify_message_init(ctx, algoritmo, NULL) == 1) {
        size_t mensagem = objeto.tamanho - conjunto->assinatura_bytes;
        verificou = EVP_PKEY_verify(ctx, objeto.dados + mensagem, conjunto->assinatura_bytes,
                                    objeto.dados, mensagem);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(algoritmo);
    EVP_PKEY_free(chave);

    if (verificou == 1)
        return MERKLE_OK;
    return verificou == 0 ? MERKLE_ASSINATURA_INVALIDA : MERKLE_ERRO_CRIPTOGRAFICO;
}

static enum resultado_merkle autenticar(const struct politica_mrauth *politica,
                                         const unsigned char *kernel, const unsigned char *kernel_assinado,
                                         struct bytes objeto, bool assinatura_conferida)
{
    if (politica->chave_autoridade == NULL)
        return MERKLE_AUTORIDADE_NAO_AUTORIZADA;

    if (!assinatura_conferida) {
        enum resultado_merkle motivo = verificar_assinatura(politica->conjunto, politica->chave_autoridade, objeto);
        if (motivo != MERKLE_OK)
            return motivo;
    }
    if (!politica->autoriza_arvore || politica->arvore_ambigua)
        return MERKLE_AUTORIDADE_NAO_AUTORIZADA;
    if (memcmp(kernel, kernel_assinado, HASH_BYTES) != 0)
        return MERKLE_KERNEL_INCOMPATIVEL;
    return MERKLE_OK;
}

static bool resumir(const unsigned char *dados, size_t tamanho, unsigned char resumo[HASH_BYTES])
{
    return EVP_Digest(dados, tamanho, resumo, NULL, EVP_sha256(), NULL) == 1;
}

static bool comprovante_manifesto(const struct politica_mrauth *politica, struct bytes manifesto,
                                  unsigned char comprovante[HASH_BYTES])
{
    const struct conjunto_ml_dsa *conjunto = politica->conjunto;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, &conjunto->id, 1) == 1 &&
        EVP_DigestUpdate(ctx, politica->chave_autoridade, conjunto->chave_bytes) == 1 &&
        EVP_DigestUpdate(ctx, manifesto.dados, manifesto.tamanho) == 1 &&
        EVP_DigestFinal_ex(ctx, comprovante, NULL) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static bool assinatura_em_estado(const struct registros *versoes, const unsigned char *aceito,
                                 const unsigned char comprovante[HASH_BYTES])
{
    static const unsigned char vazio[HASH_BYTES] = {0};
    return aceito && versoes->largura == VERSAO_COM_COMPROVANTE_BYTES &&
        memcmp(comprovante, vazio, HASH_BYTES) != 0 &&
        memcmp(comprovante, aceito + VERSAO_COMPROVANTE, HASH_BYTES) == 0;
}

static uint32_t profundidade(uint32_t folhas)
{
    if (folhas <= 1)
        return 1;

    uint32_t niveis = 0;
    for (uint32_t valor = folhas - 1; valor != 0; valor >>= 1)
        niveis++;
    return niveis;
}

static enum resultado_merkle conferir_versao(const unsigned char *aceito, uint64_t versao,
                                              const unsigned char resumo[HASH_BYTES])
{
    if (aceito) {
        uint64_t versao_anterior = ler_u64(aceito + 4);
        if (versao < versao_anterior)
            return MERKLE_ROLLBACK;
        if (versao == versao_anterior && memcmp(resumo, aceito + VERSAO_RESUMO, HASH_BYTES) != 0)
            return MERKLE_ROLLBACK;
    }
    return MERKLE_OK;
}

static enum resultado_merkle conferir_politica(const struct politica_mrauth *politica,
                                               const struct estado_mrauth *estado,
                                               uint32_t componente, uint64_t geracao, uint64_t permissoes)
{
    if (geracao < valor_registro(&estado->revogacao.geracoes, componente))
        return MERKLE_REVOGADO;
    if (politica->autorizacao == NULL)
        return MERKLE_COMPONENTE_NAO_AUTORIZADO;
    if ((permissoes & ~ler_u64(politica->autorizacao + 8)) != 0)
        return MERKLE_PERMISSAO_NEGADA;
    return MERKLE_OK;
}

static enum resultado_merkle conferir_caminho(const struct manifesto *manifesto,
                                              const struct entrada_mrauth *entrada)
{
    if (manifesto->numero_folhas == 0 || manifesto->raiz.niveis != profundidade(manifesto->numero_folhas))
        return MERKLE_FORMATO_INVALIDO;

    const struct folha_complementar folha = {
        manifesto->arvore, manifesto->numero_folhas, entrada->componente, entrada->geracao,
    };
    return verificar_prova_complementar(&manifesto->raiz, &folha, entrada->modulo, entrada->prova);
}

struct decisao_mrauth verificar_complementar(
    struct bytes politica_bruta, struct bytes estado_bruto, const struct entrada_mrauth *entrada,
    struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct decisao_mrauth decisao = { .motivo = MERKLE_FORMATO_INVALIDO };
    struct manifesto manifesto;
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    if (!ler_manifesto(entrada->manifesto, &manifesto) ||
        !ler_politica(politica_bruta, manifesto.arvore, manifesto.autoridade, entrada->componente, &politica) ||
        entrada->manifesto.tamanho != MANIFESTO_BYTES + politica.conjunto->assinatura_bytes ||
        !ler_estado(estado_bruto, politica.conjunto->assinatura_bytes, &estado))
        return decisao;

    const unsigned char *aceito = buscar_registro(&estado.versoes, manifesto.arvore);
    unsigned char comprovante[HASH_BYTES];
    if (politica.chave_autoridade == NULL) {
        decisao.motivo = MERKLE_AUTORIDADE_NAO_AUTORIZADA;
        return decisao;
    }
    if (!comprovante_manifesto(&politica, entrada->manifesto, comprovante)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    bool conferida = assinatura_em_estado(&estado.versoes, aceito, comprovante);
    decisao.motivo = autenticar(&politica, entrada->kernel, manifesto.kernel, entrada->manifesto, conferida);
    if (decisao.motivo != MERKLE_OK)
        return decisao;

    decisao.autoridade = manifesto.autoridade;
    decisao.raiz = manifesto.raiz;
    unsigned char resumo[HASH_BYTES];
    if (!resumir(entrada->manifesto.dados, MANIFESTO_BYTES, resumo)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    decisao.motivo = conferir_versao(aceito, manifesto.versao, resumo);
    if (decisao.motivo == MERKLE_OK)
        decisao.motivo = conferir_caminho(&manifesto, entrada);
    if (decisao.motivo == MERKLE_OK)
        decisao.motivo = conferir_politica(&politica, &estado, entrada->componente,
                                          entrada->geracao, manifesto.permissoes);
    const struct versao_aceita aceitar = { manifesto.arvore, manifesto.versao, resumo, comprovante };
    if (decisao.motivo == MERKLE_OK && !conferida &&
        !montar_estado(estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))
        decisao.motivo = MERKLE_ERRO_PERSISTENCIA;
    return decisao;
}

struct decisao_mrauth verificar_modulo_assinado(
    struct bytes politica_bruta, struct bytes estado_bruto, const unsigned char *kernel,
    struct bytes declaracao_bruta, struct bytes modulo, struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct decisao_mrauth decisao = { .motivo = MERKLE_FORMATO_INVALIDO };
    struct declaracao_modulo declaracao;
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    if (!ler_declaracao_modulo(declaracao_bruta, &declaracao) ||
        !ler_politica(politica_bruta, declaracao.pacote, declaracao.autoridade, declaracao.componente, &politica) ||
        declaracao_bruta.tamanho != DECLARACAO_MODULO_BYTES + politica.conjunto->assinatura_bytes ||
        !ler_estado(estado_bruto, politica.conjunto->assinatura_bytes, &estado))
        return decisao;

    decisao.motivo = autenticar(&politica, kernel, declaracao.kernel, declaracao_bruta, false);
    if (decisao.motivo != MERKLE_OK)
        return decisao;

    decisao.autoridade = declaracao.autoridade;
    unsigned char resumo[HASH_BYTES], hash_modulo[HASH_BYTES];
    if (!resumir(declaracao_bruta.dados, DECLARACAO_PACOTE_BYTES, resumo)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    const unsigned char *aceito = buscar_registro(&estado.versoes, declaracao.pacote);
    decisao.motivo = conferir_versao(aceito, declaracao.versao, resumo);
    if (decisao.motivo != MERKLE_OK)
        return decisao;

    if (!resumir(modulo.dados, modulo.tamanho, hash_modulo)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    if (memcmp(hash_modulo, declaracao.hash_modulo, HASH_BYTES) != 0) {
        decisao.motivo = MERKLE_ENOKEY;
        return decisao;
    }

    decisao.motivo = conferir_politica(&politica, &estado, declaracao.componente,
                                      declaracao.geracao, declaracao.permissoes);
    const struct versao_aceita aceitar = { declaracao.pacote, declaracao.versao, resumo, NULL };
    if (decisao.motivo == MERKLE_OK && (!aceito || declaracao.versao > ler_u64(aceito + 4)) &&
        !montar_estado(estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))
        decisao.motivo = MERKLE_ERRO_PERSISTENCIA;
    return decisao;
}

enum resultado_merkle iniciar_estado(
    struct bytes politica_bruta, struct bytes tabela, struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct politica_mrauth politica;
    struct tabela_revogacao revogacao;
    if (!ler_politica(politica_bruta, 0, 0, 0, &politica) ||
        !ler_revogacao(tabela, politica.conjunto->assinatura_bytes, &revogacao))
        return MERKLE_FORMATO_INVALIDO;

    enum resultado_merkle motivo = verificar_assinatura(politica.conjunto, politica.chave_revogacao, tabela);
    if (motivo != MERKLE_OK)
        return motivo;
    const struct registros vazio = { .largura = VERSAO_BYTES };
    return montar_estado(tabela, &vazio, NULL, estado_novo) ? MERKLE_OK : MERKLE_ERRO_PERSISTENCIA;
}

enum resultado_merkle atualizar_revogacao(
    struct bytes politica_bruta, struct bytes estado_bruto, struct bytes tabela,
    struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    struct tabela_revogacao nova;
    if (!ler_politica(politica_bruta, 0, 0, 0, &politica) ||
        !ler_estado(estado_bruto, politica.conjunto->assinatura_bytes, &estado) ||
        !ler_revogacao(tabela, politica.conjunto->assinatura_bytes, &nova))
        return MERKLE_FORMATO_INVALIDO;

    enum resultado_merkle motivo = verificar_assinatura(politica.conjunto, politica.chave_revogacao, tabela);
    if (motivo != MERKLE_OK)
        return motivo;

    const struct tabela_revogacao *anterior = &estado.revogacao;
    if (nova.versao < anterior->versao)
        return MERKLE_ROLLBACK;
    if (nova.versao == anterior->versao) {
        if (tabela.tamanho == anterior->bruta.tamanho &&
            memcmp(tabela.dados, anterior->bruta.dados,
                   tabela.tamanho - politica.conjunto->assinatura_bytes) == 0)
            return MERKLE_OK;
        return MERKLE_ROLLBACK;
    }

    const unsigned char *registro = anterior->geracoes.dados;
    for (uint32_t i = 0; i < anterior->geracoes.quantidade; i++, registro += GERACAO_BYTES) {
        if (valor_registro(&nova.geracoes, ler_u32(registro)) < ler_u64(registro + 4))
            return MERKLE_REVOGACAO_REGRESSIVA;
    }
    return montar_estado(tabela, &estado.versoes, NULL, estado_novo) ? MERKLE_OK : MERKLE_ERRO_PERSISTENCIA;
}
