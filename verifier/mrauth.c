#include "mrauth.h"

#include <string.h>

#include <openssl/evp.h>

#include "elf.h"
#include "formatos.h"

bool calcular_id_kernel(struct bytes vermagic, struct bytes build_id, uint32_t niveis_principal,
                        const unsigned char raiz_principal[HASH_BYTES], unsigned char saida[HASH_BYTES])
{
    if (vermagic.tamanho == 0 || vermagic.tamanho > 255 ||
        memchr(vermagic.dados, '\0', vermagic.tamanho) != NULL ||
        build_id.tamanho == 0 || build_id.tamanho > 64)
        return false;

    unsigned char cab[7] = { 'A', 'M', 'K', 'I', 1, (unsigned char)(vermagic.tamanho >> 8),
                             (unsigned char)(vermagic.tamanho & 0xff) };
    unsigned char tam_build = (unsigned char)build_id.tamanho;
    unsigned char niveis_be[4];
    gravar_u32(niveis_be, niveis_principal);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, cab, sizeof(cab)) == 1 &&
        EVP_DigestUpdate(ctx, vermagic.dados, vermagic.tamanho) == 1 &&
        EVP_DigestUpdate(ctx, &tam_build, 1) == 1 &&
        EVP_DigestUpdate(ctx, build_id.dados, build_id.tamanho) == 1 &&
        EVP_DigestUpdate(ctx, niveis_be, sizeof(niveis_be)) == 1 &&
        EVP_DigestUpdate(ctx, raiz_principal, HASH_BYTES) == 1 &&
        EVP_DigestFinal_ex(ctx, saida, NULL) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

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

/* R2: chave da autoridade, assinatura (ou comprovante), unicidade da árvore e id_kernel. */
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

static bool assinatura_em_estado(const unsigned char *aceito, const unsigned char comprovante[HASH_BYTES])
{
    static const unsigned char vazio[HASH_BYTES] = {0};
    return aceito &&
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

/* R3: relógio monotônico, expiração da revogação e do manifesto e monotonicidade de versão. */
static enum resultado_merkle conferir_frescor_e_versao(const struct estado_mrauth *estado,
                                                       const unsigned char *aceito, uint64_t agora,
                                                       uint64_t expira_em, uint64_t validade_maxima,
                                                       uint64_t versao, const unsigned char resumo[HASH_BYTES])
{
    if (agora < estado->ultimo_tempo)
        return MERKLE_RELOGIO_REGRESSIVO;
    if (agora > estado->revogacao.expira_em)
        return MERKLE_REVOGACAO_EXPIRADA;
    if (agora > expira_em)
        return MERKLE_MANIFESTO_EXPIRADO;
    if (expira_em - agora > validade_maxima)
        return MERKLE_VALIDADE_EXCESSIVA;
    if (aceito) {
        uint64_t versao_anterior = ler_u64(aceito + 4);
        if (versao < versao_anterior)
            return MERKLE_ROLLBACK;
        if (versao == versao_anterior && memcmp(resumo, aceito + VERSAO_RESUMO, HASH_BYTES) != 0)
            return MERKLE_ROLLBACK;
    }
    return MERKLE_OK;
}

/* R4 (estrutura) e R5 (caminho de Merkle). */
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

/* R6 (revogação) e R7 (metadados ELF, escopo de componente/nome e máscara de admissão). */
static enum resultado_merkle conferir_revogacao_e_admissao(const struct politica_mrauth *politica,
                                                           const struct estado_mrauth *estado,
                                                           struct bytes modulo, uint32_t componente,
                                                           uint64_t geracao, uint64_t permissoes,
                                                           uint8_t contexto_carga, struct bytes nome_arquivo)
{
    if (geracao < valor_registro(&estado->revogacao.geracoes, componente))
        return MERKLE_REVOGADO;

    struct metadados_elf elf;
    if (!ler_metadados_elf(modulo, &elf))
        return MERKLE_FORMATO_INVALIDO;
    /* O depmod escolhe o módulo pelo nome do arquivo: ele tem de ser o nome do ELF. */
    char arquivo[NOME_MODULO_MAX + 1];
    size_t tamanho_arquivo;
    if (!nome_do_arquivo(nome_arquivo, arquivo, &tamanho_arquivo) || tamanho_arquivo != elf.tamanho_nome ||
        memcmp(arquivo, elf.nome, tamanho_arquivo) != 0)
        return MERKLE_NOME_MODULO_NAO_AUTORIZADO;
    if (!politica->autoriza_componente)
        return MERKLE_COMPONENTE_NAO_AUTORIZADO;
    if (!lista_nomes_contem(&politica->nomes_autorizados, elf.nome, elf.tamanho_nome))
        return MERKLE_NOME_MODULO_NAO_AUTORIZADO;
    /* alias= vira entrada de modules.alias, que o modprobe consulta antes de modules.builtin: cada um
     * tem de caber nos padrões que o dono da política concedeu a este componente. */
    size_t posicao_alias = 0;
    struct bytes alias;
    while (proximo_alias(&elf, &posicao_alias, &alias)) {
        if (!padroes_cobrem_alias(&politica->padroes_alias, alias.dados, alias.tamanho))
            return MERKLE_ALIAS_NAO_AUTORIZADO;
    }

    uint64_t exigidas = (contexto_carga & CTX_LOCKDOWN) ? ADM_CARGA_LOCKDOWN : ADM_CARGA_NORMAL;
    if (contexto_carga & CTX_POS_BOOT)
        exigidas |= ADM_CARGA_POS_BOOT;
    if (elf.proprietario)
        exigidas |= ADM_MODULO_PROPRIETARIO;
    if (lista_nomes_contem(&politica->nomes_principais, elf.nome, elf.tamanho_nome))
        exigidas |= ADM_SUBSTITUIR_PRINCIPAL;
    if (elf.livepatch)
        exigidas |= ADM_LIVEPATCH;

    if ((permissoes & ~politica->permissoes_autorizadas) != 0)
        return MERKLE_PERMISSAO_NEGADA;
    if ((exigidas & ~permissoes) != 0)
        return MERKLE_PERMISSAO_NEGADA;
    return MERKLE_OK;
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
    if (entrada->agora == 0 || (entrada->contexto_carga & ~CTX_MASCARA_CONHECIDA) != 0 ||
        !ler_manifesto(entrada->manifesto, &manifesto) ||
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
    bool conferida = assinatura_em_estado(aceito, comprovante);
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
    decisao.motivo = conferir_frescor_e_versao(&estado, aceito, entrada->agora, manifesto.expira_em,
                                               politica.validade_maxima, manifesto.versao, resumo);
    if (decisao.motivo == MERKLE_OK)
        decisao.motivo = conferir_caminho(&manifesto, entrada);
    if (decisao.motivo == MERKLE_OK)
        decisao.motivo = conferir_revogacao_e_admissao(&politica, &estado, entrada->modulo,
                                                       entrada->componente, entrada->geracao,
                                                       manifesto.permissoes, entrada->contexto_carga,
                                                       entrada->nome_arquivo);
    const struct versao_aceita aceitar = { manifesto.arvore, manifesto.versao, resumo, comprovante };
    bool atualizar_estado = !conferida || entrada->agora > estado.ultimo_tempo;
    if (decisao.motivo == MERKLE_OK && atualizar_estado &&
        !montar_estado(entrada->agora, estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))
        decisao.motivo = MERKLE_ERRO_PERSISTENCIA;
    return decisao;
}

struct decisao_mrauth registrar_manifesto(
    struct bytes politica_bruta, struct bytes estado_bruto, const unsigned char *kernel,
    struct bytes manifesto_bruto, uint64_t agora, struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct decisao_mrauth decisao = { .motivo = MERKLE_FORMATO_INVALIDO };
    struct manifesto manifesto;
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    if (agora == 0 ||
        !ler_manifesto(manifesto_bruto, &manifesto) ||
        !ler_politica(politica_bruta, manifesto.arvore, manifesto.autoridade, 0, &politica) ||
        manifesto_bruto.tamanho != MANIFESTO_BYTES + politica.conjunto->assinatura_bytes ||
        !ler_estado(estado_bruto, politica.conjunto->assinatura_bytes, &estado))
        return decisao;

    const unsigned char *aceito = buscar_registro(&estado.versoes, manifesto.arvore);
    unsigned char comprovante[HASH_BYTES];
    if (politica.chave_autoridade == NULL) {
        decisao.motivo = MERKLE_AUTORIDADE_NAO_AUTORIZADA;
        return decisao;
    }
    if (!comprovante_manifesto(&politica, manifesto_bruto, comprovante)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    bool conferida = assinatura_em_estado(aceito, comprovante);
    decisao.motivo = autenticar(&politica, kernel, manifesto.kernel, manifesto_bruto, conferida);
    if (decisao.motivo != MERKLE_OK)
        return decisao;

    decisao.autoridade = manifesto.autoridade;
    decisao.raiz = manifesto.raiz;
    unsigned char resumo[HASH_BYTES];
    if (!resumir(manifesto_bruto.dados, MANIFESTO_BYTES, resumo)) {
        decisao.motivo = MERKLE_ERRO_CRIPTOGRAFICO;
        return decisao;
    }
    decisao.motivo = conferir_frescor_e_versao(&estado, aceito, agora, manifesto.expira_em,
                                               politica.validade_maxima, manifesto.versao, resumo);
    if (decisao.motivo == MERKLE_OK &&
        (manifesto.numero_folhas == 0 || manifesto.raiz.niveis != profundidade(manifesto.numero_folhas)))
        decisao.motivo = MERKLE_FORMATO_INVALIDO;

    const struct versao_aceita aceitar = { manifesto.arvore, manifesto.versao, resumo, comprovante };
    bool atualizar_estado = !conferida || agora > estado.ultimo_tempo;
    if (decisao.motivo == MERKLE_OK && atualizar_estado &&
        !montar_estado(agora, estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))
        decisao.motivo = MERKLE_ERRO_PERSISTENCIA;
    return decisao;
}

struct decisao_mrauth verificar_modulo_assinado(
    struct bytes politica_bruta, struct bytes estado_bruto, const unsigned char *kernel,
    struct bytes declaracao_bruta, struct bytes modulo, struct bytes nome_arquivo, uint64_t agora,
    uint8_t contexto_carga, struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct decisao_mrauth decisao = { .motivo = MERKLE_FORMATO_INVALIDO };
    struct declaracao_modulo declaracao;
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    if (agora == 0 || (contexto_carga & ~CTX_MASCARA_CONHECIDA) != 0 ||
        !ler_declaracao_modulo(declaracao_bruta, &declaracao) ||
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
    decisao.motivo = conferir_frescor_e_versao(&estado, aceito, agora, declaracao.expira_em,
                                               politica.validade_maxima, declaracao.versao, resumo);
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

    decisao.motivo = conferir_revogacao_e_admissao(&politica, &estado, modulo, declaracao.componente,
                                                   declaracao.geracao, declaracao.permissoes,
                                                   contexto_carga, nome_arquivo);
    const struct versao_aceita aceitar = { declaracao.pacote, declaracao.versao, resumo, NULL };
    bool atualizar_estado = !aceito || declaracao.versao > ler_u64(aceito + 4) || agora > estado.ultimo_tempo;
    if (decisao.motivo == MERKLE_OK && atualizar_estado &&
        !montar_estado(agora, estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))
        decisao.motivo = MERKLE_ERRO_PERSISTENCIA;
    return decisao;
}

enum resultado_merkle iniciar_estado(
    struct bytes politica_bruta, struct bytes tabela, uint64_t agora, struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct politica_mrauth politica;
    struct tabela_revogacao revogacao;
    if (agora == 0 ||
        !ler_politica(politica_bruta, 0, 0, 0, &politica) ||
        !ler_revogacao(tabela, politica.conjunto->assinatura_bytes, &revogacao))
        return MERKLE_FORMATO_INVALIDO;

    enum resultado_merkle motivo = verificar_assinatura(politica.conjunto, politica.chave_revogacao, tabela);
    if (motivo != MERKLE_OK)
        return motivo;
    if (agora > revogacao.expira_em)
        return MERKLE_REVOGACAO_EXPIRADA;
    if (revogacao.expira_em - agora > politica.validade_maxima)
        return MERKLE_VALIDADE_EXCESSIVA;

    const struct registros vazio = { .largura = VERSAO_BYTES };
    return montar_estado(agora, tabela, &vazio, NULL, estado_novo) ? MERKLE_OK : MERKLE_ERRO_PERSISTENCIA;
}

enum resultado_merkle atualizar_revogacao(
    struct bytes politica_bruta, struct bytes estado_bruto, struct bytes tabela, uint64_t agora,
    struct buffer *estado_novo)
{
    *estado_novo = (struct buffer){0};
    struct politica_mrauth politica;
    struct estado_mrauth estado;
    struct tabela_revogacao nova;
    if (agora == 0 ||
        !ler_politica(politica_bruta, 0, 0, 0, &politica) ||
        !ler_estado(estado_bruto, politica.conjunto->assinatura_bytes, &estado) ||
        !ler_revogacao(tabela, politica.conjunto->assinatura_bytes, &nova))
        return MERKLE_FORMATO_INVALIDO;

    enum resultado_merkle motivo = verificar_assinatura(politica.conjunto, politica.chave_revogacao, tabela);
    if (motivo != MERKLE_OK)
        return motivo;
    if (agora < estado.ultimo_tempo)
        return MERKLE_RELOGIO_REGRESSIVO;
    if (agora > nova.expira_em)
        return MERKLE_REVOGACAO_EXPIRADA;
    if (nova.expira_em - agora > politica.validade_maxima)
        return MERKLE_VALIDADE_EXCESSIVA;

    const struct tabela_revogacao *anterior = &estado.revogacao;
    if (nova.versao < anterior->versao)
        return MERKLE_ROLLBACK;
    if (nova.versao == anterior->versao) {
        if (tabela.tamanho == anterior->bruta.tamanho &&
            memcmp(tabela.dados, anterior->bruta.dados,
                   tabela.tamanho - politica.conjunto->assinatura_bytes) == 0) {
            if (agora > estado.ultimo_tempo &&
                !montar_estado(agora, anterior->bruta, &estado.versoes, NULL, estado_novo))
                return MERKLE_ERRO_PERSISTENCIA;
            return MERKLE_OK;
        }
        return MERKLE_ROLLBACK;
    }

    const unsigned char *registro = anterior->geracoes.dados;
    for (uint32_t i = 0; i < anterior->geracoes.quantidade; i++, registro += GERACAO_BYTES) {
        if (valor_registro(&nova.geracoes, ler_u32(registro)) < ler_u64(registro + 4))
            return MERKLE_REVOGACAO_REGRESSIVA;
    }
    return montar_estado(agora, tabela, &estado.versoes, NULL, estado_novo) ? MERKLE_OK : MERKLE_ERRO_PERSISTENCIA;
}
