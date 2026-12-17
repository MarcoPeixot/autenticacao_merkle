#ifndef AUTENTICACAO_FORMATOS_H
#define AUTENTICACAO_FORMATOS_H

#include <stdbool.h>

#include "merkle.h"

enum {
    MANIFESTO_BYTES = 106,
    DECLARACAO_PACOTE_BYTES = 101,
    DECLARACAO_MODULO_BYTES = DECLARACAO_PACOTE_BYTES + 4 + 8 + HASH_BYTES,
    GERACAO_BYTES = 12,
    VERSAO_RESUMO = 12,
    VERSAO_COMPROVANTE = VERSAO_RESUMO + HASH_BYTES,
    VERSAO_BYTES = VERSAO_COMPROVANTE + HASH_BYTES,
};

enum {
    ADM_CARGA_NORMAL = 1u << 0,
    ADM_CARGA_LOCKDOWN = 1u << 1,
    ADM_CARGA_POS_BOOT = 1u << 2,
    ADM_MODULO_PROPRIETARIO = 1u << 3,
    ADM_SUBSTITUIR_PRINCIPAL = 1u << 4,
    ADM_LIVEPATCH = 1u << 5,
    ADM_MASCARA_CONHECIDA = 0x3fu,
};

enum {
    CTX_LOCKDOWN = 1u << 0,
    CTX_POS_BOOT = 1u << 1,
    CTX_MASCARA_CONHECIDA = 0x03u,
};

struct conjunto_ml_dsa {
    unsigned char id;
    const char *nome;
    size_t chave_bytes;
    size_t assinatura_bytes;
};

struct lista_nomes {
    struct bytes dados;
    uint32_t quantidade;
};

struct lista_padroes {
    struct bytes dados;
    uint32_t quantidade;
};

struct manifesto {
    uint32_t arvore;
    uint32_t autoridade;
    uint64_t versao;
    uint64_t expira_em;
    const unsigned char *kernel;
    uint32_t numero_folhas;
    struct raiz_merkle raiz;
    uint64_t permissoes;
};

struct declaracao_modulo {
    uint32_t pacote;
    uint32_t autoridade;
    uint64_t versao;
    uint64_t expira_em;
    const unsigned char *kernel;
    uint64_t permissoes;
    uint32_t componente;
    uint64_t geracao;
    const unsigned char *hash_modulo;
};

struct politica_mrauth {
    const struct conjunto_ml_dsa *conjunto;
    const unsigned char *chave_revogacao;
    const unsigned char *chave_autoridade;
    uint64_t validade_maxima;
    struct lista_nomes nomes_principais;
    struct lista_nomes nomes_autorizados;
    struct lista_padroes padroes_alias;
    uint64_t permissoes_autorizadas;
    bool autoriza_arvore;
    bool arvore_ambigua;
    bool autoriza_componente;
};

struct registros {
    const unsigned char *dados;
    uint32_t quantidade;
    size_t largura;
};

struct tabela_revogacao {
    struct bytes bruta;
    struct registros geracoes;
    uint64_t versao;
    uint64_t expira_em;
};

struct versao_aceita {
    uint32_t arvore;
    uint64_t versao;
    const unsigned char *resumo;
    const unsigned char *comprovante;
};

struct estado_mrauth {
    uint64_t ultimo_tempo;
    struct tabela_revogacao revogacao;
    struct registros versoes;
};

bool ler_manifesto(struct bytes bruto, struct manifesto *saida);
bool ler_declaracao_modulo(struct bytes bruto, struct declaracao_modulo *saida);
bool ler_politica(struct bytes bruto, uint32_t arvore, uint32_t autoridade, uint32_t componente,
                  struct politica_mrauth *saida);
bool lista_nomes_contem(const struct lista_nomes *lista, const char *nome, size_t tamanho);
/* O alias (padrão do .modinfo) só casa com strings que algum padrão da política também casa. */
bool padroes_cobrem_alias(const struct lista_padroes *lista, const unsigned char *alias, size_t tamanho);
bool ler_revogacao(struct bytes bruto, size_t assinatura_bytes, struct tabela_revogacao *saida);
bool ler_estado(struct bytes bruto, size_t assinatura_bytes, struct estado_mrauth *saida);
const unsigned char *buscar_registro(const struct registros *lista, uint32_t id);
uint64_t valor_registro(const struct registros *lista, uint32_t id);
bool montar_estado(uint64_t ultimo_tempo, struct bytes tabela, const struct registros *versoes,
                   const struct versao_aceita *aceita, struct buffer *saida);

#endif
