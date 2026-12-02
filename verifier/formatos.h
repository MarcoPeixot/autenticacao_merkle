#ifndef AUTENTICACAO_FORMATOS_H
#define AUTENTICACAO_FORMATOS_H

#include <stdbool.h>

#include "merkle.h"

/* Um registro de versão de AMES 2 acrescenta o comprovante da assinatura. */
enum {
    MANIFESTO_BYTES = 98,
    DECLARACAO_PACOTE_BYTES = 93,
    DECLARACAO_MODULO_BYTES = DECLARACAO_PACOTE_BYTES + 4 + 8 + HASH_BYTES,
    GERACAO_BYTES = 12,
    VERSAO_RESUMO = 12,
    VERSAO_BYTES = VERSAO_RESUMO + HASH_BYTES,
    VERSAO_COMPROVANTE = VERSAO_BYTES,
    VERSAO_COM_COMPROVANTE_BYTES = VERSAO_COMPROVANTE + HASH_BYTES,
};

struct conjunto_ml_dsa {
    unsigned char id;
    const char *nome;
    size_t chave_bytes;
    size_t assinatura_bytes;
};

struct manifesto {
    uint32_t arvore;
    uint32_t autoridade;
    uint64_t versao;
    const unsigned char *kernel;
    uint32_t numero_folhas;
    struct raiz_merkle raiz;
    uint64_t permissoes;
};

struct declaracao_modulo {
    uint32_t pacote;
    uint32_t autoridade;
    uint64_t versao;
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
    const unsigned char *autorizacao;
    bool autoriza_arvore;
    bool arvore_ambigua;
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
};

struct versao_aceita {
    uint32_t arvore;
    uint64_t versao;
    const unsigned char *resumo;
    const unsigned char *comprovante;
};

struct estado_mrauth {
    struct tabela_revogacao revogacao;
    struct registros versoes;
};

bool ler_manifesto(struct bytes bruto, struct manifesto *saida);
bool ler_declaracao_modulo(struct bytes bruto, struct declaracao_modulo *saida);
bool ler_politica(struct bytes bruto, uint32_t arvore, uint32_t autoridade, uint32_t componente,
                  struct politica_mrauth *saida);
bool ler_revogacao(struct bytes bruto, size_t assinatura_bytes, struct tabela_revogacao *saida);
bool ler_estado(struct bytes bruto, size_t assinatura_bytes, struct estado_mrauth *saida);
const unsigned char *buscar_registro(const struct registros *lista, uint32_t id);
uint64_t valor_registro(const struct registros *lista, uint32_t id);
bool montar_estado(struct bytes tabela, const struct registros *versoes,
                   const struct versao_aceita *aceita, struct buffer *saida);

#endif
