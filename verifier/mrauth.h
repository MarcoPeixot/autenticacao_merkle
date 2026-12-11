#ifndef AUTENTICACAO_MRAUTH_H
#define AUTENTICACAO_MRAUTH_H

#include <stdbool.h>
#include <stdint.h>

#include "merkle.h"

struct entrada_mrauth {
    const unsigned char *kernel;
    struct bytes manifesto;
    struct bytes modulo;
    struct bytes prova;
    uint32_t componente;
    uint64_t geracao;
    uint64_t agora;
    uint8_t contexto_carga;
    struct bytes nome_arquivo;
};

struct decisao_mrauth {
    enum resultado_merkle motivo;
    uint32_t autoridade;
    struct raiz_merkle raiz;
};

bool calcular_id_kernel(struct bytes vermagic, struct bytes build_id, uint32_t niveis_principal,
                        const unsigned char raiz_principal[HASH_BYTES], unsigned char saida[HASH_BYTES]);

struct decisao_mrauth verificar_complementar(
    struct bytes politica, struct bytes estado, const struct entrada_mrauth *entrada,
    struct buffer *estado_novo);

struct decisao_mrauth registrar_manifesto(
    struct bytes politica, struct bytes estado, const unsigned char *kernel,
    struct bytes manifesto, uint64_t agora, struct buffer *estado_novo);

struct decisao_mrauth verificar_modulo_assinado(
    struct bytes politica, struct bytes estado, const unsigned char *kernel,
    struct bytes declaracao, struct bytes modulo, struct bytes nome_arquivo, uint64_t agora,
    uint8_t contexto_carga,
    struct buffer *estado_novo);

enum resultado_merkle iniciar_estado(
    struct bytes politica, struct bytes tabela, uint64_t agora, struct buffer *estado_novo);

enum resultado_merkle atualizar_revogacao(
    struct bytes politica, struct bytes estado, struct bytes tabela, uint64_t agora,
    struct buffer *estado_novo);

#endif
