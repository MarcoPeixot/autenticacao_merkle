#include "formatos.h"

#include <stdlib.h>
#include <string.h>

enum { AUTORIZACAO_BYTES = 16, REVOGACAO_CABECALHO = 17, ESTADO_CABECALHO = 9 };

static const struct conjunto_ml_dsa conjuntos[] = {
    { 44, "ML-DSA-44", 1312, 2420 },
    { 65, "ML-DSA-65", 1952, 3309 },
    { 87, "ML-DSA-87", 2592, 4627 },
};

static const unsigned char *consumir(struct bytes *resto, size_t tamanho)
{
    if (tamanho > resto->tamanho)
        return NULL;

    const unsigned char *inicio = resto->dados;
    resto->dados += tamanho;
    resto->tamanho -= tamanho;
    return inicio;
}

static bool cabecalho(struct bytes bruto, const char marcador[4], unsigned char versao)
{
    return bruto.tamanho >= 5 && memcmp(bruto.dados, marcador, 4) == 0 && bruto.dados[4] == versao;
}

bool ler_manifesto(struct bytes bruto, struct manifesto *saida)
{
#ifdef MERKLE_ENDERECOS
    const unsigned char formato = 2;
#else
    const unsigned char formato = 1;
#endif
    if (bruto.tamanho < MANIFESTO_BYTES || !cabecalho(bruto, "AMMF", formato))
        return false;

    const unsigned char *dados = bruto.dados;
    saida->arvore = ler_u32(dados + 5);
    saida->autoridade = ler_u32(dados + 9);
    saida->versao = ler_u64(dados + 13);
    saida->kernel = dados + 21;
    saida->numero_folhas = ler_u32(dados + 53);
    saida->raiz.niveis = dados[57];
    memcpy(saida->raiz.hash, dados + 58, HASH_BYTES);
    saida->permissoes = ler_u64(dados + 90);
    return saida->arvore != 0 && saida->autoridade != 0 && saida->versao != 0;
}

bool ler_declaracao_modulo(struct bytes bruto, struct declaracao_modulo *saida)
{
    if (bruto.tamanho < DECLARACAO_MODULO_BYTES || !cabecalho(bruto, "AMMS", 1))
        return false;

    const unsigned char *dados = bruto.dados;
    saida->pacote = ler_u32(dados + 5);
    saida->autoridade = ler_u32(dados + 9);
    saida->versao = ler_u64(dados + 13);
    saida->kernel = dados + 21;
    saida->permissoes = ler_u64(dados + 53);
    saida->componente = ler_u32(dados + DECLARACAO_PACOTE_BYTES);
    saida->geracao = ler_u64(dados + DECLARACAO_PACOTE_BYTES + 4);
    saida->hash_modulo = dados + DECLARACAO_PACOTE_BYTES + 12;
    return saida->pacote != 0 && saida->autoridade != 0 && saida->versao != 0;
}

static bool ler_autorizacoes(struct bytes *resto, uint32_t quantidade, uint32_t autoridade,
                             uint32_t arvore_pedida, uint32_t autoridade_pedida, uint32_t componente,
                             struct politica_mrauth *saida)
{
    if (quantidade > resto->tamanho / AUTORIZACAO_BYTES)
        return false;

    uint32_t arvore_anterior = 0, componente_anterior = 0;
    for (uint32_t i = 0; i < quantidade; i++) {
        const unsigned char *entrada = consumir(resto, AUTORIZACAO_BYTES);
        uint32_t arvore = ler_u32(entrada);
        uint32_t atual = ler_u32(entrada + 4);
        if (arvore == 0 || arvore < arvore_anterior ||
            (arvore == arvore_anterior && atual <= componente_anterior))
            return false;
        arvore_anterior = arvore;
        componente_anterior = atual;

        if (arvore == arvore_pedida) {
            if (autoridade == autoridade_pedida) {
                saida->autoriza_arvore = true;
                if (atual == componente)
                    saida->autorizacao = entrada;
            } else {
                saida->arvore_ambigua = true;
            }
        }
    }
    return true;
}

bool ler_politica(struct bytes bruto, uint32_t arvore, uint32_t autoridade_pedida, uint32_t componente,
                  struct politica_mrauth *saida)
{
    if (bruto.tamanho < 6 || !cabecalho(bruto, "AMPO", 1))
        return false;

    *saida = (struct politica_mrauth){0};
    for (size_t i = 0; i < sizeof(conjuntos) / sizeof(conjuntos[0]); i++) {
        if (bruto.dados[5] == conjuntos[i].id)
            saida->conjunto = &conjuntos[i];
    }
    if (saida->conjunto == NULL)
        return false;

    const size_t chave_bytes = saida->conjunto->chave_bytes;
    consumir(&bruto, 6);
    saida->chave_revogacao = consumir(&bruto, chave_bytes);
    const unsigned char *quantidade = consumir(&bruto, 4);
    if (saida->chave_revogacao == NULL || quantidade == NULL)
        return false;

    uint32_t anterior = 0;
    uint32_t total = ler_u32(quantidade);
    for (uint32_t i = 0; i < total; i++) {
        const unsigned char *entrada = consumir(&bruto, chave_bytes + 8);
        if (entrada == NULL)
            return false;

        uint32_t autoridade = ler_u32(entrada);
        if (autoridade <= anterior)
            return false;
        anterior = autoridade;
        if (autoridade == autoridade_pedida)
            saida->chave_autoridade = entrada + 4;
        if (!ler_autorizacoes(&bruto, ler_u32(entrada + 4 + chave_bytes), autoridade,
                              arvore, autoridade_pedida, componente, saida))
            return false;
    }
    return bruto.tamanho == 0;
}

static bool ler_registros(struct bytes bruto, uint32_t quantidade, size_t largura, bool versoes,
                          struct registros *saida)
{
    if (bruto.tamanho % largura != 0 || bruto.tamanho / largura != quantidade)
        return false;

    uint32_t anterior = 0;
    const unsigned char *entrada = bruto.dados;
    for (uint32_t i = 0; i < quantidade; i++, entrada += largura) {
        uint32_t id = ler_u32(entrada);
        if ((i != 0 && id <= anterior) || (versoes && (id == 0 || ler_u64(entrada + 4) == 0)))
            return false;
        anterior = id;
    }
    *saida = (struct registros){ bruto.dados, quantidade, largura };
    return true;
}

bool ler_revogacao(struct bytes bruto, size_t assinatura_bytes, struct tabela_revogacao *saida)
{
    if (bruto.tamanho < REVOGACAO_CABECALHO + assinatura_bytes || bruto.tamanho > UINT32_MAX ||
        !cabecalho(bruto, "AMRV", 1))
        return false;

    saida->bruta = bruto;
    saida->versao = ler_u64(bruto.dados + 5);
    struct bytes entradas = {
        bruto.dados + REVOGACAO_CABECALHO, bruto.tamanho - REVOGACAO_CABECALHO - assinatura_bytes,
    };
    return saida->versao != 0 && ler_registros(entradas, ler_u32(bruto.dados + 13), GERACAO_BYTES,
                                              false, &saida->geracoes);
}

bool ler_estado(struct bytes bruto, size_t assinatura_bytes, struct estado_mrauth *saida)
{
    if (bruto.tamanho < ESTADO_CABECALHO ||
        (!cabecalho(bruto, "AMES", 1) && !cabecalho(bruto, "AMES", 2)))
        return false;

    size_t largura = bruto.dados[4] == 2 ? VERSAO_COM_COMPROVANTE_BYTES : VERSAO_BYTES;
    size_t tamanho = ler_u32(bruto.dados + 5);
    consumir(&bruto, ESTADO_CABECALHO);
    const unsigned char *tabela = consumir(&bruto, tamanho);
    const unsigned char *quantidade = consumir(&bruto, 4);
    return tabela && quantidade && ler_revogacao((struct bytes){ tabela, tamanho }, assinatura_bytes,
                                                 &saida->revogacao) &&
           ler_registros(bruto, ler_u32(quantidade), largura, true, &saida->versoes);
}

static size_t buscar(const struct registros *lista, uint32_t id)
{
    size_t inicio = 0, fim = lista->quantidade;
    while (inicio < fim) {
        size_t meio = inicio + (fim - inicio) / 2;
        if (ler_u32(lista->dados + meio * lista->largura) < id)
            inicio = meio + 1;
        else
            fim = meio;
    }
    return inicio;
}

static bool contem(const struct registros *lista, size_t posicao, uint32_t id)
{
    return posicao < lista->quantidade && ler_u32(lista->dados + posicao * lista->largura) == id;
}

const unsigned char *buscar_registro(const struct registros *lista, uint32_t id)
{
    size_t posicao = buscar(lista, id);
    return contem(lista, posicao, id) ? lista->dados + posicao * lista->largura : NULL;
}

uint64_t valor_registro(const struct registros *lista, uint32_t id)
{
    const unsigned char *registro = buscar_registro(lista, id);
    return registro ? ler_u64(registro + 4) : 0;
}

bool montar_estado(struct bytes tabela, const struct registros *versoes,
                   const struct versao_aceita *aceita, struct buffer *saida)
{
    const size_t fixo = ESTADO_CABECALHO + 4;
    const size_t largura = aceita && aceita->comprovante ? VERSAO_COM_COMPROVANTE_BYTES : versoes->largura;
    size_t posicao = aceita ? buscar(versoes, aceita->arvore) : versoes->quantidade;
    bool substitui = aceita && contem(versoes, posicao, aceita->arvore);
    size_t acrescenta = aceita && !substitui;
    if (versoes->quantidade > UINT32_MAX - acrescenta || tabela.tamanho > UINT32_MAX ||
        tabela.tamanho > SIZE_MAX - fixo)
        return false;

    size_t quantidade = versoes->quantidade + acrescenta;
    if (quantidade > (SIZE_MAX - fixo - tabela.tamanho) / largura)
        return false;

    size_t tamanho = fixo + tabela.tamanho + quantidade * largura;
    unsigned char *dados = calloc(1, tamanho);
    if (dados == NULL)
        return false;

    memcpy(dados, "AMES", 4);
    dados[4] = largura == VERSAO_COM_COMPROVANTE_BYTES ? 2 : 1;
    gravar_u32(dados + 5, (uint32_t)tabela.tamanho);
    memcpy(dados + ESTADO_CABECALHO, tabela.dados, tabela.tamanho);
    gravar_u32(dados + ESTADO_CABECALHO + tabela.tamanho, (uint32_t)quantidade);

    const unsigned char *origem = versoes->dados;
    unsigned char *destino = dados + fixo + tabela.tamanho;
    for (size_t i = 0; i < quantidade; i++, destino += largura) {
        if (aceita && i == posicao) {
            gravar_u32(destino, aceita->arvore);
            gravar_u64(destino + 4, aceita->versao);
            memcpy(destino + VERSAO_RESUMO, aceita->resumo, HASH_BYTES);
            if (aceita->comprovante)
                memcpy(destino + VERSAO_COMPROVANTE, aceita->comprovante, HASH_BYTES);
            if (substitui)
                origem += versoes->largura;
        } else {
            memcpy(destino, origem, versoes->largura);
            origem += versoes->largura;
        }
    }
    *saida = (struct buffer){ dados, tamanho };
    return true;
}
