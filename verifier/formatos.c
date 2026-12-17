#include "formatos.h"

#include <stdlib.h>
#include <string.h>

#include "elf.h"

enum { REVOGACAO_CABECALHO = 25, ESTADO_CABECALHO = 17 };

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

static int comparar_bytes(const unsigned char *a, size_t na, const unsigned char *b, size_t nb)
{
    size_t minimo = na < nb ? na : nb;
    int cmp = minimo ? memcmp(a, b, minimo) : 0;
    if (cmp != 0)
        return cmp;
    if (na < nb)
        return -1;
    return na > nb ? 1 : 0;
}

static bool ler_lista_nomes(struct bytes *resto, uint32_t quantidade, bool permitir_vazia,
                            struct lista_nomes *saida)
{
    if (!permitir_vazia && quantidade == 0)
        return false;
    const unsigned char *inicio = resto->dados;
    const unsigned char *anterior = NULL;
    size_t tam_anterior = 0;

    for (uint32_t i = 0; i < quantidade; i++) {
        const unsigned char *tam_ptr = consumir(resto, 1);
        if (tam_ptr == NULL)
            return false;
        size_t tam = *tam_ptr;
        const unsigned char *nome = consumir(resto, tam);
        if (nome == NULL || !nome_canonico_valido(nome, tam))
            return false;
        if (anterior != NULL && comparar_bytes(anterior, tam_anterior, nome, tam) >= 0)
            return false;
        anterior = nome;
        tam_anterior = tam;
    }

    saida->dados = (struct bytes){ inicio, (size_t)(resto->dados - inicio) };
    saida->quantidade = quantidade;
    return true;
}

/* Padrão de alias da política: 1 a 255 bytes ASCII visíveis, sem '-' (forma normalizada do kmod), sem
 * '?', '[', ']' nem '\\'; o único curinga é um '*' no fim, e o que vem antes dele não pode ser vazio. */
static bool padrao_alias_valido(const unsigned char *p, size_t n)
{
    size_t prefixo = (n != 0 && p[n - 1] == '*') ? n - 1 : n;
    if (prefixo == 0)
        return false;
    for (size_t i = 0; i < prefixo; i++) {
        if (p[i] < 0x21 || p[i] > 0x7e || p[i] == '*' || p[i] == '?' || p[i] == '[' || p[i] == ']' || p[i] == '\\' ||
            p[i] == '-')
            return false;
    }
    return true;
}

static bool ler_lista_padroes(struct bytes *resto, uint32_t quantidade, struct lista_padroes *saida)
{
    const unsigned char *inicio = resto->dados;
    const unsigned char *anterior = NULL;
    size_t tam_anterior = 0;

    for (uint32_t i = 0; i < quantidade; i++) {
        const unsigned char *tam_ptr = consumir(resto, 1);
        if (tam_ptr == NULL)
            return false;
        size_t tam = *tam_ptr;
        const unsigned char *padrao = consumir(resto, tam);
        if (padrao == NULL || !padrao_alias_valido(padrao, tam))
            return false;
        if (anterior != NULL && comparar_bytes(anterior, tam_anterior, padrao, tam) >= 0)
            return false;
        anterior = padrao;
        tam_anterior = tam;
    }

    saida->dados = (struct bytes){ inicio, (size_t)(resto->dados - inicio) };
    saida->quantidade = quantidade;
    return true;
}

static unsigned char normalizar_alias(unsigned char c)
{
    return c == '-' ? '_' : c;
}

bool padroes_cobrem_alias(const struct lista_padroes *lista, const unsigned char *alias, size_t tamanho)
{
    /* O depmod grava "alias <padrão> <módulo>" em modules.alias: espaço ou quebra de linha na cauda do alias
     * injetaria outra linha para quem lê o texto. Só passam os bytes que um padrão também pode ter. */
    for (size_t k = 0; k < tamanho; k++) {
        if (alias[k] < 0x21 || alias[k] > 0x7e)
            return false;
    }

    /* Um padrão da política não tem curinga além do '*' final. Se o alias repete os bytes dele, esses bytes
     * são literais no alias (o fnmatch do kmod só tem curinga em '*', '?', '[' e '\\'), então tudo o que o
     * alias casa começa com o padrão, ou é igual a ele quando o padrão não termina em '*'. */
    const unsigned char *p = lista->dados.dados;
    size_t restante = lista->dados.tamanho;
    for (uint32_t i = 0; i < lista->quantidade && restante != 0; i++) {
        size_t n = p[0];
        p++;
        restante--;
        bool curinga = p[n - 1] == '*';
        size_t prefixo = curinga ? n - 1 : n;
        bool coberto = curinga ? tamanho >= prefixo : tamanho == n;
        for (size_t j = 0; coberto && j < prefixo; j++)
            coberto = normalizar_alias(alias[j]) == p[j];
        if (coberto)
            return true;
        p += n;
        restante -= n;
    }
    return false;
}

bool lista_nomes_contem(const struct lista_nomes *lista, const char *nome, size_t tamanho)
{
    const unsigned char *p = lista->dados.dados;
    size_t restante = lista->dados.tamanho;
    for (uint32_t i = 0; i < lista->quantidade; i++) {
        if (restante == 0)
            return false;
        size_t tam = p[0];
        p++;
        restante--;
        if (tam > restante)
            return false;
        int cmp = comparar_bytes(p, tam, (const unsigned char *)nome, tamanho);
        if (cmp == 0)
            return true;
        if (cmp > 0)
            return false;
        p += tam;
        restante -= tam;
    }
    return false;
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
    saida->expira_em = ler_u64(dados + 21);
    saida->kernel = dados + 29;
    saida->numero_folhas = ler_u32(dados + 61);
    saida->raiz.niveis = dados[65];
    memcpy(saida->raiz.hash, dados + 66, HASH_BYTES);
    saida->permissoes = ler_u64(dados + 98);
    return saida->arvore != 0 && saida->autoridade != 0 && saida->versao != 0 &&
           saida->expira_em != 0 && (saida->permissoes & ~(uint64_t)ADM_MASCARA_CONHECIDA) == 0;
}

bool ler_declaracao_modulo(struct bytes bruto, struct declaracao_modulo *saida)
{
    if (bruto.tamanho < DECLARACAO_MODULO_BYTES || !cabecalho(bruto, "AMMS", 1))
        return false;

    const unsigned char *dados = bruto.dados;
    saida->pacote = ler_u32(dados + 5);
    saida->autoridade = ler_u32(dados + 9);
    saida->versao = ler_u64(dados + 13);
    saida->expira_em = ler_u64(dados + 21);
    saida->kernel = dados + 29;
    saida->permissoes = ler_u64(dados + 61);
    saida->componente = ler_u32(dados + DECLARACAO_PACOTE_BYTES);
    saida->geracao = ler_u64(dados + DECLARACAO_PACOTE_BYTES + 4);
    saida->hash_modulo = dados + DECLARACAO_PACOTE_BYTES + 12;
    return saida->pacote != 0 && saida->autoridade != 0 && saida->versao != 0 &&
           saida->expira_em != 0 && (saida->permissoes & ~(uint64_t)ADM_MASCARA_CONHECIDA) == 0;
}

static bool ler_autorizacoes(struct bytes *resto, uint32_t quantidade, uint32_t autoridade,
                             uint32_t arvore_pedida, uint32_t autoridade_pedida, uint32_t componente,
                             struct politica_mrauth *saida)
{
    uint32_t arvore_anterior = 0, componente_anterior = 0;
    for (uint32_t i = 0; i < quantidade; i++) {
        const unsigned char *cab = consumir(resto, 20);
        if (cab == NULL)
            return false;
        uint32_t arvore = ler_u32(cab);
        uint32_t atual = ler_u32(cab + 4);
        uint64_t permissoes = ler_u64(cab + 8);
        uint32_t num_nomes = ler_u32(cab + 16);
        if (arvore == 0 || arvore < arvore_anterior ||
            (arvore == arvore_anterior && atual <= componente_anterior) ||
            (permissoes & ~(uint64_t)ADM_MASCARA_CONHECIDA) != 0)
            return false;
        arvore_anterior = arvore;
        componente_anterior = atual;

        struct lista_nomes nomes;
        if (!ler_lista_nomes(resto, num_nomes, false, &nomes))
            return false;
        const unsigned char *num_padroes = consumir(resto, 4);
        struct lista_padroes padroes;
        if (num_padroes == NULL || !ler_lista_padroes(resto, ler_u32(num_padroes), &padroes))
            return false;

        if (arvore == arvore_pedida) {
            if (autoridade == autoridade_pedida) {
                saida->autoriza_arvore = true;
                if (atual == componente) {
                    saida->autoriza_componente = true;
                    saida->permissoes_autorizadas = permissoes;
                    saida->nomes_autorizados = nomes;
                    saida->padroes_alias = padroes;
                }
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
    if (bruto.tamanho < 6 || !cabecalho(bruto, "AMPO", 3))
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
    const unsigned char *validade = consumir(&bruto, 8);
    const unsigned char *num_principais = consumir(&bruto, 4);
    if (saida->chave_revogacao == NULL || validade == NULL || num_principais == NULL)
        return false;
    saida->validade_maxima = ler_u64(validade);
    if (saida->validade_maxima == 0)
        return false;
    if (!ler_lista_nomes(&bruto, ler_u32(num_principais), true, &saida->nomes_principais))
        return false;

    const unsigned char *quantidade = consumir(&bruto, 4);
    if (quantidade == NULL)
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
    saida->expira_em = ler_u64(bruto.dados + 13);
    struct bytes entradas = {
        bruto.dados + REVOGACAO_CABECALHO, bruto.tamanho - REVOGACAO_CABECALHO - assinatura_bytes,
    };
    return saida->versao != 0 && saida->expira_em != 0 &&
           ler_registros(entradas, ler_u32(bruto.dados + 21), GERACAO_BYTES, false, &saida->geracoes);
}

bool ler_estado(struct bytes bruto, size_t assinatura_bytes, struct estado_mrauth *saida)
{
    if (bruto.tamanho < ESTADO_CABECALHO || !cabecalho(bruto, "AMES", 3))
        return false;

    saida->ultimo_tempo = ler_u64(bruto.dados + 5);
    if (saida->ultimo_tempo == 0)
        return false;
    size_t tamanho = ler_u32(bruto.dados + 13);
    consumir(&bruto, ESTADO_CABECALHO);
    const unsigned char *tabela = consumir(&bruto, tamanho);
    const unsigned char *quantidade = consumir(&bruto, 4);
    return tabela && quantidade &&
           ler_revogacao((struct bytes){ tabela, tamanho }, assinatura_bytes, &saida->revogacao) &&
           ler_registros(bruto, ler_u32(quantidade), VERSAO_BYTES, true, &saida->versoes);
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

bool montar_estado(uint64_t ultimo_tempo, struct bytes tabela, const struct registros *versoes,
                   const struct versao_aceita *aceita, struct buffer *saida)
{
    if (ultimo_tempo == 0)
        return false;
    const size_t fixo = ESTADO_CABECALHO + 4;
    size_t posicao = aceita ? buscar(versoes, aceita->arvore) : versoes->quantidade;
    bool substitui = aceita && contem(versoes, posicao, aceita->arvore);
    size_t acrescenta = aceita && !substitui;
    if (versoes->quantidade > UINT32_MAX - acrescenta || tabela.tamanho > UINT32_MAX ||
        tabela.tamanho > SIZE_MAX - fixo)
        return false;

    size_t quantidade = versoes->quantidade + acrescenta;
    if (quantidade > (SIZE_MAX - fixo - tabela.tamanho) / VERSAO_BYTES)
        return false;

    size_t tamanho = fixo + tabela.tamanho + quantidade * VERSAO_BYTES;
    unsigned char *dados = calloc(1, tamanho);
    if (dados == NULL)
        return false;

    memcpy(dados, "AMES", 4);
    dados[4] = 3;
    gravar_u64(dados + 5, ultimo_tempo);
    gravar_u32(dados + 13, (uint32_t)tabela.tamanho);
    memcpy(dados + ESTADO_CABECALHO, tabela.dados, tabela.tamanho);
    gravar_u32(dados + ESTADO_CABECALHO + tabela.tamanho, (uint32_t)quantidade);

    const unsigned char *origem = versoes->dados;
    unsigned char *destino = dados + fixo + tabela.tamanho;
    for (size_t i = 0; i < quantidade; i++, destino += VERSAO_BYTES) {
        if (aceita && i == posicao) {
            gravar_u32(destino, aceita->arvore);
            gravar_u64(destino + 4, aceita->versao);
            memcpy(destino + VERSAO_RESUMO, aceita->resumo, HASH_BYTES);
            if (aceita->comprovante)
                memcpy(destino + VERSAO_COMPROVANTE, aceita->comprovante, HASH_BYTES);
            if (substitui)
                origem += VERSAO_BYTES;
        } else {
            memcpy(destino, origem, VERSAO_BYTES);
            origem += VERSAO_BYTES;
        }
    }
    *saida = (struct buffer){ dados, tamanho };
    return true;
}
