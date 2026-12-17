#ifndef AUTENTICACAO_ELF_H
#define AUTENTICACAO_ELF_H

#include <stdbool.h>
#include <stddef.h>

#include "bytes.h"

enum { NOME_MODULO_MAX = 55 };

struct metadados_elf {
    char nome[NOME_MODULO_MAX + 1];
    size_t tamanho_nome;
    bool proprietario;
    bool livepatch;
    struct bytes modinfo; /* aponta para dentro do módulo; vale enquanto o buffer do módulo existir */
};

bool nome_canonico_valido(const unsigned char *dados, size_t tamanho);
bool nome_do_arquivo(struct bytes caminho, char destino[NOME_MODULO_MAX + 1], size_t *tamanho);
bool ler_metadados_elf(struct bytes modulo, struct metadados_elf *saida);
/* Próxima entrada alias= de .modinfo, a partir de *posicao (comece em 0); devolve o valor, sem "alias=". */
bool proximo_alias(const struct metadados_elf *elf, size_t *posicao, struct bytes *alias);

#endif
