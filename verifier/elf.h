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
};

bool nome_canonico_valido(const unsigned char *dados, size_t tamanho);
bool nome_do_arquivo(struct bytes caminho, char destino[NOME_MODULO_MAX + 1], size_t *tamanho);
bool ler_metadados_elf(struct bytes modulo, struct metadados_elf *saida);

#endif
