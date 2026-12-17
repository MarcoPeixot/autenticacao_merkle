#include "elf.h"

#include <string.h>

enum {
    ELFCLASS32 = 1,
    ELFCLASS64 = 2,
    ELFDATA2LSB = 1,
    ELFDATA2MSB = 2,
    EV_CURRENT = 1,
    SHT_NOBITS = 8,
};

static uint16_t elf_u16(const unsigned char *p, bool be)
{
    if (be)
        return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    return (uint16_t)(((uint16_t)p[1] << 8) | p[0]);
}

static uint32_t elf_u32(const unsigned char *p, bool be)
{
    if (be)
        return ler_u32(p);
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t elf_u64(const unsigned char *p, bool be)
{
    if (be)
        return ler_u64(p);
    return (uint64_t)elf_u32(p, false) | ((uint64_t)elf_u32(p + 4, false) << 32);
}

static bool caractere_nome_canonico(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool nome_canonico_valido(const unsigned char *dados, size_t tamanho)
{
    if (tamanho == 0 || tamanho > NOME_MODULO_MAX)
        return false;
    for (size_t i = 0; i < tamanho; i++) {
        if (!caractere_nome_canonico(dados[i]))
            return false;
    }
    return true;
}

static bool canonicalizar_nome(const unsigned char *origem, size_t tamanho, char destino[NOME_MODULO_MAX + 1],
                               size_t *tamanho_saida)
{
    if (tamanho == 0 || tamanho > NOME_MODULO_MAX)
        return false;
    for (size_t i = 0; i < tamanho; i++) {
        unsigned char c = origem[i] == '-' ? '_' : origem[i];
        if (!caractere_nome_canonico(c))
            return false;
        destino[i] = (char)c;
    }
    destino[tamanho] = '\0';
    *tamanho_saida = tamanho;
    return true;
}

/* Mesma lista de include/linux/license.h (license_is_gpl_compatible). */
static bool licenca_compativel_gpl(const unsigned char *dados, size_t tamanho)
{
    static const char *const permitidas[] = {
        "GPL",
        "GPL v2",
        "GPL and additional rights",
        "Dual BSD/GPL",
        "Dual MIT/GPL",
        "Dual MPL/GPL",
    };
    for (size_t i = 0; i < sizeof(permitidas) / sizeof(permitidas[0]); i++) {
        size_t n = strlen(permitidas[i]);
        if (tamanho == n && memcmp(dados, permitidas[i], n) == 0)
            return true;
    }
    return false;
}

static bool ler_secao(struct bytes modulo, bool elf64, bool be, size_t pos,
                      uint32_t *sh_name, uint32_t *sh_type, uint64_t *sh_offset, uint64_t *sh_size)
{
    const size_t min_tamanho = elf64 ? 64 : 40;
    if (pos > modulo.tamanho || modulo.tamanho - pos < min_tamanho)
        return false;
    const unsigned char *s = modulo.dados + pos;
    *sh_name = elf_u32(s, be);
    *sh_type = elf_u32(s + 4, be);
    if (elf64) {
        *sh_offset = elf_u64(s + 24, be);
        *sh_size = elf_u64(s + 32, be);
    } else {
        *sh_offset = elf_u32(s + 16, be);
        *sh_size = elf_u32(s + 20, be);
    }
    return true;
}

static bool fatia_valida(struct bytes modulo, uint64_t offset, uint64_t tamanho, struct bytes *saida)
{
    if (offset > modulo.tamanho || tamanho > modulo.tamanho - offset)
        return false;
    *saida = (struct bytes){ modulo.dados + (size_t)offset, (size_t)tamanho };
    return true;
}

static bool nome_secao_igual(struct bytes shstrtab, uint32_t sh_name, const char *alvo)
{
    if (sh_name >= shstrtab.tamanho)
        return false;
    const unsigned char *inicio = shstrtab.dados + sh_name;
    size_t limite = shstrtab.tamanho - sh_name;
    const unsigned char *fim = memchr(inicio, '\0', limite);
    if (fim == NULL)
        return false;
    size_t len = (size_t)(fim - inicio);
    return len == strlen(alvo) && memcmp(inicio, alvo, len) == 0;
}

bool nome_do_arquivo(struct bytes caminho, char destino[NOME_MODULO_MAX + 1], size_t *tamanho)
{
    /* Como path_to_modname no kmod: nome-base até o primeiro '.', com '-' trocado por '_'. */
    size_t inicio = caminho.tamanho;
    while (inicio > 0 && caminho.dados[inicio - 1] != '/')
        inicio--;
    size_t fim = inicio;
    while (fim < caminho.tamanho && caminho.dados[fim] != '.')
        fim++;
    return canonicalizar_nome(caminho.dados + inicio, fim - inicio, destino, tamanho);
}

bool ler_metadados_elf(struct bytes modulo, struct metadados_elf *saida)
{
    *saida = (struct metadados_elf){0};
    if (modulo.tamanho < 52 || memcmp(modulo.dados, "\x7f""ELF", 4) != 0)
        return false;

    const unsigned char classe = modulo.dados[4];
    const unsigned char ordem = modulo.dados[5];
    if ((classe != ELFCLASS32 && classe != ELFCLASS64) ||
        (ordem != ELFDATA2LSB && ordem != ELFDATA2MSB) ||
        modulo.dados[6] != EV_CURRENT)
        return false;

    const bool elf64 = classe == ELFCLASS64;
    const bool be = ordem == ELFDATA2MSB;
    if (elf64 && modulo.tamanho < 64)
        return false;

    uint64_t shoff = elf64 ? elf_u64(modulo.dados + 40, be) : elf_u32(modulo.dados + 32, be);
    uint16_t shentsize = elf_u16(modulo.dados + (elf64 ? 58 : 46), be);
    uint16_t shnum = elf_u16(modulo.dados + (elf64 ? 60 : 48), be);
    uint16_t shstrndx = elf_u16(modulo.dados + (elf64 ? 62 : 50), be);

    const size_t min_shent = elf64 ? 64 : 40;
    if (shoff == 0 || shnum == 0 || shentsize < min_shent || shstrndx >= shnum)
        return false;
    if (shoff > modulo.tamanho || (uint64_t)shnum > (modulo.tamanho - shoff) / shentsize)
        return false;

    uint32_t str_name, str_type;
    uint64_t str_off, str_size;
    struct bytes shstrtab;
    if (!ler_secao(modulo, elf64, be, (size_t)shoff + (size_t)shstrndx * shentsize,
                   &str_name, &str_type, &str_off, &str_size) ||
        str_type == SHT_NOBITS || !fatia_valida(modulo, str_off, str_size, &shstrtab) ||
        shstrtab.tamanho == 0)
        return false;

    bool tem_modinfo = false, tem_this_module = false;
    struct bytes modinfo = {0}, this_module = {0};
    for (uint16_t i = 0; i < shnum; i++) {
        uint32_t name, type;
        uint64_t off, size;
        if (!ler_secao(modulo, elf64, be, (size_t)shoff + (size_t)i * shentsize, &name, &type, &off, &size))
            return false;
        if (nome_secao_igual(shstrtab, name, ".modinfo")) {
            if (tem_modinfo || type == SHT_NOBITS || !fatia_valida(modulo, off, size, &modinfo))
                return false;
            tem_modinfo = true;
        } else if (nome_secao_igual(shstrtab, name, ".gnu.linkonce.this_module")) {
            if (tem_this_module || type == SHT_NOBITS || !fatia_valida(modulo, off, size, &this_module))
                return false;
            tem_this_module = true;
        }
    }
    /* O kernel lê os valores com strcmp, que passaria do fim de uma .modinfo sem \0 final. */
    if (!tem_modinfo || modinfo.tamanho == 0 || modinfo.dados[modinfo.tamanho - 1] != '\0')
        return false;

    bool tem_nome_modinfo = false;
    char nome_modinfo[NOME_MODULO_MAX + 1] = {0};
    size_t tamanho_nome_modinfo = 0;
    bool tem_licenca = false;
    bool licenca_nao_gpl = false;
    bool eh_livepatch = false;

    size_t i = 0;
    while (i < modinfo.tamanho) {
        while (i < modinfo.tamanho && modinfo.dados[i] == '\0')
            i++;
        if (i >= modinfo.tamanho)
            break;
        size_t inicio = i;
        while (i < modinfo.tamanho && modinfo.dados[i] != '\0')
            i++;
        const unsigned char *entrada = modinfo.dados + inicio;
        size_t len = i - inicio;

        if (len >= 5 && memcmp(entrada, "name=", 5) == 0) {
            if (tem_nome_modinfo ||
                !canonicalizar_nome(entrada + 5, len - 5, nome_modinfo, &tamanho_nome_modinfo))
                return false;
            tem_nome_modinfo = true;
        } else if (len >= 8 && memcmp(entrada, "license=", 8) == 0) {
            tem_licenca = true;
            if (!licenca_compativel_gpl(entrada + 8, len - 8))
                licenca_nao_gpl = true;
        } else if (len >= 10 && memcmp(entrada, "livepatch=", 10) == 0) {
            /* Como check_modinfo_livepatch no kernel: basta a entrada existir, qualquer que seja o valor. */
            eh_livepatch = true;
        }
    }

    bool tem_nome_this = false;
    char nome_this[NOME_MODULO_MAX + 1] = {0};
    size_t tamanho_nome_this = 0;
    if (tem_this_module) {
        const size_t deslocamento = elf64 ? 24 : 12;
        const size_t campo_max = elf64 ? 56 : 60;
        if (this_module.tamanho <= deslocamento)
            return false;
        size_t disponivel = this_module.tamanho - deslocamento;
        if (disponivel > campo_max)
            disponivel = campo_max;
        const unsigned char *p = this_module.dados + deslocamento;
        const unsigned char *fim = memchr(p, '\0', disponivel);
        if (fim == NULL)
            return false;
        if (!canonicalizar_nome(p, (size_t)(fim - p), nome_this, &tamanho_nome_this))
            return false;
        tem_nome_this = true;
    }

    if (tem_nome_modinfo && tem_nome_this) {
        if (tamanho_nome_modinfo != tamanho_nome_this ||
            memcmp(nome_modinfo, nome_this, tamanho_nome_modinfo) != 0)
            return false;
    }
    if (tem_nome_modinfo) {
        memcpy(saida->nome, nome_modinfo, tamanho_nome_modinfo + 1);
        saida->tamanho_nome = tamanho_nome_modinfo;
    } else if (tem_nome_this) {
        memcpy(saida->nome, nome_this, tamanho_nome_this + 1);
        saida->tamanho_nome = tamanho_nome_this;
    } else {
        return false;
    }

    saida->proprietario = (!tem_licenca) || licenca_nao_gpl;
    saida->livepatch = eh_livepatch;
    saida->modinfo = modinfo;
    return true;
}

bool proximo_alias(const struct metadados_elf *elf, size_t *posicao, struct bytes *alias)
{
    const struct bytes modinfo = elf->modinfo;
    size_t i = *posicao;
    while (i < modinfo.tamanho) {
        while (i < modinfo.tamanho && modinfo.dados[i] == '\0')
            i++;
        size_t inicio = i;
        while (i < modinfo.tamanho && modinfo.dados[i] != '\0')
            i++;
        size_t n = i - inicio;
        /* Como o depmod: a chave é o que vem antes do primeiro '=', e "alias" sem '=' é um alias vazio. */
        if (n >= 5 && memcmp(modinfo.dados + inicio, "alias", 5) == 0 && (n == 5 || modinfo.dados[inicio + 5] == '=')) {
            size_t valor = n == 5 ? 5 : 6;
            *alias = (struct bytes){ modinfo.dados + inicio + valor, n - valor };
            *posicao = i;
            return true;
        }
    }
    *posicao = i;
    return false;
}
