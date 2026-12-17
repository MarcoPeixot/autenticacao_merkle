"""Leitura e construção de módulos ELF (`.ko`) para a rota complementar.

Espelha ``verifier/elf.c``: lê ``.modinfo`` (e valida consistência com
``.gnu.linkonce.this_module`` quando presente) em objetos ELF32 ou ELF64,
little-endian ou big-endian. Também constrói módulos ELF mínimos determinísticos
para os testes, vetores compartilhados e cargas sintéticas do benchmark.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

NOME_MODULO_MAX = 55
LICENCAS_GPL = frozenset({
    b"GPL",
    b"GPL v2",
    b"GPL and additional rights",
    b"Dual BSD/GPL",
    b"Dual MIT/GPL",
    b"Dual MPL/GPL",
})

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
EV_CURRENT = 1
ET_REL = 1
EM_X86_64 = 62
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_NOBITS = 8


@dataclass(frozen=True)
class MetadadosELF:
    nome: str
    proprietario: bool
    livepatch: bool
    aliases: Tuple[bytes, ...] = ()  # valores de alias= do .modinfo, na ordem em que aparecem


def _caractere_valido(b: int) -> bool:
    return (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57) or b == 95


def nome_canonico_valido(dados: bytes) -> bool:
    return 1 <= len(dados) <= NOME_MODULO_MAX and all(_caractere_valido(b) for b in dados)


def canonicalizar_nome_bytes(dados: bytes) -> Optional[str]:
    if not 1 <= len(dados) <= NOME_MODULO_MAX:
        return None
    convertido = bytes(95 if b == 45 else b for b in dados)  # '-' -> '_'
    if not nome_canonico_valido(convertido):
        return None
    return convertido.decode("ascii")


def nome_do_arquivo(caminho: bytes) -> Optional[str]:
    """Como path_to_modname no kmod: nome-base até o primeiro '.', com '-' trocado por '_'."""
    return canonicalizar_nome_bytes(caminho.rsplit(b"/", 1)[-1].split(b".", 1)[0])


def arquivo_do_modulo(modulo: bytes) -> str:
    """Nome do arquivo como no disco: o nome do ELF com .ko (ou um nome qualquer, se o ELF não tiver nome)."""
    elf = ler_metadados_elf(modulo)
    return (elf.nome if elf else "modulo") + ".ko"


def canonicalizar_nome(texto: str) -> str:
    resultado = canonicalizar_nome_bytes(texto.encode("ascii"))
    if resultado is None:
        raise ValueError(f"nome de módulo inválido: {texto!r}")
    return resultado


def ler_metadados_elf(modulo: bytes) -> Optional[MetadadosELF]:
    """Extrai nome canônico, flag proprietária e flag livepatch de um `.ko` ELF."""
    if len(modulo) < 52 or modulo[:4] != b"\x7fELF":
        return None
    classe, ordem, versao = modulo[4], modulo[5], modulo[6]
    if classe not in (ELFCLASS32, ELFCLASS64) or ordem not in (ELFDATA2LSB, ELFDATA2MSB) or versao != EV_CURRENT:
        return None

    elf64 = classe == ELFCLASS64
    if elf64 and len(modulo) < 64:
        return None
    endian = ">" if ordem == ELFDATA2MSB else "<"

    if elf64:
        shoff = struct.unpack_from(f"{endian}Q", modulo, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(f"{endian}HHH", modulo, 58)
        min_shent = 64
    else:
        shoff = struct.unpack_from(f"{endian}I", modulo, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(f"{endian}HHH", modulo, 46)
        min_shent = 40

    if shoff == 0 or shnum == 0 or shentsize < min_shent or shstrndx >= shnum:
        return None
    if shoff > len(modulo) or shnum > (len(modulo) - shoff) // shentsize:
        return None

    def ler_secao(indice: int):
        pos = shoff + indice * shentsize
        sh_name, sh_type = struct.unpack_from(f"{endian}II", modulo, pos)
        if elf64:
            sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", modulo, pos + 24)
        else:
            sh_offset, sh_size = struct.unpack_from(f"{endian}II", modulo, pos + 16)
        return sh_name, sh_type, sh_offset, sh_size

    def fatia(offset: int, tamanho: int) -> Optional[bytes]:
        if offset > len(modulo) or tamanho > len(modulo) - offset:
            return None
        return modulo[offset:offset + tamanho]

    _, str_type, str_off, str_size = ler_secao(shstrndx)
    if str_type == SHT_NOBITS:
        return None
    shstrtab = fatia(str_off, str_size)
    if not shstrtab:
        return None

    def nome_secao(sh_name: int) -> Optional[bytes]:
        if sh_name >= len(shstrtab):
            return None
        fim = shstrtab.find(b"\x00", sh_name)
        return None if fim < 0 else shstrtab[sh_name:fim]

    modinfo: Optional[bytes] = None
    this_module: Optional[bytes] = None
    for idx in range(shnum):
        sh_name, sh_type, sh_off, sh_size = ler_secao(idx)
        sec_nome = nome_secao(sh_name)
        if sec_nome == b".modinfo":
            if modinfo is not None or sh_type == SHT_NOBITS:
                return None
            modinfo = fatia(sh_off, sh_size)
            if modinfo is None:
                return None
        elif sec_nome == b".gnu.linkonce.this_module":
            if this_module is not None or sh_type == SHT_NOBITS:
                return None
            this_module = fatia(sh_off, sh_size)
            if this_module is None:
                return None

    # O kernel lê os valores com strcmp, que passaria do fim de uma .modinfo sem \0 final.
    if not modinfo or modinfo[-1] != 0:
        return None

    nome_modinfo: Optional[str] = None
    tem_licenca = False
    licenca_nao_gpl = False
    eh_livepatch = False
    aliases = []

    i = 0
    n = len(modinfo)
    while i < n:
        while i < n and modinfo[i] == 0:
            i += 1
        if i >= n:
            break
        inicio = i
        while i < n and modinfo[i] != 0:
            i += 1
        entrada = modinfo[inicio:i]
        if entrada.startswith(b"name="):
            if nome_modinfo is not None:
                return None
            nome_modinfo = canonicalizar_nome_bytes(entrada[5:])
            if nome_modinfo is None:
                return None
        elif entrada.startswith(b"license="):
            tem_licenca = True
            if entrada[8:] not in LICENCAS_GPL:
                licenca_nao_gpl = True
        elif entrada.startswith(b"livepatch="):
            # Como check_modinfo_livepatch no kernel: basta a entrada existir, qualquer que seja o valor.
            eh_livepatch = True
        elif entrada == b"alias" or entrada.startswith(b"alias="):  # como o depmod: "alias" sem '=' é um alias vazio
            aliases.append(entrada[6:])

    nome_this: Optional[str] = None
    if this_module is not None:
        deslocamento = 24 if elf64 else 12
        campo_max = 56 if elf64 else 60
        if len(this_module) <= deslocamento:
            return None
        trecho = this_module[deslocamento:deslocamento + campo_max]
        fim = trecho.find(b"\x00")
        if fim < 0:
            return None
        nome_this = canonicalizar_nome_bytes(trecho[:fim])
        if nome_this is None:
            return None

    if nome_modinfo is not None and nome_this is not None and nome_modinfo != nome_this:
        return None
    nome = nome_modinfo if nome_modinfo is not None else nome_this
    if nome is None:
        return None

    return MetadadosELF(nome=nome, proprietario=(not tem_licenca) or licenca_nao_gpl, livepatch=eh_livepatch,
                       aliases=tuple(aliases))


def montar_modulo_elf(
    nome: Optional[str],
    *,
    licenca: Optional[str] = "GPL",
    livepatch: bool = False,
    payload: bytes = b"",
    nome_this_module: Optional[str] = None,
    extra_modinfo: Sequence[str] = (),
    duplicar_nome: bool = False,
    sem_modinfo: bool = False,
    incluir_this_module: bool = True,
    elf32: bool = False,
    big_endian: bool = False,
    sem_nul_final: bool = False,
    duplicar_modinfo: bool = False,
) -> bytes:
    """Monta um objeto ELF relocável (`.ko`) mínimo e determinístico."""
    endian = ">" if big_endian else "<"
    elf64 = not elf32

    modinfo_entradas = []
    if nome is not None:
        modinfo_entradas.append(f"name={nome}".encode("ascii"))
        if duplicar_nome:
            modinfo_entradas.append(f"name={nome}".encode("ascii"))
    if licenca is not None:
        modinfo_entradas.append(f"license={licenca}".encode("ascii"))
    if livepatch:
        modinfo_entradas.append(b"livepatch=Y")
    for extra in extra_modinfo:
        modinfo_entradas.append(extra.encode("ascii"))
    modinfo_bytes = b"\x00".join(modinfo_entradas) + (b"\x00" if modinfo_entradas else b"")
    if sem_nul_final:
        modinfo_bytes = modinfo_bytes[:-1]

    this_nome = nome_this_module if nome_this_module is not None else (nome or "")
    deslocamento = 24 if elf64 else 12
    campo = 56 if elf64 else 60
    nome_codificado = this_nome.encode("ascii")
    this_bytes = bytes(deslocamento) + nome_codificado + bytes(max(1, campo - len(nome_codificado)))

    secoes = []  # (nome_secao, sh_type, dados)
    if not sem_modinfo:
        secoes.append((b".modinfo", SHT_PROGBITS, modinfo_bytes))
        if duplicar_modinfo:
            secoes.append((b".modinfo", SHT_PROGBITS, b"license=Proprietary\x00"))
    if incluir_this_module:
        secoes.append((b".gnu.linkonce.this_module", SHT_PROGBITS, this_bytes))
    if payload:
        secoes.append((b".text", SHT_PROGBITS, payload))

    shstrtab = bytearray(b"\x00")
    nomes_off = []
    for sec_nome, _, _ in secoes:
        nomes_off.append(len(shstrtab))
        shstrtab += sec_nome + b"\x00"
    shstrtab_nome_off = len(shstrtab)
    shstrtab += b".shstrtab\x00"

    ehdr_size = 64 if elf64 else 52
    shent_size = 64 if elf64 else 40
    corpo = bytearray()
    offsets = []
    for _, _, dados in secoes:
        offsets.append(ehdr_size + len(corpo))
        corpo += dados
    shstrtab_off = ehdr_size + len(corpo)
    corpo += shstrtab

    shoff = ehdr_size + len(corpo)
    shnum = 1 + len(secoes) + 1  # null + secoes + .shstrtab
    shstrndx = shnum - 1

    e_ident = bytes([
        0x7F, ord("E"), ord("L"), ord("F"),
        ELFCLASS64 if elf64 else ELFCLASS32,
        ELFDATA2MSB if big_endian else ELFDATA2LSB,
        EV_CURRENT,
    ]) + bytes(9)

    if elf64:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            ET_REL, EM_X86_64, EV_CURRENT, 0, 0, shoff, 0,
            ehdr_size, 0, 0, shent_size, shnum, shstrndx,
        )
    else:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            ET_REL, EM_X86_64, EV_CURRENT, 0, 0, shoff, 0,
            ehdr_size, 0, 0, shent_size, shnum, shstrndx,
        )

    def shdr(sh_name: int, sh_type: int, sh_offset: int, sh_size: int) -> bytes:
        if elf64:
            return struct.pack(f"{endian}IIQQQQIIQQ", sh_name, sh_type, 0, 0, sh_offset, sh_size, 0, 0, 1, 0)
        return struct.pack(f"{endian}IIIIIIIIII", sh_name, sh_type, 0, 0, sh_offset, sh_size, 0, 0, 1, 0)

    tabela = bytearray(shdr(0, 0, 0, 0))
    for (_, sh_type, dados), name_off, data_off in zip(secoes, nomes_off, offsets):
        tabela += shdr(name_off, sh_type, data_off, len(dados))
    tabela += shdr(shstrtab_nome_off, SHT_STRTAB, shstrtab_off, len(shstrtab))
    return bytes(ehdr + corpo + tabela)
