"""Modelo em Python do verificador de várias raízes de ``spec/README.md``.

Reproduz as decisões e os bytes do estado de ``verifier/mrauth.c``: a rota
complementar (manifesto e prova), o registro antecipado de manifesto
(``registrar``), a linha de base (uma declaração assinada por módulo), o
provisionamento e a atualização da tabela de revogação. Serve para o teste
diferencial com o C pelos vetores de ``vectors/varias-raizes.json``.

A conferência da assinatura ML-DSA é um parâmetro, ``valida``. O modelo testa
a lógica das regras, não o ML-DSA. Nos vetores, a resposta vem da lista de
assinaturas que o OpenSSL gerou; o C confere com o ML-DSA de verdade.

O parâmetro ``sem`` desliga regras na numeração atual da especificação
(``R2`` a ``R7``), para as variantes enfraquecidas. ``folha="patch"`` troca a
folha complementar pela do patch (sem árvore, componente nem geração).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable, FrozenSet, List, Optional, Sequence, Tuple

from ref.elf_modulo import ler_metadados_elf, nome_canonico_valido, nome_do_arquivo

MANIFESTO_BYTES = 106
DECLARACAO_PACOTE_BYTES = 101
DECLARACAO_MODULO_BYTES = DECLARACAO_PACOTE_BYTES + 4 + 8 + 32
GERACAO_BYTES = 12
VERSAO_BYTES = 76  # árvore (4), versão (8), resumo do manifesto (32) e comprovante (32)
ESTADO_CABECALHO = 17  # AMES + 0x03 + ultimo_tempo:u64 + tamanho_tabela:u32
REVOGACAO_CABECALHO = 25  # AMRV + 0x01 + versao:u64 + expira_em:u64 + num_componentes:u32
HASH = 32

# Máscara de admissão pré-carga (bits 0..5).
ADM_CARGA_NORMAL = 1 << 0
ADM_CARGA_LOCKDOWN = 1 << 1
ADM_CARGA_POS_BOOT = 1 << 2
ADM_MODULO_PROPRIETARIO = 1 << 3
ADM_SUBSTITUIR_PRINCIPAL = 1 << 4
ADM_LIVEPATCH = 1 << 5
ADM_MASCARA_CONHECIDA = 0x3F

# Contexto de carga (bits 0..1).
CTX_LOCKDOWN = 1 << 0
CTX_POS_BOOT = 1 << 1
CTX_MASCARA_CONHECIDA = 0x03

# conjunto na política -> (chave pública, assinatura), em bytes (FIPS 204)
CONJUNTOS = {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}

OK = "OK"
ENOPKG = "ENOPKG"
ENOKEY = "ENOKEY"
FORMATO_INVALIDO = "FORMATO_INVALIDO"
POSICAO_INVALIDA = "POSICAO_INVALIDA"
AUTORIDADE_NAO_AUTORIZADA = "AUTORIDADE_NAO_AUTORIZADA"
ASSINATURA_INVALIDA = "ASSINATURA_INVALIDA"
KERNEL_INCOMPATIVEL = "KERNEL_INCOMPATIVEL"
RELOGIO_REGRESSIVO = "RELOGIO_REGRESSIVO"
REVOGACAO_EXPIRADA = "REVOGACAO_EXPIRADA"
MANIFESTO_EXPIRADO = "MANIFESTO_EXPIRADO"
VALIDADE_EXCESSIVA = "VALIDADE_EXCESSIVA"

# Prazo máximo de validade que a política aceita (expira_em - agora); 90 dias nos testes e no benchmark.
VALIDADE_MAXIMA_PADRAO = 90 * 86400
COMPONENTE_NAO_AUTORIZADO = "COMPONENTE_NAO_AUTORIZADO"
NOME_MODULO_NAO_AUTORIZADO = "NOME_MODULO_NAO_AUTORIZADO"
ALIAS_NAO_AUTORIZADO = "ALIAS_NAO_AUTORIZADO"
PERMISSAO_NEGADA = "PERMISSAO_NEGADA"
ROLLBACK = "ROLLBACK"
REVOGADO = "REVOGADO"
REVOGACAO_REGRESSIVA = "REVOGACAO_REGRESSIVA"
ESTADO_EXISTENTE = "ESTADO_EXISTENTE"

# (conjunto, chave pública, mensagem, assinatura) -> a assinatura vale?
Verificador = Callable[[int, bytes, bytes, bytes], bool]


def u32(dados: bytes, inicio: int) -> int:
    return struct.unpack_from(">I", dados, inicio)[0]


def u64(dados: bytes, inicio: int) -> int:
    return struct.unpack_from(">Q", dados, inicio)[0]


def sha256(*partes: bytes) -> bytes:
    h = hashlib.sha256()
    for parte in partes:
        h.update(parte)
    return h.digest()


def calcular_id_kernel(vermagic: bytes, build_id: bytes, niveis_principal: int, raiz_principal: bytes) -> bytes:
    """Identificador não circular do kernel compatível (`AMKI`), calculável em memória."""
    if not (1 <= len(vermagic) <= 255) or b"\x00" in vermagic:
        raise ValueError("vermagic inválido")
    if not (1 <= len(build_id) <= 64):
        raise ValueError("build_id inválido")
    if len(raiz_principal) != HASH or not (0 <= niveis_principal <= 0xFFFFFFFF):
        raise ValueError("raiz principal inválida")
    return sha256(
        b"AMKI\x01",
        struct.pack(">H", len(vermagic)),
        vermagic,
        bytes([len(build_id)]),
        build_id,
        struct.pack(">I", niveis_principal),
        raiz_principal,
    )


# --- Formatos --------------------------------------------------------------------


@dataclass(frozen=True)
class Manifesto:
    arvore: int
    autoridade: int
    versao: int
    expira_em: int
    kernel: bytes
    folhas: int
    niveis: int
    raiz: bytes
    permissoes: int


def ler_manifesto(bruto: bytes, formato: int) -> Optional[Manifesto]:
    if len(bruto) < MANIFESTO_BYTES or bruto[:4] != b"AMMF" or bruto[4] != formato:
        return None
    m = Manifesto(
        u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), u64(bruto, 21),
        bruto[29:61], u32(bruto, 61), bruto[65], bruto[66:98], u64(bruto, 98),
    )
    if not (m.arvore and m.autoridade and m.versao and m.expira_em):
        return None
    if m.permissoes & ~ADM_MASCARA_CONHECIDA:
        return None
    return m


@dataclass(frozen=True)
class Declaracao:
    pacote: int
    autoridade: int
    versao: int
    expira_em: int
    kernel: bytes
    permissoes: int
    componente: int
    geracao: int
    hash_modulo: bytes


def ler_declaracao(bruto: bytes) -> Optional[Declaracao]:
    if len(bruto) < DECLARACAO_MODULO_BYTES or bruto[:4] != b"AMMS" or bruto[4] != 1:
        return None
    p = DECLARACAO_PACOTE_BYTES
    d = Declaracao(
        u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), u64(bruto, 21),
        bruto[29:61], u64(bruto, 61), u32(bruto, p), u64(bruto, p + 4), bruto[p + 12:p + 44],
    )
    if not (d.pacote and d.autoridade and d.versao and d.expira_em):
        return None
    if d.permissoes & ~ADM_MASCARA_CONHECIDA:
        return None
    return d


def _ler_lista_nomes(bruto: bytes, pos: int, quantidade: int, permitir_vazia: bool) -> Optional[Tuple[FrozenSet[str], int]]:
    if not permitir_vazia and quantidade == 0:
        return None
    nomes: List[str] = []
    anterior: Optional[bytes] = None
    for _ in range(quantidade):
        if pos >= len(bruto):
            return None
        tam = bruto[pos]
        pos += 1
        if pos + tam > len(bruto):
            return None
        nome_bytes = bruto[pos:pos + tam]
        pos += tam
        if not nome_canonico_valido(nome_bytes):
            return None
        if anterior is not None and anterior >= nome_bytes:
            return None
        anterior = nome_bytes
        nomes.append(nome_bytes.decode("ascii"))
    return frozenset(nomes), pos


def padrao_alias_valido(p: bytes) -> bool:
    """1 a 255 bytes ASCII visíveis, sem '-' (forma normalizada do kmod), '?', '[', ']' nem '\\'.

    O único curinga é um '*' no fim, e o que vem antes dele não pode ser vazio."""
    prefixo = p[:-1] if p.endswith(b"*") else p
    return (1 <= len(p) <= 255 and len(prefixo) > 0
            and all(0x21 <= b <= 0x7E and b not in b"*?[]\\-" for b in prefixo))


def _ler_lista_padroes(bruto: bytes, pos: int, quantidade: int) -> Optional[Tuple[Tuple[bytes, ...], int]]:
    padroes: List[bytes] = []
    for _ in range(quantidade):
        if pos >= len(bruto):
            return None
        tam = bruto[pos]
        pos += 1
        if pos + tam > len(bruto):
            return None
        padrao = bruto[pos:pos + tam]
        pos += tam
        if not padrao_alias_valido(padrao) or (padroes and padroes[-1] >= padrao):
            return None
        padroes.append(padrao)
    return tuple(padroes), pos


def alias_coberto(padroes: Sequence[bytes], alias: bytes) -> bool:
    """O alias (padrão do .modinfo) só casa com strings que algum padrão da política também casa.

    Um padrão da política não tem curinga além do '*' final. Se o alias repete os bytes dele, esses bytes
    são literais no alias (o fnmatch do kmod só tem curinga em '*', '?', '[' e '\\'), então tudo o que o
    alias casa começa com o padrão, ou é igual a ele quando o padrão não termina em '*'. O kmod normaliza
    '-' para '_' nos dois lados, então a comparação também normaliza."""
    # O depmod grava "alias <padrão> <módulo>" em modules.alias: espaço ou quebra de linha na cauda do alias
    # injetaria outra linha para quem lê o texto. Só passam os bytes que um padrão também pode ter.
    if not all(0x21 <= b <= 0x7E for b in alias):
        return False
    normal = alias.replace(b"-", b"_")
    return any(normal.startswith(p[:-1]) if p.endswith(b"*") else normal == p for p in padroes)


@dataclass
class Politica:
    conjunto: int
    chave_revogacao: bytes
    validade_maxima: int = 0
    nomes_principais: FrozenSet[str] = field(default_factory=frozenset)
    chave_autoridade: Optional[bytes] = None
    autoriza_arvore: bool = False
    arvore_ambigua: bool = False
    autoriza_componente: bool = False
    permissoes_autorizadas: int = 0
    nomes_autorizados: FrozenSet[str] = field(default_factory=frozenset)
    padroes_alias: Tuple[bytes, ...] = ()

    @property
    def assinatura_bytes(self) -> int:
        return CONJUNTOS[self.conjunto][1]


def ler_politica(bruto: bytes, arvore: int, autoridade_pedida: int, componente: int) -> Optional[Politica]:
    """Lê AMPO v3 como ``ler_politica`` do C."""
    if len(bruto) < 6 or bruto[:4] != b"AMPO" or bruto[4] != 3 or bruto[5] not in CONJUNTOS:
        return None
    chave_bytes = CONJUNTOS[bruto[5]][0]
    i = 6
    if len(bruto) < i + chave_bytes + 8 + 4:
        return None
    pol = Politica(bruto[5], bruto[i:i + chave_bytes], u64(bruto, i + chave_bytes))
    if pol.validade_maxima == 0:
        return None
    i += chave_bytes + 8
    num_principais = u32(bruto, i)
    i += 4
    lido = _ler_lista_nomes(bruto, i, num_principais, True)
    if lido is None:
        return None
    pol.nomes_principais, i = lido
    if len(bruto) < i + 4:
        return None
    total = u32(bruto, i)
    i += 4
    anterior = 0
    for _ in range(total):
        if len(bruto) < i + chave_bytes + 8:
            return None
        autoridade = u32(bruto, i)
        if autoridade <= anterior:
            return None
        anterior = autoridade
        if autoridade == autoridade_pedida:
            pol.chave_autoridade = bruto[i + 4:i + 4 + chave_bytes]
        quantidade = u32(bruto, i + 4 + chave_bytes)
        i += chave_bytes + 8
        arvore_anterior = componente_anterior = 0
        for _ in range(quantidade):
            if len(bruto) < i + 20:
                return None
            a, c, permissoes, num_nomes = struct.unpack_from(">IIQI", bruto, i)
            i += 20
            if (a == 0 or a < arvore_anterior or (a == arvore_anterior and c <= componente_anterior)
                    or (permissoes & ~ADM_MASCARA_CONHECIDA)):
                return None
            arvore_anterior, componente_anterior = a, c
            lido_nomes = _ler_lista_nomes(bruto, i, num_nomes, False)
            if lido_nomes is None:
                return None
            nomes_comp, i = lido_nomes
            if len(bruto) < i + 4:
                return None
            num_padroes = u32(bruto, i)
            lido_padroes = _ler_lista_padroes(bruto, i + 4, num_padroes)
            if lido_padroes is None:
                return None
            padroes_comp, i = lido_padroes
            if a == arvore:
                if autoridade == autoridade_pedida:
                    pol.autoriza_arvore = True
                    if c == componente:
                        pol.autoriza_componente = True
                        pol.permissoes_autorizadas = permissoes
                        pol.nomes_autorizados = nomes_comp
                        pol.padroes_alias = padroes_comp
                else:
                    pol.arvore_ambigua = True
    return pol if i == len(bruto) else None


@dataclass
class Registros:
    """Lista ordenada por identificador, com registros de ``largura`` bytes."""

    dados: bytes = b""
    quantidade: int = 0
    largura: int = VERSAO_BYTES

    def registro(self, i: int) -> bytes:
        return self.dados[i * self.largura:(i + 1) * self.largura]

    def posicao(self, ident: int) -> int:
        inicio, fim = 0, self.quantidade
        while inicio < fim:
            meio = (inicio + fim) // 2
            if u32(self.registro(meio), 0) < ident:
                inicio = meio + 1
            else:
                fim = meio
        return inicio

    def buscar(self, ident: int) -> Optional[bytes]:
        p = self.posicao(ident)
        return self.registro(p) if p < self.quantidade and u32(self.registro(p), 0) == ident else None

    def valor(self, ident: int) -> int:
        registro = self.buscar(ident)
        return u64(registro, 4) if registro else 0


def ler_registros(bruto: bytes, quantidade: int, largura: int, versoes: bool) -> Optional[Registros]:
    if len(bruto) % largura or len(bruto) // largura != quantidade:
        return None
    anterior = 0
    for k in range(quantidade):
        ident = u32(bruto, k * largura)
        if (k and ident <= anterior) or (versoes and (ident == 0 or u64(bruto, k * largura + 4) == 0)):
            return None
        anterior = ident
    return Registros(bruto, quantidade, largura)


@dataclass
class Tabela:
    bruta: bytes
    versao: int
    expira_em: int
    geracoes: Registros


def ler_revogacao(bruto: bytes, assinatura_bytes: int) -> Optional[Tabela]:
    if (len(bruto) < REVOGACAO_CABECALHO + assinatura_bytes or len(bruto) > 0xFFFFFFFF
            or bruto[:4] != b"AMRV" or bruto[4] != 1):
        return None
    versao = u64(bruto, 5)
    expira_em = u64(bruto, 13)
    geracoes = ler_registros(bruto[REVOGACAO_CABECALHO:len(bruto) - assinatura_bytes],
                             u32(bruto, 21), GERACAO_BYTES, False)
    return Tabela(bruto, versao, expira_em, geracoes) if versao and expira_em and geracoes is not None else None


@dataclass
class Estado:
    ultimo_tempo: int
    revogacao: Tabela
    versoes: Registros


def ler_estado(bruto: bytes, assinatura_bytes: int) -> Optional[Estado]:
    if len(bruto) < ESTADO_CABECALHO or bruto[:4] != b"AMES" or bruto[4] != 3:
        return None
    ultimo_tempo = u64(bruto, 5)
    if ultimo_tempo == 0:
        return None
    tamanho = u32(bruto, 13)
    resto = bruto[ESTADO_CABECALHO:]
    if len(resto) < tamanho + 4:
        return None
    tabela = ler_revogacao(resto[:tamanho], assinatura_bytes)
    versoes = ler_registros(resto[tamanho + 4:], u32(resto, tamanho), VERSAO_BYTES, True)
    return Estado(ultimo_tempo, tabela, versoes) if tabela and versoes is not None else None


@dataclass(frozen=True)
class Aceita:
    arvore: int
    versao: int
    resumo: bytes
    comprovante: Optional[bytes]


def montar_estado(ultimo_tempo: int, tabela: bytes, versoes: Registros, aceita: Optional[Aceita]) -> bytes:
    """O estado novo (AMES v3), byte a byte como ``montar_estado`` do C."""
    if ultimo_tempo == 0:
        raise ValueError("ultimo_tempo deve ser positivo")
    posicao = versoes.posicao(aceita.arvore) if aceita else versoes.quantidade
    substitui = bool(aceita) and versoes.buscar(aceita.arvore) is not None
    quantidade = versoes.quantidade + (1 if aceita and not substitui else 0)
    saida = bytearray(b"AMES\x03" + struct.pack(">QI", ultimo_tempo, len(tabela)) + tabela + struct.pack(">I", quantidade))
    origem = 0
    for k in range(quantidade):
        registro = bytearray(VERSAO_BYTES)
        if aceita and k == posicao:
            registro[:44] = struct.pack(">IQ", aceita.arvore, aceita.versao) + aceita.resumo
            if aceita.comprovante is not None:
                registro[44:76] = aceita.comprovante
            if substitui:
                origem += 1
        else:
            anterior = versoes.registro(origem)
            registro[:len(anterior)] = anterior
            origem += 1
        saida += registro
    return bytes(saida)


# --- Caminho de Merkle -----------------------------------------------------------


def profundidade(folhas: int) -> int:
    return 1 if folhas <= 1 else (folhas - 1).bit_length()


def folha_complementar(arvore: int, pos: int, componente: int, geracao: int, modulo: bytes) -> bytes:
    return sha256(struct.pack(">BIIIQ", 3, arvore, pos, componente, geracao), modulo)


def folha_do_patch(pos: int, modulo: bytes) -> bytes:
    return sha256(struct.pack(">BI", 1, pos), modulo)


def caminho(m: Manifesto, componente: int, geracao: int, modulo: bytes, prova: bytes,
            enderecos: bool, sem: FrozenSet[str], folha: str) -> str:
    """R4 (profundidade, tamanho da prova, posição) e R5 (caminho até a raiz assinada)."""
    if "R4" not in sem and (m.folhas == 0 or m.niveis != profundidade(m.folhas)):
        return FORMATO_INVALIDO
    if len(prova) < 4 or (len(prova) - 4) % HASH:
        return ENOPKG
    niveis = (len(prova) - 4) // HASH
    if "R4" not in sem and niveis != m.niveis:
        return ENOPKG
    pos = u32(prova, 0)
    if "R4" not in sem and pos >= m.folhas:
        return POSICAO_INVALIDA
    if "R5" in sem:
        return OK
    atual = (folha_do_patch(pos, modulo) if folha == "patch"
             else folha_complementar(m.arvore, pos, componente, geracao, modulo))
    for nivel in range(niveis):
        irmao = prova[4 + nivel * HASH:4 + (nivel + 1) * HASH]
        esquerdo, direito = (atual, irmao) if pos & 1 == 0 else (irmao, atual)
        prefixo = (struct.pack(">BIBI", 4, m.arvore, nivel & 0xFF, pos >> 1) if enderecos and folha != "patch"
                   else b"\x02")
        atual = sha256(prefixo, esquerdo, direito)
        pos >>= 1
    return OK if atual == m.raiz else ENOKEY


# --- Regras -----------------------------------------------------------------------


@dataclass
class Decisao:
    motivo: str
    raiz: Optional[bytes] = None
    autoridade: int = 0
    estado_novo: Optional[bytes] = None

    def linha(self, tem_raiz: bool = True) -> str:
        """A linha que o C imprime: ``motivo raiz autoridade``."""
        if self.autoridade == 0:
            return f"{self.motivo} - -"
        raiz = self.raiz.hex() if tem_raiz and self.raiz is not None else "-"
        return f"{self.motivo} {raiz} {self.autoridade}"


def autenticar(pol: Politica, kernel: bytes, kernel_assinado: bytes, objeto: bytes, conferida: bool,
               valida: Verificador, sem: FrozenSet[str]) -> str:
    """R2: chave da autoridade, assinatura (ou comprovante), autorização para a árvore e kernel."""
    if "R2" in sem:
        return OK
    if pol.chave_autoridade is None:
        return AUTORIDADE_NAO_AUTORIZADA
    if not conferida:
        corte = len(objeto) - pol.assinatura_bytes
        if not valida(pol.conjunto, pol.chave_autoridade, objeto[:corte], objeto[corte:]):
            return ASSINATURA_INVALIDA
    if not pol.autoriza_arvore or pol.arvore_ambigua:
        return AUTORIDADE_NAO_AUTORIZADA
    if kernel != kernel_assinado:
        return KERNEL_INCOMPATIVEL
    return OK


def conferir_frescor_e_versao(est: Estado, aceito: Optional[bytes], agora: int, expira_em: int,
                              validade_maxima: int, versao: int, resumo: bytes, sem: FrozenSet[str]) -> str:
    """R3: relógio monotônico, frescor temporal (revogação e manifesto) e versão da árvore."""
    if "R3" in sem:
        return OK
    if agora < est.ultimo_tempo:
        return RELOGIO_REGRESSIVO
    if agora > est.revogacao.expira_em:
        return REVOGACAO_EXPIRADA
    if agora > expira_em:
        return MANIFESTO_EXPIRADO
    if expira_em - agora > validade_maxima:
        return VALIDADE_EXCESSIVA
    if aceito is not None:
        anterior = u64(aceito, 4)
        if versao < anterior or (versao == anterior and resumo != aceito[12:44]):
            return ROLLBACK
    return OK


def conferir_revogacao_e_admissao(pol: Politica, est: Estado, modulo: bytes, componente: int,
                                  geracao: int, permissoes: int, contexto_carga: int, arquivo: bytes,
                                  sem: FrozenSet[str], *, sem_nome_elf: bool = False) -> str:
    """R6 (geração mínima) e R7 (metadados ELF, componente, nome e máscara de admissão)."""
    if "R6" not in sem and geracao < est.revogacao.geracoes.valor(componente):
        return REVOGADO
    if "R7" in sem:
        return OK
    elf = ler_metadados_elf(modulo)
    if elf is None:
        return FORMATO_INVALIDO
    # O depmod escolhe o módulo pelo nome do arquivo: ele tem de ser o nome do ELF.
    if not sem_nome_elf and nome_do_arquivo(arquivo) != elf.nome:
        return NOME_MODULO_NAO_AUTORIZADO
    if not pol.autoriza_componente:
        return COMPONENTE_NAO_AUTORIZADO
    if not sem_nome_elf and elf.nome not in pol.nomes_autorizados:
        return NOME_MODULO_NAO_AUTORIZADO
    # alias= vira entrada de modules.alias, que o modprobe consulta antes de modules.builtin.
    if not sem_nome_elf and not all(alias_coberto(pol.padroes_alias, a) for a in elf.aliases):
        return ALIAS_NAO_AUTORIZADO

    exigidas = ADM_CARGA_LOCKDOWN if (contexto_carga & CTX_LOCKDOWN) else ADM_CARGA_NORMAL
    if contexto_carga & CTX_POS_BOOT:
        exigidas |= ADM_CARGA_POS_BOOT
    if elf.proprietario:
        exigidas |= ADM_MODULO_PROPRIETARIO
    if not sem_nome_elf and elf.nome in pol.nomes_principais:
        exigidas |= ADM_SUBSTITUIR_PRINCIPAL
    if elf.livepatch:
        exigidas |= ADM_LIVEPATCH

    if permissoes & ~pol.permissoes_autorizadas:
        return PERMISSAO_NEGADA
    if exigidas & ~permissoes:
        return PERMISSAO_NEGADA
    return OK


def comprovante_manifesto(pol: Politica, manifesto: bytes) -> bytes:
    return sha256(bytes([pol.conjunto]), pol.chave_autoridade, manifesto)


def verificar_complementar(politica: bytes, estado: bytes, kernel: bytes, manifesto: bytes,
                           componente: int, geracao: int, modulo: bytes, prova: bytes,
                           agora: int, contexto_carga: int = 0, *,
                           valida: Verificador, enderecos: bool = False,
                           sem: FrozenSet[str] = frozenset(), folha: str = "complementar",
                           sem_nome_elf: bool = False, arquivo: bytes) -> Decisao:
    """Rota complementar, na ordem exata da especificação: R2 → R3 → R4 → R5 → R6 → R7 → R8."""
    if agora <= 0 or (contexto_carga & ~CTX_MASCARA_CONHECIDA):
        return Decisao(FORMATO_INVALIDO)
    m = ler_manifesto(manifesto, 2 if enderecos else 1)
    pol = ler_politica(politica, m.arvore, m.autoridade, componente) if m else None
    if m is None or pol is None or len(manifesto) != MANIFESTO_BYTES + pol.assinatura_bytes:
        return Decisao(FORMATO_INVALIDO)
    est = ler_estado(estado, pol.assinatura_bytes)
    if est is None:
        return Decisao(FORMATO_INVALIDO)
    if pol.chave_autoridade is None and "R2" not in sem:
        return Decisao(AUTORIDADE_NAO_AUTORIZADA)

    aceito = est.versoes.buscar(m.arvore)
    comprovante = comprovante_manifesto(pol, manifesto) if pol.chave_autoridade else bytes(HASH)
    conferida = (aceito is not None and comprovante != bytes(HASH) and comprovante == aceito[44:76])
    motivo = autenticar(pol, kernel, m.kernel, manifesto, conferida, valida, sem)
    if motivo != OK:
        return Decisao(motivo)

    decisao = Decisao(OK, m.raiz, m.autoridade)
    resumo = sha256(manifesto[:MANIFESTO_BYTES])
    decisao.motivo = conferir_frescor_e_versao(est, aceito, agora, m.expira_em, pol.validade_maxima,
                                               m.versao, resumo, sem)
    if decisao.motivo == OK:
        decisao.motivo = caminho(m, componente, geracao, modulo, prova, enderecos, sem, folha)
    if decisao.motivo == OK:
        decisao.motivo = conferir_revogacao_e_admissao(
            pol, est, modulo, componente, geracao, m.permissoes, contexto_carga, arquivo, sem,
            sem_nome_elf=sem_nome_elf,
        )
    if decisao.motivo == OK and (not conferida or agora > est.ultimo_tempo):
        decisao.estado_novo = montar_estado(
            agora, est.revogacao.bruta, est.versoes, Aceita(m.arvore, m.versao, resumo, comprovante),
        )
    return decisao


def registrar_manifesto(politica: bytes, estado: bytes, kernel: bytes, manifesto: bytes,
                        agora: int, *, valida: Verificador, enderecos: bool = False,
                        sem: FrozenSet[str] = frozenset()) -> Decisao:
    """Registro antecipado de manifesto na instalação do pacote: R2 → R3 → R4 (manifesto) → R8."""
    if agora <= 0:
        return Decisao(FORMATO_INVALIDO)
    m = ler_manifesto(manifesto, 2 if enderecos else 1)
    pol = ler_politica(politica, m.arvore, m.autoridade, 0) if m else None
    if m is None or pol is None or len(manifesto) != MANIFESTO_BYTES + pol.assinatura_bytes:
        return Decisao(FORMATO_INVALIDO)
    est = ler_estado(estado, pol.assinatura_bytes)
    if est is None:
        return Decisao(FORMATO_INVALIDO)
    if pol.chave_autoridade is None and "R2" not in sem:
        return Decisao(AUTORIDADE_NAO_AUTORIZADA)

    aceito = est.versoes.buscar(m.arvore)
    comprovante = comprovante_manifesto(pol, manifesto) if pol.chave_autoridade else bytes(HASH)
    conferida = (aceito is not None and comprovante != bytes(HASH) and comprovante == aceito[44:76])
    motivo = autenticar(pol, kernel, m.kernel, manifesto, conferida, valida, sem)
    if motivo != OK:
        return Decisao(motivo)

    decisao = Decisao(OK, m.raiz, m.autoridade)
    resumo = sha256(manifesto[:MANIFESTO_BYTES])
    decisao.motivo = conferir_frescor_e_versao(est, aceito, agora, m.expira_em, pol.validade_maxima,
                                               m.versao, resumo, sem)
    if decisao.motivo == OK and "R4" not in sem and (m.folhas == 0 or m.niveis != profundidade(m.folhas)):
        decisao.motivo = FORMATO_INVALIDO
    if decisao.motivo == OK and (not conferida or agora > est.ultimo_tempo):
        decisao.estado_novo = montar_estado(
            agora, est.revogacao.bruta, est.versoes, Aceita(m.arvore, m.versao, resumo, comprovante),
        )
    return decisao


def verificar_modulo_assinado(politica: bytes, estado: bytes, kernel: bytes, declaracao: bytes,
                              modulo: bytes, agora: int, contexto_carga: int = 0, *,
                              valida: Verificador, sem: FrozenSet[str] = frozenset(),
                              arquivo: bytes) -> Decisao:
    """Linha de base: uma declaração assinada por módulo, com as mesmas regras R2, R3, R5, R6, R7 e R8."""
    if agora <= 0 or (contexto_carga & ~CTX_MASCARA_CONHECIDA):
        return Decisao(FORMATO_INVALIDO)
    d = ler_declaracao(declaracao)
    pol = ler_politica(politica, d.pacote, d.autoridade, d.componente) if d else None
    if d is None or pol is None or len(declaracao) != DECLARACAO_MODULO_BYTES + pol.assinatura_bytes:
        return Decisao(FORMATO_INVALIDO)
    est = ler_estado(estado, pol.assinatura_bytes)
    if est is None:
        return Decisao(FORMATO_INVALIDO)

    motivo = autenticar(pol, kernel, d.kernel, declaracao, False, valida, sem)
    if motivo != OK:
        return Decisao(motivo)
    decisao = Decisao(OK, None, d.autoridade)
    resumo = sha256(declaracao[:DECLARACAO_PACOTE_BYTES])
    aceito = est.versoes.buscar(d.pacote)
    decisao.motivo = conferir_frescor_e_versao(est, aceito, agora, d.expira_em, pol.validade_maxima,
                                               d.versao, resumo, sem)
    if decisao.motivo != OK:
        return decisao
    if "R5" not in sem and sha256(modulo) != d.hash_modulo:
        decisao.motivo = ENOKEY
        return decisao
    decisao.motivo = conferir_revogacao_e_admissao(
        pol, est, modulo, d.componente, d.geracao, d.permissoes, contexto_carga, arquivo, sem,
    )
    if decisao.motivo == OK and (aceito is None or d.versao > u64(aceito, 4) or agora > est.ultimo_tempo):
        decisao.estado_novo = montar_estado(
            agora, est.revogacao.bruta, est.versoes, Aceita(d.pacote, d.versao, resumo, None),
        )
    return decisao


def iniciar_estado(politica: bytes, tabela: bytes, agora: int, *, valida: Verificador) -> Decisao:
    """Provisionamento: confere a tabela inicial e cria o estado (AMES formato 3)."""
    if agora <= 0:
        return Decisao(FORMATO_INVALIDO)
    pol = ler_politica(politica, 0, 0, 0)
    rev = ler_revogacao(tabela, pol.assinatura_bytes) if pol else None
    if pol is None or rev is None:
        return Decisao(FORMATO_INVALIDO)
    corte = len(tabela) - pol.assinatura_bytes
    if not valida(pol.conjunto, pol.chave_revogacao, tabela[:corte], tabela[corte:]):
        return Decisao(ASSINATURA_INVALIDA)
    if agora > rev.expira_em:
        return Decisao(REVOGACAO_EXPIRADA)
    if rev.expira_em - agora > pol.validade_maxima:
        return Decisao(VALIDADE_EXCESSIVA)
    return Decisao(OK, estado_novo=montar_estado(agora, tabela, Registros(), None))


def atualizar_revogacao(politica: bytes, estado: bytes, tabela: bytes, agora: int,
                        *, valida: Verificador) -> Decisao:
    """Tabela nova: assinatura, relógio monotônico, frescor, versão crescente e mínimos não regressivos."""
    if agora <= 0:
        return Decisao(FORMATO_INVALIDO)
    pol = ler_politica(politica, 0, 0, 0)
    est = ler_estado(estado, pol.assinatura_bytes) if pol else None
    nova = ler_revogacao(tabela, pol.assinatura_bytes) if pol else None
    if pol is None or est is None or nova is None:
        return Decisao(FORMATO_INVALIDO)
    corte = len(tabela) - pol.assinatura_bytes
    if not valida(pol.conjunto, pol.chave_revogacao, tabela[:corte], tabela[corte:]):
        return Decisao(ASSINATURA_INVALIDA)
    if agora < est.ultimo_tempo:
        return Decisao(RELOGIO_REGRESSIVO)
    if agora > nova.expira_em:
        return Decisao(REVOGACAO_EXPIRADA)
    if nova.expira_em - agora > pol.validade_maxima:
        return Decisao(VALIDADE_EXCESSIVA)
    anterior = est.revogacao
    if nova.versao < anterior.versao:
        return Decisao(ROLLBACK)
    if nova.versao == anterior.versao:
        mesma = len(tabela) == len(anterior.bruta) and tabela[:corte] == anterior.bruta[:corte]
        if not mesma:
            return Decisao(ROLLBACK)
        novo = montar_estado(agora, anterior.bruta, est.versoes, None) if agora > est.ultimo_tempo else None
        return Decisao(OK, estado_novo=novo)
    for k in range(anterior.geracoes.quantidade):
        registro = anterior.geracoes.registro(k)
        if nova.geracoes.valor(u32(registro, 0)) < u64(registro, 4):
            return Decisao(REVOGACAO_REGRESSIVA)
    return Decisao(OK, estado_novo=montar_estado(agora, tabela, est.versoes, None))


@dataclass
class Assinaturas:
    """Verificador de assinaturas por lista: cada (conjunto, chave, mensagem, assinatura) válida."""

    validas: set = field(default_factory=set)

    @staticmethod
    def chave(conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> str:
        return sha256(bytes([conjunto]), publica, mensagem, assinatura).hex()

    def __call__(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> bool:
        return self.chave(conjunto, publica, mensagem, assinatura) in self.validas

    def registrar(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> None:
        self.validas.add(self.chave(conjunto, publica, mensagem, assinatura))


def lista_de_variantes() -> List[Tuple[str, FrozenSet[str], str, bool]]:
    """(nome, regras desligadas, folha, sem_nome_elf) das variantes comparadas nos testes de ataque."""
    return [
        ("completa", frozenset(), "complementar", False),
        ("extensão mínima", frozenset({"R3", "R6"}), "patch", True),
        ("sem R2", frozenset({"R2"}), "complementar", False),
        ("sem R3", frozenset({"R3"}), "complementar", False),
        ("sem R4", frozenset({"R4"}), "complementar", False),
        ("sem R5", frozenset({"R5"}), "complementar", False),
        ("sem R6", frozenset({"R6"}), "complementar", False),
        ("sem R7", frozenset({"R7"}), "complementar", False),
    ]


def codificar_lista_padroes(padroes: Sequence[str]) -> bytes:
    """Codifica os padrões de alias de uma autorização de AMPO v3, ordenados e sem duplicatas."""
    unicos = sorted(set(padroes), key=lambda s: s.encode("ascii"))
    partes = [struct.pack(">I", len(unicos))]
    for padrao in unicos:
        b = padrao.encode("ascii")
        if not padrao_alias_valido(b):
            raise ValueError(f"padrão de alias inválido: {padrao!r}")
        partes.append(bytes([len(b)]) + b)
    return b"".join(partes)


def codificar_lista_nomes(nomes: Sequence[str]) -> bytes:
    """Codifica uma lista de nomes canônicos ordenada para AMPO v3."""
    unicos = sorted(set(nomes), key=lambda s: s.encode("ascii"))
    partes = [struct.pack(">I", len(unicos))]
    for nome in unicos:
        b = nome.encode("ascii")
        if not nome_canonico_valido(b):
            raise ValueError(f"nome canônico inválido: {nome!r}")
        partes.append(bytes([len(b)]) + b)
    return b"".join(partes)
