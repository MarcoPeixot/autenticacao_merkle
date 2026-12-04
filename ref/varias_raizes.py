"""Modelo em Python do verificador de várias raízes de ``spec/README.md``.

Reproduz as decisões e os bytes do estado de ``verifier/mrauth.c``: a rota
complementar (manifesto e prova), a linha de base (uma declaração assinada por
módulo), o provisionamento e a atualização da tabela de revogação. Serve para o
teste diferencial com o C, pelos vetores de ``vectors/varias-raizes.json``.

A conferência da assinatura ML-DSA é um parâmetro, ``valida``. O
modelo testa a lógica das regras, não o ML-DSA. Nos vetores, a resposta vem da
lista de assinaturas que o OpenSSL gerou; o C confere com o ML-DSA de verdade.

O parâmetro ``sem`` desliga regras, uma a uma, para as variantes enfraquecidas
(``R2`` a ``R7``). ``folha="patch"`` troca a folha complementar pela do patch
(sem árvore, componente nem geração), como na extensão mínima da proposta.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable, FrozenSet, List, Optional, Tuple

MANIFESTO_BYTES = 98
DECLARACAO_PACOTE_BYTES = 93
DECLARACAO_MODULO_BYTES = DECLARACAO_PACOTE_BYTES + 4 + 8 + 32
GERACAO_BYTES = 12
VERSAO_BYTES = 44  # árvore, versão e SHA-256 do manifesto
VERSAO_COM_COMPROVANTE_BYTES = 76  # mais o comprovante da assinatura
ESTADO_CABECALHO = 9
REVOGACAO_CABECALHO = 17
AUTORIZACAO_BYTES = 16
HASH = 32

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
COMPONENTE_NAO_AUTORIZADO = "COMPONENTE_NAO_AUTORIZADO"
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


# --- Formatos --------------------------------------------------------------------


@dataclass(frozen=True)
class Manifesto:
    arvore: int
    autoridade: int
    versao: int
    kernel: bytes
    folhas: int
    niveis: int
    raiz: bytes
    permissoes: int


def ler_manifesto(bruto: bytes, formato: int) -> Optional[Manifesto]:
    if len(bruto) < MANIFESTO_BYTES or bruto[:4] != b"AMMF" or bruto[4] != formato:
        return None
    m = Manifesto(u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), bruto[21:53], u32(bruto, 53),
                  bruto[57], bruto[58:90], u64(bruto, 90))
    return m if m.arvore and m.autoridade and m.versao else None


@dataclass(frozen=True)
class Declaracao:
    pacote: int
    autoridade: int
    versao: int
    kernel: bytes
    permissoes: int
    componente: int
    geracao: int
    hash_modulo: bytes


def ler_declaracao(bruto: bytes) -> Optional[Declaracao]:
    if len(bruto) < DECLARACAO_MODULO_BYTES or bruto[:4] != b"AMMS" or bruto[4] != 1:
        return None
    p = DECLARACAO_PACOTE_BYTES
    d = Declaracao(u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), bruto[21:53], u64(bruto, 53),
                   u32(bruto, p), u64(bruto, p + 4), bruto[p + 12:p + 44])
    return d if d.pacote and d.autoridade and d.versao else None


@dataclass
class Politica:
    conjunto: int
    chave_revogacao: bytes
    chave_autoridade: Optional[bytes] = None
    autorizacao: Optional[Tuple[int, int, int]] = None  # (árvore, componente, permissões)
    autoriza_arvore: bool = False
    arvore_ambigua: bool = False

    @property
    def assinatura_bytes(self) -> int:
        return CONJUNTOS[self.conjunto][1]


def ler_politica(bruto: bytes, arvore: int, autoridade_pedida: int, componente: int) -> Optional[Politica]:
    """Como ``ler_politica`` do C: a chave e as autorizações que importam para este pedido."""
    if len(bruto) < 6 or bruto[:4] != b"AMPO" or bruto[4] != 1 or bruto[5] not in CONJUNTOS:
        return None
    chave_bytes = CONJUNTOS[bruto[5]][0]
    i = 6
    if len(bruto) < i + chave_bytes + 4:
        return None
    pol = Politica(bruto[5], bruto[i:i + chave_bytes])
    i += chave_bytes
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
        if quantidade > (len(bruto) - i) // AUTORIZACAO_BYTES:
            return None
        arvore_anterior = componente_anterior = 0
        for _ in range(quantidade):
            a, c, permissoes = struct.unpack_from(">IIQ", bruto, i)
            i += AUTORIZACAO_BYTES
            if a == 0 or a < arvore_anterior or (a == arvore_anterior and c <= componente_anterior):
                return None
            arvore_anterior, componente_anterior = a, c
            if a == arvore:
                if autoridade == autoridade_pedida:
                    pol.autoriza_arvore = True
                    if c == componente:
                        pol.autorizacao = (a, c, permissoes)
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
    geracoes: Registros


def ler_revogacao(bruto: bytes, assinatura_bytes: int) -> Optional[Tabela]:
    if (len(bruto) < REVOGACAO_CABECALHO + assinatura_bytes or len(bruto) > 0xFFFFFFFF
            or bruto[:4] != b"AMRV" or bruto[4] != 1):
        return None
    versao = u64(bruto, 5)
    geracoes = ler_registros(bruto[REVOGACAO_CABECALHO:len(bruto) - assinatura_bytes],
                             u32(bruto, 13), GERACAO_BYTES, False)
    return Tabela(bruto, versao, geracoes) if versao and geracoes is not None else None


@dataclass
class Estado:
    revogacao: Tabela
    versoes: Registros


def ler_estado(bruto: bytes, assinatura_bytes: int) -> Optional[Estado]:
    if len(bruto) < ESTADO_CABECALHO or bruto[:4] != b"AMES" or bruto[4] not in (1, 2):
        return None
    largura = VERSAO_COM_COMPROVANTE_BYTES if bruto[4] == 2 else VERSAO_BYTES
    tamanho = u32(bruto, 5)
    resto = bruto[ESTADO_CABECALHO:]
    if len(resto) < tamanho + 4:
        return None
    tabela = ler_revogacao(resto[:tamanho], assinatura_bytes)
    versoes = ler_registros(resto[tamanho + 4:], u32(resto, tamanho), largura, True)
    return Estado(tabela, versoes) if tabela and versoes is not None else None


@dataclass(frozen=True)
class Aceita:
    arvore: int
    versao: int
    resumo: bytes
    comprovante: Optional[bytes]


def montar_estado(tabela: bytes, versoes: Registros, aceita: Optional[Aceita]) -> bytes:
    """O estado novo, byte a byte como ``montar_estado`` do C."""
    largura = VERSAO_COM_COMPROVANTE_BYTES if aceita and aceita.comprovante is not None else versoes.largura
    posicao = versoes.posicao(aceita.arvore) if aceita else versoes.quantidade
    substitui = bool(aceita) and versoes.buscar(aceita.arvore) is not None
    quantidade = versoes.quantidade + (1 if aceita and not substitui else 0)
    saida = bytearray(b"AMES" + bytes([2 if largura == VERSAO_COM_COMPROVANTE_BYTES else 1]))
    saida += struct.pack(">I", len(tabela)) + tabela + struct.pack(">I", quantidade)
    origem = 0
    for k in range(quantidade):
        registro = bytearray(largura)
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
    """R7 e R3: profundidade, tamanho da prova, posição e o caminho até a raiz assinada."""
    if "R7" not in sem and (m.folhas == 0 or m.niveis != profundidade(m.folhas)):
        return FORMATO_INVALIDO
    if len(prova) < 4 or (len(prova) - 4) % HASH:
        return ENOPKG
    niveis = (len(prova) - 4) // HASH
    if "R7" not in sem and niveis != m.niveis:
        return ENOPKG
    pos = u32(prova, 0)
    if "R7" not in sem and pos >= m.folhas:
        return POSICAO_INVALIDA
    if "R3" in sem:
        return OK
    atual = (folha_do_patch(pos, modulo) if folha == "patch"
             else folha_complementar(m.arvore, pos, componente, geracao, modulo))
    for nivel in range(niveis):
        irmao = prova[4 + nivel * HASH:4 + (nivel + 1) * HASH]
        esquerdo, direito = (atual, irmao) if pos & 1 == 0 else (irmao, atual)
        # A extensão mínima não mexe nos hashes: folha e nó do patch nas duas compilações.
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


def conferir_versao(aceito: Optional[bytes], versao: int, resumo: bytes, sem: FrozenSet[str]) -> str:
    """R5: versão menor que a aceita, ou igual com outro manifesto."""
    if "R5" in sem or aceito is None:
        return OK
    anterior = u64(aceito, 4)
    if versao < anterior or (versao == anterior and resumo != aceito[12:44]):
        return ROLLBACK
    return OK


def conferir_politica(pol: Politica, est: Estado, componente: int, geracao: int, permissoes: int,
                      sem: FrozenSet[str]) -> str:
    """R6 (geração mínima) e R4 (componente e permissões)."""
    if "R6" not in sem and geracao < est.revogacao.geracoes.valor(componente):
        return REVOGADO
    if "R4" in sem:
        return OK
    if pol.autorizacao is None:
        return COMPONENTE_NAO_AUTORIZADO
    if permissoes & ~pol.autorizacao[2]:
        return PERMISSAO_NEGADA
    return OK


def comprovante_manifesto(pol: Politica, manifesto: bytes) -> bytes:
    return sha256(bytes([pol.conjunto]), pol.chave_autoridade, manifesto)


def verificar_complementar(politica: bytes, estado: bytes, kernel: bytes, manifesto: bytes,
                           componente: int, geracao: int, modulo: bytes, prova: bytes, *,
                           valida: Verificador, enderecos: bool = False,
                           sem: FrozenSet[str] = frozenset(), folha: str = "complementar") -> Decisao:
    """Rota complementar, na ordem da especificação: R2, R5, R7, R3, R6 e R4."""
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
    conferida = (aceito is not None and est.versoes.largura == VERSAO_COM_COMPROVANTE_BYTES
                 and comprovante != bytes(HASH) and comprovante == aceito[44:76])
    motivo = autenticar(pol, kernel, m.kernel, manifesto, conferida, valida, sem)
    if motivo != OK:
        return Decisao(motivo)

    decisao = Decisao(OK, m.raiz, m.autoridade)
    resumo = sha256(manifesto[:MANIFESTO_BYTES])
    decisao.motivo = conferir_versao(aceito, m.versao, resumo, sem)
    if decisao.motivo == OK:
        decisao.motivo = caminho(m, componente, geracao, modulo, prova, enderecos, sem, folha)
    if decisao.motivo == OK:
        decisao.motivo = conferir_politica(pol, est, componente, geracao, m.permissoes, sem)
    if decisao.motivo == OK and not conferida:
        decisao.estado_novo = montar_estado(est.revogacao.bruta, est.versoes,
                                            Aceita(m.arvore, m.versao, resumo, comprovante))
    return decisao


def verificar_modulo_assinado(politica: bytes, estado: bytes, kernel: bytes, declaracao: bytes,
                              modulo: bytes, *, valida: Verificador,
                              sem: FrozenSet[str] = frozenset()) -> Decisao:
    """Linha de base: uma declaração assinada por módulo, com as mesmas regras de política e estado."""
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
    decisao.motivo = conferir_versao(aceito, d.versao, resumo, sem)
    if decisao.motivo != OK:
        return decisao
    if "R3" not in sem and sha256(modulo) != d.hash_modulo:
        decisao.motivo = ENOKEY
        return decisao
    decisao.motivo = conferir_politica(pol, est, d.componente, d.geracao, d.permissoes, sem)
    if decisao.motivo == OK and (aceito is None or d.versao > u64(aceito, 4)):
        decisao.estado_novo = montar_estado(est.revogacao.bruta, est.versoes,
                                            Aceita(d.pacote, d.versao, resumo, None))
    return decisao


def iniciar_estado(politica: bytes, tabela: bytes, *, valida: Verificador) -> Decisao:
    """Provisionamento: confere a tabela inicial e cria o estado (formato 1, sem versões)."""
    pol = ler_politica(politica, 0, 0, 0)
    if pol is None or ler_revogacao(tabela, pol.assinatura_bytes) is None:
        return Decisao(FORMATO_INVALIDO)
    corte = len(tabela) - pol.assinatura_bytes
    if not valida(pol.conjunto, pol.chave_revogacao, tabela[:corte], tabela[corte:]):
        return Decisao(ASSINATURA_INVALIDA)
    return Decisao(OK, estado_novo=montar_estado(tabela, Registros(), None))


def atualizar_revogacao(politica: bytes, estado: bytes, tabela: bytes, *, valida: Verificador) -> Decisao:
    """Tabela nova: assinatura, versão maior (ou a mesma tabela) e nenhuma geração mínima menor."""
    pol = ler_politica(politica, 0, 0, 0)
    est = ler_estado(estado, pol.assinatura_bytes) if pol else None
    nova = ler_revogacao(tabela, pol.assinatura_bytes) if pol else None
    if pol is None or est is None or nova is None:
        return Decisao(FORMATO_INVALIDO)
    corte = len(tabela) - pol.assinatura_bytes
    if not valida(pol.conjunto, pol.chave_revogacao, tabela[:corte], tabela[corte:]):
        return Decisao(ASSINATURA_INVALIDA)
    anterior = est.revogacao
    if nova.versao < anterior.versao:
        return Decisao(ROLLBACK)
    if nova.versao == anterior.versao:
        mesma = len(tabela) == len(anterior.bruta) and tabela[:corte] == anterior.bruta[:corte]
        return Decisao(OK if mesma else ROLLBACK)
    for k in range(anterior.geracoes.quantidade):
        registro = anterior.geracoes.registro(k)
        if nova.geracoes.valor(u32(registro, 0)) < u64(registro, 4):
            return Decisao(REVOGACAO_REGRESSIVA)
    return Decisao(OK, estado_novo=montar_estado(tabela, est.versoes, None))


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


def lista_de_variantes() -> List[Tuple[str, FrozenSet[str], str]]:
    """(nome, regras desligadas, folha) das variantes comparadas nos testes de ataque."""
    return [
        ("completa", frozenset(), "complementar"),
        ("extensão mínima", frozenset({"R5", "R6"}), "patch"),
        ("sem R2", frozenset({"R2"}), "complementar"),
        ("sem R3", frozenset({"R3"}), "complementar"),
        ("sem R4", frozenset({"R4"}), "complementar"),
        ("sem R5", frozenset({"R5"}), "complementar"),
        ("sem R6", frozenset({"R6"}), "complementar"),
        ("sem R7", frozenset({"R7"}), "complementar"),
    ]
