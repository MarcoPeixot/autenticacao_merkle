"""Modelo de referência da rota de várias raízes (``spec/README.md``, regras R1 a R8).

É a extensão mínima do modelo do patch: além de provar que o módulo está numa
árvore, registra qual raiz validou a prova e consulta a política, o estado de
versões e a tabela de revogação. O código segue o verificador em C
(``verifier/mrauth.c``, ``formatos.c`` e ``merkle.c``) na mesma ordem de
checagens e com os mesmos motivos de recusa, para que o teste diferencial possa
comparar as duas implementações decisão a decisão e byte a byte no estado.

Tudo trabalha sobre bytes, como o C: a política, o estado, o manifesto e a
tabela entram e saem como na linha de comando de ``verifier/``. Cada operação
devolve uma ``Decisao`` com o motivo, a raiz e a autoridade reconhecidas, o
estado novo (``None`` quando nada muda) e quantas verificações ML-DSA fez.

As variantes enfraquecidas (``FRAQUEZAS``) desligam uma checagem por vez, as
mesmas 24 que ``tools/mutar_verificador.py`` retira do C. Se uma regra faz
falta, algum vetor muda de decisão quando ela sai.
"""

from __future__ import annotations

import bisect
import hashlib
import struct
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Sequence, Tuple

from .merkle import ENOKEY, ENOPKG, HASH_SIZE, OK
from .ml_dsa import ErroCriptografico, TAMANHOS, VerificadorMLDSA

# Motivos de recusa além dos do patch (``ref.merkle``). Os nomes são os da saída do verificador em C.
ERRO_CRIPTOGRAFICO = "ERRO_CRIPTOGRAFICO"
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
ERRO_PERSISTENCIA = "ERRO_PERSISTENCIA"

MANIFESTO_BYTES = 98
DECLARACAO_PACOTE_BYTES = 93
DECLARACAO_MODULO_BYTES = DECLARACAO_PACOTE_BYTES + 4 + 8 + HASH_SIZE  # 137
GERACAO_BYTES = 12
VERSAO_BYTES = 12 + HASH_SIZE  # árvore, versão e resumo do manifesto: 44
VERSAO_COM_COMPROVANTE_BYTES = VERSAO_BYTES + HASH_SIZE  # 76
REVOGACAO_CABECALHO = 17
ESTADO_CABECALHO = 9
AUTORIZACAO_BYTES = 16
ZEROS = bytes(HASH_SIZE)

VARIANTES = ("padrao", "enderecos")


class Fraqueza(NamedTuple):
    regras: Tuple[str, ...]
    violacao: str
    descricao: str  # igual à de ``tools/mutar_verificador.MUTACOES``


# Uma por mutação do verificador em C, na mesma ordem e com o mesmo texto.
FRAQUEZAS: Dict[str, Fraqueza] = {
    "raiz_nao_comparada": Fraqueza(("R1", "R3"), "V1", "raiz não comparada no fim do caminho"),
    "prova_sem_profundidade": Fraqueza(("R1", "R7"), "V1", "tamanho da prova não conferido com a profundidade"),
    "assinatura_nao_conferida": Fraqueza(("R2",), "V1", "assinatura do manifesto não conferida"),
    "comprovante_sem_assinatura": Fraqueza(("R2",), "V1", "comprovante não inclui a assinatura do manifesto"),
    "comprovante_sem_chave": Fraqueza(("R2",), "V1", "comprovante não inclui a chave pública"),
    "arvore_nao_autorizada": Fraqueza(("R2",), "V1", "autorização da autoridade para a árvore não conferida"),
    "arvore_ambigua_aceita": Fraqueza(("R2",), "V1", "árvore com duas autoridades aceita"),
    "arvore_zero_aceita": Fraqueza(("R2",), "V1", "manifesto complementar com árvore 0, a da imagem, aceito na leitura"),
    "kernel_nao_conferido": Fraqueza(("R2",), "V1", "hash do kernel não conferido"),
    "folha_sem_arvore": Fraqueza(("R3",), "V1", "folha sem o número da árvore, no C e no gerador dos testes"),
    "componente_nao_conferido": Fraqueza(("R4",), "V2", "componente da autorização não conferido"),
    "permissoes_nao_conferidas": Fraqueza(("R4",), "V2", "permissões pedidas não conferidas com a máscara"),
    "versao_menor_passa": Fraqueza(("R5",), "V3", "versão menor que a aceita passa"),
    "mesma_versao_outro_manifesto": Fraqueza(("R5",), "V3", "outro manifesto com a versão aceita passa"),
    "versao_nao_gravada": Fraqueza(("R5",), "V3", "versão aceita não gravada no estado"),
    "geracao_nao_conferida": Fraqueza(("R6",), "V3", "geração mínima não conferida"),
    "tabela_inicial_sem_assinatura": Fraqueza(("R6",), "V3", "assinatura da tabela inicial não conferida"),
    "tabela_nova_sem_assinatura": Fraqueza(("R6",), "V3", "assinatura da tabela nova não conferida"),
    "tabela_versao_menor_passa": Fraqueza(("R6",), "V3", "tabela com versão menor que a aceita passa"),
    "tabela_mesma_versao_passa": Fraqueza(("R6",), "V3", "outra tabela com a versão aceita passa"),
    "geracao_minima_reduzida": Fraqueza(("R6",), "V3", "geração mínima reduzida numa tabela nova"),
    "profundidade_nao_conferida": Fraqueza(("R7",), "V1", "profundidade do manifesto não conferida"),
    "zero_folhas_nao_recusado": Fraqueza(("R7",), "V1", "árvore com zero folhas não recusada de cara"),
    "posicao_nao_conferida": Fraqueza(("R7",), "V1", "posição não conferida com o número de folhas"),
}

# Redundante de propósito: a profundidade e a posição já recusam zero folhas (como no C).
FRAQUEZAS_REDUNDANTES: FrozenSet[str] = frozenset({"zero_folhas_nao_recusado"})

SEM_FRAQUEZAS: FrozenSet[str] = frozenset()


@dataclass
class Decisao:
    """O que o verificador devolve: o motivo, a raiz e a autoridade reconhecidas e o estado novo."""

    motivo: str
    raiz: Optional[bytes] = None
    autoridade: int = 0
    estado_novo: Optional[bytes] = None
    assinaturas: int = 0  # verificações ML-DSA feitas nesta decisão

    def linha(self, com_raiz: bool = True) -> str:
        """A linha que o ``verificar`` em C imprime: ``motivo raiz autoridade``, com ``-`` no que falta."""
        if self.autoridade == 0:
            return f"{self.motivo} - -"
        raiz = self.raiz.hex() if com_raiz and self.raiz is not None else "-"
        return f"{self.motivo} {raiz} {self.autoridade}"


class _Contador:
    """Conta as verificações ML-DSA de uma decisão e traduz o resultado nos motivos do C."""

    def __init__(self, verificador: Optional[VerificadorMLDSA]):
        self.verificador = verificador
        self.chamadas = 0

    def conferir(self, conjunto: int, publica: bytes, objeto: bytes) -> str:
        if self.verificador is None:
            return ERRO_CRIPTOGRAFICO
        self.chamadas += 1
        tamanho_assinatura = TAMANHOS[conjunto][1]
        mensagem, assinatura = objeto[: len(objeto) - tamanho_assinatura], objeto[len(objeto) - tamanho_assinatura :]
        try:
            return OK if self.verificador.verificar(conjunto, publica, mensagem, assinatura) else ASSINATURA_INVALIDA
        except ErroCriptografico:
            return ERRO_CRIPTOGRAFICO


def u32(dados: bytes, posicao: int = 0) -> int:
    return struct.unpack_from(">I", dados, posicao)[0]


def u64(dados: bytes, posicao: int = 0) -> int:
    return struct.unpack_from(">Q", dados, posicao)[0]


# --- Folha e nó das árvores complementares (``verifier/merkle.c``) -------------------


def folha_complementar(arvore: int, posicao: int, componente: int, geracao: int, modulo: bytes) -> bytes:
    """SHA-256(0x03 || árvore || posição || componente || geração || módulo)."""
    return hashlib.sha256(struct.pack(">BIIIQ", 3, arvore, posicao, componente, geracao) + modulo).digest()


def no_do_patch(esquerdo: bytes, direito: bytes) -> bytes:
    """SHA-256(0x02 || esquerdo || direito), o nó do patch."""
    return hashlib.sha256(b"\x02" + esquerdo + direito).digest()


def no_com_endereco(arvore: int, nivel: int, indice: int, esquerdo: bytes, direito: bytes) -> bytes:
    """SHA-256(0x04 || árvore || nível || índice || esquerdo || direito), a variante com endereços."""
    return hashlib.sha256(struct.pack(">BIBI", 4, arvore, nivel, indice) + esquerdo + direito).digest()


def profundidade(folhas: int) -> int:
    """max(1, ⌈log2 folhas⌉), como a árvore do patch."""
    return 1 if folhas <= 1 else (folhas - 1).bit_length()


def verificar_prova_complementar(
    niveis: int, raiz: bytes, numero_folhas: int, arvore: int, componente: int, geracao: int,
    modulo: bytes, prova: bytes, variante: str, sem: FrozenSet[str],
) -> str:  # fmt: skip
    """R7 e R3 na árvore complementar: tamanho e posição da prova e caminho até a raiz do manifesto."""
    if len(prova) < 4:
        return ENOPKG
    tamanho_irmaos = len(prova) - 4
    if "prova_sem_profundidade" in sem:
        if tamanho_irmaos % HASH_SIZE != 0:
            return ENOPKG
    elif tamanho_irmaos % HASH_SIZE != 0 or tamanho_irmaos // HASH_SIZE != niveis:
        return ENOPKG

    posicao = u32(prova)
    if "posicao_nao_conferida" not in sem and posicao >= numero_folhas:
        return POSICAO_INVALIDA

    folha = folha_complementar(0 if "folha_sem_arvore" in sem else arvore, posicao, componente, geracao, modulo)
    irmaos = [prova[4 + HASH_SIZE * i : 4 + HASH_SIZE * (i + 1)] for i in range(tamanho_irmaos // HASH_SIZE)]
    atual = folha
    for nivel in range(niveis):
        # Com a conferência do tamanho retirada, uma prova curta não tem irmão em todo nível.
        irmao = irmaos[nivel] if nivel < len(irmaos) else ZEROS
        esquerdo, direito = (atual, irmao) if posicao & 1 == 0 else (irmao, atual)
        if variante == "enderecos":
            atual = no_com_endereco(arvore, nivel, posicao >> 1, esquerdo, direito)
        else:
            atual = no_do_patch(esquerdo, direito)
        posicao >>= 1
    if "raiz_nao_comparada" in sem or atual == raiz:
        return OK
    return ENOKEY


# --- Leitores dos formatos (``verifier/formatos.c``) -----------------------------------


@dataclass
class Manifesto:
    arvore: int
    autoridade: int
    versao: int
    kernel: bytes
    numero_folhas: int
    niveis: int
    raiz: bytes
    permissoes: int


def ler_manifesto(bruto: bytes, variante: str, sem: FrozenSet[str] = SEM_FRAQUEZAS) -> Optional[Manifesto]:
    """O manifesto de 98 bytes (e a assinatura depois). O formato do manifesto é o da compilação: 1 ou 2."""
    formato = 2 if variante == "enderecos" else 1
    if len(bruto) < MANIFESTO_BYTES or bruto[:4] != b"AMMF" or bruto[4] != formato:
        return None
    m = Manifesto(u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), bruto[21:53], u32(bruto, 53),
                  bruto[57], bruto[58:90], u64(bruto, 90))  # fmt: skip
    arvore_valida = m.arvore != 0 or "arvore_zero_aceita" in sem
    return m if arvore_valida and m.autoridade != 0 and m.versao != 0 else None


@dataclass
class Declaracao:
    pacote: int
    autoridade: int
    versao: int
    kernel: bytes
    permissoes: int
    componente: int
    geracao: int
    hash_modulo: bytes


def ler_declaracao_modulo(bruto: bytes) -> Optional[Declaracao]:
    """A declaração assinada da linha de base: 137 bytes e a assinatura depois."""
    if len(bruto) < DECLARACAO_MODULO_BYTES or bruto[:4] != b"AMMS" or bruto[4] != 1:
        return None
    d = Declaracao(u32(bruto, 5), u32(bruto, 9), u64(bruto, 13), bruto[21:53], u64(bruto, 53),
                   u32(bruto, DECLARACAO_PACOTE_BYTES), u64(bruto, DECLARACAO_PACOTE_BYTES + 4),
                   bruto[DECLARACAO_PACOTE_BYTES + 12 : DECLARACAO_MODULO_BYTES])  # fmt: skip
    return d if d.pacote != 0 and d.autoridade != 0 and d.versao != 0 else None


@dataclass
class Politica:
    """A política vista por quem verifica um módulo de uma árvore, uma autoridade e um componente."""

    conjunto: int
    chave_revogacao: bytes
    chave_autoridade: Optional[bytes]
    autorizacao: Optional[Tuple[int, int, int]]  # (árvore, componente, permissões)
    autoriza_arvore: bool
    arvore_ambigua: bool


def ler_politica(
    bruto: bytes, arvore: int, autoridade_pedida: int, componente: int, sem: FrozenSet[str] = SEM_FRAQUEZAS
) -> Optional[Politica]:
    """AMPO: conjunto, chave de revogação e, por autoridade em ordem, a chave e as autorizações em ordem."""
    if len(bruto) < 6 or bruto[:4] != b"AMPO" or bruto[4] != 1 or bruto[5] not in TAMANHOS:
        return None
    conjunto = bruto[5]
    chave_bytes = TAMANHOS[conjunto][0]
    posicao = 6
    chave_revogacao = bruto[posicao : posicao + chave_bytes]
    posicao += chave_bytes
    if len(chave_revogacao) < chave_bytes or len(bruto) < posicao + 4:
        return None
    total = u32(bruto, posicao)
    posicao += 4

    p = Politica(conjunto, chave_revogacao, None, None, False, False)
    anterior = 0
    for _ in range(total):
        if len(bruto) < posicao + chave_bytes + 8:
            return None
        autoridade = u32(bruto, posicao)
        if autoridade <= anterior:
            return None
        anterior = autoridade
        if autoridade == autoridade_pedida:
            p.chave_autoridade = bruto[posicao + 4 : posicao + 4 + chave_bytes]
        quantidade = u32(bruto, posicao + 4 + chave_bytes)
        posicao += chave_bytes + 8
        if quantidade > (len(bruto) - posicao) // AUTORIZACAO_BYTES:
            return None
        arvore_anterior = componente_anterior = 0
        for _ in range(quantidade):
            a, c, permissoes = struct.unpack_from(">IIQ", bruto, posicao)
            posicao += AUTORIZACAO_BYTES
            if a == 0 or a < arvore_anterior or (a == arvore_anterior and c <= componente_anterior):
                return None
            arvore_anterior, componente_anterior = a, c
            if a == arvore:
                if autoridade == autoridade_pedida:
                    p.autoriza_arvore = True
                    if c == componente or "componente_nao_conferido" in sem:
                        p.autorizacao = (a, c, permissoes)
                else:
                    p.arvore_ambigua = True
    return p if posicao == len(bruto) else None


def _ler_registros(bruto: bytes, quantidade: int, largura: int, versoes: bool) -> Optional[List[bytes]]:
    if len(bruto) % largura != 0 or len(bruto) // largura != quantidade:
        return None
    registros = [bruto[i * largura : (i + 1) * largura] for i in range(quantidade)]
    anterior = 0
    for i, registro in enumerate(registros):
        ident = u32(registro)
        if (i != 0 and ident <= anterior) or (versoes and (ident == 0 or u64(registro, 4) == 0)):
            return None
        anterior = ident
    return registros


@dataclass
class Revogacao:
    bruta: bytes
    versao: int
    geracoes: Dict[int, int]  # componente -> geração mínima


def ler_revogacao(bruto: bytes, assinatura_bytes: int) -> Optional[Revogacao]:
    """AMRV: versão e, por componente em ordem, a geração mínima; a assinatura vem depois."""
    if len(bruto) < REVOGACAO_CABECALHO + assinatura_bytes or bruto[:4] != b"AMRV" or bruto[4] != 1:
        return None
    versao = u64(bruto, 5)
    entradas = bruto[REVOGACAO_CABECALHO : len(bruto) - assinatura_bytes]
    registros = _ler_registros(entradas, u32(bruto, 13), GERACAO_BYTES, False)
    if versao == 0 or registros is None:
        return None
    return Revogacao(bruto, versao, {u32(r): u64(r, 4) for r in registros})


@dataclass
class Estado:
    revogacao: Revogacao
    largura: int  # 44 no formato 1, 76 no formato 2 (com o comprovante)
    registros: List[bytes]

    def registro(self, arvore: int) -> Optional[bytes]:
        for r in self.registros:
            if u32(r) == arvore:
                return r
        return None


def ler_estado(bruto: bytes, assinatura_bytes: int) -> Optional[Estado]:
    """AMES, formato 1 ou 2: a tabela de revogação aceita e, por árvore, o registro da versão aceita."""
    if len(bruto) < ESTADO_CABECALHO or bruto[:4] != b"AMES" or bruto[4] not in (1, 2):
        return None
    largura = VERSAO_COM_COMPROVANTE_BYTES if bruto[4] == 2 else VERSAO_BYTES
    tamanho = u32(bruto, 5)
    posicao = ESTADO_CABECALHO
    tabela = bruto[posicao : posicao + tamanho]
    posicao += tamanho
    if len(tabela) < tamanho or len(bruto) < posicao + 4:
        return None
    quantidade = u32(bruto, posicao)
    revogacao = ler_revogacao(tabela, assinatura_bytes)
    registros = _ler_registros(bruto[posicao + 4 :], quantidade, largura, True)
    if revogacao is None or registros is None:
        return None
    return Estado(revogacao, largura, registros)


class VersaoAceita(NamedTuple):
    arvore: int
    versao: int
    resumo: bytes
    comprovante: Optional[bytes]


def montar_estado(tabela: bytes, largura_origem: int, registros: Sequence[bytes], aceita: Optional[VersaoAceita]) -> bytes:
    """Escreve o estado como ``montar_estado`` em C: registros em ordem de árvore, o novo no seu lugar.

    Um registro com comprovante leva o estado inteiro ao formato 2, e os registros antigos ficam com o comprovante
    zerado. Sem comprovante, o formato do estado não muda.
    """
    largura = VERSAO_COM_COMPROVANTE_BYTES if aceita is not None and aceita.comprovante is not None else largura_origem
    identificadores = [u32(r) for r in registros]
    posicao = bisect.bisect_left(identificadores, aceita.arvore) if aceita else len(registros)
    substitui = aceita is not None and posicao < len(registros) and identificadores[posicao] == aceita.arvore
    quantidade = len(registros) + (1 if aceita is not None and not substitui else 0)

    saida = [b"AMES", bytes([2 if largura == VERSAO_COM_COMPROVANTE_BYTES else 1]),
             struct.pack(">I", len(tabela)), tabela, struct.pack(">I", quantidade)]  # fmt: skip
    origem = 0
    for i in range(quantidade):
        if aceita is not None and i == posicao:
            registro = struct.pack(">IQ", aceita.arvore, aceita.versao) + aceita.resumo + (aceita.comprovante or b"")
            if substitui:
                origem += 1
        else:
            registro = registros[origem]
            origem += 1
        saida.append(registro.ljust(largura, b"\x00"))
    return b"".join(saida)


# --- Regras (``verifier/mrauth.c``) -----------------------------------------------------


def comprovante_manifesto(conjunto: int, chave: bytes, manifesto: bytes, sem: FrozenSet[str] = SEM_FRAQUEZAS) -> bytes:
    """SHA-256(conjunto || chave pública || manifesto completo), a prova de que a assinatura já foi conferida."""
    if "comprovante_sem_assinatura" in sem:
        manifesto = manifesto[:MANIFESTO_BYTES]
    if "comprovante_sem_chave" in sem:
        chave = b""
    return hashlib.sha256(bytes([conjunto]) + chave + manifesto).digest()


def _assinatura_em_estado(estado: Estado, aceito: Optional[bytes], comprovante: bytes) -> bool:
    return (
        aceito is not None and estado.largura == VERSAO_COM_COMPROVANTE_BYTES and comprovante != ZEROS
        and comprovante == aceito[VERSAO_BYTES:VERSAO_COM_COMPROVANTE_BYTES]
    )  # fmt: skip


def _autenticar(
    politica: Politica, kernel: bytes, kernel_assinado: bytes, objeto: bytes, assinatura_conferida: bool,
    contador: _Contador, sem: FrozenSet[str],
) -> str:  # fmt: skip
    """R2: assinatura da autoridade da política (ou o comprovante dela), autorização para a árvore e kernel."""
    if politica.chave_autoridade is None:
        return AUTORIDADE_NAO_AUTORIZADA
    if not assinatura_conferida:
        motivo = contador.conferir(politica.conjunto, politica.chave_autoridade, objeto)
        if motivo != OK and "assinatura_nao_conferida" not in sem:
            return motivo
    if "arvore_nao_autorizada" in sem:
        recusa = politica.arvore_ambigua
    elif "arvore_ambigua_aceita" in sem:
        recusa = not politica.autoriza_arvore
    else:
        recusa = not politica.autoriza_arvore or politica.arvore_ambigua
    if recusa:
        return AUTORIDADE_NAO_AUTORIZADA
    if "kernel_nao_conferido" not in sem and kernel != kernel_assinado:
        return KERNEL_INCOMPATIVEL
    return OK


def _conferir_versao(aceito: Optional[bytes], versao: int, resumo: bytes, sem: FrozenSet[str]) -> str:
    """R5: versão menor que a aceita é recusada, e a mesma versão só vale com o mesmo manifesto."""
    if aceito is not None:
        anterior = u64(aceito, 4)
        if versao < anterior and "versao_menor_passa" not in sem:
            return ROLLBACK
        if versao == anterior and resumo != aceito[12:VERSAO_BYTES] and "mesma_versao_outro_manifesto" not in sem:
            return ROLLBACK
    return OK


def _conferir_politica(
    politica: Politica, estado: Estado, componente: int, geracao: int, permissoes: int, sem: FrozenSet[str]
) -> str:
    """R6 e R4: geração mínima da tabela aceita e autorização do par árvore e componente."""
    if "geracao_nao_conferida" not in sem and geracao < estado.revogacao.geracoes.get(componente, 0):
        return REVOGADO
    if politica.autorizacao is None:
        return COMPONENTE_NAO_AUTORIZADO
    if "permissoes_nao_conferidas" not in sem and permissoes & ~politica.autorizacao[2] != 0:
        return PERMISSAO_NEGADA
    return OK


def verificar_complementar(
    politica: bytes, estado: bytes, kernel: bytes, manifesto: bytes, componente: int, geracao: int,
    modulo: bytes, prova: bytes, *, variante: str = "padrao", sem: FrozenSet[str] = SEM_FRAQUEZAS,
    verificador: Optional[VerificadorMLDSA] = None,
) -> Decisao:  # fmt: skip
    """Um módulo de árvore complementar: R2, R5, R7, R3, R6 e R4, nessa ordem, e R8 devolve o resultado.

    A assinatura do manifesto só é verificada na primeira vez: depois que um módulo do pacote é aceito, o estado
    guarda o comprovante dela, e os módulos seguintes só repetem as outras checagens.
    """
    contador = _Contador(verificador)
    m = ler_manifesto(manifesto, variante, sem)
    pol = ler_politica(politica, m.arvore, m.autoridade, componente, sem) if m else None
    est = None
    if pol is not None:
        tamanho_assinatura = TAMANHOS[pol.conjunto][1]
        est = ler_estado(estado, tamanho_assinatura) if len(manifesto) == MANIFESTO_BYTES + tamanho_assinatura else None
    if m is None or pol is None or est is None:
        return Decisao(FORMATO_INVALIDO)

    aceito = est.registro(m.arvore)
    if pol.chave_autoridade is None:
        return Decisao(AUTORIDADE_NAO_AUTORIZADA)
    comprovante = comprovante_manifesto(pol.conjunto, pol.chave_autoridade, manifesto, sem)
    conferida = _assinatura_em_estado(est, aceito, comprovante)
    motivo = _autenticar(pol, kernel, m.kernel, manifesto, conferida, contador, sem)
    if motivo != OK:
        return Decisao(motivo, assinaturas=contador.chamadas)

    decisao = Decisao(OK, m.raiz, m.autoridade, None, contador.chamadas)
    resumo = hashlib.sha256(manifesto[:MANIFESTO_BYTES]).digest()
    motivo = _conferir_versao(aceito, m.versao, resumo, sem)
    if motivo == OK:
        if m.numero_folhas == 0 and "zero_folhas_nao_recusado" not in sem:
            motivo = FORMATO_INVALIDO
        elif "profundidade_nao_conferida" not in sem and m.niveis != profundidade(m.numero_folhas):
            motivo = FORMATO_INVALIDO
        else:
            motivo = verificar_prova_complementar(m.niveis, m.raiz, m.numero_folhas, m.arvore, componente, geracao,
                                                 modulo, prova, variante, sem)  # fmt: skip
    if motivo == OK:
        motivo = _conferir_politica(pol, est, componente, geracao, m.permissoes, sem)
    decisao.motivo = motivo
    if motivo == OK and not conferida and "versao_nao_gravada" not in sem:
        decisao.estado_novo = montar_estado(est.revogacao.bruta, est.largura, est.registros,
                                           VersaoAceita(m.arvore, m.versao, resumo, comprovante))  # fmt: skip
    return decisao


def verificar_modulo_assinado(
    politica: bytes, estado: bytes, kernel: bytes, declaracao: bytes, modulo: bytes, *,
    sem: FrozenSet[str] = SEM_FRAQUEZAS, verificador: Optional[VerificadorMLDSA] = None,
) -> Decisao:  # fmt: skip
    """A linha de base: uma assinatura ML-DSA por módulo, com as mesmas R2, R4, R5 e R6, sempre conferida."""
    contador = _Contador(verificador)
    d = ler_declaracao_modulo(declaracao)
    pol = ler_politica(politica, d.pacote, d.autoridade, d.componente, sem) if d else None
    est = None
    if pol is not None:
        tamanho_assinatura = TAMANHOS[pol.conjunto][1]
        est = ler_estado(estado, tamanho_assinatura) if len(declaracao) == DECLARACAO_MODULO_BYTES + tamanho_assinatura else None
    if d is None or pol is None or est is None:
        return Decisao(FORMATO_INVALIDO)

    motivo = _autenticar(pol, kernel, d.kernel, declaracao, False, contador, sem)
    if motivo != OK:
        return Decisao(motivo, assinaturas=contador.chamadas)

    decisao = Decisao(OK, None, d.autoridade, None, contador.chamadas)
    resumo = hashlib.sha256(declaracao[:DECLARACAO_PACOTE_BYTES]).digest()
    aceito = est.registro(d.pacote)
    motivo = _conferir_versao(aceito, d.versao, resumo, sem)
    if motivo == OK and hashlib.sha256(modulo).digest() != d.hash_modulo:
        motivo = ENOKEY
    if motivo == OK:
        motivo = _conferir_politica(pol, est, d.componente, d.geracao, d.permissoes, sem)
    decisao.motivo = motivo
    if motivo == OK and (aceito is None or d.versao > u64(aceito, 4)):
        decisao.estado_novo = montar_estado(est.revogacao.bruta, est.largura, est.registros,
                                           VersaoAceita(d.pacote, d.versao, resumo, None))  # fmt: skip
    return decisao


def iniciar(
    politica: bytes, tabela: bytes, *, estado_existente: bool = False, sem: FrozenSet[str] = SEM_FRAQUEZAS,
    verificador: Optional[VerificadorMLDSA] = None,
) -> Decisao:  # fmt: skip
    """Provisiona o estado com a tabela de revogação inicial, assinada pela chave de revogação da política."""
    if estado_existente:
        return Decisao(ESTADO_EXISTENTE)
    contador = _Contador(verificador)
    pol = ler_politica(politica, 0, 0, 0, sem)
    rev = ler_revogacao(tabela, TAMANHOS[pol.conjunto][1]) if pol else None
    if pol is None or rev is None:
        return Decisao(FORMATO_INVALIDO)
    motivo = contador.conferir(pol.conjunto, pol.chave_revogacao, tabela)
    if motivo != OK and "tabela_inicial_sem_assinatura" not in sem:
        return Decisao(motivo, assinaturas=contador.chamadas)
    return Decisao(OK, None, 0, montar_estado(tabela, VERSAO_BYTES, [], None), contador.chamadas)


def atualizar_revogacao(
    politica: bytes, estado: bytes, tabela: bytes, *, sem: FrozenSet[str] = SEM_FRAQUEZAS,
    verificador: Optional[VerificadorMLDSA] = None,
) -> Decisao:  # fmt: skip
    """Aceita uma tabela de revogação mais nova, assinada, que não reduz nenhuma geração mínima."""
    contador = _Contador(verificador)
    pol = ler_politica(politica, 0, 0, 0, sem)
    est = nova = None
    if pol is not None:
        tamanho_assinatura = TAMANHOS[pol.conjunto][1]
        est = ler_estado(estado, tamanho_assinatura)
        nova = ler_revogacao(tabela, tamanho_assinatura)
    if pol is None or est is None or nova is None:
        return Decisao(FORMATO_INVALIDO)
    motivo = contador.conferir(pol.conjunto, pol.chave_revogacao, tabela)
    if motivo != OK and "tabela_nova_sem_assinatura" not in sem:
        return Decisao(motivo, assinaturas=contador.chamadas)

    anterior = est.revogacao
    corpo = len(tabela) - TAMANHOS[pol.conjunto][1]  # a reapresentação com outra assinatura dos mesmos bytes vale
    if nova.versao < anterior.versao and "tabela_versao_menor_passa" not in sem:
        return Decisao(ROLLBACK, assinaturas=contador.chamadas)
    if nova.versao == anterior.versao:
        mesma = len(tabela) == len(anterior.bruta) and tabela[:corpo] == anterior.bruta[:corpo]
        if mesma or "tabela_mesma_versao_passa" in sem:
            return Decisao(OK, assinaturas=contador.chamadas)
        return Decisao(ROLLBACK, assinaturas=contador.chamadas)
    if "geracao_minima_reduzida" not in sem:
        for componente, minimo in anterior.geracoes.items():
            if nova.geracoes.get(componente, 0) < minimo:
                return Decisao(REVOGACAO_REGRESSIVA, assinaturas=contador.chamadas)
    return Decisao(OK, None, 0, montar_estado(tabela, est.largura, est.registros, None), contador.chamadas)
