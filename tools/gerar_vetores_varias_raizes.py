"""Gera os vetores de teste de várias raízes, lidos pelo modelo em Python e pelo verificador em C.

Os cenários são os dos testes do verificador (``tools/testar_mrauth.py``): a
rota complementar com manifesto, o reaproveitamento da assinatura do manifesto
dentro de um pacote, a linha de base com uma assinatura por módulo, a variante
com endereços e os três conjuntos ML-DSA. Cada vetor é uma operação com a
entrada completa, o estado inicial e a decisão esperada, e não depende da ordem
dos outros: o estado de cada um vem inteiro no próprio vetor.

O motivo da recusa é escrito à mão em cada caso, de acordo com a regra que ele
mira. O modelo (``ref/mrauth.py``) só serve para montar o estado seguinte, e o
gerador confere que ele decide como o vetor diz. O teste diferencial
(``tools/diferencial.py``) confere depois que o verificador em C decide o mesmo.

As chaves saem de sementes fixas e as assinaturas são determinísticas (a segunda
assinatura dos mesmos bytes usa uma entropia fixa), então o arquivo sai sempre
igual. Precisa de OpenSSL 3.5 ou mais novo. Uso, a partir da raiz do repositório:

    python3 -m tools.gerar_vetores_varias_raizes            # mostra quantos vetores há
    python3 -m tools.gerar_vetores_varias_raizes --gravar   # grava vectors/varias-raizes.json
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import struct
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from ref import mrauth as M
from ref.ml_dsa import VerificadorOpenSSL, achar_openssl
from ref.vetores_mr import decidir
from tools import conjuntos
from tools.testar_mrauth import COMPONENTE, KERNEL, MODULOS, montar_prova

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "vectors" / "varias-raizes.json"

OK = M.OK
_USAR_ATUAL = object()  # o vetor usa o estado em que o cenário está
_PADRAO = ((7, 5), (3,))  # árvores das autoridades 1 e 2, como nos testes do C


class Assinador(conjuntos.OpenSSL):
    """O assinador determinístico de ``tools/conjuntos.py``, com a segunda assinatura dos mesmos bytes."""

    def assinar_com_entropia(self, autoridade: str, corpo: bytes, entropia: bytes) -> bytes:
        with tempfile.NamedTemporaryFile(dir=self.pasta, suffix=".corpo") as arquivo:
            arquivo.write(corpo)
            arquivo.flush()
            assinatura = subprocess.run(
                [self.executavel, "pkeyutl", "-sign", "-rawin", "-inkey", str(self.chave(autoridade)),
                 "-in", arquivo.name, "-pkeyopt", f"hextest-entropy:{entropia.hex()}"],
                check=True, capture_output=True,
            ).stdout  # fmt: skip
        return corpo + assinatura


class Construtor:
    """Junta os objetos e os vetores, e confere cada um contra o modelo à medida que nascem."""

    def __init__(self, openssl: str, pasta_chaves: Path):
        self.openssl = openssl
        self.pasta_chaves = pasta_chaves
        self.verificador = VerificadorOpenSSL(openssl)
        self.objetos: Dict[str, str] = {}
        self.vetores: List[dict] = []
        self._assinadores: Dict[int, Assinador] = {}

    def assinador(self, conjunto: int) -> Assinador:
        if conjunto not in self._assinadores:
            self._assinadores[conjunto] = Assinador(conjunto, self.openssl, self.pasta_chaves)
        return self._assinadores[conjunto]

    def referencia(self, dados: Optional[bytes]) -> Optional[str]:
        if dados is None:
            return None
        identificador = "o" + hashlib.sha256(dados).hexdigest()[:10]
        if self.objetos.setdefault(identificador, dados.hex()) != dados.hex():
            raise RuntimeError(f"identificador repetido para blocos diferentes: {identificador}")
        return identificador

    def adicionar(
        self, nome: str, mira: Sequence[str], operacao: str, entrada: dict, motivo: str, *, variante: str,
        assinaturas: Optional[int],
    ) -> M.Decisao:  # fmt: skip
        if any(v["nome"] == nome for v in self.vetores):
            raise RuntimeError(f"nome repetido: {nome}")
        decisao = decidir(operacao, entrada, variante, verificador=self.verificador)
        if decisao.motivo != motivo:
            raise AssertionError(f"{nome}: o vetor diz {motivo}, o modelo decide {decisao.motivo}")
        if assinaturas is not None and decisao.assinaturas != assinaturas:
            raise AssertionError(f"{nome}: esperadas {assinaturas} verificações ML-DSA, o modelo fez {decisao.assinaturas}")
        campos_de_bytes = ("politica", "estado", "tabela", "manifesto", "declaracao", "modulo", "prova")
        self.vetores.append(
            {
                "nome": nome,
                "mira": list(mira),
                "variante": variante,
                "operacao": operacao,
                "entrada": {k: self.referencia(v) if k in campos_de_bytes else v for k, v in entrada.items()},
                "esperado": {
                    "motivo": decisao.motivo,
                    "raiz": decisao.raiz.hex() if decisao.raiz is not None else None,
                    "autoridade": decisao.autoridade,
                    "estado": self.referencia(decisao.estado_novo),
                    "assinaturas": decisao.assinaturas,
                },
            }
        )
        return decisao


class Mundo:
    """Um cenário: uma variante, um conjunto ML-DSA, uma política e um estado que evolui com os vetores aceitos."""

    def __init__(self, construtor: Construtor, grupo: str, conjunto: int = 44, variante: str = "padrao"):
        self.c = construtor
        self.grupo = grupo
        self.conjunto = conjunto
        self.variante = variante
        self.formato = 2 if variante == "enderecos" else 1
        self.ass = construtor.assinador(conjunto)
        self.estado: Optional[bytes] = None
        self.pol = self.politica(*_PADRAO)

    # --- objetos assinados ---

    def chave(self, autoridade: int) -> bytes:
        return self.ass.publica("revogacao" if autoridade == 0 else f"a{autoridade}")

    def politica(self, *arvores_por_autoridade: Sequence[int], permissoes: int = 3) -> bytes:
        """As árvores de cada autoridade, na ordem 1, 2, ...; todas com o componente dos testes e a mesma máscara."""
        autoridades = {
            n: (self.chave(n), [(arvore, COMPONENTE, permissoes) for arvore in arvores])
            for n, arvores in enumerate(arvores_por_autoridade, start=1)
        }
        return conjuntos.politica(self.conjunto, self.chave(0), autoridades)

    def tabela(self, versao: int, geracoes: Sequence[Tuple[int, int]] = (), assinante: str = "revogacao") -> bytes:
        return self.ass.assinar(assinante, conjuntos.corpo_revogacao(versao, dict(geracoes)))

    def manifesto(
        self, *, arvore: int = 7, autoridade: int = 1, versao: int = 1, componente: int = COMPONENTE, geracao: int = 2,
        permissoes: int = 1, folhas: Optional[int] = None, ajustar_niveis: int = 0, formato: Optional[int] = None,
        modulos: Sequence[bytes] = MODULOS, kernel: bytes = KERNEL, posicao: Optional[int] = None,
    ) -> Tuple[bytes, bytes, bytes]:  # fmt: skip
        """(manifesto assinado, prova, raiz). A prova é a do último módulo, ou da posição pedida."""
        raiz, niveis, prova = montar_prova(arvore, componente, geracao, self.formato, modulos, posicao)
        corpo = struct.pack(
            ">4sBIIQ32sIB32sQ", b"AMMF", formato or self.formato, arvore, autoridade, versao, kernel,
            len(modulos) if folhas is None else folhas, niveis + ajustar_niveis, raiz, permissoes,
        )  # fmt: skip
        return self.ass.assinar(f"a{autoridade}", corpo), prova, raiz

    def declaracao(
        self, modulo: bytes, *, pacote: int = 7, autoridade: int = 1, versao: int = 1, permissoes: int = 1,
        componente: int = COMPONENTE, geracao: int = 2, publicacao: Optional[bytes] = None, kernel: bytes = KERNEL,
    ) -> bytes:  # fmt: skip
        publicacao = publicacao or hashlib.sha256(b"publicacao 1").digest()
        corpo = conjuntos.corpo_declaracao_modulo(pacote, autoridade, versao, kernel, permissoes, publicacao,
                                                 componente, geracao, modulo)  # fmt: skip
        return self.ass.assinar(f"a{autoridade}", corpo)

    # --- operações ---

    def _estado(self, estado):
        return self.estado if estado is _USAR_ATUAL else estado

    def _vetor(self, nome, mira, operacao, entrada, motivo, assinaturas, avancar, kernel_alterado=None):
        decisao = self.c.adicionar(f"{self.grupo}/{nome}", mira, operacao, entrada, motivo,
                                   variante=self.variante, assinaturas=assinaturas)  # fmt: skip
        if avancar and decisao.estado_novo is not None:
            self.estado = decisao.estado_novo
        return decisao

    def iniciar(self, nome, mira, tabela, motivo, *, politica=None, estado=_USAR_ATUAL, assinaturas=None, avancar=True):
        entrada = {"politica": politica or self.pol, "estado": self._estado(estado), "tabela": tabela}
        return self._vetor(nome, mira, "iniciar", entrada, motivo, assinaturas, avancar)

    def revogar(self, nome, mira, tabela, motivo, *, politica=None, estado=_USAR_ATUAL, assinaturas=None, avancar=True):
        entrada = {"politica": politica or self.pol, "estado": self._estado(estado), "tabela": tabela}
        return self._vetor(nome, mira, "revogar", entrada, motivo, assinaturas, avancar)

    def complementar(
        self, nome, mira, manifesto, prova, motivo, *, modulo=MODULOS[-1], componente=COMPONENTE, geracao=2,
        kernel=KERNEL.hex(), politica=None, estado=_USAR_ATUAL, assinaturas=None, avancar=True,
    ):  # fmt: skip
        entrada = {"politica": politica or self.pol, "estado": self._estado(estado), "kernel": kernel,
                   "manifesto": manifesto, "componente": componente, "geracao": geracao,
                   "modulo": modulo, "prova": prova}  # fmt: skip
        return self._vetor(nome, mira, "complementar", entrada, motivo, assinaturas, avancar)

    def modulo_assinado(
        self, nome, mira, declaracao, modulo, motivo, *, kernel=KERNEL.hex(), politica=None, estado=_USAR_ATUAL,
        assinaturas=None, avancar=True,
    ):  # fmt: skip
        entrada = {"politica": politica or self.pol, "estado": self._estado(estado), "kernel": kernel,
                   "declaracao": declaracao, "modulo": modulo}  # fmt: skip
        return self._vetor(nome, mira, "modulo-assinado", entrada, motivo, assinaturas, avancar)


def inverter_ultimo_bit(dados: bytes) -> bytes:
    return dados[:-1] + bytes([dados[-1] ^ 1])


# --- Grupos de cenários ------------------------------------------------------------------


def grupo_complementar(c: Construtor) -> None:
    """A rota complementar com manifesto, no padrão e em ML-DSA-44: R2 a R7 e a tabela de revogação."""
    m = Mundo(c, "padrao-44")
    inicial = m.tabela(1)
    m.iniciar("assinante errado", ["R6"], m.tabela(1, assinante="a1"), M.ASSINATURA_INVALIDA, estado=None)
    m.iniciar("provisionar", ["R6"], inicial, OK, estado=None)
    m.iniciar("preservar estado", ["R6"], inicial, M.ESTADO_EXISTENTE)

    man1, prova, raiz = m.manifesto()
    man2, _, _ = m.manifesto(versao=2)
    m.complementar("aceite", ["R2", "R3", "R7"], man1, prova, OK)
    m.complementar("atualizar versao", ["R5"], man2, prova, OK)
    m.complementar("versao antiga", ["R5"], man1, prova, M.ROLLBACK)
    m.complementar("assinatura alterada", ["R2"], inverter_ultimo_bit(man2), prova, M.ASSINATURA_INVALIDA)
    m.complementar("assinatura truncada", ["R2"], man2[:-1], prova, M.FORMATO_INVALIDO)
    m.complementar("kernel de outra imagem", ["R2"], man2, prova, M.KERNEL_INCOMPATIVEL, kernel=bytes(32).hex())
    m.complementar("prova curta", ["R7"], man2, prova[:-1], M.ENOPKG)
    m.complementar("prova alongada", ["R7"], man2, prova + bytes(32), M.ENOPKG)
    m.complementar("prova sem um irmao", ["R7"], man2, prova[:-32], M.ENOPKG)
    m.complementar("prova de tamanho quebrado", ["R7"], man2, prova + b"\x00", M.ENOPKG)
    m.complementar("posicao fora da faixa", ["R7"], man2, struct.pack(">I", len(MODULOS)) + prova[4:], M.POSICAO_INVALIDA)
    m.complementar("modulo alterado", ["R3"], man2, prova, M.ENOKEY, modulo=b"alterado")
    m.complementar("geracao divergente", ["R3"], man2, prova, M.ENOKEY, geracao=3)

    m.complementar("profundidade errada", ["R7"], m.manifesto(versao=3, ajustar_niveis=1)[0], prova, M.FORMATO_INVALIDO)
    m.complementar("arvore sem folhas", ["R7"], m.manifesto(versao=3, folhas=0)[0], prova, M.FORMATO_INVALIDO)
    m.complementar("formato de manifesto trocado", ["R2"], m.manifesto(versao=2, formato=3 - m.formato)[0], prova,
                   M.FORMATO_INVALIDO)  # fmt: skip
    principal, prova_principal, _ = m.manifesto(arvore=0)
    m.complementar("manifesto da arvore principal", ["R2"], principal, prova_principal, M.FORMATO_INVALIDO)

    m.complementar("autoridade desconhecida", ["R2"], m.manifesto(versao=2, autoridade=3)[0], prova,
                   M.AUTORIDADE_NAO_AUTORIZADA, assinaturas=0)  # fmt: skip
    m.complementar("autoridade de outra arvore", ["R2"], m.manifesto(versao=2, autoridade=2)[0], prova,
                   M.AUTORIDADE_NAO_AUTORIZADA)  # fmt: skip
    sem_dono, prova_sem_dono, _ = m.manifesto(arvore=9)
    m.complementar("arvore fora da politica", ["R2"], sem_dono, prova_sem_dono, M.AUTORIDADE_NAO_AUTORIZADA)
    ambigua = m.politica((7,), (3, 7))
    m.complementar("arvore com duas autoridades", ["R2"], man2, prova, M.AUTORIDADE_NAO_AUTORIZADA, politica=ambigua)
    m.complementar("permissao acima da politica", ["R4"], m.manifesto(versao=3, permissoes=9)[0], prova,
                   M.PERMISSAO_NEGADA)  # fmt: skip
    outro_componente, prova_componente, _ = m.manifesto(versao=3, componente=0)
    m.complementar("componente sem autorizacao", ["R4"], outro_componente, prova_componente, M.COMPONENTE_NAO_AUTORIZADO,
                   componente=0)  # fmt: skip
    incompleta = b"AMPO\x01" + bytes([44]) + bytes(4)
    m.complementar("politica incompleta", ["R2"], man2, prova, M.FORMATO_INVALIDO, politica=incompleta)

    m.complementar("prova de outra arvore", ["R3"], m.manifesto(arvore=3, autoridade=2)[0], prova, M.ENOKEY)
    manifesto3, prova3, _ = m.manifesto(arvore=3, autoridade=2)
    m.complementar("versao por arvore", ["R5"], manifesto3, prova3, OK)
    man3, _, _ = m.manifesto(versao=3)
    m.complementar("recusa preserva versao", ["R5"], man3, prova, M.ENOKEY, modulo=b"alterado")
    m.complementar("versao anterior ainda aceita", ["R5"], man2, prova, OK)
    m.complementar("mesma versao com outro manifesto", ["R5"], m.manifesto(versao=2, permissoes=3)[0], prova, M.ROLLBACK)
    outra_assinatura = m.ass.assinar_com_entropia("a1", man2[:M.MANIFESTO_BYTES], bytes([1]) * 32)
    m.complementar("mesma versao reassinada", ["R5"], outra_assinatura, prova, OK)
    unico = (MODULOS[0],)
    uma_folha, prova_uma, _ = m.manifesto(arvore=5, modulos=unico)
    m.complementar("arvore de uma folha", ["R7"], uma_folha, prova_uma, OK, modulo=unico[0])

    m.revogar("tabela de outro assinante", ["R6"], m.tabela(2, assinante="a1"), M.ASSINATURA_INVALIDA)
    revogacao = m.tabela(2, [(COMPONENTE, 3)])
    m.revogar("revogar", ["R6"], revogacao, OK)
    m.revogar("repetir revogacao", ["R6"], revogacao, OK)
    m.revogar("revogacao reassinada", ["R6"], m.ass.assinar_com_entropia(
        "revogacao", revogacao[: -conjuntos.assinatura_bytes(44)], bytes([1]) * 32), OK)  # fmt: skip
    m.revogar("tabela antiga com os mesmos minimos", ["R6"], m.tabela(1, [(COMPONENTE, 3)]), M.ROLLBACK)
    m.revogar("tabela antiga", ["R6"], inicial, M.ROLLBACK)
    m.revogar("mesma versao de tabela", ["R6"], m.tabela(2, [(COMPONENTE, 4)]), M.ROLLBACK)
    m.revogar("diminuir minimo", ["R6"], m.tabela(3), M.REVOGACAO_REGRESSIVA)
    m.complementar("geracao revogada", ["R6"], man3, prova, M.REVOGADO)
    novo, prova_nova, _ = m.manifesto(versao=3, geracao=3)
    m.complementar("geracao permitida", ["R6"], novo, prova_nova, OK, geracao=3)


def grupo_reaproveitamento(c: Construtor) -> None:
    """O manifesto conferido uma vez por pacote: o estado guarda o comprovante da assinatura (R2 e R8)."""
    m = Mundo(c, "reuso")
    inicial = m.tabela(1)
    m.iniciar("provisionar", ["R6"], inicial, OK, estado=None, assinaturas=1)
    manifesto, prova, _ = m.manifesto()
    _, _, outra_prova = montar_prova(7, COMPONENTE, 2, m.formato, posicao=0)
    m.complementar("recusa nao autentica o pacote", ["R3", "R8"], manifesto, prova, M.ENOKEY, modulo=b"alterado",
                   assinaturas=1)  # fmt: skip
    m.complementar("primeiro modulo do pacote", ["R2", "R8"], manifesto, prova, OK, assinaturas=1)
    m.complementar("segundo modulo do pacote", ["R2", "R8"], manifesto, outra_prova, OK, modulo=MODULOS[0], assinaturas=0)
    m.complementar("prova conferida no reaproveitamento", ["R3"], manifesto, prova, M.ENOKEY, modulo=MODULOS[0],
                   assinaturas=0)  # fmt: skip
    m.complementar("assinatura trocada com estado aquecido", ["R2"], inverter_ultimo_bit(manifesto), prova,
                   M.ASSINATURA_INVALIDA, assinaturas=1)  # fmt: skip
    chave_trocada = m.pol.replace(m.chave(1), m.chave(2), 1)
    m.complementar("chave trocada com estado aquecido", ["R2"], manifesto, prova, M.ASSINATURA_INVALIDA,
                   politica=chave_trocada, assinaturas=1)  # fmt: skip
    m.complementar("politica local aplicada no reaproveitamento", ["R4"], manifesto, prova, M.PERMISSAO_NEGADA,
                   politica=m.politica((7,), permissoes=0), assinaturas=0)  # fmt: skip
    m.complementar("kernel conferido no reaproveitamento", ["R2"], manifesto, prova, M.KERNEL_INCOMPATIVEL,
                   kernel=bytes(32).hex(), assinaturas=0)  # fmt: skip
    m.complementar("autorizacao conferida no reaproveitamento", ["R2"], manifesto, prova, M.AUTORIDADE_NAO_AUTORIZADA,
                   politica=m.politica((3,), (7,)), assinaturas=0)  # fmt: skip
    m.revogar("atualizar estado aquecido", ["R6"], m.tabela(2, [(COMPONENTE, 3)]), OK, assinaturas=1)
    m.complementar("revogacao aplicada no reaproveitamento", ["R6"], manifesto, prova, M.REVOGADO, assinaturas=0)

    registro = hashlib.sha256(manifesto[: M.MANIFESTO_BYTES]).digest()
    m.estado = conjuntos.estado(inicial, {7: (1, registro)})  # o formato 1, sem o comprovante
    m.complementar("estado legado exige assinatura", ["R2", "R8"], manifesto, prova, OK, assinaturas=1)
    m.complementar("estado legado migrado reaproveita assinatura", ["R2", "R8"], manifesto, prova, OK, assinaturas=0)


def grupo_linha_de_base(c: Construtor) -> None:
    """A linha de base: uma assinatura por módulo, sempre conferida, com as mesmas regras de política e estado."""
    m = Mundo(c, "base")
    m.iniciar("provisionar", ["R6"], m.tabela(1), OK, estado=None)
    primeiro, segundo = MODULOS[:2]
    d1, d2 = m.declaracao(primeiro), m.declaracao(segundo)
    m.modulo_assinado("primeira assinatura por modulo", ["R2", "R8"], d1, primeiro, OK, assinaturas=1)
    m.modulo_assinado("segunda assinatura por modulo", ["R2", "R8"], d2, segundo, OK, assinaturas=1)
    m.modulo_assinado("assinatura sempre conferida", ["R2"], d2, segundo, OK, assinaturas=1)
    m.modulo_assinado("declaracao de outro modulo", ["R3"], d1, segundo, M.ENOKEY)
    m.modulo_assinado("outra publicacao na mesma versao", ["R5"], m.declaracao(segundo, publicacao=bytes(32)), segundo,
                      M.ROLLBACK)  # fmt: skip
    m.modulo_assinado("assinatura alterada", ["R2"], inverter_ultimo_bit(d1), primeiro, M.ASSINATURA_INVALIDA)
    m.modulo_assinado("declaracao truncada", ["R2"], d1[:-1], primeiro, M.FORMATO_INVALIDO, assinaturas=0)
    m.modulo_assinado("autoridade desconhecida", ["R2"], m.declaracao(primeiro, autoridade=3), primeiro,
                      M.AUTORIDADE_NAO_AUTORIZADA, assinaturas=0)  # fmt: skip
    m.modulo_assinado("autoridade de outro pacote", ["R2"], m.declaracao(primeiro, autoridade=2), primeiro,
                      M.AUTORIDADE_NAO_AUTORIZADA)  # fmt: skip
    m.modulo_assinado("kernel da declaracao incompativel", ["R2"], m.declaracao(primeiro, kernel=bytes(32)), primeiro,
                      M.KERNEL_INCOMPATIVEL)  # fmt: skip
    m.modulo_assinado("permissoes acima da politica", ["R4"], m.declaracao(primeiro, versao=2, permissoes=8), primeiro,
                      M.PERMISSAO_NEGADA)  # fmt: skip
    m.modulo_assinado("componente sem autorizacao", ["R4"], m.declaracao(primeiro, versao=2, componente=0), primeiro,
                      M.COMPONENTE_NAO_AUTORIZADO)  # fmt: skip
    m.modulo_assinado("versao nova", ["R5"], m.declaracao(primeiro, versao=2), primeiro, OK)
    m.modulo_assinado("rollback", ["R5"], d1, primeiro, M.ROLLBACK)
    m.revogar("revogar", ["R6"], m.tabela(2, [(COMPONENTE, 3)]), OK)
    m.modulo_assinado("geracao revogada", ["R6"], m.declaracao(primeiro, versao=2), primeiro, M.REVOGADO)
    m.modulo_assinado("geracao permitida", ["R6"], m.declaracao(primeiro, versao=2, geracao=3), primeiro, OK)


def grupo_enderecos(c: Construtor) -> None:
    """A variante com endereços nos nós internos: manifesto de formato 2 e nó com árvore, nível e índice."""
    m = Mundo(c, "enderecos-44", 44, "enderecos")
    m.iniciar("provisionar", ["R6"], m.tabela(1), OK, estado=None)
    manifesto, prova, _ = m.manifesto()
    _, _, outra_prova = montar_prova(7, COMPONENTE, 2, 2, posicao=0)
    m.complementar("aceite", ["R2", "R3", "R7"], manifesto, prova, OK, assinaturas=1)
    m.complementar("segundo modulo do pacote", ["R2", "R8"], manifesto, outra_prova, OK, modulo=MODULOS[0], assinaturas=0)
    m.complementar("modulo alterado", ["R3"], manifesto, prova, M.ENOKEY, modulo=b"alterado")
    m.complementar("prova curta", ["R7"], manifesto, prova[:-1], M.ENOPKG)
    m.complementar("posicao fora da faixa", ["R7"], manifesto, struct.pack(">I", len(MODULOS)) + prova[4:],
                   M.POSICAO_INVALIDA)  # fmt: skip
    m.complementar("prova de outra arvore", ["R3"], m.manifesto(arvore=3, autoridade=2)[0], prova, M.ENOKEY)
    m.complementar("prova com nos do patch", ["R3"], m.manifesto(versao=2)[0], montar_prova(7, COMPONENTE, 2, 1)[2],
                   M.ENOKEY)  # fmt: skip
    padrao, _, _ = Mundo(c, "enderecos-44-aux", 44, "padrao").manifesto(versao=2)
    m.complementar("manifesto de formato 1", ["R2"], padrao, prova, M.FORMATO_INVALIDO)


def grupo_conjuntos(c: Construtor) -> None:
    """O mesmo caminho nos outros dois conjuntos de parâmetros do ML-DSA."""
    for conjunto in (65, 87):
        m = Mundo(c, f"padrao-{conjunto}", conjunto)
        m.iniciar("provisionar", ["R6"], m.tabela(1), OK, estado=None)
        manifesto, prova, _ = m.manifesto()
        _, _, outra_prova = montar_prova(7, COMPONENTE, 2, 1, posicao=0)
        m.complementar("aceite", ["R2", "R3", "R7"], manifesto, prova, OK, assinaturas=1)
        m.complementar("segundo modulo do pacote", ["R2", "R8"], manifesto, outra_prova, OK, modulo=MODULOS[0],
                       assinaturas=0)  # fmt: skip
        m.complementar("assinatura alterada", ["R2"], inverter_ultimo_bit(manifesto), prova, M.ASSINATURA_INVALIDA)
        m.complementar("kernel de outra imagem", ["R2"], manifesto, prova, M.KERNEL_INCOMPATIVEL, kernel=bytes(32).hex())
        m.complementar("permissao acima da politica", ["R4"], m.manifesto(versao=2, permissoes=9)[0], prova,
                       M.PERMISSAO_NEGADA)  # fmt: skip
        m.revogar("revogar", ["R6"], m.tabela(2, [(COMPONENTE, 3)]), OK)
        m.complementar("geracao revogada", ["R6"], manifesto, prova, M.REVOGADO)
        declaracao = m.declaracao(MODULOS[0], versao=2, geracao=3)
        m.modulo_assinado("linha de base", ["R2", "R8"], declaracao, MODULOS[0], OK, assinaturas=1)


def grupo_bordas(c: Construtor) -> None:
    """Entradas malformadas: tudo o que a linha de comando e os leitores têm de recusar sem aceitar nada."""
    m = Mundo(c, "bordas")
    inicial = m.tabela(1)
    m.iniciar("provisionar", ["R6"], inicial, OK, estado=None)
    manifesto, prova, _ = m.manifesto()
    estado_ok = m.estado

    m.complementar("kernel curto", ["R2"], manifesto, prova, M.FORMATO_INVALIDO, kernel=KERNEL.hex()[:-2])
    m.complementar("kernel nao hexadecimal", ["R2"], manifesto, prova, M.FORMATO_INVALIDO, kernel="zz" * 32)
    m.complementar("estado ausente", ["R5"], manifesto, prova, M.ERRO_PERSISTENCIA, estado=None)
    m.complementar("estado truncado", ["R5"], manifesto, prova, M.FORMATO_INVALIDO, estado=estado_ok[:-1])
    m.complementar("estado com marcador errado", ["R5"], manifesto, prova, M.FORMATO_INVALIDO,
                   estado=b"AMEX" + estado_ok[4:])  # fmt: skip
    m.complementar("estado com versao zero", ["R5"], manifesto, prova, M.FORMATO_INVALIDO,
                   estado=conjuntos.estado(inicial, {7: (0, bytes(32))}))  # fmt: skip
    m.complementar("politica com bytes sobrando", ["R2"], manifesto, prova, M.FORMATO_INVALIDO, politica=m.pol + b"\x00")
    m.complementar("politica com conjunto desconhecido", ["R2"], manifesto, prova, M.FORMATO_INVALIDO,
                   politica=m.pol[:5] + bytes([99]) + m.pol[6:])  # fmt: skip
    m.revogar("revogar sem estado", ["R6"], m.tabela(2), M.ERRO_PERSISTENCIA, estado=None)
    m.iniciar("tabela truncada", ["R6"], inicial[:-1], M.FORMATO_INVALIDO, estado=None)

    # Autoridades fora de ordem: a política troca de lugar os blocos das autoridades 1 e 2.
    chave_bytes = conjuntos.chave_publica_bytes(44)
    cabecalho = 6 + chave_bytes + 4
    secao1 = m.pol[cabecalho : cabecalho + 4 + chave_bytes + 4 + 2 * 16]  # autoridade 1, com 2 autorizações
    secao2 = m.pol[cabecalho + len(secao1) :]  # autoridade 2, com 1 autorização
    m.complementar("autoridades fora de ordem", ["R2"], manifesto, prova, M.FORMATO_INVALIDO,
                   politica=m.pol[:cabecalho] + secao2 + secao1)  # fmt: skip


GRUPOS = (grupo_complementar, grupo_reaproveitamento, grupo_linha_de_base, grupo_enderecos, grupo_conjuntos, grupo_bordas)


def construir(openssl: str) -> dict:
    with tempfile.TemporaryDirectory() as pasta:
        c = Construtor(openssl, Path(pasta))
        for grupo in GRUPOS:
            grupo(c)
        return {
            "versao": 1,
            "descricao": "Vetores de várias raízes: operação, entrada completa, estado inicial e decisão esperada. "
                         "Formato em vectors/README.md; gerado por tools/gerar_vetores_varias_raizes.py.",
            "objetos": c.objetos,
            "vetores": c.vetores,
        }  # fmt: skip


def documento(openssl: str) -> str:
    return json.dumps(construir(openssl), ensure_ascii=False, indent=1) + "\n"


def main() -> int:
    openssl = achar_openssl()
    if openssl is None:
        print("Precisa de OpenSSL 3.5 ou mais novo (variável OPENSSL, PATH ou Homebrew).", file=sys.stderr)
        return 1
    texto = documento(openssl)
    doc = json.loads(texto)
    print(f"{len(doc['vetores'])} vetores, {len(doc['objetos'])} blocos, {len(texto) / 1e6:.2f} MB")
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(texto, encoding="utf-8")
        print(f"gravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
