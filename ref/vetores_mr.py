"""Vetores compartilhados de várias raízes (``vectors/varias-raizes.json``): leitura e execução no modelo.

Um vetor é uma operação do verificador com a entrada completa, o estado inicial
e a decisão esperada. O modelo em Python (este pacote) e o verificador em C
(``verifier/``, pelo teste diferencial) leem os mesmos vetores e têm de dar a
mesma decisão e o mesmo estado final.

Operações, como na linha de comando de ``verifier/``:

- ``iniciar``: ``politica``, ``tabela`` e ``estado`` (``null`` quando ainda não existe);
- ``revogar``: ``politica``, ``tabela`` e ``estado``;
- ``complementar``: ``politica``, ``estado``, ``kernel``, ``manifesto``, ``componente``, ``geracao``, ``modulo`` e ``prova``;
- ``modulo-assinado`` (a linha de base): ``politica``, ``estado``, ``kernel``, ``declaracao`` e ``modulo``.

Os blocos de bytes ficam em ``objetos``, em hexadecimal e sem repetição, e os
vetores só citam o identificador. O ``kernel`` é o texto hexadecimal que a linha
de comando recebe. No ``esperado``, ``estado`` é o estado depois da operação,
ou ``null`` quando a operação não o muda.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional

from . import mrauth
from .mrauth import Decisao
from .ml_dsa import VerificadorMLDSA

OPERACOES = ("iniciar", "revogar", "complementar", "modulo-assinado")
CAMPOS_DE_BYTES = ("politica", "estado", "tabela", "manifesto", "declaracao", "modulo", "prova")
_HEX = re.compile(r"^([0-9a-f]{2})*$")


def carregar(caminho: Path) -> dict:
    return json.loads(Path(caminho).read_text(encoding="utf-8"))


def objeto(doc: dict, referencia: Optional[str]) -> Optional[bytes]:
    return None if referencia is None else bytes.fromhex(doc["objetos"][referencia])


def entrada_em_bytes(doc: dict, vetor: dict) -> dict:
    """A entrada do vetor, com as referências trocadas pelos bytes que elas guardam."""
    entrada = dict(vetor["entrada"])
    for campo in CAMPOS_DE_BYTES:
        if campo in entrada:
            entrada[campo] = objeto(doc, entrada[campo])
    return entrada


def decidir(
    operacao: str, entrada: dict, variante: str = "padrao", sem: FrozenSet[str] = mrauth.SEM_FRAQUEZAS,
    verificador: Optional[VerificadorMLDSA] = None,
) -> Decisao:  # fmt: skip
    """O que o verificador devolve para esta operação, na ordem em que a linha de comando decide."""
    if operacao == "iniciar":
        return mrauth.iniciar(entrada["politica"], entrada["tabela"], estado_existente=entrada["estado"] is not None,
                              sem=sem, verificador=verificador)  # fmt: skip

    if operacao in ("complementar", "modulo-assinado"):
        # A linha de comando confere o kernel antes de abrir qualquer arquivo.
        texto = entrada["kernel"]
        if not _HEX.match(texto) or len(texto) != 2 * mrauth.HASH_SIZE:
            return Decisao(mrauth.FORMATO_INVALIDO)
        kernel = bytes.fromhex(texto)
    if entrada["estado"] is None:
        return Decisao(mrauth.ERRO_PERSISTENCIA)

    if operacao == "revogar":
        return mrauth.atualizar_revogacao(entrada["politica"], entrada["estado"], entrada["tabela"],
                                         sem=sem, verificador=verificador)  # fmt: skip
    if operacao == "complementar":
        return mrauth.verificar_complementar(
            entrada["politica"], entrada["estado"], kernel, entrada["manifesto"], entrada["componente"],
            entrada["geracao"], entrada["modulo"], entrada["prova"], variante=variante, sem=sem, verificador=verificador,
        )  # fmt: skip
    if operacao == "modulo-assinado":
        return mrauth.verificar_modulo_assinado(entrada["politica"], entrada["estado"], kernel, entrada["declaracao"],
                                                entrada["modulo"], sem=sem, verificador=verificador)  # fmt: skip
    raise ValueError(f"operação desconhecida: {operacao}")


def decidir_vetor(
    doc: dict, vetor: dict, sem: FrozenSet[str] = mrauth.SEM_FRAQUEZAS, verificador: Optional[VerificadorMLDSA] = None
) -> Decisao:
    return decidir(vetor["operacao"], entrada_em_bytes(doc, vetor), vetor.get("variante", "padrao"), sem, verificador)


def linha(vetor: dict, decisao: Decisao) -> str:
    """A linha que o verificador em C imprime: a rota da linha de base não mostra a raiz."""
    return decisao.linha(com_raiz=vetor["operacao"] == "complementar")


def divergencias(doc: dict, vetor: dict, decisao: Decisao) -> List[str]:
    """O que a decisão tem de diferente do ``esperado`` do vetor. Vazio quando bate em tudo."""
    esperado = vetor["esperado"]
    problemas = []
    if decisao.motivo != esperado["motivo"]:
        problemas.append(f"motivo {decisao.motivo}, esperado {esperado['motivo']}")
    raiz = decisao.raiz.hex() if decisao.raiz is not None else None
    if raiz != esperado["raiz"]:
        problemas.append(f"raiz {raiz}, esperada {esperado['raiz']}")
    if decisao.autoridade != esperado["autoridade"]:
        problemas.append(f"autoridade {decisao.autoridade}, esperada {esperado['autoridade']}")
    if decisao.estado_novo != objeto(doc, esperado["estado"]):
        problemas.append("estado final diferente do esperado")
    if decisao.assinaturas != esperado["assinaturas"]:
        problemas.append(f"{decisao.assinaturas} verificações ML-DSA, esperadas {esperado['assinaturas']}")
    return problemas


def resumo(decisao: Decisao) -> tuple:
    """O que identifica uma decisão, para comparar uma variante enfraquecida com o modelo inteiro."""
    return (decisao.motivo, decisao.raiz, decisao.autoridade, decisao.estado_novo, decisao.assinaturas)


def estados_finais(doc: dict) -> Dict[str, Optional[bytes]]:
    return {v["nome"]: objeto(doc, v["esperado"]["estado"]) for v in doc["vetores"]}
