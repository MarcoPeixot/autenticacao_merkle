"""Variantes enfraquecidas do modelo: cada regra tem um vetor que falha quando ela sai.

O modelo de várias raízes (``ref/mrauth.py``) tem 24 fraquezas, uma por mutação
do verificador em C (``tools/mutar_verificador.py``). Cada uma desliga uma
checagem. Aqui o modelo inteiro e cada variante rodam nos mesmos vetores de
``vectors/varias-raizes.json``, e o relatório diz quais vetores mudam de decisão
sem a checagem: motivo, raiz, autoridade, estado final ou contagem de
verificações ML-DSA.

Se uma regra faz falta, algum vetor muda. Uma fraqueza que não muda nenhum é um
buraco nos vetores, ou uma checagem redundante, e só a que está em
``FRAQUEZAS_REDUNDANTES`` pode ser assim.

Precisa de OpenSSL 3.5 ou mais novo, para verificar as assinaturas. Uso, a
partir da raiz do repositório:

    python3 -m tools.variantes_enfraquecidas            # resultado no terminal
    python3 -m tools.variantes_enfraquecidas --gravar   # também grava docs/variantes-enfraquecidas.md
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional

from ref import mrauth
from ref import vetores_mr as vmr
from ref.ml_dsa import VerificadorMLDSA, VerificadorOpenSSL

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
VETORES = RAIZ_DO_REPOSITORIO / "vectors" / "varias-raizes.json"
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "variantes-enfraquecidas.md"


def vetores_que_mudam(doc: dict, verificador: Optional[VerificadorMLDSA] = None) -> Dict[str, List[str]]:
    """Fraqueza -> nomes dos vetores em que o modelo sem a checagem decide diferente do modelo inteiro."""
    verificador = verificador or VerificadorOpenSSL()
    inteiro = {v["nome"]: vmr.resumo(vmr.decidir_vetor(doc, v, verificador=verificador)) for v in doc["vetores"]}
    mudam: Dict[str, List[str]] = {}
    for nome in mrauth.FRAQUEZAS:
        sem = frozenset({nome})
        mudam[nome] = [
            v["nome"] for v in doc["vetores"]
            if vmr.resumo(vmr.decidir_vetor(doc, v, sem=sem, verificador=verificador)) != inteiro[v["nome"]]
        ]  # fmt: skip
    return mudam


def problemas(mudam: Dict[str, List[str]]) -> List[str]:
    saida = []
    for nome, vetores in mudam.items():
        descricao = mrauth.FRAQUEZAS[nome].descricao
        redundante = nome in mrauth.FRAQUEZAS_REDUNDANTES
        if redundante and vetores:
            saida.append(f"{descricao}: devia ser redundante, mas muda {len(vetores)} vetores")
        if not redundante and not vetores:
            saida.append(f"{descricao}: nenhum vetor muda sem a checagem")
    return saida


def relatorio(mudam: Dict[str, List[str]], total: int) -> str:
    cobertas = sum(1 for nome, v in mudam.items() if v)
    linhas = [
        f"{cobertas} das {len(mudam)} checagens retiradas mudam a decisão de pelo menos um dos {total} vetores.",
        "",
        "| Regra | Violação | Checagem retirada | Vetores que mudam | Primeiro vetor |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for nome, vetores in mudam.items():
        f = mrauth.FRAQUEZAS[nome]
        primeiro = f"`{vetores[0]}`" if vetores else "–"
        linhas.append(f"| {', '.join(f.regras)} | {f.violacao} | {f.descricao} | {len(vetores)} | {primeiro} |")

    redundantes = [nome for nome in mudam if nome in mrauth.FRAQUEZAS_REDUNDANTES]
    if redundantes:
        linhas += ["", "## Redundante de propósito", ""]
        linhas += [
            f"- **{mrauth.FRAQUEZAS[nome].descricao}:** a profundidade e a posição já recusam zero folhas, "
            "então nenhum vetor muda. É o mesmo que acontece com a mutação correspondente no C."
            for nome in redundantes
        ]
    erros = problemas(mudam)
    if erros:
        linhas += ["", "## Problemas", ""] + [f"- {e}" for e in erros]
    return "\n".join(linhas)


def main() -> int:
    doc = vmr.carregar(VETORES)
    mudam = vetores_que_mudam(doc)
    texto = relatorio(mudam, len(doc["vetores"]))
    print(texto)
    if "--gravar" in sys.argv[1:]:
        cabecalho = (
            "# Variantes enfraquecidas do modelo em Python\n\n"
            "Gerado por `python3 -m tools.variantes_enfraquecidas --gravar`. Cada linha desliga uma checagem do "
            "modelo de várias raízes (`ref/mrauth.py`), as mesmas 24 que `tools/mutar_verificador.py` retira do C, "
            "e roda os vetores de `vectors/varias-raizes.json`. A coluna \"Vetores que mudam\" conta os vetores em que "
            "o modelo sem a checagem decide diferente do modelo inteiro. É o critério \"cada regra tem um vetor que "
            "falha sem ela\".\n\n"
        )
        SAIDA.write_text(cabecalho + texto + "\n", encoding="utf-8")
        print(f"\ngravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    erros = problemas(mudam)
    print("\ntudo certo" if not erros else "\nHÁ PROBLEMAS")
    return 0 if not erros else 1


if __name__ == "__main__":
    sys.exit(main())
