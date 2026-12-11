"""Estatísticas do benchmark: intervalos de confiança, variabilidade, modelo
linear do custo e comparação com a rodada anterior.

Lê os mesmos dados brutos de ``bench/dados/`` que ``tools/tabelas_benchmark.py``
e, para a comparação, ``bench/dados/rodada-anterior/`` (execução de 10/12/2026,
commit ``965c230``, numa VM Intel Xeon Platinum 8573C e com o verificador
anterior às correções de ``21857af``).

- **IC de 95% da razão do tempo** (mediana por módulo / mediana por pacote):
  bootstrap percentil com 10.000 reamostragens de cada rota em separado, já
  que as rodadas das duas rotas não formam pares. A semente é fixa por
  configuração, então o resultado sai sempre igual.
- **Coeficiente de variação:** desvio-padrão amostral sobre a média de cada
  série de 30 rodadas. Rodada lenta é a que passa de Q3 + 3·(Q3 − Q1).
- **Modelo linear:** t = αP + βM (P pacotes, M módulos), por mínimos
  quadrados sem intercepto, ajustado às 20 medianas de cada rota e conjunto.

Uso, a partir da raiz do repositório:

    python3 -m tools.estatisticas_benchmark            # no terminal
    python3 -m tools.estatisticas_benchmark --gravar   # grava docs/estatisticas-benchmark.md
"""

from __future__ import annotations

import random
import statistics
import sys
from typing import Dict, Sequence, Tuple

from tools.medir_ml_dsa import mediana_e_quartis
from tools.tabelas_benchmark import (
    CONJUNTOS, DADOS, MODULOS_POR_PACOTE, NOME_DA_ROTA, NOME_REAL, RAIZ_DO_REPOSITORIO, ROTAS,
    Dados, Grupo, celula_ms, ler, mediana, milhar, numero, tamanhos,
)  # fmt: skip

SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "estatisticas-benchmark.md"
ANTERIOR = DADOS / "rodada-anterior"
REAMOSTRAGENS = 10_000
SEMENTE = "autenticacao_merkle"


def ic_da_razao(pacote: Sequence[float], assinado: Sequence[float], semente: str) -> Tuple[float, float]:
    """IC de 95% (bootstrap percentil) de mediana(assinado) / mediana(pacote)."""
    sorteio = random.Random(f"{SEMENTE}:{semente}")
    razoes = sorted(
        statistics.median(sorteio.choices(assinado, k=len(assinado)))
        / statistics.median(sorteio.choices(pacote, k=len(pacote)))
        for _ in range(REAMOSTRAGENS)
    )
    return razoes[round(0.025 * (REAMOSTRAGENS - 1))], razoes[round(0.975 * (REAMOSTRAGENS - 1))]


def ajuste(pontos: Sequence[Tuple[float, float, float]]) -> Tuple[float, float, float]:
    """(α, β, R²) de t = αP + βM sem intercepto, para pontos (P, M, t)."""
    spp = sum(p * p for p, _, _ in pontos)
    smm = sum(m * m for _, m, _ in pontos)
    spm = sum(p * m for p, m, _ in pontos)
    spt = sum(p * t for p, _, t in pontos)
    smt = sum(m * t for _, m, t in pontos)
    det = spp * smm - spm * spm
    alfa = (spt * smm - smt * spm) / det
    beta = (smt * spp - spt * spm) / det
    media = statistics.fmean(t for _, _, t in pontos)
    residuo = sum((t - alfa * p - beta * m) ** 2 for p, m, t in pontos)
    total = sum((t - media) ** 2 for _, _, t in pontos)
    return alfa, beta, 1 - residuo / total


def cv(tempos: Sequence[float]) -> float:
    return statistics.stdev(tempos) / statistics.fmean(tempos)


def rodadas_lentas(tempos: Sequence[float]) -> int:
    _, q1, q3 = mediana_e_quartis(tempos)
    return sum(t > q3 + 3 * (q3 - q1) for t in tempos)


def padrao(dados: Dados) -> Dict[tuple, Dict[str, Grupo]]:
    return {chave: g for chave, g in sorted(dados.items()) if chave[0] == "padrao"}


def celula_razao(g: Dict[str, Grupo], chave: tuple) -> str:
    lo, hi = ic_da_razao(g["pacote"].tempos, g["assinado"].tempos, repr(chave))
    return f"{numero(mediana(g['assinado']) / mediana(g['pacote']))} [{numero(lo)}; {numero(hi)}]"


def modelos(grade: Dados) -> Dict[Tuple[int, str], Tuple[float, float, float]]:
    saida = {}
    for conjunto in CONJUNTOS:
        for rota in ROTAS:
            pontos = [(p, p * int(d), mediana(g[rota])) for (v, c, p, d, _), g in padrao(grade).items() if c == conjunto]
            saida[(conjunto, rota)] = ajuste(pontos)
    return saida


def documento(grade: Dados, cargas: Dados, reais: Dados, anterior_grade: Dados, anterior_reais: Dados) -> str:
    linhas = [
        "# Estatísticas do benchmark",
        "",
        "Gerado por `python3 -m tools.estatisticas_benchmark --gravar` a partir de `bench/dados/`. "
        f"O IC de 95% da razão do tempo é um bootstrap percentil com {milhar(REAMOSTRAGENS)} reamostragens de cada rota em separado "
        "(as rodadas das duas rotas não formam pares), com semente fixa. O coeficiente de variação (CV) usa o desvio-padrão "
        "amostral; rodada lenta é a que passa de Q3 + 3·(Q3 − Q1). O modelo linear é t = αP + βM, com P pacotes e M módulos, "
        "ajustado por mínimos quadrados sem intercepto às 20 medianas de cada rota e conjunto.",
        "",
        "## Grade com 16 pacotes",
        "",
        "Tempo do trecho complementar em ms, mediana (Q1–Q3) de 30 rodadas.",
        "",
        "| ML-DSA | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão [IC 95%] |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for conjunto in CONJUNTOS:
        for n in MODULOS_POR_PACOTE:
            chave = ("padrao", conjunto, 16, str(n), "sinteticos")
            g = grade[chave]
            linhas.append(f"| {conjunto} | {n} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} | {celula_razao(g, chave)} |")

    larguras, abaixo, um_modulo, cvs, lentas = [], 0, 0, [], []
    for chave, g in padrao(grade).items():
        lo, hi = ic_da_razao(g["pacote"].tempos, g["assinado"].tempos, repr(chave))
        larguras.append((hi - lo) / (mediana(g["assinado"]) / mediana(g["pacote"])))
        if chave[3] == "1":
            um_modulo += 1
            abaixo += hi < 1
        for rota in ROTAS:
            cvs.append(cv(g[rota].tempos))
            if cvs[-1] > 0.05:
                lentas.append((cvs[-1], chave, rota, rodadas_lentas(g[rota].tempos)))
    linhas += [
        "",
        f"## Variabilidade nas {len(larguras)} configurações da grade",
        "",
        f"- Largura do IC de 95% da razão, relativa à razão: mediana de {numero(100 * statistics.median(larguras), 1)}% "
        f"e máxima de {numero(100 * max(larguras), 1)}%.",
        f"- Com 1 módulo por pacote, o IC fica inteiro abaixo de 1 em {abaixo} das {um_modulo} configurações.",
        f"- CV das {len(cvs)} séries: mediana de {numero(100 * statistics.median(cvs))}% e máximo de {numero(100 * max(cvs), 1)}%.",
        "",
        "Séries com CV acima de 5%:",
        "",
        "| ML-DSA | Pacotes | Módulos por pacote | Rota | CV | Rodadas lentas |",
        "| ---: | ---: | ---: | --- | ---: | ---: |",
    ]
    for valor, (_, conjunto, pacotes, n, _), rota, quantas in sorted(lentas, reverse=True):
        linhas.append(f"| {conjunto} | {pacotes} | {n} | {NOME_DA_ROTA[rota]} | {numero(100 * valor, 1)}% | {quantas} |")

    linhas += ["", "## Cargas mistas e pacotes reais", "",
               "| Carga | ML-DSA | Por pacote (ms) | Por módulo (ms) | Razão [IC 95%] |",
               "| --- | ---: | ---: | ---: | ---: |"]  # fmt: skip
    for chave, g in padrao(cargas).items():
        linhas.append(f"| {chave[2]} pacotes de {chave[3]} | {chave[1]} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} | {celula_razao(g, chave)} |")
    for chave, g in padrao(reais).items():
        linhas.append(f"| {NOME_REAL[chave[4]]} | {chave[1]} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} | {celula_razao(g, chave)} |")

    m = modelos(grade)
    linhas += ["", "## Modelo linear do custo", "",
               "α é o custo por pacote e β o custo por módulo, em µs. O teto é o limite da razão do tempo quando os pacotes "
               "têm muitos módulos pequenos: β por módulo / β por pacote.", "",
               "| ML-DSA | α por pacote | β por pacote | R² | α por módulo | β por módulo | R² | Teto |",
               "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]  # fmt: skip
    for conjunto in CONJUNTOS:
        ap, bp, r2p = m[(conjunto, "pacote")]
        am, bm, r2m = m[(conjunto, "assinado")]
        linhas.append(f"| {conjunto} | {numero(ap, 1)} | {numero(bp)} | {numero(r2p, 4)} | {numero(am, 1)} | {numero(bm)} "
                      f"| {numero(r2m, 4)} | {numero(bm / bp, 1)} |")  # fmt: skip
    linhas += ["", "Diferença entre as rotas nos pacotes reais, prevista pelo modelo da grade e medida:", "",
               "| Pacotes | ML-DSA | Prevista (ms) | Medida (ms) |", "| --- | ---: | ---: | ---: |"]  # fmt: skip
    for (_, conjunto, pacotes, descricao, origem), g in padrao(reais).items():
        modulos = sum(tamanhos(descricao, pacotes))
        ap, bp, _ = m[(conjunto, "pacote")]
        am, bm, _ = m[(conjunto, "assinado")]
        prevista = (am * pacotes + bm * modulos) - (ap * pacotes + bp * modulos)
        medida = mediana(g["assinado"]) - mediana(g["pacote"])
        linhas.append(f"| {NOME_REAL[origem]} | {conjunto} | {numero(prevista / 1000)} | {numero(medida / 1000)} |")

    linhas += ["", "## Rodada anterior", "",
               "Dados de `bench/dados/rodada-anterior/`: execução de 10/12/2026 (commit `965c230`), numa VM Intel Xeon "
               "Platinum 8573C e com o verificador anterior às correções. O fator é a mediana anterior sobre a atual, "
               "rota a rota.", "",
               "| Dados | Séries | Fator mínimo | Fator máximo |", "| --- | ---: | ---: | ---: |"]  # fmt: skip
    for nome, atual, antes in (("Grade", grade, anterior_grade), ("Pacotes reais", reais, anterior_reais)):
        fatores = [mediana(antes[c][r]) / mediana(g[r]) for c, g in padrao(atual).items() if c in antes for r in ROTAS]
        linhas.append(f"| {nome} | {len(fatores)} | {numero(min(fatores))} | {numero(max(fatores))} |")
    variacoes = [
        abs((mediana(g["assinado"]) / mediana(g["pacote"]))
            / (mediana(anterior_grade[c]["assinado"]) / mediana(anterior_grade[c]["pacote"])) - 1)
        for c, g in padrao(grade).items() if c[2] == 16 and c in anterior_grade
    ]  # fmt: skip
    linhas += ["", f"Com 16 pacotes, as razões do tempo variaram no máximo {numero(100 * max(variacoes), 1)}% "
               f"entre as duas rodadas ({len(variacoes)} configurações)."]  # fmt: skip
    return "\n".join(linhas) + "\n"


def carregar() -> Tuple[Dados, Dados, Dados, Dados, Dados]:
    return (ler(DADOS / "grade-completa.csv"), ler(DADOS / "cargas-mistas.csv"), ler(DADOS / "pacotes-reais.csv"),
            ler(ANTERIOR / "grade-completa.csv"), ler(ANTERIOR / "pacotes-reais.csv"))  # fmt: skip


def main() -> int:
    texto = documento(*carregar())
    print(texto)
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(texto, encoding="utf-8")
        print(f"gravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
