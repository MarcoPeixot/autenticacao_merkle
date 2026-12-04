"""Tabelas e gráficos da comparação da S3, montados só a partir dos dados brutos de ``bench/dados/s3/``.

Os dados saem de ``tools/benchmark_s3.py``. Cada configuração roda duas rotas
com o mesmo kernel, a mesma política e a mesma tabela de revogação: a rota
``pacote``, com um manifesto assinado e as provas, e a rota ``assinado``, com uma
assinatura ML-DSA por módulo. Daqui saem ``docs/benchmark-s3.md`` e os SVG de
``docs/figuras/``:

1. bytes de autenticação complementar por rota, e a razão entre elas;
2. tempo do trecho complementar (mediana e intervalo interquartil de 30 rodadas);
3. cargas mistas e pacotes reais do Ubuntu;
4. memória e estado persistente;
5. a variante com endereços contra a padrão.

Os gráficos são SVG escritos à mão, sem dependência externa. As duas rotas são
as duas cores (azul, o pacote; laranja, o módulo) e o conjunto ML-DSA é o traço.

Uso, a partir da raiz do repositório:

    python3 -m tools.tabelas_s3            # tabelas no terminal
    python3 -m tools.tabelas_s3 --gravar   # também grava docs/benchmark-s3.md e docs/figuras/
"""

from __future__ import annotations

import csv
import html
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from tools.medir_ml_dsa import mediana_e_quartis
from tools.tabelas_benchmark import milhar, numero

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
DADOS = RAIZ_DO_REPOSITORIO / "bench" / "dados" / "s3"
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "benchmark-s3.md"
FIGURAS = RAIZ_DO_REPOSITORIO / "docs" / "figuras"

ROTAS = ("pacote", "assinado")
NOME_DA_ROTA = {"pacote": "Por pacote", "assinado": "Por módulo"}
CONJUNTOS = (44, 65, 87)
PACOTES = (1, 2, 4, 8, 16)
MODULOS_POR_PACOTE = (1, 2, 5, 10)
NOME_REAL = {
    "reais:ipu6": "IPU6",
    "reais:nvidia+zfs": "NVIDIA e ZFS",
    "reais:ipu6+nvidia+zfs": "IPU6, NVIDIA e ZFS",
}

# Bytes fixos dos formatos (spec/README.md).
MANIFESTO = 98
DECLARACAO = 137
ASSINATURA = {44: 2420, 65: 3309, 87: 4627}


class Grupo(NamedTuple):
    tempos: List[float]  # trecho complementar de cada rodada, em µs
    lotes: List[float]
    bytes_autenticacao: int
    rss: int
    estado: int
    bytes_modulos: int


Chave = Tuple[str, int, int, str, str]  # variante, ML-DSA, pacotes, módulos por pacote, origem dos módulos
Dados = Dict[Chave, Dict[str, Grupo]]


def ler(caminho: Path) -> Dados:
    brutos: Dict[Tuple[Chave, str], List[dict]] = defaultdict(list)
    with caminho.open(encoding="utf-8") as arquivo:
        for linha in csv.DictReader(arquivo):
            chave = (linha["variante"], int(linha["ml_dsa"]), int(linha["pacotes"]),
                     linha["modulos_por_pacote"], linha.get("origem_modulos", ""))  # fmt: skip
            brutos[(chave, linha["rota"])].append(linha)
    dados: Dados = defaultdict(dict)
    for (chave, rota), linhas in brutos.items():
        primeira = linhas[0]
        dados[chave][rota] = Grupo(
            [float(l["complementares_us"]) for l in linhas],
            [float(l["lote_us"]) for l in linhas],
            int(primeira["autenticacao_complementar_bytes"]),
            int(primeira["pico_rss_bytes"]),
            int(primeira["estado_final_bytes"]),
            int(primeira.get("modulos_complementares_bytes") or 0),  # a grade é da versão do medidor sem esta coluna
        )
    return dict(dados)


def mediana(grupo: Grupo) -> float:
    return mediana_e_quartis(grupo.tempos)[0]


def ms(microssegundos: float, casas: int = 2) -> str:
    return numero(microssegundos / 1000, casas)


def celula_ms(grupo: Grupo) -> str:
    m, q1, q3 = mediana_e_quartis(grupo.tempos)
    return f"{ms(m)} ({ms(q1)}–{ms(q3)})"


def razao(a: float, b: float) -> str:
    return numero(a / b, 1)


def profundidade(modulos: int) -> int:
    return 1 if modulos <= 1 else (modulos - 1).bit_length()


def bytes_esperados(conjunto: int, tamanhos: Sequence[int]) -> Dict[str, int]:
    """A fórmula dos bytes de cada rota, para conferir os dados: manifesto e provas contra uma declaração por módulo."""
    pacote = sum(MANIFESTO + ASSINATURA[conjunto] + n * (4 + 32 * profundidade(n)) for n in tamanhos)
    assinado = sum(n * (DECLARACAO + ASSINATURA[conjunto]) for n in tamanhos)
    return {"pacote": pacote, "assinado": assinado}


def tamanhos(descricao: str, pacotes: int) -> List[int]:
    return [int(x) for x in descricao.split("+")] if "+" in descricao else [int(descricao)] * pacotes


# --- Tabelas -------------------------------------------------------------------------------


def tabela_bytes(grade: Dados) -> List[str]:
    linhas = [
        "| ML-DSA | Módulos por pacote | Por pacote (bytes) | Por módulo (bytes) | Razão |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for conjunto in CONJUNTOS:
        for n in MODULOS_POR_PACOTE:
            g = grade[("padrao", conjunto, 1, str(n), "")]
            p, a = g["pacote"].bytes_autenticacao, g["assinado"].bytes_autenticacao
            linhas.append(f"| {conjunto} | {n} | {milhar(p)} | {milhar(a)} | {razao(a, p)} |")
    return linhas


def tabela_tempo(grade: Dados, conjunto: int, variante: str = "padrao") -> List[str]:
    linhas = [
        "| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for pacotes in PACOTES:
        for n in MODULOS_POR_PACOTE:
            g = grade[(variante, conjunto, pacotes, str(n), "")]
            linhas.append(f"| {pacotes} | {n} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} "
                          f"| {razao(mediana(g['assinado']), mediana(g['pacote']))} |")  # fmt: skip
    return linhas


def tabela_cargas(cargas: Dados, conjuntos: Sequence[int] = CONJUNTOS) -> List[str]:
    linhas = [
        "| Carga (módulos por pacote) | ML-DSA | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (variante, conjunto, pacotes, descricao, origem) in sorted(cargas, key=lambda c: (c[3], c[1])):
        if variante != "padrao" or conjunto not in conjuntos:
            continue
        g = cargas[(variante, conjunto, pacotes, descricao, origem)]
        linhas.append(
            f"| {descricao} | {conjunto} | {milhar(g['pacote'].bytes_autenticacao)} "
            f"| {milhar(g['assinado'].bytes_autenticacao)} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} "
            f"| {razao(mediana(g['assinado']), mediana(g['pacote']))} |"
        )  # fmt: skip
    return linhas


def reais_ordenados(reais: Dados) -> List[Tuple[Chave, Dict[str, Grupo]]]:
    return sorted(reais.items(), key=lambda item: (item[0][2], item[0][4]))


def tabela_reais(reais: Dados) -> List[str]:
    linhas = [
        "| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for chave, g in reais_ordenados(reais):
        mb = g["pacote"].bytes_modulos / 1e6
        linhas.append(
            f"| {NOME_REAL[chave[4]]} | {chave[3]} | {numero(mb)} | {milhar(g['pacote'].bytes_autenticacao)} "
            f"| {milhar(g['assinado'].bytes_autenticacao)} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} |"
        )  # fmt: skip
    return linhas


def tabela_memoria(grade: Dados) -> List[str]:
    linhas = [
        "| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |",
        "| ---: | --- | ---: | ---: |",
    ]
    for conjunto in CONJUNTOS:
        g = grade[("padrao", conjunto, 16, "10", "")]
        for rota in ROTAS:
            linhas.append(f"| {conjunto} | {NOME_DA_ROTA[rota]} | {numero(g[rota].rss / 2**20)} | {milhar(g[rota].estado)} |")
    return linhas


def razoes_de_enderecos(grade: Dados) -> Dict[str, List[float]]:
    saida: Dict[str, List[float]] = {rota: [] for rota in ROTAS}
    for (variante, conjunto, pacotes, descricao, origem), g in grade.items():
        if variante != "padrao":
            continue
        outro = grade.get(("enderecos", conjunto, pacotes, descricao, origem))
        if outro:
            for rota in ROTAS:
                saida[rota].append(mediana(outro[rota]) / mediana(g[rota]))
    return saida


def tabela_enderecos(grade: Dados) -> List[str]:
    linhas = [
        "| Rota | Configurações | Mínima | Mediana | Máxima |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for rota, valores in razoes_de_enderecos(grade).items():
        linhas.append(f"| {NOME_DA_ROTA[rota]} | {len(valores)} | {numero(min(valores))} "
                      f"| {numero(statistics.median(valores))} | {numero(max(valores))} |")  # fmt: skip
    return linhas


# --- Gráficos em SVG ------------------------------------------------------------------------

ESTILO = (
    "svg{--sf:#fff;--t1:#191919;--t2:#666;--gr:#e4e4e4;--c1:#257de0;--c2:#f47230}"
    "@media (prefers-color-scheme:dark){svg{--sf:#191919;--t1:#efefef;--t2:#9c9c9c;--gr:#333;--c1:#338ced;--c2:#e76624}}"
    "text{font:12px system-ui,-apple-system,Segoe UI,sans-serif;fill:var(--t2)}"
    ".t{font-size:15px;font-weight:600;fill:var(--t1)}.s{fill:var(--t2)}.v{fill:var(--t1)}"
)
LARGURA, ALTURA = 680, 400


class Serie(NamedTuple):
    nome: str
    valores: Sequence[float]
    cor: str  # "var(--c1)" ou "var(--c2)"
    tracejado: bool = False


def escala(maximo: float) -> Tuple[float, float]:
    """(topo, passo) com 4 a 6 linhas de grade."""
    for passo in (1, 2, 2.5, 5):
        for potencia in (10.0 ** k for k in range(-3, 9)):
            p = passo * potencia
            if 3 <= maximo / p <= 5.5:
                return p * (int(maximo / p) + (0 if maximo % p == 0 else 1)), p
    return maximo, maximo / 4


def esc(texto: str) -> str:
    return html.escape(texto, quote=True)


def moldura(titulo: str, subtitulo: str, corpo: List[str]) -> str:
    return "\n".join(
        [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {LARGURA} {ALTURA}" width="{LARGURA}" height="{ALTURA}" '
         f'role="img" aria-label="{esc(titulo)}. {esc(subtitulo)}">',
         f"<style>{ESTILO}</style>", f'<title>{esc(titulo)}</title>',
         f'<rect width="{LARGURA}" height="{ALTURA}" fill="var(--sf)"/>',
         f'<text class="t" x="24" y="28">{esc(titulo)}</text>',
         f'<text class="s" x="24" y="48">{esc(subtitulo)}</text>', *corpo, "</svg>", ""]
    )  # fmt: skip


def legenda(series: Sequence[Serie], y0: float) -> List[str]:
    saida = []
    for i, s in enumerate(series):
        x, y = 24 + (i % 2) * 300, y0 + (i // 2) * 18
        traco = ' stroke-dasharray="6 4"' if s.tracejado else ""
        saida.append(f'<line x1="{x}" y1="{y - 4}" x2="{x + 22}" y2="{y - 4}" style="stroke:{s.cor}" stroke-width="2"{traco}/>')
        saida.append(f'<text class="v" x="{x + 28}" y="{y}">{esc(s.nome)}</text>')
    return saida


def eixo_y(topo: float, passo: float, area: Tuple[float, float, float, float], formatar) -> List[str]:
    esquerda, cima, direita, baixo = area
    saida = []
    n = int(round(topo / passo))
    for k in range(n + 1):
        valor = k * passo
        y = baixo - (baixo - cima) * valor / topo
        saida.append(f'<line x1="{esquerda}" y1="{y:.1f}" x2="{direita}" y2="{y:.1f}" '
                     f'style="stroke:var(--gr)" stroke-width="{1 if k else 1.5}"/>')  # fmt: skip
        saida.append(f'<text x="{esquerda - 8}" y="{y + 4:.1f}" text-anchor="end">{esc(formatar(valor))}</text>')
    return saida


def grafico_linhas(titulo: str, subtitulo: str, categorias: Sequence[str], rotulo_x: str, series: Sequence[Serie],
                   formatar, unidade: str) -> str:  # fmt: skip
    esquerda, cima, direita, baixo = 72.0, 130.0, LARGURA - 150.0, ALTURA - 52.0
    topo, passo = escala(max(max(s.valores) for s in series))
    corpo = legenda(series, 78) + eixo_y(topo, passo, (esquerda, cima, direita, baixo), formatar)
    largura = (direita - esquerda) / len(categorias)
    xs = [esquerda + (i + 0.5) * largura for i in range(len(categorias))]
    for x, c in zip(xs, categorias):
        corpo.append(f'<text x="{x:.1f}" y="{baixo + 20}" text-anchor="middle">{esc(c)}</text>')
    corpo.append(f'<text x="{(esquerda + direita) / 2:.1f}" y="{baixo + 40}" text-anchor="middle">{esc(rotulo_x)}</text>')

    finais = []
    for s in series:
        ys = [baixo - (baixo - cima) * v / topo for v in s.valores]
        pontos = " ".join(f"{x:.1f},{y:.1f}" for x, y in zip(xs, ys))
        traco = ' stroke-dasharray="6 4"' if s.tracejado else ""
        corpo.append(f'<polyline points="{pontos}" fill="none" style="stroke:{s.cor}" stroke-width="2" '
                     f'stroke-linecap="round" stroke-linejoin="round"{traco}/>')  # fmt: skip
        for x, y, v, c in zip(xs, ys, s.valores, categorias):
            corpo.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" style="fill:{s.cor};stroke:var(--sf)" stroke-width="2">'
                         f"<title>{esc(s.nome)}, {esc(c)}: {esc(formatar(v))} {esc(unidade)}</title></circle>")  # fmt: skip
        finais.append([ys[-1], s])
    # Rótulos no fim das linhas, afastados para não se sobrepor.
    finais.sort(key=lambda par: par[0])
    ultimo = -1e9
    for par in finais:
        par[0] = max(par[0], ultimo + 15)
        ultimo = par[0]
    for y, s in finais:
        corpo.append(f'<text class="v" x="{direita - largura / 2 + 12:.1f}" y="{y + 4:.1f}">{esc(s.nome.replace("Por pacote", "pacote").replace("Por módulo", "módulo"))}</text>')
    return moldura(titulo, subtitulo, corpo)


def grafico_barras(titulo: str, subtitulo: str, categorias: Sequence[str], series: Sequence[Serie], formatar,
                   unidade: str) -> str:  # fmt: skip
    esquerda, cima, direita, baixo = 72.0, 130.0, LARGURA - 24.0, ALTURA - 40.0
    topo, passo = escala(max(max(s.valores) for s in series))
    corpo = legenda(series, 78) + eixo_y(topo, passo, (esquerda, cima, direita, baixo), formatar)
    grupo = (direita - esquerda) / len(categorias)
    largura = min(56.0, grupo * 0.7 / len(series))
    for i, c in enumerate(categorias):
        centro = esquerda + (i + 0.5) * grupo
        corpo.append(f'<text x="{centro:.1f}" y="{baixo + 20}" text-anchor="middle">{esc(c)}</text>')
        for j, s in enumerate(series):
            x = centro + (j - len(series) / 2) * (largura + 2)
            altura = (baixo - cima) * s.valores[i] / topo
            y, r = baixo - altura, min(4.0, altura, largura / 2)
            corpo.append(
                f'<path d="M{x:.1f},{baixo:.1f}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}H{x + largura - r:.1f}'
                f'Q{x + largura:.1f},{y:.1f} {x + largura:.1f},{y + r:.1f}V{baixo:.1f}Z" style="fill:{s.cor}">'
                f"<title>{esc(s.nome)}, {esc(c)}: {esc(formatar(s.valores[i]))} {esc(unidade)}</title></path>"
            )  # fmt: skip
            corpo.append(f'<text class="v" x="{x + largura / 2:.1f}" y="{y - 6:.1f}" text-anchor="middle">{esc(formatar(s.valores[i]))}</text>')
    return moldura(titulo, subtitulo, corpo)


def rotulo_ms(v: float) -> str:
    return "0" if v == 0 else numero(v, 1 if v >= 1 else 2)


def figuras(grade: Dados, reais: Dados) -> Dict[str, str]:
    cat = [str(n) for n in MODULOS_POR_PACOTE]

    def por_modulo(rota: str, conjunto: int) -> List[float]:
        return [grade[("padrao", conjunto, 1, str(n), "")][rota].bytes_autenticacao / n for n in MODULOS_POR_PACOTE]

    cores = {"pacote": "var(--c1)", "assinado": "var(--c2)"}
    bytes_series = [Serie(f"{NOME_DA_ROTA[r]} · ML-DSA-{c}", por_modulo(r, c), cores[r], c == 87)
                    for c in (44, 87) for r in ROTAS]  # fmt: skip

    def tempo(rota: str, conjunto: int, n: int) -> List[float]:
        return [mediana(grade[("padrao", conjunto, p, str(n), "")][rota]) / 1000 for p in PACOTES]

    def series_tempo(n: int) -> List[Serie]:
        return [Serie(f"{NOME_DA_ROTA[r]} · ML-DSA-{c}", tempo(r, c, n), cores[r], c == 87) for c in (44, 87) for r in ROTAS]

    reais_ord = reais_ordenados(reais)
    nomes = [NOME_REAL[c[4]] for c, _ in reais_ord]
    return {
        "bytes-por-modulo.svg": grafico_linhas(
            "Bytes de autenticação por módulo", "Autenticação complementar de um pacote, dividida pelos seus módulos",
            cat, "módulos por pacote", bytes_series, lambda v: milhar(int(round(v))), "bytes por módulo"),
        "tempo-10-modulos.svg": grafico_linhas(
            "Tempo do trecho complementar, pacotes de 10 módulos", "Mediana de 30 rodadas, variante padrão",
            [str(p) for p in PACOTES], "pacotes", series_tempo(10), rotulo_ms, "ms"),
        "tempo-1-modulo.svg": grafico_linhas(
            "Tempo do trecho complementar, pacotes de 1 módulo", "Mediana de 30 rodadas, variante padrão",
            [str(p) for p in PACOTES], "pacotes", series_tempo(1), rotulo_ms, "ms"),
        "pacotes-reais-bytes.svg": grafico_barras(
            "Pacotes reais do Ubuntu: bytes de autenticação", "ML-DSA-44, variante padrão", nomes,
            [Serie(NOME_DA_ROTA[r], [g[r].bytes_autenticacao for _, g in reais_ord], cores[r]) for r in ROTAS],
            lambda v: milhar(int(round(v))), "bytes"),
        "pacotes-reais-tempo.svg": grafico_barras(
            "Pacotes reais do Ubuntu: tempo do trecho complementar", "Mediana de 30 rodadas, ML-DSA-44, variante padrão", nomes,
            [Serie(NOME_DA_ROTA[r], [mediana(g[r]) / 1000 for _, g in reais_ord], cores[r]) for r in ROTAS],
            lambda v: numero(v, 1), "ms"),
    }  # fmt: skip


# --- Documento ---------------------------------------------------------------------------------


def documento(grade: Dados, cargas: Dados, reais: Dados, ambiente: str) -> str:
    razoes_bytes = {n: grade[("padrao", 44, 1, str(n), "")]["assinado"].bytes_autenticacao
                    / grade[("padrao", 44, 1, str(n), "")]["pacote"].bytes_autenticacao for n in MODULOS_POR_PACOTE}
    secoes = [
        "# Comparação da S3: um manifesto por pacote contra uma assinatura por módulo",
        "",
        "Gerado por `python3 -m tools.tabelas_s3 --gravar`, só a partir dos dados brutos de `bench/dados/s3/`, que saem de "
        "`tools/benchmark_s3.py`. O método está em `bench/README.md`.",
        "",
        "As duas rotas recebem os mesmos módulos, o mesmo kernel (4.230 módulos na árvore principal), a mesma política e a "
        "mesma tabela de revogação, e passam pelas mesmas regras R2, R4, R5 e R6. A única diferença é a autenticação do "
        "pacote: a rota **por pacote** traz um manifesto assinado e uma prova por módulo, e confere a assinatura uma vez por "
        "pacote; a rota **por módulo** traz uma declaração assinada para cada módulo, e confere todas. O tempo é o do "
        f"trecho complementar, sem a árvore principal. {ambiente}",
        "",
        "## Bytes de autenticação",
        "",
        "Os bytes somam os manifestos e as provas, na rota por pacote, e as declarações, na rota por módulo. O estado "
        "persistente é contado à parte. A razão não depende do número de pacotes, porque todos têm o mesmo tamanho. Um "
        f"pacote de 1 módulo fica igual à assinatura por módulo ({numero(razoes_bytes[1], 2)} com ML-DSA-44), de 2 fica "
        f"{numero(razoes_bytes[2], 1)} vezes menor e de 5, {numero(razoes_bytes[5], 1)} vezes.",
        "",
        *tabela_bytes(grade),
        "",
        "![Bytes de autenticação por módulo](figuras/bytes-por-modulo.svg)",
        "",
        "## Tempo do trecho complementar",
        "",
        "Mediana das 30 rodadas e, entre parênteses, o primeiro e o terceiro quartil. A razão é o tempo por módulo dividido "
        "pelo tempo por pacote, nas medianas.",
        "",
        "![Tempo com pacotes de 10 módulos](figuras/tempo-10-modulos.svg)",
        "",
        "![Tempo com pacotes de 1 módulo](figuras/tempo-1-modulo.svg)",
    ]
    for conjunto in CONJUNTOS:
        secoes += ["", f"### ML-DSA-{conjunto}, variante padrão", "", *tabela_tempo(grade, conjunto)]
    secoes += [
        "",
        "## Cargas mistas",
        "",
        "Pacotes de tamanhos diferentes, verificados na ordem em que aparecem. Os módulos são sintéticos.",
        "",
        *tabela_cargas(cargas),
        "",
        "## Pacotes reais do Ubuntu",
        "",
        "O corpus fixa o kernel `7.0.0-43-generic` do Ubuntu 26.04 amd64. A árvore principal tem os 6.901 módulos do pacote "
        "`linux-modules`, e cada pacote complementar é uma árvore. A origem e o SHA-256 de cada `.deb` estão em "
        "`bench/dados/s3/proveniencia.csv`. O tempo inclui o SHA-256 dos binários em ambas as rotas.",
        "",
        *tabela_reais(reais),
        "",
        "![Bytes de autenticação nos pacotes reais](figuras/pacotes-reais-bytes.svg)",
        "",
        "![Tempo nos pacotes reais](figuras/pacotes-reais-tempo.svg)",
        "",
        "## Memória e estado",
        "",
        "Pico de memória residente do processo do medidor, com 16 pacotes de 10 módulos. Inclui a árvore principal, as "
        "entradas e a libcrypto, e por isso é quase igual nas duas rotas. O estado final é o que o verificador grava.",
        "",
        *tabela_memoria(grade),
        "",
        "## Variante com endereços",
        "",
        "Razão entre o tempo da variante com endereços nos nós e o da padrão, nas medianas de todas as configurações da "
        "grade.",
        "",
        *tabela_enderecos(grade),
    ]
    return "\n".join(secoes) + "\n"


def ambiente_dos_dados(grade_csv: Path) -> str:
    with grade_csv.open(encoding="utf-8") as arquivo:
        linha = next(csv.DictReader(arquivo))
    return (f"Os dados são de {linha['sistema']} em {linha['arquitetura']}, com {linha['compilador']} e "
            f"{linha['openssl'].split(' (')[0]}.")  # fmt: skip


def carregar() -> Tuple[Dados, Dados, Dados, str]:
    grade = ler(DADOS / "s3-grade-completa.csv")
    return grade, ler(DADOS / "s3-cargas-mistas.csv"), ler(DADOS / "s3-pacotes-reais.csv"), ambiente_dos_dados(DADOS / "s3-grade-completa.csv")


def main() -> int:
    grade, cargas, reais, ambiente = carregar()
    texto = documento(grade, cargas, reais, ambiente)
    print(texto)
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(texto, encoding="utf-8")
        FIGURAS.mkdir(exist_ok=True)
        for nome, svg in figuras(grade, reais).items():
            (FIGURAS / nome).write_text(svg, encoding="utf-8")
        print(f"gravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)} e docs/figuras/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
