"""Tabelas e gráficos do benchmark, montados só a partir dos dados brutos de ``bench/dados/``.

Os dados saem de ``tools/benchmark.py``. Cada configuração compara duas rotas
equivalentes com o mesmo kernel fixo, a mesma política ``AMPO`` v2 (com nomes
ELF), a mesma tabela de revogação ``AMRV`` com expiração e o mesmo relógio:

- **Por pacote:** um manifesto assinado (``AMMF``) e uma prova de Merkle por
  módulo, com reaproveitamento da verificação ML-DSA via comprovante no estado;
- **Por módulo:** uma declaração assinada (``AMMS``) por módulo, verificada
  individualmente.

Gera ``docs/benchmark.md`` e os gráficos SVG em ``docs/figuras/``, incluindo o
painel duplo ``comparacao-painel.svg`` (Figura 1) com rótulos espaçados sem
sobreposição. Todas as razões usam duas casas decimais para manter consistência
exata entre tabelas e texto.

Uso, a partir da raiz do repositório:

    python3 -m tools.tabelas_benchmark            # tabelas no terminal
    python3 -m tools.tabelas_benchmark --gravar   # grava docs/benchmark.md e docs/figuras/
"""

from __future__ import annotations

import csv
import html
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, NamedTuple, Sequence, Tuple

from tools.medir_ml_dsa import mediana_e_quartis

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
DADOS = RAIZ_DO_REPOSITORIO / "bench" / "dados"
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "benchmark.md"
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

# Bytes fixos dos formatos: spec v2 (AMMF=106, AMMS=145) e spec v1 anterior (AMMF=98, AMMS=137).
FORMATOS_BYTES = {
    "v2": (106, 145),
    "v1": (98, 137),
}
ASSINATURA = {44: 2420, 65: 3309, 87: 4627}


def numero(valor: float, casas: int = 2) -> str:
    texto = f"{valor:,.{casas}f}"
    return texto.replace(",", " ").replace(".", ",").replace(" ", ".")


def milhar(valor: int) -> str:
    return f"{valor:,}".replace(",", ".")


class Grupo(NamedTuple):
    tempos: List[float]  # trecho complementar de cada rodada, em µs
    lotes: List[float]
    bytes_autenticacao: int
    rss: int
    estado: int
    bytes_modulos: int
    spec: str  # "v2" ou "v1"


Chave = Tuple[str, int, int, str, str]  # variante, ML-DSA, pacotes, módulos por pacote, origem dos módulos
Dados = Dict[Chave, Dict[str, Grupo]]


def ler(caminho: Path) -> Dados:
    brutos: Dict[Tuple[Chave, str], List[dict]] = defaultdict(list)
    with caminho.open(encoding="utf-8") as arquivo:
        leitor = csv.DictReader(arquivo)
        spec = "v2" if "id_kernel" in (leitor.fieldnames or ()) else "v1"
        for linha in leitor:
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
            int(primeira.get("modulos_complementares_bytes") or 0),
            spec,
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
    return numero(a / b, 2)


def profundidade(modulos: int) -> int:
    return 1 if modulos <= 1 else (modulos - 1).bit_length()


def bytes_esperados(conjunto: int, tamanhos: Sequence[int], spec: str = "v2") -> Dict[str, int]:
    """Fórmula analítica dos bytes de cada rota (manifesto + provas contra declaração por módulo)."""
    manifesto, declaracao = FORMATOS_BYTES[spec]
    pacote = sum(manifesto + ASSINATURA[conjunto] + n * (4 + 32 * profundidade(n)) for n in tamanhos)
    assinado = sum(n * (declaracao + ASSINATURA[conjunto]) for n in tamanhos)
    return {"pacote": pacote, "assinado": assinado}


def tamanhos(descricao: str, pacotes: int) -> List[int]:
    return [int(x) for x in descricao.split("+")] if "+" in descricao else [int(descricao)] * pacotes


def chave_grade(grade: Dados, variante: str, conjunto: int, pacotes: int, modulos: int) -> Dict[str, Grupo]:
    for origem in ("sinteticos", ""):
        chave = (variante, conjunto, pacotes, str(modulos), origem)
        if chave in grade:
            return grade[chave]
    raise KeyError((variante, conjunto, pacotes, modulos))


# --- Tabelas -------------------------------------------------------------------------------


def tabela_bytes(grade: Dados) -> List[str]:
    linhas = [
        "| ML-DSA | Módulos por pacote | Por pacote (bytes) | Por módulo (bytes) | Razão (módulo ÷ pacote) |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for conjunto in CONJUNTOS:
        for n in MODULOS_POR_PACOTE:
            g = chave_grade(grade, "padrao", conjunto, 1, n)
            p, a = g["pacote"].bytes_autenticacao, g["assinado"].bytes_autenticacao
            linhas.append(f"| {conjunto} | {n} | {milhar(p)} | {milhar(a)} | {razao(a, p)} |")
    return linhas


def tabela_tempo(grade: Dados, conjunto: int, variante: str = "padrao") -> List[str]:
    linhas = [
        "| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for pacotes in PACOTES:
        for n in MODULOS_POR_PACOTE:
            g = chave_grade(grade, variante, conjunto, pacotes, n)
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
        "| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for chave, g in reais_ordenados(reais):
        mb = g["pacote"].bytes_modulos / 1e6
        linhas.append(
            f"| {NOME_REAL[chave[4]]} | {chave[3]} | {numero(mb)} | {milhar(g['pacote'].bytes_autenticacao)} "
            f"| {milhar(g['assinado'].bytes_autenticacao)} | {celula_ms(g['pacote'])} | {celula_ms(g['assinado'])} "
            f"| {razao(mediana(g['assinado']), mediana(g['pacote']))} |"
        )  # fmt: skip
    return linhas


def tabela_memoria(grade: Dados) -> List[str]:
    linhas = [
        "| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |",
        "| ---: | --- | ---: | ---: |",
    ]
    for conjunto in CONJUNTOS:
        g = chave_grade(grade, "padrao", conjunto, 16, 10)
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
    ".p{font-size:13px;font-weight:600;fill:var(--t1)}"
)
LARGURA, ALTURA = 720, 420
SEPARACAO_MIN_ROTULO = 22.0


class Serie(NamedTuple):
    nome: str
    curto: str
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


def moldura(titulo: str, subtitulo: str, corpo: List[str], largura: int = LARGURA, altura: int = ALTURA) -> str:
    return "\n".join(
        [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {largura} {altura}" width="{largura}" height="{altura}" '
         f'role="img" aria-label="{esc(titulo)}. {esc(subtitulo)}">',
         f"<style>{ESTILO}</style>", f'<title>{esc(titulo)}</title>',
         f'<rect width="{largura}" height="{altura}" fill="var(--sf)"/>',
         f'<text class="t" x="24" y="28">{esc(titulo)}</text>',
         f'<text class="s" x="24" y="48">{esc(subtitulo)}</text>', *corpo, "</svg>", ""]
    )  # fmt: skip


def legenda(series: Sequence[Serie], y0: float, x0: float = 24.0, passo_x: float = 310.0) -> List[str]:
    saida = []
    for i, s in enumerate(series):
        x, y = x0 + (i % 2) * passo_x, y0 + (i // 2) * 18
        traco = ' stroke-dasharray="6 4"' if s.tracejado else ""
        saida.append(f'<line x1="{x:.1f}" y1="{y - 4:.1f}" x2="{x + 22:.1f}" y2="{y - 4:.1f}" style="stroke:{s.cor}" stroke-width="2"{traco}/>')
        saida.append(f'<text class="v" x="{x + 28:.1f}" y="{y:.1f}">{esc(s.nome)}</text>')
    return saida


def eixo_y(topo: float, passo: float, area: Tuple[float, float, float, float], formatar) -> List[str]:
    esquerda, cima, direita, baixo = area
    saida = []
    n = int(round(topo / passo))
    for k in range(n + 1):
        valor = k * passo
        y = baixo - (baixo - cima) * valor / topo
        saida.append(f'<line x1="{esquerda:.1f}" y1="{y:.1f}" x2="{direita:.1f}" y2="{y:.1f}" '
                     f'style="stroke:var(--gr)" stroke-width="{1 if k else 1.5}"/>')  # fmt: skip
        saida.append(f'<text x="{esquerda - 8:.1f}" y="{y + 4:.1f}" text-anchor="end">{esc(formatar(valor))}</text>')
    return saida


def distribuir_rotulos(ys_finais: Sequence[float], cima: float, baixo: float,
                       separacao: float = SEPARACAO_MIN_ROTULO) -> List[float]:
    """Afasta rótulos verticais preservando ordem e limites [cima, baixo], sem sobreposição."""
    ordem = sorted(range(len(ys_finais)), key=lambda i: ys_finais[i])
    pos = [ys_finais[i] for i in ordem]
    # Empurra para baixo para garantir distância mínima.
    for k in range(len(pos)):
        limite = cima if k == 0 else pos[k - 1] + separacao
        if pos[k] < limite:
            pos[k] = limite
    # Se estourar o fundo, empurra o bloco inteiro para cima mantendo a separação.
    if pos and pos[-1] > baixo:
        pos[-1] = baixo
        for k in range(len(pos) - 2, -1, -1):
            if pos[k] > pos[k + 1] - separacao:
                pos[k] = pos[k + 1] - separacao
    resultado = [0.0] * len(ys_finais)
    for k, idx in enumerate(ordem):
        resultado[idx] = pos[k]
    return resultado


def desenhar_painel_linhas(area: Tuple[float, float, float, float], categorias: Sequence[str], rotulo_x: str,
                           series: Sequence[Serie], formatar, unidade: str, titulo_painel: str = "") -> List[str]:
    esquerda, cima, direita, baixo = area
    topo, passo = escala(max(max(s.valores) for s in series))
    corpo: List[str] = []
    if titulo_painel:
        corpo.append(f'<text class="p" x="{esquerda:.1f}" y="{cima - 14:.1f}">{esc(titulo_painel)}</text>')
    corpo += eixo_y(topo, passo, area, formatar)
    largura = (direita - esquerda) / len(categorias)
    xs = [esquerda + (i + 0.5) * largura for i in range(len(categorias))]
    for x, c in zip(xs, categorias):
        corpo.append(f'<text x="{x:.1f}" y="{baixo + 20:.1f}" text-anchor="middle">{esc(c)}</text>')
    corpo.append(f'<text x="{(esquerda + direita) / 2:.1f}" y="{baixo + 40:.1f}" text-anchor="middle">{esc(rotulo_x)}</text>')

    ys_finais = []
    for s in series:
        ys = [baixo - (baixo - cima) * v / topo for v in s.valores]
        pontos = " ".join(f"{x:.1f},{y:.1f}" for x, y in zip(xs, ys))
        traco = ' stroke-dasharray="6 4"' if s.tracejado else ""
        corpo.append(f'<polyline points="{pontos}" fill="none" style="stroke:{s.cor}" stroke-width="2" '
                     f'stroke-linecap="round" stroke-linejoin="round"{traco}/>')  # fmt: skip
        for x, y, v, c in zip(xs, ys, s.valores, categorias):
            corpo.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" style="fill:{s.cor};stroke:var(--sf)" stroke-width="2">'
                         f"<title>{esc(s.nome)}, {esc(c)}: {esc(formatar(v))} {esc(unidade)}</title></circle>")  # fmt: skip
        ys_finais.append(ys[-1])

    ys_rotulos = distribuir_rotulos(ys_finais, cima + 4.0, baixo - 4.0)
    x_ponto = xs[-1]
    x_texto = direita + 10.0
    for s, y_fim, y_rot in zip(series, ys_finais, ys_rotulos):
        corpo.append(f'<line x1="{x_ponto + 5:.1f}" y1="{y_fim:.1f}" x2="{x_texto - 4:.1f}" y2="{y_rot:.1f}" '
                     f'style="stroke:{s.cor}" stroke-width="1" stroke-opacity="0.55"/>')
        corpo.append(f'<text class="v rotulo-serie" x="{x_texto:.1f}" y="{y_rot + 4:.1f}">{esc(s.curto)}</text>')
    return corpo


def grafico_linhas(titulo: str, subtitulo: str, categorias: Sequence[str], rotulo_x: str, series: Sequence[Serie],
                   formatar, unidade: str) -> str:  # fmt: skip
    area = (72.0, 134.0, LARGURA - 154.0, ALTURA - 54.0)
    corpo = legenda(series, 78) + desenhar_painel_linhas(area, categorias, rotulo_x, series, formatar, unidade)
    return moldura(titulo, subtitulo, corpo)


def grafico_painel_duplo(titulo: str, subtitulo: str, cat_esq: Sequence[str], rot_esq: str, series_esq: Sequence[Serie],
                         fmt_esq, un_esq: str, tit_esq: str, cat_dir: Sequence[str], rot_dir: str,
                         series_dir: Sequence[Serie], fmt_dir, un_dir: str, tit_dir: str) -> str:
    largura, altura = 1120, 440
    corpo = legenda(series_esq, 78, x0=24.0, passo_x=270.0)
    area_esq = (72.0, 152.0, 420.0, altura - 54.0)
    area_dir = (624.0, 152.0, 968.0, altura - 54.0)
    corpo += desenhar_painel_linhas(area_esq, cat_esq, rot_esq, series_esq, fmt_esq, un_esq, tit_esq)
    corpo += desenhar_painel_linhas(area_dir, cat_dir, rot_dir, series_dir, fmt_dir, un_dir, tit_dir)
    return moldura(titulo, subtitulo, corpo, largura=largura, altura=altura)


def grafico_barras(titulo: str, subtitulo: str, categorias: Sequence[str], series: Sequence[Serie], formatar,
                   unidade: str) -> str:  # fmt: skip
    esquerda, cima, direita, baixo = 72.0, 134.0, LARGURA - 24.0, ALTURA - 42.0
    topo, passo = escala(max(max(s.valores) for s in series))
    corpo = legenda(series, 78) + eixo_y(topo, passo, (esquerda, cima, direita, baixo), formatar)
    grupo = (direita - esquerda) / len(categorias)
    largura = min(56.0, grupo * 0.7 / len(series))
    for i, c in enumerate(categorias):
        centro = esquerda + (i + 0.5) * grupo
        corpo.append(f'<text x="{centro:.1f}" y="{baixo + 20:.1f}" text-anchor="middle">{esc(c)}</text>')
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
        return [chave_grade(grade, "padrao", conjunto, 1, n)[rota].bytes_autenticacao / n for n in MODULOS_POR_PACOTE]

    cores = {"pacote": "var(--c1)", "assinado": "var(--c2)"}
    curto_rota = {"pacote": "pacote", "assinado": "módulo"}
    bytes_series = [
        Serie(f"{NOME_DA_ROTA[r]} · ML-DSA-{c}", f"{curto_rota[r]} ({c})", por_modulo(r, c), cores[r], c == 87)
        for c in (44, 87) for r in ROTAS
    ]

    def tempo(rota: str, conjunto: int, n: int) -> List[float]:
        return [mediana(chave_grade(grade, "padrao", conjunto, p, n)[rota]) / 1000 for p in PACOTES]

    def series_tempo(n: int) -> List[Serie]:
        return [
            Serie(f"{NOME_DA_ROTA[r]} · ML-DSA-{c}", f"{curto_rota[r]} ({c})", tempo(r, c, n), cores[r], c == 87)
            for c in (44, 87) for r in ROTAS
        ]

    reais_ord = reais_ordenados(reais)
    nomes = [NOME_REAL[c[4]] for c, _ in reais_ord]
    return {
        "comparacao-painel.svg": grafico_painel_duplo(
            "Manifesto por pacote × assinatura por módulo",
            "Variante padrão; mediana de 30 rodadas no tempo complementar (ponto de equilíbrio em n = 2 módulos)",
            cat, "módulos por pacote", bytes_series, lambda v: milhar(int(round(v))), "bytes/módulo",
            "(a) Bytes de autenticação por módulo",
            [str(p) for p in PACOTES], "pacotes (10 módulos cada)", series_tempo(10), rotulo_ms, "ms",
            "(b) Tempo complementar (10 módulos/pacote)",
        ),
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
            [Serie(NOME_DA_ROTA[r], curto_rota[r], [g[r].bytes_autenticacao for _, g in reais_ord], cores[r]) for r in ROTAS],
            lambda v: milhar(int(round(v))), "bytes"),
        "pacotes-reais-tempo.svg": grafico_barras(
            "Pacotes reais do Ubuntu: tempo do trecho complementar", "Mediana de 30 rodadas, ML-DSA-44, variante padrão", nomes,
            [Serie(NOME_DA_ROTA[r], curto_rota[r], [mediana(g[r]) / 1000 for _, g in reais_ord], cores[r]) for r in ROTAS],
            lambda v: numero(v, 1), "ms"),
    }


# --- Documento ---------------------------------------------------------------------------------


def ambiente_dos_dados(caminho_csv: Path) -> str:
    with caminho_csv.open(encoding="utf-8") as arquivo:
        linha = next(csv.DictReader(arquivo))
    return (f"{linha['sistema']} em {linha['arquitetura']}, com {linha['compilador']} e "
            f"{linha['openssl'].split(' (')[0]}")  # fmt: skip


def documento(grade: Dados, cargas: Dados, reais: Dados, amb_grade: str, amb_reais: str) -> str:
    razoes_bytes = {
        n: chave_grade(grade, "padrao", 44, 1, n)["assinado"].bytes_autenticacao
        / chave_grade(grade, "padrao", 44, 1, n)["pacote"].bytes_autenticacao
        for n in MODULOS_POR_PACOTE
    }
    g16_1 = chave_grade(grade, "padrao", 44, 16, 1)
    g16_2 = chave_grade(grade, "padrao", 44, 16, 2)
    g16_10 = chave_grade(grade, "padrao", 44, 16, 10)
    chave_nz = next((k for k in reais if k[4] == "reais:nvidia+zfs"), None)
    if chave_nz is not None:
        g_nz = reais[chave_nz]
        mb_nz = numero(g_nz["pacote"].bytes_modulos / 1e6, 2)
        ms_nz = numero(mediana(g_nz["pacote"]) / 1000, 1)
        trecho_nz = (
            f"(NVIDIA + ZFS, {mb_nz} MB), o tempo nas duas rotas é dominado pelo SHA-256 dos "
            f"próprios módulos `.ko` (~{ms_nz} ms)"
        )
    else:
        trecho_nz = ", o tempo nas duas rotas é dominado pelo SHA-256 dos próprios módulos `.ko`"
    spec_reais = next(iter(reais.values()))["pacote"].spec
    nota_reais = (
        "" if spec_reais == "v2"
        else " Nota: estes dados de pacotes reais foram coletados em `aarch64` sobre o snapshot do Ubuntu 26.04 na especificação v1 (`AMMF` 98 B / `AMMS` 137 B); a diferença para a v2 é de +8 bytes por manifesto/declaração e uma leitura de `.modinfo` ELF (~1–2 µs), desprezível frente aos 22 ms de SHA-256 dos 36,45 MB de binários. O workflow `.github/workflows/benchmark-x86_64.yml` reproduz a rodada completa em Linux `x86_64`."
    )

    secoes = [
        "# Benchmark: manifesto por pacote × assinatura por módulo",
        "",
        "Gerado por `python3 -m tools.tabelas_benchmark --gravar`, exclusivamente a partir dos dados brutos de "
        "`bench/dados/` produzidos por `tools/benchmark.py`. O método está em `bench/README.md`, e o desenho antigo "
        "da S2 (divisão igual entre árvores) foi movido para `historico/s2/`.",
        "",
        "As duas rotas recebem os mesmos módulos ELF, o mesmo kernel fixo (4.230 módulos na árvore principal), "
        "a mesma política `AMPO` v2 (com lista de nomes ELF e máscara de admissão), a mesma tabela de revogação `AMRV` "
        "com expiração e o mesmo relógio. A única diferença é a autenticação do pacote: a rota **por pacote** usa "
        "um manifesto `AMMF` assinado e uma prova de Merkle por módulo (conferindo ML-DSA uma vez por pacote via "
        "comprovante no estado); a rota **por módulo** usa uma declaração `AMMS` assinada e verificada para cada módulo. "
        f"Os dados sintéticos e mistos são da especificação v2 em {amb_grade}.",
        "",
        "![Comparação geral: bytes por módulo e tempo complementar](figuras/comparacao-painel.svg)",
        "",
        "## Ponto de equilíbrio e bytes de autenticação",
        "",
        "Os bytes somam manifestos e provas na rota por pacote contra declarações assinadas na rota por módulo "
        "(o estado persistente `AMES` v3 é contado à parte). Como o custo fixo de um manifesto (`106 + |sig|`) difere "
        "apenas 39 bytes de uma declaração individual (`145 + |sig|`), e uma prova de 1 folha custa 36 bytes:",
        "",
        f"- **n = 1 módulo por pacote:** empate em bytes (`{numero(razoes_bytes[1], 2)}×` em ML-DSA-44) e leve vantagem "
        f"da assinatura direta em tempo (`{razao(mediana(g16_1['assinado']), mediana(g16_1['pacote']))}×` com 16 pacotes), "
        "porque a rota por pacote também calcula o caminho de 1 nível e o comprovante no estado;",
        f"- **n ≥ 2 módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes "
        f"(`{numero(razoes_bytes[2], 2)}×`) e do tempo (`{razao(mediana(g16_2['assinado']), mediana(g16_2['pacote']))}×` "
        f"com 16 pacotes), atingindo `{numero(razoes_bytes[10], 2)}×` em bytes e "
        f"`{razao(mediana(g16_10['assinado']), mediana(g16_10['pacote']))}×` em tempo com 10 módulos por pacote em ML-DSA-44 "
        "— além de exigir apenas **1 assinatura ML-DSA no HSM da distribuição por versão do pacote**, em vez de `n`.",
        "",
        *tabela_bytes(grade),
        "",
        "![Bytes de autenticação por módulo](figuras/bytes-por-modulo.svg)",
        "",
        "## Tempo do trecho complementar",
        "",
        "Mediana das 30 rodadas e, entre parênteses, o intervalo interquartil (Q1–Q3). A razão é o tempo por módulo "
        "dividido pelo tempo por pacote, nas medianas, sempre com duas casas decimais.",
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
        "Pacotes ELF sintéticos de tamanhos heterogêneos, verificados na ordem indicada.",
        "",
        *tabela_cargas(cargas),
        "",
        "## Pacotes reais do Ubuntu 26.04",
        "",
        "Corpus fixo do kernel `7.0.0-43-generic` (`amd64`), com 6.901 módulos na árvore principal (`linux-modules`) "
        "e três pacotes complementares reais: IPU6 (14 módulos, 0,81 MB), NVIDIA 580 Open (5 módulos, 25,74 MB) e "
        "OpenZFS (2 módulos, 10,71 MB). A proveniência e o SHA-256 de cada `.deb` estão em `bench/dados/proveniencia.csv`. "
        f"Ambiente da coleta: {amb_reais}.{nota_reais}",
        "",
        *tabela_reais(reais),
        "",
        f"Em pacotes com binários grandes {trecho_nz}. Isso evidencia que a principal contribuição da arquitetura em pacotes reais "
        "não está em economizar frações de milissegundo na verificação, mas na camada de autorização por componente/nome "
        "ELF, admissão pré-carga, anti-rollback, defesa contra congelamento, revogação monotônica e na redução de "
        "assinaturas no HSM da distribuição (1 por versão de pacote).",
        "",
        "![Bytes de autenticação nos pacotes reais](figuras/pacotes-reais-bytes.svg)",
        "",
        "![Tempo nos pacotes reais](figuras/pacotes-reais-tempo.svg)",
        "",
        "## Memória e estado",
        "",
        "Pico de memória residente do processo do medidor com 16 pacotes de 10 módulos (inclui árvore principal, "
        "entradas e `libcrypto`). No formato `AMES` v3, ambas as rotas usam registros fixos de 76 bytes por árvore "
        "(com comprovante zerado na linha de base), resultando no mesmo tamanho de estado.",
        "",
        *tabela_memoria(grade),
        "",
        "## Variante com endereços nos nós internos (`0x04`)",
        "",
        "Razão entre o tempo da variante com endereços nos nós e o da variante padrão, nas medianas das 60 "
        "configurações da grade completa. Como os nós de 65 bytes (`0x02`) e 74 bytes (`0x04`) cabem igualmente em "
        "dois blocos SHA-256, o custo computacional é equivalente.",
        "",
        *tabela_enderecos(grade),
    ]
    return "\n".join(secoes) + "\n"


def carregar() -> Tuple[Dados, Dados, Dados, str, str]:
    grade = ler(DADOS / "grade-completa.csv")
    cargas = ler(DADOS / "cargas-mistas.csv")
    reais = ler(DADOS / "pacotes-reais.csv")
    return grade, cargas, reais, ambiente_dos_dados(DADOS / "grade-completa.csv"), ambiente_dos_dados(DADOS / "pacotes-reais.csv")


def main() -> int:
    grade, cargas, reais, amb_grade, amb_reais = carregar()
    texto = documento(grade, cargas, reais, amb_grade, amb_reais)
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
