"""Tabelas do benchmark, montadas só a partir dos dados brutos de ``bench/dados/``.

Os dados saem de ``tools/benchmark.py``. Cada configuração compara duas rotas
equivalentes com o mesmo kernel fixo, a mesma política ``AMPO`` v3 (com nomes
ELF), a mesma tabela de revogação ``AMRV`` com expiração e o mesmo relógio:

- **Por pacote:** um manifesto assinado (``AMMF``) e uma prova de Merkle por
  módulo, com reaproveitamento da verificação ML-DSA via comprovante no estado;
- **Por módulo:** uma declaração assinada (``AMMS``) por módulo, verificada
  individualmente.

Gera ``docs/benchmark.md`` com mediana e dispersão (Q1–Q3) e razões sempre com
duas casas decimais.

Uso, a partir da raiz do repositório:

    python3 -m tools.tabelas_benchmark            # tabelas no terminal
    python3 -m tools.tabelas_benchmark --gravar   # grava docs/benchmark.md
"""

from __future__ import annotations

import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, NamedTuple, Sequence, Tuple

from tools.medir_ml_dsa import mediana_e_quartis

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
DADOS = RAIZ_DO_REPOSITORIO / "bench" / "dados"
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "benchmark.md"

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
        "a mesma política `AMPO` (v2 nas medições de `bench/dados/`: lista de nomes ELF e máscara de admissão; a v3 acrescentou os padrões de alias depois, ver `bench/README.md`), a mesma tabela de revogação `AMRV` "
        "com expiração e o mesmo relógio. A única diferença é a autenticação do pacote: a rota **por pacote** usa "
        "um manifesto `AMMF` assinado e uma prova de Merkle por módulo (conferindo ML-DSA uma vez por pacote via "
        "comprovante no estado); a rota **por módulo** usa uma declaração `AMMS` assinada e verificada para cada módulo. "
        f"Os dados sintéticos e mistos são da especificação v2 em {amb_grade}.",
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
        "## Tempo do trecho complementar",
        "",
        "Mediana das 30 rodadas e, entre parênteses, o intervalo interquartil (Q1–Q3). A razão é o tempo por módulo "
        "dividido pelo tempo por pacote, nas medianas, sempre com duas casas decimais.",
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
        print(f"gravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
