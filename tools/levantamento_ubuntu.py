"""Levantamento dos pacotes de módulos de terceiros do Ubuntu 26.04.

Conta, pelo índice ``Contents-amd64`` do arquivo, quantos módulos ``.ko`` cada
pacote assinado de módulos fora da árvore traz para o kernel do corpus, e
estima quantas assinaturas a distribuição faz por ano em cada rota: uma por
módulo (hoje) ou uma por versão da árvore de cada pacote (MR-AUTH). A cada nova
ABI do kernel, todos esses módulos são recompilados e assinados de novo; o
número de ABIs por ano vem do histórico de publicação do Launchpad.

Uso, a partir da raiz do repositório:

    python3 -m tools.levantamento_ubuntu            # tabelas no terminal
    python3 -m tools.levantamento_ubuntu --gravar   # grava docs/levantamento-ubuntu.md
    python3 -m tools.levantamento_ubuntu --baixar   # refaz bench/dados/ a partir da rede
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from tools.corpus_ubuntu import KERNEL, SNAPSHOT, baixar

RAIZ = Path(__file__).resolve().parent.parent
DADOS = RAIZ / "bench" / "dados"
PACOTES_CSV = DADOS / "levantamento-ubuntu.csv"
ABIS_CSV = DADOS / "abis-ubuntu.csv"
SAIDA = RAIZ / "docs" / "levantamento-ubuntu.md"

SUITE = "resolute-updates"
CONTENTS_SHA256 = "f293edd177fc218e32bd46ea82f5128c37fd28f88c4bc0a04b144151e89314ce"
LAUNCHPAD = "https://api.launchpad.net/devel/ubuntu"
HISTORICO = (("noble", "linux-signed"), ("resolute", "linux-signed"), ("resolute", "linux-main-signed"))
ANO_DE_REFERENCIA = ("noble", "linux-signed", "2025")  # primeiro ano completo de uma LTS
MODULO = re.compile(r"\.ko(\.zst|\.xz|\.gz)?$")


def contar_modulos(linhas: Iterable[str], kernel: str) -> Dict[str, Tuple[str, int]]:
    """Pacote -> (componente, número de .ko) para os módulos do kernel dado."""
    prefixos = (f"lib/modules/{kernel}/", f"usr/lib/modules/{kernel}/")
    contagem: Dict[str, Tuple[str, int]] = {}
    for linha in linhas:
        partes = linha.rsplit(None, 1)
        if len(partes) != 2 or not partes[0].startswith(prefixos) or not MODULO.search(partes[0]):
            continue
        for local in partes[1].split(","):
            secao = local.split("/")
            componente = secao[0] if len(secao) == 3 else "main"
            pacote = secao[-1]
            contagem[pacote] = (componente, contagem.get(pacote, ("", 0))[1] + 1)
    return contagem


def de_terceiros(pacote: str, kernel: str) -> bool:
    """Pacote assinado de módulos fora da árvore (sem a árvore principal, os não assinados e os objetos)."""
    return (pacote.endswith(f"-{kernel}") and not pacote.startswith(("linux-modules-" + kernel, "linux-objects-"))
            and not pacote.endswith(f"-unsigned-{kernel}") and pacote != f"linux-modules-extra-{kernel}")


def abis_por_ano(publicacoes: Iterable[dict]) -> Dict[str, Dict[str, str]]:
    """Ano -> {ABI: primeira data} nas publicações dos pockets Release, Updates e Security."""
    primeira: Dict[str, str] = {}
    for p in publicacoes:
        achado = re.match(r"(\d+\.\d+\.\d+)-(\d+)\.", p["source_package_version"])
        if not achado or p["pocket"] not in ("Release", "Updates", "Security") or not p.get("date_published"):
            continue
        abi, data = f"{achado.group(1)}-{achado.group(2)}", p["date_published"][:10]
        primeira[abi] = min(primeira.get(abi, data), data)
    anos: Dict[str, Dict[str, str]] = defaultdict(dict)
    for abi, data in primeira.items():
        anos[data[:4]][abi] = data
    return anos


def baixar_dados() -> None:
    with tempfile.TemporaryDirectory() as nome:
        contents = Path(nome) / "Contents-amd64.gz"
        baixar(f"{SNAPSHOT}/dists/{SUITE}/Contents-amd64.gz", CONTENTS_SHA256, contents)
        with gzip.open(contents, "rt", encoding="utf-8", errors="replace") as entrada:
            contagem = contar_modulos(entrada, KERNEL)
    with PACOTES_CSV.open("w", newline="", encoding="utf-8") as saida:
        escrita = csv.writer(saida)
        escrita.writerow(["pacote", "componente", "modulos", "terceiros"])
        for pacote, (componente, n) in sorted(contagem.items()):
            escrita.writerow([pacote, componente, n, int(de_terceiros(pacote, KERNEL))])
    with ABIS_CSV.open("w", newline="", encoding="utf-8") as saida:
        escrita = csv.writer(saida)
        escrita.writerow(["serie", "fonte", "abi", "primeira_publicacao"])
        for serie, fonte in HISTORICO:
            url = (f"{LAUNCHPAD}/+archive/primary?ws.op=getPublishedSources&source_name={fonte}"
                   f"&exact_match=true&distro_series={LAUNCHPAD}/{serie}&ws.size=300")
            resposta = json.loads(subprocess.check_output(["curl", "-fsSL", "--max-time", "120", url]))
            if resposta.get("next_collection_link"):
                raise SystemExit(f"histórico de {fonte} em {serie} tem mais de uma página")
            for ano, abis in sorted(abis_por_ano(resposta["entries"]).items()):
                for abi, data in sorted(abis.items(), key=lambda item: item[1]):
                    escrita.writerow([serie, fonte, abi, data])


def milhar(valor: int) -> str:
    return f"{valor:,}".replace(",", ".")


def documento() -> str:
    with PACOTES_CSV.open(encoding="utf-8") as entrada:
        linhas = list(csv.DictReader(entrada))
    principal = next(int(l["modulos"]) for l in linhas if l["pacote"] == f"linux-modules-{KERNEL}")
    terceiros = sorted(((l["pacote"], l["componente"], int(l["modulos"])) for l in linhas if l["terceiros"] == "1"),
                       key=lambda t: (-t[2], t[0]))
    with ABIS_CSV.open(encoding="utf-8") as entrada:
        abis = list(csv.DictReader(entrada))
    por_ano: Dict[Tuple[str, str, str], int] = defaultdict(int)
    for a in abis:
        por_ano[(a["serie"], a["fonte"], a["primeira_publicacao"][:4])] += 1
    abis_ano = por_ano[ANO_DE_REFERENCIA]

    pacotes, modulos = len(terceiros), sum(n for _, _, n in terceiros)
    compensam = sum(1 for _, _, n in terceiros if n >= 2)
    linhas_tabela = "\n".join(
        f"| `{p.removesuffix('-' + KERNEL)}` | {c} | {n} | {'sim' if n >= 2 else 'empate'} |" for p, c, n in terceiros)
    linhas_abis = "\n".join(f"| {s} | `{f}` | {ano} | {n} |" for (s, f, ano), n in sorted(por_ano.items()))
    razao = f"{modulos / pacotes:.2f}".replace(".", ",")
    return f"""# Levantamento dos pacotes de módulos de terceiros do Ubuntu 26.04

Gerado por `python3 -m tools.levantamento_ubuntu --gravar` a partir de
`bench/dados/levantamento-ubuntu.csv` e `bench/dados/abis-ubuntu.csv`. Os dois
saem de `--baixar`: o primeiro do índice `Contents-amd64.gz` de `{SUITE}` no
[snapshot de 29/11/2026]({SNAPSHOT}/dists/{SUITE}/) (SHA-256 conferido contra o
`Release`), o segundo do histórico de publicação do Launchpad, consultado em
11/12/2026.

## Pacotes do kernel `{KERNEL}`

A árvore principal (`linux-modules-{KERNEL}`) tem {milhar(principal)} módulos.
Fora dela, o Ubuntu publica {pacotes} pacotes assinados de módulos de terceiros,
com {modulos} módulos ao todo ({razao} por pacote). Ficam de fora os pacotes
`-unsigned`, com os mesmos módulos sem assinatura, e os `linux-objects-*`, que
saem do fonte `linux-restricted-modules` e repetem os arquivos dos pacotes da
NVIDIA.

| Pacote | Componente | Módulos | Rota por pacote compensa? |
| --- | --- | ---: | --- |
{linhas_tabela}

A rota por pacote compensa a partir de dois módulos (`docs/benchmark.md`): em
{compensam} dos {pacotes} pacotes ela leva menos bytes e menos tempo, e nos
outros {pacotes - compensam}, de um módulo, as duas rotas empatam nos bytes e a por pacote fica
um pouco mais lenta.

## Assinaturas por ano

A cada nova ABI do kernel, os módulos de terceiros são recompilados e
assinados de novo. ABIs publicadas por ano nos pockets Release, Updates e
Security:

| Série | Fonte | Ano | ABIs |
| --- | --- | --- | ---: |
{linhas_abis}

O 26.04 saiu em 2026, e as contagens dele misturam o ciclo de desenvolvimento
com os primeiros meses de manutenção. Usamos como taxa o 24.04 em 2025, seu
primeiro ano completo: {abis_ano} ABIs.

| Rota | Assinaturas por ABI | Assinaturas por ano |
| --- | ---: | ---: |
| Uma por módulo (hoje) | {modulos} | {milhar(modulos * abis_ano)} |
| Uma por versão da árvore de cada pacote (MR-AUTH) | {pacotes} | {milhar(pacotes * abis_ano)} |

São {milhar((modulos - pacotes) * abis_ano)} assinaturas a menos por ano, só no
amd64 `generic`, e nenhum `.ko` alterado depois do build. A estimativa conta
uma versão da árvore por ABI; uma correção do pacote entre duas ABIs soma uma
assinatura na rota por pacote e uma por módulo do pacote na outra.
"""


def main(argv: List[str] | None = None) -> int:
    argumentos = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    argumentos.add_argument("--baixar", action="store_true", help="refaz os CSVs de bench/dados/ a partir da rede")
    argumentos.add_argument("--gravar", action="store_true", help="grava docs/levantamento-ubuntu.md")
    opcoes = argumentos.parse_args(argv)
    if opcoes.baixar:
        baixar_dados()
    texto = documento()
    print(texto)
    if opcoes.gravar:
        SAIDA.write_text(texto, encoding="utf-8")
        print(f"gravado em {SAIDA.relative_to(RAIZ)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
