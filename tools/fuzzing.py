"""Fuzzing do verificador em C com libFuzzer, AddressSanitizer e UBSan.

O alvo (``verifier/fuzz.c``) exercita o leitor de ELF e as quatro operações do
verificador: ``complementar``, ``modulo-assinado``, ``registrar`` e
``iniciar``/``revogar``. A verificação ML-DSA é trocada por um stub que sempre
aceita, para que o fuzzer passe da R2 e chegue às regras de R3 a R7; o ML-DSA
em si é o do OpenSSL e não está em teste. Além dos sanitizadores, o alvo aborta
se o leitor de ELF devolver um nome fora da forma canônica ou se o verificador
gravar um estado que ele mesmo não consegue ler.

As sementes saem dos passos de ``vectors/varias-raizes.json``, com o estado
que cada passo encontra, mais os módulos ELF dos vetores. Roda num Debian 13
com clang (``tools/fuzzing/Dockerfile``); o repositório entra só para leitura.

Uso, a partir da raiz do repositório:

    python3 -m tools.fuzzing --segundos 60             # rodada curta, só no terminal
    python3 -m tools.fuzzing --segundos 1800 --processos 8 --gravar  # também grava docs/fuzzing.md
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import List, Optional

from tools.comparar_com_patch import docker
from tools.gerar_vetores_varias_raizes import SAIDA as VETORES, executar_passo

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
APOIO = RAIZ_DO_REPOSITORIO / "tools" / "fuzzing"
IMAGEM = "autenticacao-merkle-fuzz:trixie"
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "fuzzing.md"

# comando dos vetores -> primeiro byte da entrada (ver verifier/fuzz.c); 0 é o leitor de ELF
OPERACAO = {"complementar": 1, "modulo-assinado": 2, "registrar": 3, "iniciar": 4, "revogar": 4}
CABECALHO = 1 + 1 + 4 + 8 + 8 + 32


def campo(dados: bytes) -> bytes:
    return struct.pack(">I", len(dados)) + dados


def semente(passo: dict, blobs: dict, estado: Optional[bytes]) -> bytes:
    def blob(nome: str) -> bytes:
        return bytes.fromhex(blobs[passo[nome]]) if nome in passo else b""

    objeto = blob("manifesto") or blob("declaracao") or blob("tabela")
    cabecalho = struct.pack(">BBIQQ", OPERACAO[passo["comando"]], passo.get("contexto", 0),
                            passo.get("componente", 0), passo.get("geracao", 0), passo["agora"])
    kernel = bytes.fromhex(passo.get("kernel", "00" * 32))
    return (cabecalho + kernel + campo(blob("politica")) + campo(estado or b"") + campo(objeto)
            + campo(blob("modulo")) + campo(passo.get("arquivo", "").encode()) + blob("prova"))


def sementes() -> List[bytes]:
    """Uma entrada por passo dos vetores, com o estado anterior ao passo, e uma por módulo ELF."""
    dados = json.loads(VETORES.read_text(encoding="utf-8"))
    blobs, validas = dados["blobs"], set(dados["assinaturas_validas"])
    saida, modulos = [], set()
    for cenario in dados["cenarios"]:
        estado = None
        for passo in cenario["passos"]:
            saida.append(semente(passo, blobs, estado))
            if "modulo" in passo:
                modulos.add(passo["modulo"])
            _, estado, _ = executar_passo(passo, blobs, estado, validas, cenario["formato"])
    return saida + [b"\x00" + bytes.fromhex(blobs[m]) for m in sorted(modulos)]


ESTATISTICA = re.compile(r"#(\d+):\s+cov: (\d+) ft: (\d+) corp: (\d+) exec/s: (\d+) "
                         r"oom/timeout/crash: (\d+)/(\d+)/(\d+) time: (\d+)s")


def rodar(segundos: int, processos: int) -> dict:
    if docker("info").returncode != 0:
        raise SystemExit("Precisa do Docker rodando.")
    construcao = docker("build", "-q", "-t", IMAGEM, str(APOIO))
    if construcao.returncode != 0:
        raise SystemExit(f"não consegui montar a imagem:\n{construcao.stderr}")

    with tempfile.TemporaryDirectory() as nome:
        trabalho = Path(nome)
        for pasta in ("sementes", "corpus", "achados"):
            (trabalho / pasta).mkdir()
        for i, entrada in enumerate(sementes()):
            (trabalho / "sementes" / f"{i:04d}").write_bytes(entrada)
        comando = (
            "make -s -C /repo/verifier BUILD_DIR=/tmp/b fuzz && cd /trabalho && "
            f"/tmp/b/fuzz -fork={processos} -ignore_crashes=1 -max_total_time={segundos} "
            "-artifact_prefix=/trabalho/achados/ corpus sementes"
        )
        execucao = docker("run", "--rm", "-v", f"{RAIZ_DO_REPOSITORIO}:/repo:ro", "-v", f"{trabalho}:/trabalho",
                          IMAGEM, "sh", "-c", comando)
        log = execucao.stdout + execucao.stderr
        linhas = ESTATISTICA.findall(log)
        if not linhas:
            raise SystemExit(f"o fuzzer não rodou:\n{log[-3000:]}")
        execucoes, cobertura, recursos, corpus, _, ooms, timeouts, falhas, tempo = map(int, linhas[-1])
        achados = sorted(p.name for p in (trabalho / "achados").iterdir())
        return {
            "segundos": tempo, "pedido": segundos, "processos": processos, "execucoes": execucoes, "cobertura": cobertura,
            "recursos": recursos, "corpus": corpus, "sementes": len(list((trabalho / "sementes").iterdir())),
            "ooms": ooms, "timeouts": timeouts, "falhas": falhas, "achados": achados,
        }


def milhar(valor: int) -> str:
    return f"{valor:,}".replace(",", ".")


def documento(r: dict) -> str:
    horas = f"{r['segundos'] * r['processos'] / 3600:.1f}".replace(".", ",")
    achados = ("Nenhuma falha, estouro de memória ou tempo esgotado." if not r["achados"] else
               "Achados (entradas em `achados/` da rodada):\n\n" + "\n".join(f"- `{a}`" for a in r["achados"]))
    return f"""# Fuzzing do verificador em C

Gerado por `python3 -m tools.fuzzing --segundos {r['pedido']} --processos {r['processos']} --gravar` em {date.today().strftime('%d/%m/%Y')}.
O alvo é `verifier/fuzz.c`, compilado com clang, libFuzzer, AddressSanitizer e
UBSan, num Debian 13 pelo Docker. Ele exercita o leitor de ELF e as quatro
operações do verificador (`complementar`, `modulo-assinado`, `registrar` e
`iniciar`/`revogar`) sobre a política, o estado, o manifesto ou a tabela, o
módulo, o nome do arquivo e a prova. A verificação ML-DSA é trocada por um stub que sempre aceita,
para o fuzzer chegar às regras de R3 a R7; o ML-DSA em si é o do OpenSSL e não
está em teste.

Além dos sanitizadores, o alvo aborta em dois casos: o leitor de ELF devolve um
nome fora da forma canônica, ou o verificador grava um estado que ele mesmo não
consegue ler.

| | |
| --- | ---: |
| Tempo | {r['segundos']} s em {r['processos']} processos ({horas} horas de CPU) |
| Execuções | {milhar(r['execucoes'])} |
| Arestas cobertas | {milhar(r['cobertura'])} |
| Recursos (features) | {milhar(r['recursos'])} |
| Sementes (passos dos vetores e módulos ELF) | {r['sementes']} |
| Corpus no fim | {milhar(r['corpus'])} |
| Falhas, estouros de memória e tempos esgotados | {r['falhas']}, {r['ooms']} e {r['timeouts']} |

{achados}

O fuzzing não diz nada sobre a lógica das regras, que os testes, os vetores e
as mutações cobrem. Ele mostra que entradas malformadas não levam a acesso
fora dos limites, comportamento indefinido nem estado ilegível.
"""


def main(argv: Optional[List[str]] = None) -> int:
    argumentos = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    argumentos.add_argument("--segundos", type=int, default=60)
    argumentos.add_argument("--processos", type=int, default=4)
    argumentos.add_argument("--gravar", action="store_true")
    opcoes = argumentos.parse_args(argv)
    resultado = rodar(opcoes.segundos, opcoes.processos)
    texto = documento(resultado)
    print(texto)
    if opcoes.gravar:
        SAIDA.write_text(texto, encoding="utf-8")
        print(f"gravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    return 1 if resultado["falhas"] or resultado["ooms"] or resultado["timeouts"] else 0


if __name__ == "__main__":
    sys.exit(main())
