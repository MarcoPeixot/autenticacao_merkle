"""Teste diferencial de várias raízes: o verificador em C e o modelo em Python decidem igual em todos os vetores.

Cada vetor de ``vectors/varias-raizes.json`` roda no modelo (``ref/mrauth.py``)
e no verificador em C (``verifier/``), com o mesmo estado inicial. Os dois têm
de dar a mesma linha de decisão (``motivo raiz autoridade``), o mesmo estado
depois da operação, byte a byte, e a mesma contagem de verificações ML-DSA, que
o binário instrumentado de ``verifier/Makefile`` imprime. Os dois também têm de
dar o que o vetor diz, que é o que foi escrito à mão em ``tools/gerar_vetores_varias_raizes.py``.

Precisa de OpenSSL 3.5 ou mais novo, para o C e para o modelo. Por padrão roda
no mesmo Debian 13 dos outros testes, pelo Docker, na compilação normal e com
sanitizadores. Com ``--binarios`` roda nesta máquina, com três executáveis já
compilados (é o que ``make -C verifier test`` faz):

    python3 -m tools.diferencial                                   # Debian 13, pelo Docker
    python3 -m tools.diferencial --binarios PADRAO ENDERECOS CONTAGEM

``PADRAO`` e ``ENDERECOS`` são ``verificar`` e ``verificar-enderecos``, e ``CONTAGEM`` é o
``verificar-contagem``, a compilação padrão que conta as verificações ML-DSA.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, NamedTuple, Optional, Sequence

from ref import vetores_mr as vmr
from ref.ml_dsa import VerificadorOpenSSL
from tools.comparar_com_patch import APOIO, IMAGEM, RAIZ_DO_REPOSITORIO, docker

VETORES = RAIZ_DO_REPOSITORIO / "vectors" / "varias-raizes.json"
SANITIZADORES = "-O1 -g -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"

RODADAS = {
    "compilação normal": "make -s -C /repo/verifier BUILD_DIR=/tmp/normal diferencial",
    "com sanitizadores": f"make -s -C /repo/verifier BUILD_DIR=/tmp/sanitizado CFLAGS='{SANITIZADORES}' diferencial",
}


class Saida(NamedTuple):
    linha: str
    estado: Optional[bytes]  # o arquivo de estado depois da operação; None se não existe
    verificacoes: int  # linhas "ML-DSA" no erro padrão; só o binário instrumentado imprime
    status: int
    erro: str


def argumentos(operacao: str, entrada: dict, pasta: Path) -> List[str]:
    """A linha de comando de ``verifier/`` para a operação, com os blocos gravados em ``pasta``."""

    def arquivo(nome: str) -> str:
        (pasta / nome).write_bytes(entrada[nome])
        return str(pasta / nome)

    estado = str(pasta / "estado")
    if entrada["estado"] is not None:
        (pasta / "estado").write_bytes(entrada["estado"])
    if operacao in ("iniciar", "revogar"):
        return [operacao, arquivo("politica"), estado, arquivo("tabela")]
    if operacao == "complementar":
        return ["complementar", arquivo("politica"), estado, entrada["kernel"], arquivo("manifesto"),
                str(entrada["componente"]), str(entrada["geracao"]), arquivo("modulo"), arquivo("prova")]  # fmt: skip
    return ["modulo-assinado", arquivo("politica"), estado, entrada["kernel"], arquivo("declaracao"), arquivo("modulo")]


def rodar_c(binario: str, operacao: str, entrada: dict) -> Saida:
    with tempfile.TemporaryDirectory() as temporario:
        pasta = Path(temporario)
        execucao = subprocess.run([binario, *argumentos(operacao, entrada, pasta)], capture_output=True, text=True)
        estado = (pasta / "estado").read_bytes() if (pasta / "estado").exists() else None
    erros = execucao.stderr.splitlines()
    verificacoes = sum(1 for linha in erros if linha == "ML-DSA")
    return Saida(execucao.stdout.strip(), estado, verificacoes, execucao.returncode, "\n".join(l for l in erros if l != "ML-DSA"))


def conferir(doc: dict, vetor: dict, decisao: vmr.Decisao, binario: str, contagem: bool) -> List[str]:
    """O que o C tem de diferente do modelo neste vetor. Vazio quando decide igual."""
    entrada = vmr.entrada_em_bytes(doc, vetor)
    saida = rodar_c(binario, vetor["operacao"], entrada)
    esperada = vmr.linha(vetor, decisao)
    nome = vetor["nome"]
    problemas = []
    if saida.linha != esperada:
        problemas.append(f"{nome}: esperado ['{decisao.motivo}'], veio {saida.linha} (saída {saida.status}); modelo: {esperada}")
    if saida.status != (0 if decisao.motivo == "OK" else 1):
        problemas.append(f"{nome}: o C saiu com {saida.status} para {decisao.motivo}")
    final = decisao.estado_novo if decisao.estado_novo is not None else entrada["estado"]
    if saida.estado != final:
        problemas.append(f"{nome}: o estado depois da operação difere do modelo")
    if saida.erro:
        problemas.append(f"{nome}: saída de erro inesperada {saida.erro!r}")
    if contagem and saida.verificacoes != decisao.assinaturas:
        problemas.append(f"{nome}: {saida.verificacoes} verificações ML-DSA no C, {decisao.assinaturas} no modelo")
    return problemas


def diferencial(padrao: str, enderecos: str, contagem: str, doc: Optional[dict] = None) -> List[str]:
    doc = doc or vmr.carregar(VETORES)
    verificador = VerificadorOpenSSL()
    problemas: List[str] = []
    for vetor in doc["vetores"]:
        decisao = vmr.decidir_vetor(doc, vetor, verificador=verificador)
        problemas += [f"{vetor['nome']}: modelo diverge do vetor: {p}" for p in vmr.divergencias(doc, vetor, decisao)]
        if vetor["variante"] == "enderecos":
            problemas += conferir(doc, vetor, decisao, enderecos, False)
        else:
            problemas += conferir(doc, vetor, decisao, padrao, False)
            problemas += conferir(doc, vetor, decisao, contagem, True)
    return problemas


def rodar_local(padrao: str, enderecos: str, contagem: str) -> int:
    doc = vmr.carregar(VETORES)
    problemas = diferencial(padrao, enderecos, contagem, doc)
    for problema in problemas:
        print(f"AssertionError: {problema}")
    if problemas:
        return 1
    print(f"{len(doc['vetores'])} vetores de várias raízes com a mesma decisão, o mesmo estado e a mesma contagem de "
          f"verificações ML-DSA no C e no Python.")
    return 0


def rodar_no_docker() -> int:
    if docker("info").returncode != 0:
        raise SystemExit("Precisa do Docker rodando.")
    construcao = docker("build", "-q", "-t", IMAGEM, str(APOIO))
    if construcao.returncode != 0:
        raise SystemExit(f"não consegui montar a imagem:\n{construcao.stderr}")

    problemas = []
    for nome, comando in RODADAS.items():
        execucao = docker("run", "--rm", "-v", f"{RAIZ_DO_REPOSITORIO}:/repo:ro", IMAGEM, "sh", "-c", comando)
        print(nome)
        for linha in (execucao.stdout + execucao.stderr).splitlines():
            print(f"  {linha}")
        if execucao.returncode != 0:
            problemas.append(f"{nome}: saiu com {execucao.returncode}")
    print("\ntudo certo" if not problemas else "\nHÁ PROBLEMAS\n" + "\n".join(problemas))
    return 0 if not problemas else 1


def main(argv: Sequence[str]) -> int:
    if argv and argv[0] == "--binarios":
        if len(argv) != 4:
            raise SystemExit("Uso: python3 -m tools.diferencial [--binarios PADRAO ENDERECOS CONTAGEM]")
        return rodar_local(*argv[1:])
    return rodar_no_docker()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
