"""Compara lotes da S3 com o kernel fixo e metadados equivalentes nas duas rotas."""

import argparse
import csv
import hashlib
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from ref.exemplos import modulos
from ref.merkle import MerkleTree
from tools import benchmark, conjuntos
from tools.comparar_com_patch import APOIO, IMAGEM, RAIZ_DO_REPOSITORIO, docker

MODULOS_KERNEL = 4230
CABECALHO = (
    "arquitetura", "compilador", "openssl", "sistema", "variante", "ml_dsa", "pacotes",
    "modulos_por_pacote", "modulos_kernel", "rota", "rodada", "lote_us",
    "complementares_us", "autenticacao_complementar_bytes", "pico_rss_bytes", "estado_final_bytes",
)


def arvores_complementares(variante, pacotes, tamanho):
    for arvore in range(1, pacotes + 1):
        inicio = MODULOS_KERNEL + (arvore - 1) * tamanho
        mods = modulos(tamanho, inicio=inicio)
        construida = conjuntos.arvore_complementar(variante, arvore, arvore, conjuntos.GERACAO, mods)
        yield conjuntos.Arvore(arvore, arvore, conjuntos.GERACAO, mods, construida)


def preparar(pasta, variante, raiz_principal, casos_principais, arvores, assinador):
    meta = conjuntos.montar_metadados(variante, arvores, assinador.conjunto, assinador)
    casos_merkle = casos_principais + conjuntos.casos(arvores)
    casos_assinados = bytearray(casos_principais)
    bytes_merkle = sum(map(len, meta.manifestos.values()))
    bytes_assinados = 0
    for arvore in arvores:
        hashes = b"".join(hashlib.sha256(modulo).digest() for modulo in arvore.modulos)
        publicacao = hashlib.sha256(hashes).digest()
        for i, modulo in enumerate(arvore.modulos):
            corpo = conjuntos.corpo_declaracao_modulo(
                arvore.id, arvore.id, conjuntos.VERSAO, conjuntos.KERNEL, conjuntos.PERMISSOES,
                publicacao, arvore.componente, arvore.geracao, modulo,
            )
            declaracao = assinador.assinar(f"autoridade-{arvore.id}", corpo)
            casos_assinados += struct.pack(">IIQI", arvore.id, arvore.componente, arvore.geracao, len(modulo))
            casos_assinados += modulo + struct.pack(">I", len(declaracao)) + declaracao
            bytes_assinados += len(declaracao)
            bytes_merkle += len(arvore.prova(i))

    rotas = (("pacote", casos_merkle, bytes_merkle), ("assinado", casos_assinados, bytes_assinados))
    for rota, casos, total_bytes in rotas:
        destino = pasta / rota
        ml_dsa = destino / f"ml-dsa-{assinador.conjunto}"
        ml_dsa.mkdir(parents=True)
        (destino / "raiz.bin").write_bytes(raiz_principal)
        (destino / "kernel.bin").write_bytes(conjuntos.KERNEL)
        (destino / "casos.bin").write_bytes(casos)
        (ml_dsa / "politica.bin").write_bytes(meta.politica)
        (ml_dsa / "revogacao.bin").write_bytes(meta.revogacao)
        if rota == "pacote":
            for id_arvore, manifesto in meta.manifestos.items():
                (ml_dsa / f"manifesto-{id_arvore}.bin").write_bytes(manifesto)
        yield rota, destino, total_bytes


def executar(args, saida):
    openssl = conjuntos.achar_openssl()
    if openssl is None:
        raise SystemExit("OpenSSL 3.5 ou mais novo é necessário.")
    ambiente = (
        platform.machine(), benchmark.primeira_linha(["cc", "--version"]),
        benchmark.primeira_linha([openssl, "version"]), benchmark.sistema(),
    )
    escritor = csv.writer(saida, lineterminator="\n")
    escritor.writerow(CABECALHO)
    with tempfile.TemporaryDirectory() as diretorio:
        trabalho = Path(diretorio)
        executaveis, avisos = benchmark.compilar(trabalho / "bin", openssl, args.variantes)
        if avisos:
            raise SystemExit("\n".join(avisos))
        mods = modulos(MODULOS_KERNEL)
        principal = conjuntos.Arvore(0, 0, 0, mods, MerkleTree(mods))
        raiz_principal = struct.pack(">I", principal.raiz.levels) + principal.raiz.hash
        casos_principais = conjuntos.casos([principal])
        assinadores = {c: conjuntos.OpenSSL(c, openssl, trabalho / "chaves") for c in args.ml_dsa}
        for variante in args.variantes:
            for pacotes in args.pacotes:
                for tamanho in args.modulos_por_pacote:
                    arvores = list(arvores_complementares(variante, pacotes, tamanho))
                    for conjunto in args.ml_dsa:
                        pasta = trabalho / variante / f"{pacotes}x{tamanho}" / str(conjunto)
                        rotas = preparar(pasta, variante, raiz_principal, casos_principais, arvores,
                                         assinadores[conjunto])
                        for rota, destino, tamanho_bytes in rotas:
                            comando = [str(executaveis[variante]), str(destino), str(conjunto), str(args.rodadas), rota]
                            resultado = subprocess.run(comando, capture_output=True, text=True)
                            if resultado.returncode != 0 or resultado.stderr:
                                raise SystemExit(f"o medidor falhou em {variante}/{pacotes}x{tamanho}/{conjunto}/{rota}\n"
                                                 f"{resultado.stderr}")
                            linhas = resultado.stdout.splitlines()
                            esperados = f"casos {MODULOS_KERNEL} {pacotes * tamanho}"
                            if not linhas or linhas[0] != esperados or len(linhas[1:]) != args.rodadas:
                                raise SystemExit(f"casos ou rodadas incompletas em {destino}")
                            for rodada, linha in enumerate(linhas[1:], start=1):
                                tempo, complementares, rss, estado = linha.split()
                                escritor.writerow((*ambiente, variante, conjunto, pacotes, tamanho, MODULOS_KERNEL,
                                                  rota, rodada, tempo, complementares, tamanho_bytes, rss, estado))


def lista(texto, permitidos):
    valores = texto.split(",")
    conversao = {str(valor): valor for valor in permitidos}
    if any(valor not in conversao for valor in valores) or len(set(valores)) != len(valores):
        raise argparse.ArgumentTypeError(f"valores distintos entre {', '.join(conversao)}")
    return [conversao[valor] for valor in valores]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="usa o host. O padrão é Debian 13 no Docker")
    parser.add_argument("--rodadas", type=int, default=benchmark.RODADAS)
    parser.add_argument("--variantes", type=lambda s: lista(s, conjuntos.VARIANTES), default=["padrao"])
    parser.add_argument("--ml-dsa", type=lambda s: lista(s, conjuntos.ML_DSA), default=list(conjuntos.ML_DSA))
    parser.add_argument("--pacotes", type=lambda s: lista(s, (1, 2, 4, 8, 16)), default=[1])
    parser.add_argument("--modulos-por-pacote", type=lambda s: lista(s, (1, 2, 5, 10)), default=[5])
    args = parser.parse_args(argv)
    if not 1 <= args.rodadas <= 1000:
        parser.error("--rodadas deve estar entre 1 e 1000")
    if args.local:
        executar(args, sys.stdout)
        return

    construcao = docker("build", "-q", "-t", IMAGEM, str(APOIO))
    if construcao.returncode != 0:
        raise SystemExit(construcao.stderr)
    argumentos = ["--local", "--rodadas", str(args.rodadas)]
    for opcao, valores in (
        ("--variantes", args.variantes), ("--ml-dsa", args.ml_dsa), ("--pacotes", args.pacotes),
        ("--modulos-por-pacote", args.modulos_por_pacote),
    ):
        argumentos.extend((opcao, ",".join(map(str, valores))))
    resultado = docker("run", "--rm", "-v", f"{RAIZ_DO_REPOSITORIO}:/repo:ro", "-w", "/repo",
                       IMAGEM, "python3", "-B", "-m", "tools.benchmark_s3", *argumentos)
    if resultado.returncode != 0:
        raise SystemExit(resultado.stderr)
    sys.stdout.write(resultado.stdout)


if __name__ == "__main__":
    main()
