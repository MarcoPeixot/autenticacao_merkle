"""Compara lotes da S3 com o kernel fixo e metadados equivalentes nas duas rotas."""

import argparse
import csv
import hashlib
import platform
import shutil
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
MAX_PACOTES = 64  # limite de árvores complementares em bench/medir.c
CABECALHO = (
    "arquitetura", "compilador", "openssl", "sistema", "variante", "ml_dsa", "pacotes",
    "modulos_por_pacote", "modulos_kernel", "rota", "rodada", "lote_us",
    "complementares_us", "autenticacao_complementar_bytes", "pico_rss_bytes", "estado_final_bytes",
    "origem_modulos", "sha256_kernel", "modulos_kernel_bytes", "modulos_complementares_bytes",
)


def pacotes_sinteticos(tamanhos):
    inicio = MODULOS_KERNEL
    for tamanho in tamanhos:
        yield modulos(tamanho, inicio=inicio)
        inicio += tamanho


def carregar_modulos(pasta):
    arquivos = sorted(pasta.rglob("*.ko"))
    if not arquivos:
        raise SystemExit(f"nenhum .ko descompactado em {pasta}")
    return [arquivo.read_bytes() for arquivo in arquivos]


def carregar_corpus(pasta, nomes):
    imagem = pasta / "vmlinuz"
    if not imagem.is_file():
        raise SystemExit(f"imagem do kernel ausente em {imagem}")
    diretorio = pasta / "pacotes"
    pacotes = {p.name: p for p in sorted(diretorio.glob("*")) if p.is_dir()}
    if not nomes:
        nomes = sorted(pacotes)
    if not 1 <= len(nomes) <= MAX_PACOTES or len(set(nomes)) != len(nomes) or any(nome not in pacotes for nome in nomes):
        raise SystemExit(f"selecione de 1 a {MAX_PACOTES} pacotes distintos em {diretorio}")
    kernel = hashlib.sha256(imagem.read_bytes()).digest()
    modulos_principais = carregar_modulos(pasta / "principal")
    carga = tuple(carregar_modulos(pacotes[nome]) for nome in nomes)
    return kernel, modulos_principais, [("reais:" + "+".join(nomes), carga)]


def montar_principal(mods, caminho_casos):
    principal = conjuntos.Arvore(0, 0, 0, mods, MerkleTree(mods))
    raiz = struct.pack(">I", principal.raiz.levels) + principal.raiz.hash
    with caminho_casos.open("wb") as arquivo:
        conjuntos.gravar_casos([principal], arquivo)
    return raiz, len(mods), sum(map(len, mods))


def arvores_complementares(variante, pacotes):
    for arvore, mods in enumerate(pacotes, start=1):
        construida = conjuntos.arvore_complementar(variante, arvore, arvore, conjuntos.GERACAO, mods)
        yield conjuntos.Arvore(arvore, arvore, conjuntos.GERACAO, mods, construida)


def preparar(pasta, variante, raiz_principal, casos_principais, arvores, assinador, kernel):
    meta = conjuntos.montar_metadados(variante, arvores, assinador.conjunto, assinador, kernel=kernel)
    casos_merkle = conjuntos.casos(arvores)
    casos_assinados = bytearray()
    bytes_merkle = sum(map(len, meta.manifestos.values()))
    bytes_assinados = 0
    for arvore in arvores:
        hashes = b"".join(hashlib.sha256(modulo).digest() for modulo in arvore.modulos)
        publicacao = hashlib.sha256(hashes).digest()
        for i, modulo in enumerate(arvore.modulos):
            corpo = conjuntos.corpo_declaracao_modulo(
                arvore.id, arvore.id, conjuntos.VERSAO, kernel, conjuntos.PERMISSOES,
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
        (destino / "kernel.bin").write_bytes(kernel)
        with casos_principais.open("rb") as principal, (destino / "casos.bin").open("wb") as arquivo:
            shutil.copyfileobj(principal, arquivo)
            arquivo.write(casos)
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
        if args.dados_reais:
            kernel, mods, cargas = carregar_corpus(args.dados_reais, args.pacote_real)
        else:
            kernel = conjuntos.KERNEL
            mods = modulos(MODULOS_KERNEL)
            tamanhos = args.carga or [(t,) * n for n in args.pacotes for t in args.modulos_por_pacote]
            cargas = [("sinteticos", tuple(pacotes_sinteticos(carga))) for carga in dict.fromkeys(tamanhos)]
        casos_principais = trabalho / "principal.bin"
        raiz, total_kernel, bytes_kernel = montar_principal(mods, casos_principais)
        del mods
        assinadores = {c: conjuntos.OpenSSL(c, openssl, trabalho / "chaves") for c in args.ml_dsa}
        for variante in args.variantes:
            for origem, pacotes in cargas:
                tamanhos = tuple(map(len, pacotes))
                descricao = tamanhos[0] if len(set(tamanhos)) == 1 else "+".join(map(str, tamanhos))
                bytes_complementares = sum(len(modulo) for pacote in pacotes for modulo in pacote)
                arvores = list(arvores_complementares(variante, pacotes))
                for conjunto in args.ml_dsa:
                    with tempfile.TemporaryDirectory(dir=trabalho) as diretorio_casos:
                        rotas = preparar(Path(diretorio_casos), variante, raiz, casos_principais, arvores,
                                         assinadores[conjunto], kernel)
                        for rota, destino, tamanho_bytes in rotas:
                            comando = [str(executaveis[variante]), str(destino), str(conjunto), str(args.rodadas), rota]
                            resultado = subprocess.run(comando, capture_output=True, text=True)
                            if resultado.returncode != 0 or resultado.stderr:
                                raise SystemExit(
                                    f"o medidor falhou em {variante}/{tamanhos}/{conjunto}/{rota}\n{resultado.stderr}"
                                )
                            linhas = resultado.stdout.splitlines()
                            esperados = f"casos {total_kernel} {sum(tamanhos)}"
                            if not linhas or linhas[0] != esperados or len(linhas[1:]) != args.rodadas:
                                raise SystemExit(f"casos ou rodadas incompletas em {destino}")
                            for rodada, linha in enumerate(linhas[1:], start=1):
                                tempo, complementares, rss, estado = linha.split()
                                escritor.writerow((*ambiente, variante, conjunto, len(pacotes), descricao, total_kernel,
                                                  rota, rodada, tempo, complementares, tamanho_bytes, rss, estado,
                                                  origem, kernel.hex(), bytes_kernel, bytes_complementares))


def lista(texto, permitidos):
    valores = texto.split(",")
    conversao = {str(valor): valor for valor in permitidos}
    if any(valor not in conversao for valor in valores) or len(set(valores)) != len(valores):
        raise argparse.ArgumentTypeError(f"valores distintos entre {', '.join(conversao)}")
    return [conversao[valor] for valor in valores]


def carga_mista(texto):
    try:
        valores = tuple(int(valor) for valor in texto.split("+"))
    except ValueError:
        raise argparse.ArgumentTypeError("use tamanhos separados por +, como 2+5") from None
    if not 1 <= len(valores) <= MAX_PACOTES or any(not 1 <= n <= 0xFFFFFFFF for n in valores):
        raise argparse.ArgumentTypeError(f"use de 1 a {MAX_PACOTES} pacotes, com tamanhos positivos em u32")
    return valores


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="usa o host. O padrão é Debian 13 no Docker")
    parser.add_argument("--rodadas", type=int, default=benchmark.RODADAS)
    parser.add_argument("--variantes", type=lambda s: lista(s, conjuntos.VARIANTES), default=["padrao"])
    parser.add_argument("--ml-dsa", type=lambda s: lista(s, conjuntos.ML_DSA), default=list(conjuntos.ML_DSA))
    parser.add_argument("--pacotes", type=lambda s: lista(s, (1, 2, 4, 8, 16)))
    parser.add_argument("--modulos-por-pacote", type=lambda s: lista(s, (1, 2, 5, 10)))
    parser.add_argument("--carga", type=carga_mista, action="append", help="tamanhos, por exemplo 2+5")
    parser.add_argument("--dados-reais", type=Path, help="pasta com vmlinuz, principal/ e pacotes/")
    parser.add_argument("--pacote-real", action="append", help="nome em pacotes/, por padrão usa todos")
    args = parser.parse_args(argv)
    if not 1 <= args.rodadas <= 1000:
        parser.error("--rodadas deve estar entre 1 e 1000")
    if (args.carga or args.dados_reais) and (args.pacotes or args.modulos_por_pacote):
        parser.error("a grade, --carga e --dados-reais são modos distintos")
    if args.dados_reais and args.carga:
        parser.error("use --carga para entradas sintéticas ou --dados-reais")
    if args.pacote_real and not args.dados_reais:
        parser.error("--pacote-real requer --dados-reais")
    args.pacotes = args.pacotes or [1]
    args.modulos_por_pacote = args.modulos_por_pacote or [5]
    if args.local:
        executar(args, sys.stdout)
        return

    construcao = docker("build", "-q", "-t", IMAGEM, str(APOIO))
    if construcao.returncode != 0:
        raise SystemExit(construcao.stderr)
    argumentos = ["--local", "--rodadas", str(args.rodadas)]
    argumentos.extend(("--variantes", ",".join(args.variantes), "--ml-dsa", ",".join(map(str, args.ml_dsa))))
    volumes = ["-v", f"{RAIZ_DO_REPOSITORIO}:/repo:ro"]
    if args.dados_reais:
        diretorio = args.dados_reais.resolve()
        if not diretorio.is_dir():
            parser.error("--dados-reais deve apontar para uma pasta")
        volumes.extend(("-v", f"{diretorio}:/dados:ro"))
        argumentos.extend(("--dados-reais", "/dados"))
        for nome in args.pacote_real or ():
            argumentos.extend(("--pacote-real", nome))
    elif args.carga:
        for carga in args.carga:
            argumentos.extend(("--carga", "+".join(map(str, carga))))
    else:
        argumentos.extend(("--pacotes", ",".join(map(str, args.pacotes)),
                           "--modulos-por-pacote", ",".join(map(str, args.modulos_por_pacote))))
    resultado = docker("run", "--rm", *volumes, "-w", "/repo",
                       IMAGEM, "python3", "-B", "-m", "tools.benchmark_s3", *argumentos)
    if resultado.returncode != 0:
        raise SystemExit(resultado.stderr)
    sys.stdout.write(resultado.stdout)


if __name__ == "__main__":
    main()
