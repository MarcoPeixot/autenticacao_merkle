"""Benchmark pareado do verificador em C (spec v2): manifesto por pacote × assinatura por módulo.

Mantém a árvore principal do kernel fixa (4.230 módulos sintéticos no desenho
Debian 13, ou os 6.901 módulos reais do corpus Ubuntu 26.04) e compara duas
rotas complementares equivalentes — mesmas regras R2 a R8, mesma política
`AMPO` v2 (com nomes ELF), mesma tabela `AMRV` com expiração e mesmo `id_kernel`
(`AMKI`).

Uso:

    python3 -m tools.benchmark --local --variantes padrao,enderecos \
      --pacotes 1,2,4,8,16 --modulos-por-pacote 1,2,5,10 > bench/dados/grade-completa.csv
    python3 -m tools.benchmark --local --carga 2+5 --carga 1+2+5+10 --carga 14+5+2 \
      > bench/dados/cargas-mistas.csv
    python3 -m tools.benchmark --local --dados-reais bench/build/corpus-ubuntu \
      --ml-dsa 44 > bench/dados/pacotes-reais.csv
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

from ref.elf_modulo import ler_metadados_elf
from ref.exemplos import modulos as modulos_brutos
from ref.merkle import MerkleTree
from ref.varias_raizes import calcular_id_kernel
from tools import conjuntos
from tools.comparar_com_patch import APOIO, IMAGEM, RAIZ_DO_REPOSITORIO, docker

MEDIDOR = RAIZ_DO_REPOSITORIO / "bench" / "medir.c"
VERIFICADOR = RAIZ_DO_REPOSITORIO / "verifier"
FONTES = ("merkle.c", "mrauth.c", "formatos.c", "elf.c", "arquivos.c")
RODADAS = 30
MODULOS_KERNEL = 4230
MAX_PACOTES = 64

CABECALHO = (
    "arquitetura", "compilador", "openssl", "sistema", "variante", "ml_dsa", "pacotes",
    "modulos_por_pacote", "modulos_kernel", "rota", "rodada", "lote_us",
    "complementares_us", "autenticacao_complementar_bytes", "pico_rss_bytes", "estado_final_bytes",
    "origem_modulos", "id_kernel", "modulos_kernel_bytes", "modulos_complementares_bytes",
)


def flags_do_openssl(openssl: str) -> Tuple[List[str], List[str]]:
    if shutil.which("pkg-config"):
        cflags = subprocess.run(["pkg-config", "--cflags", "libcrypto"], capture_output=True, text=True)
        libs = subprocess.run(["pkg-config", "--libs", "libcrypto"], capture_output=True, text=True)
        if cflags.returncode == 0 and libs.returncode == 0:
            return cflags.stdout.split(), libs.stdout.split()
    prefixo = Path(openssl).resolve().parent.parent
    if (prefixo / "include" / "openssl" / "evp.h").exists():
        return [f"-I{prefixo / 'include'}"], [f"-L{prefixo / 'lib'}", "-lcrypto"]
    return [], ["-lcrypto"]


def compilar(destino: Path, openssl: str, variantes: Iterable[str]) -> Tuple[Dict[str, Path], List[str]]:
    destino.mkdir(parents=True, exist_ok=True)
    cflags, libs = flags_do_openssl(openssl)
    fontes = [str(MEDIDOR)] + [str(VERIFICADOR / f) for f in FONTES]
    executaveis, avisos = {}, []
    for variante in variantes:
        saida = destino / f"medir-{variante}"
        definicoes = ["-DMERKLE_ENDERECOS"] if variante == "enderecos" else []
        comando = ["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Wpedantic", f"-I{VERIFICADOR}",
                   *cflags, *definicoes, *fontes, *libs, "-o", str(saida)]  # fmt: skip
        execucao = subprocess.run(comando, capture_output=True, text=True)
        if execucao.returncode != 0:
            raise SystemExit(f"não compilou o medidor ({variante}):\n{execucao.stderr}")
        avisos += [l for l in execucao.stderr.splitlines() if l.strip()]
        executaveis[variante] = saida
    return executaveis, avisos


def primeira_linha(comando: Sequence[str]) -> str:
    try:
        execucao = subprocess.run(list(comando), capture_output=True, text=True)
    except OSError:
        return "não encontrado"
    texto = (execucao.stdout or execucao.stderr).strip()
    return texto.splitlines()[0] if texto else "?"


def sistema() -> str:
    os_release = Path("/etc/os-release")
    if os_release.exists():
        for linha in os_release.read_text(encoding="utf-8").splitlines():
            if linha.startswith("PRETTY_NAME="):
                return linha.split("=", 1)[1].strip('"')
    return platform.platform()


def pacotes_sinteticos(tamanhos: Sequence[int]):
    """Gera pacotes sintéticos de módulos ELF `.ko` válidos e determinísticos."""
    inicio = MODULOS_KERNEL
    for indice_pacote, tamanho in enumerate(tamanhos, start=1):
        yield conjuntos.modulos_elf_sinteticos(tamanho, inicio=inicio, prefixo=f"pkg{indice_pacote}")
        inicio += tamanho


def carregar_modulos(pasta: Path) -> List[bytes]:
    arquivos = sorted(pasta.rglob("*.ko"))
    if not arquivos:
        raise SystemExit(f"nenhum .ko descompactado em {pasta}")
    return [arquivo.read_bytes() for arquivo in arquivos]


def carregar_corpus(pasta: Path, nomes: Sequence[str]):
    diretorio = pasta / "pacotes"
    pacotes = {p.name: p for p in sorted(diretorio.glob("*")) if p.is_dir()}
    if not nomes:
        nomes = sorted(pacotes)
    if not 1 <= len(nomes) <= MAX_PACOTES or len(set(nomes)) != len(nomes) or any(nome not in pacotes for nome in nomes):
        raise SystemExit(f"selecione de 1 a {MAX_PACOTES} pacotes distintos em {diretorio}")

    modulos_principais = carregar_modulos(pasta / "principal")
    carga = tuple(carregar_modulos(pacotes[nome]) for nome in nomes)

    meta_arquivo = pasta / "kernel-meta.json"
    if meta_arquivo.is_file():
        meta = json.loads(meta_arquivo.read_text(encoding="utf-8"))
        vermagic = meta["vermagic"].encode("ascii")
        build_id = bytes.fromhex(meta["build_id_hex"])
    else:
        vermagic = conjuntos.VERMAGIC_PADRAO
        imagem = pasta / "vmlinuz"
        if not imagem.is_file():
            raise SystemExit(f"kernel-meta.json e vmlinuz ausentes em {pasta}")
        build_id = hashlib.sha1(imagem.read_bytes()).digest()

    return vermagic, build_id, modulos_principais, [("reais:" + "+".join(nomes), carga)]


def montar_principal(mods: Sequence[bytes], caminho_casos: Path):
    principal = conjuntos.Arvore(0, 0, 0, list(mods), MerkleTree(mods))
    raiz_bytes = struct.pack(">I", principal.raiz.levels) + principal.raiz.hash
    with caminho_casos.open("wb") as arquivo:
        conjuntos.gravar_casos([principal], arquivo)
    return principal.raiz, raiz_bytes, len(mods), sum(map(len, mods))


def arvores_complementares(variante: str, pacotes: Sequence[Sequence[bytes]],
                           nomes_principais: Sequence[str] = ()):
    for arvore, mods in enumerate(pacotes, start=1):
        mods_lista = list(mods)
        nomes, permissoes = conjuntos.extrair_nomes_e_permissoes(mods_lista, nomes_principais=nomes_principais)
        construida = conjuntos.arvore_complementar(variante, arvore, arvore, conjuntos.GERACAO, mods_lista)
        yield conjuntos.Arvore(arvore, arvore, conjuntos.GERACAO, mods_lista, construida,
                               nomes=nomes, permissoes=permissoes)


def preparar(pasta: Path, variante: str, raiz_principal: bytes, casos_principais: Path,
             arvores: Sequence[conjuntos.Arvore], assinador, kernel: bytes,
             nomes_principais: Sequence[str] = ()):
    meta = conjuntos.montar_metadados(
        variante, arvores, assinador.conjunto, assinador, kernel=kernel, nomes_principais=nomes_principais,
    )
    casos_merkle = conjuntos.casos(arvores)
    casos_assinados = bytearray()
    bytes_merkle = sum(map(len, meta.manifestos.values()))
    bytes_assinados = 0
    for arvore in arvores:
        hashes = b"".join(hashlib.sha256(modulo).digest() for modulo in arvore.modulos)
        publicacao = hashlib.sha256(hashes).digest()
        for i, modulo in enumerate(arvore.modulos):
            corpo = conjuntos.corpo_declaracao_modulo(
                arvore.id, arvore.id, conjuntos.VERSAO, conjuntos.EXPIRA_MANIFESTO, kernel, arvore.permissoes,
                publicacao, arvore.componente, arvore.geracao, modulo,
            )
            declaracao = assinador.assinar(f"autoridade-{arvore.id}", corpo)
            casos_assinados += struct.pack(">IIQI", arvore.id, arvore.componente, arvore.geracao, len(modulo))
            casos_assinados += modulo + struct.pack(">I", len(declaracao)) + declaracao
            bytes_assinados += len(declaracao)
            bytes_merkle += len(arvore.prova(i))

    rotas = (("pacote", casos_merkle, bytes_merkle), ("assinado", casos_assinados, bytes_assinados))
    for rota, casos_bytes, total_bytes in rotas:
        destino = pasta / rota
        ml_dsa = destino / f"ml-dsa-{assinador.conjunto}"
        ml_dsa.mkdir(parents=True)
        (destino / "raiz.bin").write_bytes(raiz_principal)
        (destino / "kernel.bin").write_bytes(kernel)
        with casos_principais.open("rb") as principal, (destino / "casos.bin").open("wb") as arquivo:
            shutil.copyfileobj(principal, arquivo)
            arquivo.write(casos_bytes)
        (ml_dsa / "politica.bin").write_bytes(meta.politica)
        (ml_dsa / "revogacao.bin").write_bytes(meta.revogacao)
        if rota == "pacote":
            for id_arvore, manifesto in meta.manifestos.items():
                (ml_dsa / f"manifesto-{id_arvore}.bin").write_bytes(manifesto)
        yield rota, destino, total_bytes


def extrair_nomes_principais(mods: Sequence[bytes]) -> Tuple[str, ...]:
    nomes = []
    for m in mods:
        meta = ler_metadados_elf(m)
        if meta is not None:
            nomes.append(meta.nome)
    return tuple(sorted(set(nomes)))


def executar(args, saida):
    openssl = conjuntos.achar_openssl()
    if openssl is None:
        raise SystemExit("OpenSSL 3.5 ou mais novo é necessário.")
    ambiente = (
        platform.machine(), primeira_linha(["cc", "--version"]),
        primeira_linha([openssl, "version"]), sistema(),
    )
    escritor = csv.writer(saida, lineterminator="\n")
    escritor.writerow(CABECALHO)
    with tempfile.TemporaryDirectory() as diretorio:
        trabalho = Path(diretorio)
        executaveis, avisos = compilar(trabalho / "bin", openssl, args.variantes)
        if avisos:
            raise SystemExit("\n".join(avisos))
        if args.dados_reais:
            vermagic, build_id, mods, cargas = carregar_corpus(args.dados_reais, args.pacote_real)
            nomes_principais = extrair_nomes_principais(mods)
        else:
            vermagic, build_id = conjuntos.VERMAGIC_PADRAO, conjuntos.BUILD_ID_PADRAO
            mods = modulos_brutos(MODULOS_KERNEL)
            nomes_principais = ("ext4", "nvme", "xfs")
            tamanhos = args.carga or [(t,) * n for n in args.pacotes for t in args.modulos_por_pacote]
            cargas = [("sinteticos", tuple(pacotes_sinteticos(carga))) for carga in dict.fromkeys(tamanhos)]
        casos_principais = trabalho / "principal.bin"
        raiz_obj, raiz_bytes, total_kernel, bytes_kernel = montar_principal(mods, casos_principais)
        kernel = calcular_id_kernel(vermagic, build_id, raiz_obj.levels, raiz_obj.hash)
        del mods
        assinadores = {c: conjuntos.OpenSSL(c, openssl, trabalho / "chaves") for c in args.ml_dsa}
        for variante in args.variantes:
            for origem, pacotes in cargas:
                tamanhos = tuple(map(len, pacotes))
                descricao = str(tamanhos[0]) if len(set(tamanhos)) == 1 else "+".join(map(str, tamanhos))
                bytes_complementares = sum(len(modulo) for pacote in pacotes for modulo in pacote)
                arvores = list(arvores_complementares(variante, pacotes, nomes_principais=nomes_principais))
                for conjunto in args.ml_dsa:
                    with tempfile.TemporaryDirectory(dir=trabalho) as diretorio_casos:
                        rotas = preparar(Path(diretorio_casos), variante, raiz_bytes, casos_principais, arvores,
                                         assinadores[conjunto], kernel, nomes_principais=nomes_principais)
                        for rota, destino, tamanho_bytes in rotas:
                            comando = [str(executaveis[variante]), str(destino), str(conjunto),
                                       str(args.rodadas), rota, str(conjuntos.AGORA), "0"]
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
                                tempo, complementares, rss, estado_bytes = linha.split()
                                escritor.writerow((*ambiente, variante, conjunto, len(pacotes), descricao, total_kernel,
                                                   rota, rodada, tempo, complementares, tamanho_bytes, rss, estado_bytes,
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
    parser.add_argument("--rodadas", type=int, default=RODADAS)
    parser.add_argument("--variantes", type=lambda s: lista(s, conjuntos.VARIANTES), default=["padrao"])
    parser.add_argument("--ml-dsa", type=lambda s: lista(s, conjuntos.ML_DSA), default=list(conjuntos.ML_DSA))
    parser.add_argument("--pacotes", type=lambda s: lista(s, (1, 2, 4, 8, 16)))
    parser.add_argument("--modulos-por-pacote", type=lambda s: lista(s, (1, 2, 5, 10)))
    parser.add_argument("--carga", type=carga_mista, action="append", help="tamanhos, por exemplo 2+5")
    parser.add_argument("--dados-reais", type=Path, help="pasta com kernel-meta.json, principal/ e pacotes/")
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
                       IMAGEM, "python3", "-B", "-m", "tools.benchmark", *argumentos)
    if resultado.returncode != 0:
        raise SystemExit(resultado.stderr)
    sys.stdout.write(resultado.stdout)


if __name__ == "__main__":
    main()
