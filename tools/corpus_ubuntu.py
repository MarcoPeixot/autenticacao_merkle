"""Prepara os binários do Ubuntu 26.04 usados no benchmark sem instalar os pacotes.

Extrai os módulos `.ko` reais da árvore principal (`linux-modules`) e dos
pacotes complementares (IPU6, NVIDIA 580 Open, OpenZFS), além de registrar
`vermagic` (lido de `.modinfo` de um módulo principal) e `build_id` para
calcular o identificador não circular do kernel (`AMKI`).
"""

import argparse
import csv
import hashlib
import json
import lzma
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path, PurePosixPath

SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu/20261129T000000Z"
KERNEL = "7.0.0-43-generic"
VERSAO = "7.0.0-43.43"
PACOTES = (
    ("imagem", "main/l/linux-signed", f"linux-image-{KERNEL}",
     "fb44ae94b483fb2e04aa898b92863552bea8a92a6ea9b5f4610a7bd17ac5d4a1"),
    ("principal", "main/l/linux", f"linux-modules-{KERNEL}",
     "e10dbe69cf2d9638f83541e429794524e397671cb00e4bf9c7f25aea9c2a0ad8"),
    ("pacotes/ipu6", "main/l/linux-main-signed", f"linux-main-modules-ipu6-{KERNEL}",
     "05025c26aa15ff74ee69f1451017b10f61de5c1d7670fd6f5ffc04ac72d8685a"),
    ("pacotes/nvidia", "restricted/l/linux-restricted-signatures", f"linux-modules-nvidia-580-open-{KERNEL}",
     "c95ff2c2951c6960e09b7675ade201e28a8233df6a4a798eb0b39dc4d2c40051"),
    ("pacotes/zfs", "main/l/linux-main-signed", f"linux-main-modules-zfs-{KERNEL}",
     "24f7eec76e2f2160ac695182ff04b10d4c5075e99dc51b11404e4f0c84cf9d55"),
)


def baixar(url, sha, caminho, fallback_url=None):
    urls = [url] + ([fallback_url] if fallback_url else [])
    ultimo_erro = None
    for tentativa in range(6):
        for destino_url in urls:
            try:
                subprocess.run(
                    ["curl", "-fsSL", "--retry", "3", "--retry-delay", "3",
                     "--connect-timeout", "20", "--max-time", "240", "-o", str(caminho), destino_url],
                    check=True,
                )
                resumo = hashlib.sha256()
                with caminho.open("rb") as entrada:
                    for bloco in iter(lambda: entrada.read(1024 * 1024), b""):
                        resumo.update(bloco)
                if resumo.hexdigest() != sha:
                    raise ValueError(f"SHA-256 diferente para {destino_url}")
                return
            except (subprocess.CalledProcessError, ValueError) as erro:
                ultimo_erro = erro
        espera = 5 * (tentativa + 1)
        print(f"aviso: falha ao baixar {url} (tentativa {tentativa + 1}/6); aguardando {espera}s...", flush=True)
        time.sleep(espera)
    raise ultimo_erro


def extrair_vermagic(ko_bytes: bytes) -> str:
    achado = re.search(rb"vermagic=([^\x00]+)\x00", ko_bytes)
    if achado:
        return achado.group(1).decode("ascii")
    return f"{KERNEL} SMP preempt mod_unload modversions "


def extrair(arquivo, pasta, papel):
    membros = subprocess.check_output(["ar", "-t", str(arquivo)], text=True).splitlines()
    dados = next(membro for membro in membros if membro.startswith("data.tar"))
    contagem = total_bytes = 0
    vermagic = None
    with ExitStack() as pilha:
        tar_bruto = pilha.enter_context(subprocess.Popen(["ar", "-p", str(arquivo), dados], stdout=subprocess.PIPE))
        processos = [tar_bruto]
        entrada = tar_bruto.stdout
        if dados.endswith(".zst"):
            descompactador = pilha.enter_context(subprocess.Popen(
                ["zstd", "-qdc"], stdin=entrada, stdout=subprocess.PIPE,
            ))
            entrada.close()
            entrada = descompactador.stdout
            processos.append(descompactador)
        with tarfile.open(fileobj=entrada, mode="r|*") as tar:
            for membro in tar:
                if not membro.isfile():
                    continue
                caminho = PurePosixPath(membro.name)
                if caminho.is_absolute() or ".." in caminho.parts:
                    raise ValueError(f"caminho inesperado em {arquivo.name}: {caminho}")
                if papel == "imagem":
                    if caminho.name != f"vmlinuz-{KERNEL}":
                        continue
                    destino = pasta / "vmlinuz"
                    conteudo = tar.extractfile(membro).read()
                else:
                    if KERNEL not in caminho.parts or not caminho.name.endswith((".ko", ".ko.xz", ".ko.zst")):
                        continue
                    relativo = Path(*caminho.parts[caminho.parts.index(KERNEL) + 1:])
                    conteudo = tar.extractfile(membro).read()
                    if relativo.suffix == ".zst":
                        conteudo = subprocess.check_output(["zstd", "-qdc"], input=conteudo)
                        relativo = relativo.with_suffix("")
                    elif relativo.suffix == ".xz":
                        conteudo = lzma.decompress(conteudo)
                        relativo = relativo.with_suffix("")
                    if not conteudo.startswith(b"\x7fELF"):
                        raise ValueError(f"módulo sem cabeçalho ELF em {arquivo.name}: {caminho}")
                    if papel == "principal" and vermagic is None:
                        vermagic = extrair_vermagic(conteudo)
                    destino = pasta / papel / relativo.parent / f"{contagem:05d}-{relativo.name}"
                destino.parent.mkdir(parents=True, exist_ok=True)
                with destino.open("xb") as saida:
                    saida.write(conteudo)
                contagem += 1
                total_bytes += len(conteudo)
        entrada.read()
        if any(processo.wait() != 0 for processo in processos):
            raise ValueError(f"falha ao ler {arquivo.name}")
    if not contagem:
        raise ValueError(f"nenhum binário para {papel} em {arquivo.name}")
    return contagem, total_bytes, vermagic


def preparar(destino):
    destino = destino.resolve()
    if destino.exists():
        raise ValueError(f"destino já existe: {destino}")
    destino.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destino.parent) as temporario:
        trabalho = Path(temporario)
        corpus = trabalho / destino.name
        corpus.mkdir()
        vermagic_final = f"{KERNEL} SMP preempt mod_unload modversions "
        with (corpus / "proveniencia.csv").open("w", encoding="utf-8", newline="") as saida:
            tabela = csv.writer(saida, lineterminator="\n")
            tabela.writerow(("papel", "pacote", "versao", "arquitetura", "url", "sha256_deb",
                             "binarios", "bytes_descompactados"))
            for indice, (papel, caminho, pacote, sha) in enumerate(PACOTES):
                if indice > 0:
                    time.sleep(2)
                nome = f"{pacote}_{VERSAO}_amd64.deb"
                url = f"{SNAPSHOT}/pool/{caminho}/{nome}"
                fallback = f"https://archive.ubuntu.com/ubuntu/pool/{caminho}/{nome}"
                arquivo = trabalho / nome
                baixar(url, sha, arquivo, fallback_url=fallback)
                contagem, total_bytes, vm = extrair(arquivo, corpus, papel)
                if vm:
                    vermagic_final = vm
                tabela.writerow((papel, pacote, VERSAO, "amd64", url, sha, contagem, total_bytes))
                arquivo.unlink()
                print(f"{papel}: {contagem} binários, {total_bytes} bytes", flush=True)
        # Registra metadados para AMKI (em execução real o kernel lê vmlinux_build_id de __start_notes).
        build_id = hashlib.sha1((corpus / "vmlinuz").read_bytes()).hexdigest()
        (corpus / "kernel-meta.json").write_text(
            json.dumps({"kernel": KERNEL, "versao": VERSAO, "vermagic": vermagic_final, "build_id_hex": build_id},
                       indent=2) + "\n",
            encoding="utf-8",
        )
        corpus.rename(destino)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destino", type=Path)
    args = parser.parse_args()
    for comando in ("curl", "ar", "zstd"):
        if not shutil.which(comando):
            parser.error(f"comando necessário: {comando}")
    preparar(args.destino)


if __name__ == "__main__":
    main()
