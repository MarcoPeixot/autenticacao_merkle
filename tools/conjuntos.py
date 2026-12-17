"""Formatação dos objetos binários e tamanhos dos conjuntos do protocolo.

Fornece os construtores determinísticos de árvores complementares, manifestos
(``AMMF``), declarações da linha de base (``AMMS``), política local (``AMPO`` v3),
tabela de revogação (``AMRV``), estado (``AMES`` v3) e assinador ML-DSA via
OpenSSL 3.5+.

A tabela de tamanhos (``bench/conjuntos.csv`` e ``docs/conjuntos.md``) mede o
desenho atual de pacotes complementares (1 a 16 pacotes de 1, 2, 5 e 10 módulos
ELF sobre um kernel fixo de 4.230 módulos na árvore principal), comparando
manifesto por pacote contra declaração assinada por módulo nos três conjuntos
ML-DSA do FIPS 204.

Uso, a partir da raiz do repositório:

    python3 -m tools.conjuntos            # tabela de tamanhos no terminal
    python3 -m tools.conjuntos --gravar   # grava bench/conjuntos.csv e docs/conjuntos.md
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ref.elf_modulo import ler_metadados_elf, montar_modulo_elf
from ref.merkle import LeafHash, MerkleTree, Root, make_proof
from ref.varias_raizes import (
    ADM_CARGA_NORMAL,
    DECLARACAO_MODULO_BYTES,
    DECLARACAO_PACOTE_BYTES,
    MANIFESTO_BYTES,
    VERSAO_BYTES,
    calcular_id_kernel,
    VALIDADE_MAXIMA_PADRAO,
    codificar_lista_nomes,
    codificar_lista_padroes,
)
from tools.medir_ml_dsa import FIPS_204

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA_CSV = RAIZ_DO_REPOSITORIO / "bench" / "conjuntos.csv"
SAIDA_MD = RAIZ_DO_REPOSITORIO / "docs" / "conjuntos.md"

VARIANTES = {"padrao": 1, "enderecos": 2}  # nome -> formato do manifesto
ML_DSA = (44, 65, 87)
PACOTES = (1, 2, 4, 8, 16)
MODULOS_POR_PACOTE = (1, 2, 5, 10)
MODULOS_KERNEL_PADRAO = 4230

VERMAGIC_PADRAO = b"7.0.0-43-generic SMP preempt mod_unload modversions "
BUILD_ID_PADRAO = hashlib.sha1(b"vmlinux build-id do benchmark").digest()
KERNEL = calcular_id_kernel(VERMAGIC_PADRAO, BUILD_ID_PADRAO, 13, hashlib.sha256(b"raiz principal benchmark").digest())

VERSAO = 1
GERACAO = 1
PERMISSOES = ADM_CARGA_NORMAL
VERSAO_DA_REVOGACAO = 1
AGORA = 1_765_000_000
EXPIRA_MANIFESTO = AGORA + 30 * 86400
EXPIRA_REVOGACAO = AGORA + 7 * 86400


def chave_publica_bytes(conjunto: int) -> int:
    return FIPS_204[f"ML-DSA-{conjunto}"].publica


def assinatura_bytes(conjunto: int) -> int:
    return FIPS_204[f"ML-DSA-{conjunto}"].assinatura


def modulo_elf_sintetico(indice: int, nome: Optional[str] = None, *, licenca: str = "GPL") -> bytes:
    """Módulo ELF `.ko` mínimo e determinístico para testes e benchmark sintético."""
    nome_efetivo = nome or f"mod_{indice:05d}"
    payload = f"modulo-{indice:05d}:".encode() + bytes([(indice * 37 + k) % 256 for k in range(17 + indice % 23)])
    return montar_modulo_elf(nome_efetivo, licenca=licenca, payload=payload)


def modulos_elf_sinteticos(n: int, inicio: int = 0, prefixo: str = "mod") -> List[bytes]:
    return [modulo_elf_sintetico(inicio + i, nome=f"{prefixo}_{inicio + i:05d}") for i in range(n)]


# --- Árvores -----------------------------------------------------------------


def folha_complementar(arvore: int, componente: int, geracao: int) -> LeafHash:
    """Folha complementar: SHA-256(0x03 || árvore || posição || componente || geração || módulo)."""
    prefixo = struct.pack(">BI", 3, arvore)
    sufixo = struct.pack(">IQ", componente, geracao)

    def folha(pos: int, data: bytes) -> bytes:
        return hashlib.sha256(prefixo + struct.pack(">I", pos) + sufixo + data).digest()

    return folha


def no_com_endereco(arvore: int, nivel: int, indice: int, esquerdo: bytes, direito: bytes) -> bytes:
    """Nó da variante com endereços: SHA-256(0x04 || árvore || nível || índice || esquerdo || direito)."""
    return hashlib.sha256(struct.pack(">BIBI", 4, arvore, nivel, indice) + esquerdo + direito).digest()


class ArvoreComEnderecos:
    """Árvore complementar da variante com endereços nos nós internos."""

    def __init__(self, arvore: int, folhas: Sequence[bytes]):
        if not folhas:
            raise ValueError("árvore complementar sem folhas")
        self.num_files = len(folhas)
        self.camadas: List[List[bytes]] = [list(folhas)]
        nivel = 0
        while nivel == 0 or len(self.camadas[-1]) > 1:
            atual = self.camadas[-1]
            pares = atual + [atual[-1]] if len(atual) % 2 else atual
            self.camadas.append(
                [no_com_endereco(arvore, nivel, i // 2, pares[i], pares[i + 1]) for i in range(0, len(pares), 2)]
            )
            nivel += 1
        self.num_levels = nivel

    @property
    def root(self) -> Root:
        return Root(self.num_levels, self.camadas[-1][0])

    def proof(self, n: int) -> bytes:
        if not 0 <= n < self.num_files:
            raise IndexError(f"não existe módulo na posição {n}")
        irmaos = []
        pos = n
        for camada in self.camadas[:-1]:
            irmao = pos ^ 1
            irmaos.append(camada[irmao] if irmao < len(camada) else camada[pos])
            pos >>= 1
        return make_proof(n, irmaos)


def arvore_complementar(variante: str, arvore: int, componente: int, geracao: int, mods: Sequence[bytes]):
    """A árvore complementar ``arvore`` na variante pedida."""
    folha = folha_complementar(arvore, componente, geracao)
    if variante == "padrao":
        return MerkleTree(mods, leaf_hash=folha)
    if variante == "enderecos":
        return ArvoreComEnderecos(arvore, [folha(i, m) for i, m in enumerate(mods)])
    raise ValueError(f"variante desconhecida: {variante}")


@dataclass
class Arvore:
    """Uma árvore do conjunto. ``id`` 0 é a principal."""

    id: int
    componente: int
    geracao: int
    modulos: List[bytes]
    construida: object  # MerkleTree ou ArvoreComEnderecos
    nomes: Tuple[str, ...] = ()
    permissoes: int = PERMISSOES

    @property
    def raiz(self) -> Root:
        return self.construida.root

    def prova(self, n: int) -> bytes:
        return self.construida.proof(n)


def padroes_de_alias(mods: Sequence[bytes]) -> Tuple[str, ...]:
    """Padrões que o dono da política concederia a um pacote: o trecho literal de cada alias= dos módulos.

    Um alias literal vira padrão exato; um com curinga vira o prefixo literal seguido de '*'. É a política
    mais estreita que ainda admite o pacote. Uma política real seria mais larga (por exemplo, o fabricante
    inteiro: ``pci:v000010DE*``)."""
    padroes = set()
    for m in mods:
        meta = ler_metadados_elf(m)
        if meta is None:
            raise ValueError("módulo complementar sem cabeçalho ELF/.modinfo válido")
        for alias in meta.aliases:
            literal = next((i for i, b in enumerate(alias) if b in b"*?[\\"), len(alias))
            padrao = alias[:literal].replace(b"-", b"_") + (b"*" if literal < len(alias) else b"")
            padroes.add(padrao.decode("ascii"))
    return tuple(sorted(padroes))


def extrair_nomes_e_permissoes(
    mods: Sequence[bytes],
    base_permissoes: int = ADM_CARGA_NORMAL,
    nomes_principais: Sequence[str] = (),
) -> Tuple[Tuple[str, ...], int]:
    """Lê metadados ELF de todos os módulos do pacote e calcula nomes canônicos e máscara mínima."""
    from ref.varias_raizes import ADM_LIVEPATCH, ADM_MODULO_PROPRIETARIO, ADM_SUBSTITUIR_PRINCIPAL

    principais = set(nomes_principais)
    nomes = []
    permissoes = base_permissoes
    for m in mods:
        meta = ler_metadados_elf(m)
        if meta is None:
            raise ValueError("módulo complementar sem cabeçalho ELF/.modinfo válido")
        nomes.append(meta.nome)
        if meta.proprietario:
            permissoes |= ADM_MODULO_PROPRIETARIO
        if meta.livepatch:
            permissoes |= ADM_LIVEPATCH
        if meta.nome in principais:
            permissoes |= ADM_SUBSTITUIR_PRINCIPAL
    return tuple(sorted(set(nomes))), permissoes


# --- Formatos da especificação -------------------------------------------------


def corpo_manifesto(
    formato: int, arvore: Arvore, kernel: bytes = KERNEL, *,
    versao: int = VERSAO, expira_em: int = EXPIRA_MANIFESTO, permissoes: Optional[int] = None,
) -> bytes:
    """Os 106 bytes assinados do manifesto de uma árvore complementar (`AMMF`)."""
    raiz = arvore.raiz
    perm = arvore.permissoes if permissoes is None else permissoes
    corpo = struct.pack(
        ">4sBIIQQ32sIB32sQ",
        b"AMMF", formato, arvore.id, arvore.id, versao, expira_em, kernel,
        len(arvore.modulos), raiz.levels, raiz.hash, perm,
    )
    assert len(corpo) == MANIFESTO_BYTES
    return corpo


def corpo_declaracao_modulo(
    pacote: int, autoridade: int, versao: int, expira_em: int, kernel: bytes, permissoes: int,
    publicacao: bytes, componente: int, geracao: int, modulo: bytes,
) -> bytes:
    """Os 145 bytes assinados da linha de base (`AMMS`), uma declaração por módulo."""
    corpo = struct.pack(
        ">4sBIIQQ32sQ32sIQ32s",
        b"AMMS", 1, pacote, autoridade, versao, expira_em, kernel, permissoes,
        publicacao, componente, geracao, hashlib.sha256(modulo).digest(),
    )
    assert len(corpo) == DECLARACAO_MODULO_BYTES
    return corpo


def politica(
    conjunto: int,
    chave_revogacao: bytes,
    autoridades: Dict[int, Tuple[bytes, Sequence[Tuple[int, int, int, Sequence[str], Sequence[str]]]]],
    nomes_principais: Sequence[str] = (),
) -> bytes:
    """AMPO v3: nomes principais + autoridade -> (chave pública, [(árvore, componente, permissões, nomes, padrões de alias)])."""
    out = bytearray(b"AMPO" + bytes([3, conjunto]) + chave_revogacao + struct.pack(">Q", VALIDADE_MAXIMA_PADRAO))
    out += codificar_lista_nomes(nomes_principais)
    out += struct.pack(">I", len(autoridades))
    for autoridade in sorted(autoridades):
        chave, autorizacoes = autoridades[autoridade]
        out += struct.pack(">I", autoridade) + chave + struct.pack(">I", len(autorizacoes))
        for arvore, comp, perm, nomes, padroes in sorted(autorizacoes, key=lambda x: (x[0], x[1])):
            out += struct.pack(">IIQ", arvore, comp, perm) + codificar_lista_nomes(nomes) + codificar_lista_padroes(padroes)
    return bytes(out)


def corpo_revogacao(versao: int, expira_em: int, geracoes: Dict[int, int]) -> bytes:
    """AMRV sem a assinatura: versão, expiração e entradas (componente -> geração mínima)."""
    out = struct.pack(">4sBQQI", b"AMRV", 1, versao, expira_em, len(geracoes))
    return out + b"".join(struct.pack(">IQ", c, geracoes[c]) for c in sorted(geracoes))


def estado(ultimo_tempo: int, tabela: bytes, versoes: Dict[int, Tuple[int, bytes, bytes]]) -> bytes:
    """AMES v3: ultimo_tempo, tabela aceita e, por árvore, (versão, resumo, comprovante)."""
    out = bytearray(b"AMES\x03" + struct.pack(">QI", ultimo_tempo, len(tabela)) + tabela + struct.pack(">I", len(versoes)))
    for arvore in sorted(versoes):
        versao, resumo, comprovante = versoes[arvore]
        out += struct.pack(">IQ", arvore, versao) + resumo + comprovante
    return bytes(out)


# --- Assinatura ----------------------------------------------------------------


class SoTamanho:
    """Não assina: devolve zeros do tamanho certo. Serve só para contar bytes."""

    def __init__(self, conjunto: int):
        self.conjunto = conjunto

    def publica(self, autoridade: str) -> bytes:
        return bytes(chave_publica_bytes(self.conjunto))

    def assinar(self, autoridade: str, corpo: bytes) -> bytes:
        return corpo + bytes(assinatura_bytes(self.conjunto))


def versao_do_openssl(executavel: str) -> Optional[Tuple[int, int]]:
    """(maior, menor) de um OpenSSL, ou None se não for OpenSSL (o LibreSSL do macOS, por exemplo)."""
    try:
        texto = subprocess.run([executavel, "version"], capture_output=True, text=True).stdout
    except OSError:
        return None
    achado = re.match(r"OpenSSL (\d+)\.(\d+)", texto)
    return (int(achado.group(1)), int(achado.group(2))) if achado else None


def achar_openssl() -> Optional[str]:
    """Um ``openssl`` 3.5 ou mais novo, que é quando o ML-DSA entrou."""
    candidatos = [os.environ.get("OPENSSL"), shutil.which("openssl"),
                  "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"]
    for candidato in candidatos:
        if candidato and (versao_do_openssl(candidato) or (0, 0)) >= (3, 5):
            return candidato
    return None


class OpenSSL:
    """Assina com o ML-DSA do ``openssl``, com chave de semente fixa e assinatura determinística."""

    def __init__(self, conjunto: int, executavel: str, pasta_chaves: Path):
        self.conjunto = conjunto
        self.executavel = executavel
        self.pasta = pasta_chaves / f"ml-dsa-{conjunto}"
        self.pasta.mkdir(parents=True, exist_ok=True)
        self.publicas: Dict[str, bytes] = {}
        self.assinadas: Dict[Tuple[str, bytes], bytes] = {}

    def semente(self, autoridade: str) -> str:
        return hashlib.sha256(f"autenticacao_merkle: chave de teste do benchmark, ML-DSA-{self.conjunto}, {autoridade}".encode()).hexdigest()

    def chave(self, autoridade: str) -> Path:
        caminho = self.pasta / f"{autoridade}.pem"
        if not caminho.exists():
            subprocess.run(
                [self.executavel, "genpkey", "-algorithm", f"ML-DSA-{self.conjunto}",
                 "-pkeyopt", f"hexseed:{self.semente(autoridade)}", "-out", str(caminho)],
                check=True, capture_output=True,
            )  # fmt: skip
        return caminho

    def publica(self, autoridade: str) -> bytes:
        if autoridade not in self.publicas:
            der = subprocess.run(
                [self.executavel, "pkey", "-in", str(self.chave(autoridade)), "-pubout", "-outform", "DER"],
                check=True, capture_output=True,
            ).stdout
            self.publicas[autoridade] = der[-chave_publica_bytes(self.conjunto):]
        return self.publicas[autoridade]

    def assinar(self, autoridade: str, corpo: bytes) -> bytes:
        if (autoridade, corpo) not in self.assinadas:
            with tempfile.NamedTemporaryFile(dir=self.pasta, suffix=".corpo") as arquivo:
                arquivo.write(corpo)
                arquivo.flush()
                assinatura = subprocess.run(
                    [self.executavel, "pkeyutl", "-sign", "-rawin", "-inkey", str(self.chave(autoridade)),
                     "-in", arquivo.name, "-pkeyopt", "deterministic:1"],
                    check=True, capture_output=True,
                ).stdout
            if len(assinatura) != assinatura_bytes(self.conjunto):
                raise RuntimeError(f"assinatura de {len(assinatura)} bytes, o FIPS 204 diz {assinatura_bytes(self.conjunto)}")
            self.assinadas[(autoridade, corpo)] = assinatura
        return corpo + self.assinadas[(autoridade, corpo)]


# --- Metadados de uma configuração -----------------------------------------------


@dataclass
class Metadados:
    """Tudo o que acompanha as árvores complementares de uma configuração."""

    manifestos: Dict[int, bytes]
    politica: bytes
    revogacao: bytes
    estado: bytes


def montar_metadados(
    variante: str,
    arvores: Sequence[Arvore],
    conjunto: int,
    assinador,
    *,
    kernel: bytes = KERNEL,
    agora: int = AGORA,
    expira_manifesto: int = EXPIRA_MANIFESTO,
    expira_revogacao: int = EXPIRA_REVOGACAO,
    nomes_principais: Sequence[str] = (),
) -> Metadados:
    """Manifestos, política AMPO v3, tabela AMRV e estado AMES v3 depois de aceitar todas as árvores."""
    complementares = [a for a in arvores if a.id != 0]
    if not complementares:
        return Metadados({}, b"", b"", b"")
    formato = VARIANTES[variante]
    corpos = {a.id: corpo_manifesto(formato, a, kernel, expira_em=expira_manifesto) for a in complementares}
    manifestos = {a.id: assinador.assinar(f"autoridade-{a.id}", corpos[a.id]) for a in complementares}
    autoridades = {}
    for a in complementares:
        nomes = a.nomes or extrair_nomes_e_permissoes(a.modulos)[0]
        autoridades[a.id] = (
            assinador.publica(f"autoridade-{a.id}"),
            [(a.id, a.componente, a.permissoes, nomes, padroes_de_alias(a.modulos))],
        )
    revogacao = assinador.assinar(
        "revogacao",
        corpo_revogacao(VERSAO_DA_REVOGACAO, expira_revogacao, {a.componente: GERACAO for a in complementares}),
    )
    versoes = {}
    for a in complementares:
        pub = assinador.publica(f"autoridade-{a.id}")
        comprovante = hashlib.sha256(bytes([conjunto]) + pub + manifestos[a.id]).digest()
        versoes[a.id] = (VERSAO, hashlib.sha256(corpos[a.id]).digest(), comprovante)
    return Metadados(
        manifestos=manifestos,
        politica=politica(conjunto, assinador.publica("revogacao"), autoridades, nomes_principais),
        revogacao=revogacao,
        estado=estado(agora, revogacao, versoes),
    )


def resumo_das_raizes(arvores: Sequence[Arvore]) -> str:
    """SHA-256 de todas as raízes (níveis em u32 e hash), para conferir a regeneração."""
    return hashlib.sha256(b"".join(struct.pack(">I", a.raiz.levels) + a.raiz.hash for a in arvores)).hexdigest()


# --- Tabela de tamanhos (desenho atual por pacotes complementares) ----------------


def montar_pacotes(variante: str, num_pacotes: int, modulos_por_pacote: int) -> List[Arvore]:
    """Monta ``num_pacotes`` árvores complementares sintéticas ELF com ``modulos_por_pacote`` módulos."""
    arvores = []
    inicio = MODULOS_KERNEL_PADRAO
    for a in range(1, num_pacotes + 1):
        mods = modulos_elf_sinteticos(modulos_por_pacote, inicio=inicio, prefixo=f"pkg{a}")
        inicio += modulos_por_pacote
        nomes, perm = extrair_nomes_e_permissoes(mods)
        construida = arvore_complementar(variante, a, a, GERACAO, mods)
        arvores.append(Arvore(a, a, GERACAO, mods, construida, nomes=nomes, permissoes=perm))
    return arvores


def medir(
    variantes: Iterable[str] = VARIANTES,
    pacotes: Iterable[int] = PACOTES,
    modulos_por_pacote: Iterable[int] = MODULOS_POR_PACOTE,
    ml_dsa: Iterable[int] = ML_DSA,
) -> List[Dict[str, object]]:
    """Tamanhos dos metadados e bytes de autenticação no desenho atual por pacote."""
    linhas = []
    for variante in variantes:
        for p in pacotes:
            for n in modulos_por_pacote:
                arvores = montar_pacotes(variante, p, n)
                prova = len(arvores[0].prova(0))
                total_modulos = p * n
                for conjunto in ml_dsa:
                    meta = montar_metadados(variante, arvores, conjunto, SoTamanho(conjunto))
                    manifestos_total = sum(len(m) for m in meta.manifestos.values())
                    provas_total = prova * total_modulos
                    por_pacote = manifestos_total + provas_total
                    por_modulo = total_modulos * (DECLARACAO_MODULO_BYTES + assinatura_bytes(conjunto))
                    linhas.append(
                        {
                            "variante": variante,
                            "pacotes": p,
                            "modulos_por_pacote": n,
                            "ml_dsa": conjunto,
                            "niveis": arvores[0].raiz.levels,
                            "prova_bytes": prova,
                            "manifesto_bytes": len(meta.manifestos[1]),
                            "autenticacao_pacote_bytes": por_pacote,
                            "autenticacao_modulo_bytes": por_modulo,
                            "politica_bytes": len(meta.politica),
                            "revogacao_bytes": len(meta.revogacao),
                            "estado_bytes": len(meta.estado),
                            "raizes_sha256": resumo_das_raizes(arvores),
                        }
                    )
    return linhas


def milhar(valor: int) -> str:
    return f"{valor:,}".replace(",", ".")


def decimal(valor: float, casas: int = 2) -> str:
    return f"{valor:.{casas}f}".replace(".", ",")


def documento(linhas: List[Dict[str, object]]) -> str:
    padrao = [l for l in linhas if l["variante"] == "padrao"]
    tabela_auth = [
        "| ML-DSA | Módulos por pacote | Profundidade | Prova (bytes) | Por pacote (bytes) | Por módulo (bytes) | Razão (módulo ÷ pacote) |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for conjunto in ML_DSA:
        for n in MODULOS_POR_PACOTE:
            l = next(x for x in padrao if x["pacotes"] == 1 and x["modulos_por_pacote"] == n and x["ml_dsa"] == conjunto)
            razao = l["autenticacao_modulo_bytes"] / l["autenticacao_pacote_bytes"]
            tabela_auth.append(
                f"| {conjunto} | {n} | {l['niveis']} | {l['prova_bytes']} "
                f"| {milhar(l['autenticacao_pacote_bytes'])} | {milhar(l['autenticacao_modulo_bytes'])} "
                f"| {decimal(razao)} |"
            )

    tabela_meta = [
        "| Pacotes | Módulos/pacote | ML-DSA | Manifesto (cada) | Política AMPO v3 | Revogação AMRV | Estado AMES v3 |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in (1, 4, 16):
        for conjunto in ML_DSA:
            l = next(x for x in padrao if x["pacotes"] == p and x["modulos_por_pacote"] == 5 and x["ml_dsa"] == conjunto)
            tabela_meta.append(
                f"| {p} | 5 | {conjunto} | {milhar(l['manifesto_bytes'])} | {milhar(l['politica_bytes'])} "
                f"| {milhar(l['revogacao_bytes'])} | {milhar(l['estado_bytes'])} |"
            )

    assinaturas = ", ".join(f"ML-DSA-{c}: {milhar(assinatura_bytes(c))}" for c in ML_DSA)
    return (
        "# Tamanhos dos objetos e conjuntos de teste\n\n"
        "Gerado por `python3 -m tools.conjuntos --gravar`. Os tamanhos refletem os formatos "
        "atuais de `spec/README.md` (`AMMF` de 106 bytes assinados, `AMMS` de 145 bytes assinados, "
        "`AMPO` v3 com lista de nomes ELF e padrões de alias por componente, `AMRV` com expiração e `AMES` v3 com "
        "relógio monotônico e comprovante de 32 bytes). Os dados completos estão em `bench/conjuntos.csv`.\n\n"
        "## Bytes de autenticação por pacote (ponto de equilíbrio em n = 2)\n\n"
        "Comparação para 1 pacote complementar entre um manifesto + provas de Merkle e uma declaração "
        "`AMMS` assinada por módulo. Com 1 módulo as rotas empatam (`1,00×`); a partir de 2 módulos "
        "por pacote a rota por pacote já reduz os bytes de autenticação quase pela metade (`1,97×` em ML-DSA-44).\n\n"
        + "\n".join(tabela_auth)
        + "\n\n"
        "## Metadados locais na máquina (pacotes de 5 módulos)\n\n"
        "Política `AMPO` v3 (incluindo os nomes canônicos ELF de cada pacote), tabela de revogação `AMRV` "
        "e estado `AMES` v3 depois de aceitar todas as árvores. A variante com endereços nos nós internos "
        "tem exatamente os mesmos tamanhos.\n\n"
        + "\n".join(tabela_meta)
        + "\n\n"
        f"Para referência, tamanho bruto de uma assinatura ML-DSA (FIPS 204), em bytes: {assinaturas}.\n"
    )


def texto_csv(linhas: List[Dict[str, object]]) -> str:
    saida = io.StringIO()
    escritor = csv.DictWriter(saida, fieldnames=list(linhas[0].keys()), lineterminator="\n")
    escritor.writeheader()
    escritor.writerows(linhas)
    return saida.getvalue()


# --- Arquivos de entrada do benchmark ---------------------------------------------


def gravar_casos(arvores, saida):
    for a in arvores:
        for n, modulo in enumerate(a.modulos):
            prova = a.prova(n)
            saida.write(struct.pack(">IIQI", a.id, a.componente, a.geracao, len(modulo)))
            saida.write(modulo)
            saida.write(struct.pack(">I", len(prova)))
            saida.write(prova)


def casos(arvores: Sequence[Arvore]) -> bytes:
    """Um registro por módulo: árvore, componente, geração, módulo e prova, com os tamanhos em u32."""
    out = io.BytesIO()
    gravar_casos(arvores, out)
    return out.getvalue()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Tamanhos dos conjuntos e objetos do protocolo.")
    parser.add_argument("--gravar", action="store_true", help="grava bench/conjuntos.csv e docs/conjuntos.md")
    args = parser.parse_args(argv)

    linhas = medir()
    texto = documento(linhas)
    print(texto)
    if args.gravar:
        SAIDA_MD.write_text(texto, encoding="utf-8")
        SAIDA_CSV.write_text(texto_csv(linhas), encoding="utf-8")
        print("gravado em docs/conjuntos.md e bench/conjuntos.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
