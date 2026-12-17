"""Gera os vetores compartilhados de várias raízes (``vectors/varias-raizes.json``).

Cada cenário é uma sequência de chamadas ao verificador (``iniciar``,
``revogar``, ``registrar``, ``complementar`` e ``modulo-assinado``) sobre um
mesmo estado. Cada passo traz a linha que o verificador tem de imprimir, o
SHA-256 do arquivo de estado depois do passo e quantas assinaturas ML-DSA ele
confere.

As chaves e as assinaturas são ML-DSA de verdade, do ``openssl`` 3.5 ou mais
novo, com semente fixa e assinatura determinística: o arquivo sai igual a cada
geração. O motivo de cada passo é escrito à mão; o gerador confere que o modelo
em Python (``ref/varias_raizes.py``) decide assim e grava a linha e o estado
que o modelo calcula. O C lê o mesmo arquivo em ``tools/comparar_varias_raizes.py``.

Uso, a partir da raiz do repositório:

    python3 -m tools.gerar_vetores_varias_raizes            # resume os cenários
    python3 -m tools.gerar_vetores_varias_raizes --gravar   # grava o arquivo
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ref import varias_raizes as vr
from ref.elf_modulo import arquivo_do_modulo, montar_modulo_elf
from ref.merkle import MerkleTree
from tools.conjuntos import ArvoreComEnderecos, OpenSSL, achar_openssl, corpo_declaracao_modulo

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "vectors" / "varias-raizes.json"

VERMAGIC = b"7.0.0-43-generic SMP preempt mod_unload modversions "
BUILD_ID = hashlib.sha1(b"vmlinux build-id dos vetores").digest()
KERNEL = vr.calcular_id_kernel(VERMAGIC, BUILD_ID, 13, hashlib.sha256(b"raiz principal vetores").digest())
OUTRO_KERNEL = vr.calcular_id_kernel(b"6.12.0-generic SMP ", BUILD_ID, 13, hashlib.sha256(b"raiz principal vetores").digest())

COMPONENTE = 42
AGORA = 1_765_000_000
EXPIRA_MANIFESTO = AGORA + 30 * 86400
EXPIRA_REVOGACAO = AGORA + 7 * 86400

NOMES_PRINCIPAIS = ("ext4", "nvme", "xfs")
NOMES_NVIDIA = ("nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_peermem", "nvidia_uvm")
PADROES_NVIDIA = ("nvidia_modeset", "pci:v000010DE*")
PADROES_IPU6 = ("pci:v00008086*",)
NOMES_ZFS = ("icp", "spl", "zcommon", "zfs", "zstd")
NOMES_PACOTE_9 = ("ipu6_a", "ipu6_b")

MODULOS_7 = [
    montar_modulo_elf("nvidia", licenca="Dual MIT/GPL", payload=b"nvidia: core"),
    montar_modulo_elf("nvidia-modeset", licenca="Dual MIT/GPL", payload=b"nvidia: modeset"),
    montar_modulo_elf("nvidia-uvm", licenca="Dual MIT/GPL", payload=b"nvidia: uvm"),
    montar_modulo_elf("nvidia-drm", licenca="Dual MIT/GPL", payload=b"nvidia: drm"),
    montar_modulo_elf("nvidia-peermem", licenca="Dual MIT/GPL", payload=b"nvidia: peermem"),
]
COMPONENTES_7 = [COMPONENTE] * 4 + [43]  # o último módulo é de um componente sem autorização
MODULOS_3 = [
    montar_modulo_elf("spl", licenca="GPL", payload=b"zfs: spl"),
    montar_modulo_elf("zfs", licenca="GPL", payload=b"zfs: zfs"),
    montar_modulo_elf("icp", licenca="GPL", payload=b"zfs: icp"),
    montar_modulo_elf("zcommon", licenca="GPL", payload=b"zfs: zcommon"),
    montar_modulo_elf("zstd", licenca="GPL", payload=b"zfs: zstd"),
]
MODULOS_9 = [
    montar_modulo_elf("ipu6-a", licenca="GPL", payload=b"pacote nove: a"),
    montar_modulo_elf("ipu6-b", licenca="GPL", payload=b"pacote nove: b"),
]
MODULO_EXT4 = montar_modulo_elf("ext4", licenca="GPL", payload=b"ext4 malicioso pela arvore nvidia")
PUBLICACAO = hashlib.sha256(b"publicacao 1 do pacote 9").digest()


def sha(dados: bytes) -> str:
    return hashlib.sha256(dados).hexdigest()


class Contador:
    """Verificador por lista que conta as conferências, como o C instrumentado."""

    def __init__(self, validas: set):
        self.lista = vr.Assinaturas(validas)
        self.vezes = 0

    def __call__(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> bool:
        self.vezes += 1
        return self.lista(conjunto, publica, mensagem, assinatura)


def executar_passo(passo: Dict, blobs: Dict[str, str], estado: Optional[bytes], validas: set, formato: int):
    """Um passo no modelo: (linha, estado depois do passo, conferências ML-DSA)."""

    def b(campo: str) -> bytes:
        return bytes.fromhex(blobs[passo[campo]])

    contador = Contador(validas)
    comando = passo["comando"]
    if comando == "iniciar":
        decisao = (vr.Decisao(vr.ESTADO_EXISTENTE) if estado is not None
                   else vr.iniciar_estado(b("politica"), b("tabela"), passo["agora"], valida=contador))
    elif comando == "revogar":
        decisao = vr.atualizar_revogacao(b("politica"), estado, b("tabela"), passo["agora"], valida=contador)
    elif comando == "registrar":
        decisao = vr.registrar_manifesto(
            b("politica"), estado, bytes.fromhex(passo["kernel"]), b("manifesto"), passo["agora"],
            valida=contador, enderecos=formato == 2)
    elif comando == "complementar":
        decisao = vr.verificar_complementar(
            b("politica"), estado, bytes.fromhex(passo["kernel"]), b("manifesto"), passo["componente"],
            passo["geracao"], b("modulo"), b("prova"), passo["agora"], passo["contexto"],
            valida=contador, enderecos=formato == 2, arquivo=passo["arquivo"].encode())
    elif comando == "modulo-assinado":
        decisao = vr.verificar_modulo_assinado(
            b("politica"), estado, bytes.fromhex(passo["kernel"]), b("declaracao"), b("modulo"),
            passo["agora"], passo["contexto"], valida=contador, arquivo=passo["arquivo"].encode())
    else:
        raise ValueError(f"comando desconhecido: {comando}")
    novo = decisao.estado_novo if decisao.estado_novo is not None else estado
    return decisao.linha(tem_raiz=comando in ("complementar", "registrar")), novo, contador.vezes


class Assinante:
    """Chaves ML-DSA de semente fixa; guarda cada assinatura válida que produz."""

    def __init__(self, conjunto: int, executavel: str, pasta: Path):
        self.conjunto = conjunto
        self.openssl = OpenSSL(conjunto, executavel, pasta)
        self.validas: set = set()

    def publica(self, nome: str) -> bytes:
        return self.openssl.publica(f"vetores: {nome}")

    def assinar(self, nome: str, corpo: bytes) -> bytes:
        assinado = self.openssl.assinar(f"vetores: {nome}", corpo)
        self.validas.add(vr.Assinaturas.chave(self.conjunto, self.publica(nome), corpo, assinado[len(corpo):]))
        return assinado


class Arvore:
    """Árvore complementar com componente e geração por posição."""

    def __init__(self, formato: int, ident: int, modulos: Sequence[bytes], componentes: Sequence[int],
                 geracao: int):
        self.ident, self.modulos, self.componentes, self.geracao = ident, list(modulos), list(componentes), geracao
        folhas = [vr.folha_complementar(ident, i, componentes[i], geracao, m) for i, m in enumerate(modulos)]
        self.construida = (ArvoreComEnderecos(ident, folhas) if formato == 2
                           else MerkleTree(modulos, leaf_hash=lambda pos, _dados: folhas[pos]))

    @property
    def raiz(self):
        return self.construida.root

    def prova(self, pos: int) -> bytes:
        return self.construida.proof(pos)


class Roteiro:
    """Monta os passos de um cenário e confere cada um no modelo enquanto monta."""

    def __init__(self, nome: str, conjunto: int, formato: int, executavel: str, pasta: Path,
                 blobs: Dict[str, str], validas: set):
        self.nome, self.conjunto, self.formato = nome, conjunto, formato
        self.a = Assinante(conjunto, executavel, pasta)
        self.blobs, self.validas = blobs, validas
        self.passos: List[Dict] = []
        self.estado: Optional[bytes] = None
        self.politica = self.montar_politica()
        self.t7 = {g: Arvore(formato, 7, MODULOS_7, COMPONENTES_7, g) for g in (2, 3)}
        self.t3 = Arvore(formato, 3, MODULOS_3, [COMPONENTE] * 5, 3)

    def montar_politica(self, chave_da_autoridade_1: str = "autoridade 1", arvores_da_2=(3,),
                        nomes_nvidia=NOMES_NVIDIA, padroes_nvidia=PADROES_NVIDIA) -> bytes:
        """AMPO v3: autoridade 1 com árvores 7 (NVIDIA) e 9 (IPU6); autoridade 2 com árvores_da_2 (ZFS)."""
        p = self.a.publica
        perm = vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_LOCKDOWN
        corpo = bytearray(b"AMPO" + bytes([3, self.conjunto]) + p("revogacao") + struct.pack(">Q", vr.VALIDADE_MAXIMA_PADRAO))
        corpo += vr.codificar_lista_nomes(NOMES_PRINCIPAIS)
        corpo += struct.pack(">I", 2)
        corpo += struct.pack(">I", 1) + p(chave_da_autoridade_1) + struct.pack(">I", 2)
        corpo += struct.pack(">IIQ", 7, COMPONENTE, perm) + vr.codificar_lista_nomes(nomes_nvidia) + vr.codificar_lista_padroes(padroes_nvidia)
        corpo += struct.pack(">IIQ", 9, COMPONENTE, perm) + vr.codificar_lista_nomes(NOMES_PACOTE_9) + vr.codificar_lista_padroes(PADROES_IPU6)
        corpo += struct.pack(">I", 2) + p("autoridade 2") + struct.pack(">I", len(arvores_da_2))
        for a in arvores_da_2:
            nomes = NOMES_ZFS if a == 3 else NOMES_NVIDIA
            corpo += struct.pack(">IIQ", a, COMPONENTE, perm) + vr.codificar_lista_nomes(nomes) + vr.codificar_lista_padroes(())
        return bytes(corpo)

    def blob(self, dados: bytes) -> str:
        ident = sha(dados)[:16]
        self.blobs[ident] = dados.hex()
        return ident

    # --- objetos assinados --------------------------------------------------------

    def tabela(self, versao: int, geracoes: Dict[int, int], assinante: str = "revogacao",
               expira_em: int = EXPIRA_REVOGACAO) -> bytes:
        corpo = struct.pack(">4sBQQI", b"AMRV", 1, versao, expira_em, len(geracoes))
        corpo += b"".join(struct.pack(">IQ", c, g) for c, g in sorted(geracoes.items()))
        return self.a.assinar(assinante, corpo)

    def manifesto(self, arvore: Arvore, versao: int, *, autoridade: int = 1, assinante: str = "",
                  permissoes: int = vr.ADM_CARGA_NORMAL, kernel: bytes = KERNEL, formato: int = 0,
                  niveis_a_mais: int = 0, expira_em: int = EXPIRA_MANIFESTO) -> bytes:
        raiz = arvore.raiz
        corpo = struct.pack(
            ">4sBIIQQ32sIB32sQ", b"AMMF", formato or self.formato, arvore.ident, autoridade,
            versao, expira_em, kernel, len(arvore.modulos), raiz.levels + niveis_a_mais, raiz.hash, permissoes,
        )
        return self.a.assinar(assinante or f"autoridade {autoridade}", corpo)

    def declaracao(self, modulo: bytes, versao: int = 1, geracao: int = 2, publicacao: bytes = PUBLICACAO,
                   expira_em: int = EXPIRA_MANIFESTO, permissoes: int = vr.ADM_CARGA_NORMAL) -> bytes:
        corpo = corpo_declaracao_modulo(9, 1, versao, expira_em, KERNEL, permissoes,
                                        publicacao, COMPONENTE, geracao, modulo)
        return self.a.assinar("autoridade 1", corpo)

    # --- passos ---------------------------------------------------------------------

    def passo(self, nome: str, motivo: str, comando: str, politica: Optional[bytes] = None, **campos) -> None:
        passo = {"nome": nome, "comando": comando, "politica": self.blob(politica or self.politica)}
        for campo, valor in campos.items():
            passo[campo] = self.blob(valor) if isinstance(valor, bytes) else valor
        linha, novo, conferencias = executar_passo(passo, self.blobs, self.estado, self.validas | self.a.validas,
                                                   self.formato)
        if linha.split()[0] != motivo:
            raise AssertionError(f"{self.nome}, {nome}: o modelo deu {linha}, o caso pede {motivo}")
        self.estado = novo
        passo.update(esperado=linha, estado=sha(novo) if novo is not None else None, ml_dsa=conferencias)
        self.passos.append(passo)

    def gerir(self, nome: str, motivo: str, comando: str, tabela: bytes, *, agora: int = AGORA, **campos) -> None:
        self.passo(nome, motivo, comando, tabela=tabela, agora=agora, **campos)

    def registrar(self, nome: str, motivo: str, manifesto: bytes, *, kernel: bytes = KERNEL,
                  politica: Optional[bytes] = None, agora: int = AGORA) -> None:
        self.passo(nome, motivo, "registrar", politica, kernel=kernel.hex(), manifesto=manifesto, agora=agora)

    def complementar(self, nome: str, motivo: str, manifesto: bytes, arvore: Arvore, pos: int, *,
                     modulo: Optional[bytes] = None, prova: Optional[bytes] = None, geracao: Optional[int] = None,
                     kernel: bytes = KERNEL, politica: Optional[bytes] = None,
                     agora: int = AGORA, contexto: int = 0, arquivo: Optional[str] = None) -> None:
        modulo = arvore.modulos[pos] if modulo is None else modulo
        self.passo(nome, motivo, "complementar", politica, kernel=kernel.hex(), manifesto=manifesto,
                   componente=arvore.componentes[pos], geracao=arvore.geracao if geracao is None else geracao,
                   modulo=modulo, prova=arvore.prova(pos) if prova is None else prova,
                   agora=agora, contexto=contexto, arquivo=arquivo or arquivo_do_modulo(modulo))

    def modulo_assinado(self, nome: str, motivo: str, declaracao: bytes, modulo: bytes,
                        kernel: bytes = KERNEL, agora: int = AGORA, contexto: int = 0,
                        arquivo: Optional[str] = None) -> None:
        self.passo(nome, motivo, "modulo-assinado", kernel=kernel.hex(), declaracao=declaracao,
                   modulo=modulo, agora=agora, contexto=contexto, arquivo=arquivo or arquivo_do_modulo(modulo))

    def documento(self) -> Dict:
        return {"nome": self.nome, "conjunto": self.conjunto, "formato": self.formato, "passos": self.passos}


def completo(r: Roteiro) -> None:
    """Todos os motivos, exceto ERRO_CRIPTOGRAFICO e ERRO_PERSISTENCIA, e os 5 comandos."""
    t7, t7g3, t3 = r.t7[2], r.t7[3], r.t3
    man = r.manifesto(t7, 2)

    r.gerir("tabela inicial de outro assinante", vr.ASSINATURA_INVALIDA, "iniciar",
            r.tabela(1, {COMPONENTE: 1}, assinante="autoridade 1"))
    r.gerir("tabela inicial expirada", vr.REVOGACAO_EXPIRADA, "iniciar",
            r.tabela(1, {COMPONENTE: 1}, expira_em=AGORA - 1))
    r.gerir("tabela inicial", vr.OK, "iniciar", r.tabela(1, {COMPONENTE: 1}))
    r.gerir("iniciar de novo", vr.ESTADO_EXISTENTE, "iniciar", r.tabela(1, {COMPONENTE: 1}))

    # Linha de base: assinatura por módulo.
    r.modulo_assinado("linha de base aceita", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.modulo_assinado("linha de base, mesma declaração", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.modulo_assinado("linha de base, outro módulo da publicação", vr.OK, r.declaracao(MODULOS_9[1]), MODULOS_9[1])
    r.modulo_assinado("linha de base, módulo alterado", vr.ENOKEY, r.declaracao(MODULOS_9[0]),
                      montar_modulo_elf("ipu6-a", payload=b"alterado"))
    r.modulo_assinado("linha de base, outra publicação com a mesma versão", vr.ROLLBACK,
                      r.declaracao(MODULOS_9[0], publicacao=bytes(32)), MODULOS_9[0])
    r.modulo_assinado("linha de base, kernel de outro sistema", vr.KERNEL_INCOMPATIVEL,
                      r.declaracao(MODULOS_9[0]), MODULOS_9[0], kernel=OUTRO_KERNEL)

    # Registro antecipado (`registrar`) e reaproveitamento do comprovante na rota complementar.
    r.registrar("registrar manifesto v2 na instalação", vr.OK, man)
    r.complementar("primeiro módulo após registrar reaproveita comprovante", vr.OK, man, t7, 0)
    r.complementar("segundo módulo reaproveita comprovante", vr.OK, man, t7, 1)
    r.complementar("outro módulo da árvore", vr.OK, man, t7, 3)
    r.complementar("componente sem autorização", vr.COMPONENTE_NAO_AUTORIZADO, man, t7, 4)

    # R2: assinatura, autoridade, árvore ambígua, formato e kernel.
    forjado = r.manifesto(t7, 3)
    r.complementar("assinatura alterada", vr.ASSINATURA_INVALIDA, forjado[:-1] + bytes([forjado[-1] ^ 1]), t7, 0)
    r.complementar("assinado pela chave de outra autoridade", vr.ASSINATURA_INVALIDA,
                   r.manifesto(t7, 3, assinante="autoridade 2"), t7, 0)
    r.complementar("autoridade sem a árvore", vr.AUTORIDADE_NAO_AUTORIZADA, r.manifesto(t7, 3, autoridade=2), t7, 0)
    r.complementar("autoridade fora da política", vr.AUTORIDADE_NAO_AUTORIZADA,
                   r.manifesto(t7, 3, autoridade=5, assinante="autoridade 1"), t7, 0)
    sem_dono = Arvore(r.formato, 8, MODULOS_7, COMPONENTES_7, 2)
    r.complementar("árvore sem dono na política", vr.AUTORIDADE_NAO_AUTORIZADA, r.manifesto(sem_dono, 1), sem_dono, 0)
    r.complementar("árvore com duas autoridades", vr.AUTORIDADE_NAO_AUTORIZADA, man, t7, 0,
                   politica=r.montar_politica(arvores_da_2=(3, 7)))
    principal = Arvore(r.formato, 0, MODULOS_7, COMPONENTES_7, 2)
    r.complementar("manifesto com a árvore da imagem", vr.FORMATO_INVALIDO, r.manifesto(principal, 3),
                   principal, 0)
    r.complementar("kernel de outro sistema", vr.KERNEL_INCOMPATIVEL, man, t7, 0, kernel=OUTRO_KERNEL)
    r.complementar("manifesto do outro formato", vr.FORMATO_INVALIDO, r.manifesto(t7, 3, formato=3 - r.formato), t7, 0)

    # R3: relógio monotônico, expiração e versão.
    r.complementar("relógio regressivo", vr.RELOGIO_REGRESSIVO, man, t7, 0, agora=AGORA - 1)
    r.complementar("tabela de revogação expirada na carga", vr.REVOGACAO_EXPIRADA, man, t7, 0,
                   agora=EXPIRA_REVOGACAO + 1)
    r.complementar("manifesto expirado", vr.MANIFESTO_EXPIRADO,
                   r.manifesto(t7, 3, expira_em=AGORA - 1), t7, 0)
    r.complementar("versão antiga", vr.ROLLBACK, r.manifesto(t7, 1), t7, 0)
    r.complementar("outro manifesto com a mesma versão", vr.ROLLBACK,
                   r.manifesto(t7, 2, permissoes=vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_LOCKDOWN), t7, 0)

    # R4 e R5: estrutura e caminho de Merkle.
    r.complementar("prova curta", vr.ENOPKG, man, t7, 0, prova=t7.prova(0)[:-32])
    r.complementar("módulo alterado", vr.ENOKEY, man, t7, 2,
                   modulo=montar_modulo_elf("nvidia-uvm", payload=b"adulterado"))
    r.complementar("prova de outra árvore", vr.ENOKEY, man, t7, 1, modulo=t3.modulos[1], prova=t3.prova(1))
    r.complementar("posição fora da faixa", vr.POSICAO_INVALIDA, man, t7, 0,
                   prova=struct.pack(">I", len(t7.modulos)) + t7.prova(4)[4:])
    r.complementar("profundidade errada no manifesto", vr.FORMATO_INVALIDO,
                   r.manifesto(t7, 3, niveis_a_mais=1), t7, 0, prova=t7.prova(0) + bytes(32))
    r.complementar("geração declarada diferente da folha", vr.ENOKEY, man, t7, 0, geracao=3)

    # R7: vínculo ELF (ataque do ext4) e máscara de admissão pré-carga.
    t7_ext4 = Arvore(r.formato, 7, [MODULO_EXT4], [COMPONENTE], 2)
    r.complementar("ext4 publicado pela autoridade nvidia", vr.NOME_MODULO_NAO_AUTORIZADO,
                   r.manifesto(t7_ext4, 3), t7_ext4, 0)
    r.complementar("permissão acima da autorizada", vr.PERMISSAO_NEGADA,
                   r.manifesto(t7, 3, permissoes=vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_POS_BOOT), t7, 0)
    r.complementar("carga em lockdown sem bit no manifesto", vr.PERMISSAO_NEGADA,
                   man, t7, 0, contexto=vr.CTX_LOCKDOWN)

    # R6: revogação.
    r.gerir("tabela nova", vr.OK, "revogar", r.tabela(2, {COMPONENTE: 3}))
    r.gerir("mesma tabela", vr.OK, "revogar", r.tabela(2, {COMPONENTE: 3}))
    r.gerir("outra tabela com a mesma versão", vr.ROLLBACK, "revogar", r.tabela(2, {COMPONENTE: 4}))
    r.gerir("tabela antiga", vr.ROLLBACK, "revogar", r.tabela(1, {COMPONENTE: 1}))
    r.gerir("tabela que reduz o mínimo", vr.REVOGACAO_REGRESSIVA, "revogar", r.tabela(3, {COMPONENTE: 2}))
    r.gerir("tabela que tira o componente", vr.REVOGACAO_REGRESSIVA, "revogar", r.tabela(3, {}))
    r.gerir("tabela de outro assinante", vr.ASSINATURA_INVALIDA, "revogar",
            r.tabela(3, {COMPONENTE: 3}, assinante="autoridade 1"))
    r.complementar("geração revogada", vr.REVOGADO, man, t7, 0)
    r.modulo_assinado("linha de base, geração revogada", vr.REVOGADO, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    man3 = r.manifesto(t7g3, 3)
    r.complementar("geração nova", vr.OK, man3, t7g3, 0)
    r.complementar("geração revogada depois da versão nova", vr.ROLLBACK, man, t7, 0)

    # O comprovante fica preso à chave: trocar a chave na política obriga a conferir de novo.
    nova = r.montar_politica("autoridade 1 nova")
    r.complementar("chave trocada na política", vr.ASSINATURA_INVALIDA, man3, t7g3, 1, politica=nova)
    reassinado = r.manifesto(t7g3, 3, assinante="autoridade 1 nova")
    r.complementar("mesmo manifesto assinado pela chave nova", vr.OK, reassinado, t7g3, 1, politica=nova)
    r.complementar("de volta à chave antiga", vr.OK, man3, t7g3, 2)

    # Avanço de relógio e outra árvore/autoridade.
    t_novo = AGORA + 60
    r.modulo_assinado("linha de base, publicação nova", vr.OK,
                      r.declaracao(MODULOS_9[0], versao=2, geracao=3, publicacao=hashlib.sha256(b"2").digest()),
                      MODULOS_9[0], agora=t_novo)
    r.complementar("árvore de outra autoridade", vr.OK, r.manifesto(t3, 1, autoridade=2), t3, 1, agora=t_novo)

    # Revisão do PR #8: caminhos que o diferencial ainda não cobria.
    validade = vr.VALIDADE_MAXIMA_PADRAO
    r.complementar("comprovante reaproveitado mais tarde", vr.OK, man3, t7g3, 0, agora=t_novo + 100)
    t1 = t_novo + 100
    r.complementar("relógio depois do comprovante reaproveitado", vr.RELOGIO_REGRESSIVO, man3, t7g3, 0,
                   agora=t_novo + 50)
    r.complementar("módulo autorizado no arquivo ext4.ko", vr.NOME_MODULO_NAO_AUTORIZADO, man3, t7g3, 0,
                   agora=t1, arquivo="ext4.ko")
    r.complementar("carga pós-boot sem bit", vr.PERMISSAO_NEGADA, man3, t7g3, 0, agora=t1, contexto=vr.CTX_POS_BOOT)
    r.complementar("carga em lockdown e pós-boot sem bits", vr.PERMISSAO_NEGADA, man3, t7g3, 0, agora=t1,
                   contexto=vr.CTX_LOCKDOWN | vr.CTX_POS_BOOT)

    def arvore_de(modulo: bytes) -> Arvore:
        return Arvore(r.formato, 7, [modulo], [COMPONENTE], 3)

    for nome, motivo, modulo in (
        ("livepatch com valor N", vr.PERMISSAO_NEGADA,
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("livepatch=N",), payload=b"lp")),
        (".modinfo sem \\0 final", vr.FORMATO_INVALIDO,
         montar_modulo_elf("nvidia", licenca="GPL", sem_nul_final=True, payload=b"sem nul")),
        ("módulo sem licença exige o bit de proprietário", vr.PERMISSAO_NEGADA,
         montar_modulo_elf("nvidia", licenca=None, payload=b"sem licenca")),
    ):
        a = arvore_de(modulo)
        r.complementar(nome, motivo, r.manifesto(a, 4), a, 0, agora=t1)
    # Feedback da S4: alias= entra em modules.alias, que o modprobe consulta antes de modules.builtin.
    for nome, extra in (
        ("alias com o nome de um módulo do kernel", ("alias=ext4",)),
        ("alias fs-ext4, normalizado pelo kmod", ("alias=fs-ext4",)),
        ("alias de hardware de outro fabricante", ("alias=pci:v00008086d*sv*sd*bc*sc*i*",)),
        ("alias com curinga antes do fabricante", ("alias=pci:v*d*sv*sd*bc*sc*i*",)),
        ("alias que estende um padrão exato", ("alias=nvidia_modeset_extra",)),
        ("um alias bom e um ruim", ("alias=pci:v000010DEd*sv*sd*bc03sc00i00*", "alias=char-major-10-229")),
    ):
        a = arvore_de(montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=extra, payload=b"alias"))
        r.complementar(nome, vr.ALIAS_NAO_AUTORIZADO, r.manifesto(a, 4), a, 0, agora=t1)
    a_ext4 = arvore_de(MODULO_EXT4)
    r.complementar("sombrear ext4 sem o bit de substituição", vr.PERMISSAO_NEGADA, r.manifesto(a_ext4, 4), a_ext4, 0,
                   agora=t1, politica=r.montar_politica(nomes_nvidia=("ext4", *NOMES_NVIDIA)))
    r.complementar("manifesto com validade excessiva", vr.VALIDADE_EXCESSIVA,
                   r.manifesto(t7g3, 4, expira_em=t1 + validade + 1), t7g3, 0, agora=t1)

    r.registrar("registrar com kernel de outro sistema", vr.KERNEL_INCOMPATIVEL, r.manifesto(t7g3, 4),
                kernel=OUTRO_KERNEL, agora=t1)
    r.registrar("registrar manifesto expirado", vr.MANIFESTO_EXPIRADO, r.manifesto(t7g3, 4, expira_em=AGORA - 1),
                agora=t1)
    r.registrar("registrar versão antiga", vr.ROLLBACK, r.manifesto(t7, 1), agora=t1)
    r.registrar("registrar profundidade errada", vr.FORMATO_INVALIDO, r.manifesto(t7g3, 4, niveis_a_mais=1), agora=t1)

    publicacao_2 = hashlib.sha256(b"2").digest()
    r.modulo_assinado("linha de base, declaração expirada", vr.MANIFESTO_EXPIRADO,
                      r.declaracao(MODULOS_9[0], versao=3, geracao=3, expira_em=AGORA - 1), MODULOS_9[0], agora=t1)
    r.modulo_assinado("linha de base, relógio regressivo", vr.RELOGIO_REGRESSIVO,
                      r.declaracao(MODULOS_9[0], versao=2, geracao=3, publicacao=publicacao_2), MODULOS_9[0], agora=AGORA)
    r.modulo_assinado("linha de base, ext4", vr.NOME_MODULO_NAO_AUTORIZADO,
                      r.declaracao(MODULO_EXT4, versao=3, geracao=3), MODULO_EXT4, agora=t1)
    r.modulo_assinado("linha de base, arquivo ext4.ko", vr.NOME_MODULO_NAO_AUTORIZADO,
                      r.declaracao(MODULOS_9[0], versao=2, geracao=3, publicacao=publicacao_2), MODULOS_9[0],
                      agora=t1, arquivo="ext4.ko")
    mod_alias = montar_modulo_elf("ipu6_a", licenca="GPL", extra_modinfo=("alias=ext4",), payload=b"alias ext4")
    r.modulo_assinado("linha de base, alias de módulo do kernel", vr.ALIAS_NAO_AUTORIZADO,
                      r.declaracao(mod_alias, versao=3, geracao=3), mod_alias, agora=t1)
    r.modulo_assinado("linha de base, validade excessiva", vr.VALIDADE_EXCESSIVA,
                      r.declaracao(MODULOS_9[0], versao=3, geracao=3, expira_em=t1 + validade + 1), MODULOS_9[0],
                      agora=t1)

    r.gerir("revogar com relógio regressivo", vr.RELOGIO_REGRESSIVO, "revogar", r.tabela(3, {COMPONENTE: 3}),
            agora=AGORA)
    r.gerir("revogar com tabela expirada", vr.REVOGACAO_EXPIRADA, "revogar",
            r.tabela(3, {COMPONENTE: 3}, expira_em=AGORA - 1), agora=t1)
    r.gerir("revogar com validade excessiva", vr.VALIDADE_EXCESSIVA, "revogar",
            r.tabela(3, {COMPONENTE: 3}, expira_em=t1 + validade + 1), agora=t1)

    be = arvore_de(montar_modulo_elf("nvidia-drm", licenca="Dual BSD/GPL", elf32=True, big_endian=True))
    r.complementar("ELF32 big-endian", vr.OK, r.manifesto(be, 4), be, 0, agora=t1)
    ok_alias = arvore_de(montar_modulo_elf(
        "nvidia", licenca="GPL", payload=b"alias ok",
        extra_modinfo=("alias=pci:v000010DEd*sv*sd*bc03sc00i00*", "alias=pci:v000010DEd00001C03sv*sd*bc*sc*i*",
                       "alias=nvidia-modeset")))
    r.complementar("aliases cobertos pelo padrão do fabricante", vr.OK, r.manifesto(ok_alias, 5), ok_alias, 0, agora=t1)
    so_this = arvore_de(montar_modulo_elf(None, nome_this_module="nvidia", licenca="GPL", payload=b"so this"))
    man_this = r.manifesto(so_this, 6)
    r.complementar("nome só em this_module", vr.OK, man_this, so_this, 0, agora=t1)
    r.complementar("tabela do estado expira exatamente agora", vr.OK, man_this, so_this, 0, agora=EXPIRA_REVOGACAO)


def curto(r: Roteiro) -> None:
    """Os caminhos principais, para os outros conjuntos ML-DSA."""
    t7, t7g3 = r.t7[2], r.t7[3]
    man = r.manifesto(t7, 2)
    r.gerir("tabela inicial", vr.OK, "iniciar", r.tabela(1, {COMPONENTE: 1}))
    r.modulo_assinado("linha de base aceita", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.registrar("registrar manifesto", vr.OK, man)
    r.complementar("manifesto aceito via comprovante", vr.OK, man, t7, 0)
    r.complementar("mesmo manifesto, comprovante reaproveitado", vr.OK, man, t7, 1)
    forjado = r.manifesto(t7, 3)
    r.complementar("assinatura alterada", vr.ASSINATURA_INVALIDA, forjado[:-1] + bytes([forjado[-1] ^ 1]), t7, 0)
    r.gerir("tabela nova", vr.OK, "revogar", r.tabela(2, {COMPONENTE: 3}))
    r.complementar("geração revogada", vr.REVOGADO, man, t7, 0)
    r.complementar("geração nova", vr.OK, r.manifesto(t7g3, 3), t7g3, 0)


# (nome, conjunto ML-DSA, formato do manifesto, roteiro)
CENARIOS = [
    ("completo, ML-DSA-44, formato 1", 44, 1, completo),
    ("completo, ML-DSA-44, formato 2", 44, 2, completo),
    ("curto, ML-DSA-65, formato 1", 65, 1, curto),
    ("curto, ML-DSA-87, formato 2", 87, 2, curto),
]


def documento(executavel: str) -> str:
    blobs: Dict[str, str] = {}
    validas: set = set()
    cenarios = []
    with tempfile.TemporaryDirectory() as pasta:
        for nome, conjunto, formato, roteiro in CENARIOS:
            r = Roteiro(nome, conjunto, formato, executavel, Path(pasta), blobs, validas)
            roteiro(r)
            validas |= r.a.validas
            cenarios.append(r.documento())
    dados = {
        "formato": 2,
        "descricao": "Cenários do verificador de várias raízes (spec v2): cada passo é uma chamada ao verificador "
                     "sobre o estado deixado pelo passo anterior. Gerado por "
                     "python3 -m tools.gerar_vetores_varias_raizes --gravar.",
        "assinaturas_validas": sorted(validas),
        "cenarios": cenarios,
        "blobs": dict(sorted(blobs.items())),
    }
    return json.dumps(dados, ensure_ascii=False, indent=1) + "\n"


def resumo(texto: str) -> str:
    dados = json.loads(texto)
    motivos = Counter(p["esperado"].split()[0] for c in dados["cenarios"] for p in c["passos"])
    passos = sum(len(c["passos"]) for c in dados["cenarios"])
    return (f"{len(dados['cenarios'])} cenários, {passos} passos, {len(motivos)} motivos diferentes, "
            f"{len(dados['assinaturas_validas'])} assinaturas válidas, {len(texto) // 1024} KiB")


def main() -> int:
    executavel = achar_openssl()
    if executavel is None:
        print("sem OpenSSL 3.5 ou mais novo: os vetores não foram regenerados")
        return 0
    texto = documento(executavel)
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(texto, encoding="utf-8")
    print(resumo(texto))
    return 0


if __name__ == "__main__":
    sys.exit(main())
