"""Ataques contra o modelo de várias raízes, na versão completa e nas enfraquecidas.

Cada ataque parte de um estado honesto (árvore 7 da autoridade 1 já aceita na
versão 2) e tenta fazer o verificador aceitar o que não devia. Cada variante
desliga uma regra na ordem atual da especificação (``sem R2`` a ``sem R7``).
A extensão mínima da proposta inicial registra a raiz e consulta a política,
mas usa a folha do patch e não tem versões/expiração (R3), revogação (R6) nem
vínculo de nome ELF no componente.

Uso, a partir da raiz do repositório:

    python3 -m tools.variantes_varias_raizes            # tabela no terminal
    python3 -m tools.variantes_varias_raizes --gravar   # também grava em docs/
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path
from typing import Callable, Dict, List, Tuple

from ref import varias_raizes as vr
from ref.elf_modulo import arquivo_do_modulo, montar_modulo_elf
from ref.merkle import MerkleTree
from tools.conjuntos import ArvoreComEnderecos, folha_complementar

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "variantes-varias-raizes.md"
CONJUNTO = 44
CHAVE, ASSINATURA = vr.CONJUNTOS[CONJUNTO]
KERNEL = vr.calcular_id_kernel(
    b"7.0.0-43-generic SMP preempt mod_unload modversions ",
    hashlib.sha1(b"vmlinux variantes").digest(),
    13,
    hashlib.sha256(b"raiz principal variantes").digest(),
)
OUTRO_KERNEL = vr.calcular_id_kernel(
    b"6.12.0-generic SMP ",
    hashlib.sha1(b"vmlinux variantes").digest(),
    13,
    hashlib.sha256(b"raiz principal variantes").digest(),
)
COMPONENTE = 42
AGORA = 1_765_000_000
EXPIRA_MANIFESTO = AGORA + 30 * 86400
EXPIRA_REVOGACAO = AGORA + 7 * 86400

NOMES_NVIDIA = ("nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_peermem", "nvidia_uvm")
PADROES_NVIDIA = ("nvidia_modeset", "pci:v000010DE*")
NOMES_ZFS = ("nvidia", "nvidia_drm", "zfs_c", "zfs_d", "zfs_e")
NOMES_PRINCIPAIS = ("ext4", "nvme", "xfs")

MODULOS_7 = [montar_modulo_elf(n, licenca="Dual MIT/GPL", payload=f"nv:{n}".encode()) for n in NOMES_NVIDIA]
# Mesmo número de folhas da árvore 7: a prova tem o tamanho certo e só R5 decide.
MODULOS_3 = [montar_modulo_elf(n, licenca="GPL", payload=f"zfs:{n}".encode()) for n in NOMES_ZFS]
MODULO_EXT4 = montar_modulo_elf("ext4", licenca="GPL", payload=b"ext4 malicioso")


class Brinquedo:
    """Chaves e assinaturas de brinquedo, com os tamanhos do ML-DSA-44."""

    def __init__(self):
        self.valida = vr.Assinaturas()

    @staticmethod
    def publica(nome: str) -> bytes:
        return (hashlib.sha256(nome.encode()).digest() * (CHAVE // 32 + 1))[:CHAVE]

    def assinar(self, nome: str, corpo: bytes) -> bytes:
        publica = self.publica(nome)
        assinatura = (hashlib.sha256(b"assinatura" + publica + corpo).digest() * (ASSINATURA // 32 + 1))[:ASSINATURA]
        self.valida.registrar(CONJUNTO, publica, corpo, assinatura)
        return corpo + assinatura


def politica(b: Brinquedo, arvores: Dict[int, Tuple[int, ...]],
             permissoes: int = vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_LOCKDOWN, nomes_7=NOMES_NVIDIA,
             padroes_7=PADROES_NVIDIA) -> bytes:
    saida = bytearray(b"AMPO" + bytes([3, CONJUNTO]) + b.publica("revogacao") + struct.pack(">Q", vr.VALIDADE_MAXIMA_PADRAO))
    saida += vr.codificar_lista_nomes(NOMES_PRINCIPAIS)
    saida += struct.pack(">I", len(arvores))
    for autoridade in sorted(arvores):
        lista = sorted(arvores[autoridade])
        saida += struct.pack(">I", autoridade) + b.publica(f"autoridade {autoridade}") + struct.pack(">I", len(lista))
        for a in lista:
            nomes = nomes_7 if a == 7 else NOMES_ZFS
            saida += struct.pack(">IIQ", a, COMPONENTE, permissoes) + vr.codificar_lista_nomes(nomes) + vr.codificar_lista_padroes(padroes_7 if a == 7 else ())
    return bytes(saida)


def tabela(b: Brinquedo, versao: int, geracoes: Dict[int, int], expira_em: int = EXPIRA_REVOGACAO) -> bytes:
    corpo = struct.pack(">4sBQQI", b"AMRV", 1, versao, expira_em, len(geracoes))
    corpo += b"".join(struct.pack(">IQ", c, g) for c, g in sorted(geracoes.items()))
    return b.assinar("revogacao", corpo)


def arvore(folha: str, enderecos: bool, id_arvore: int, geracao: int, mods: List[bytes]):
    if folha == "patch":
        return MerkleTree(mods)
    f = folha_complementar(id_arvore, COMPONENTE, geracao)
    return ArvoreComEnderecos(id_arvore, [f(i, m) for i, m in enumerate(mods)]) if enderecos else MerkleTree(mods, leaf_hash=f)


def manifesto(b: Brinquedo, enderecos: bool, construida, id_arvore: int, autoridade: int, versao: int,
              folhas: int, permissoes: int = vr.ADM_CARGA_NORMAL, assinante: str = "",
              expira_em: int = EXPIRA_MANIFESTO) -> bytes:
    raiz = construida.root
    corpo = struct.pack(">4sBIIQQ32sIB32sQ", b"AMMF", 2 if enderecos else 1, id_arvore, autoridade, versao,
                        expira_em, KERNEL, folhas, raiz.levels, raiz.hash, permissoes)
    return b.assinar(assinante or f"autoridade {autoridade}", corpo)


class Cenario:
    """Estado honesto: tabela inicial aceita e a árvore 7 aceita na versão 2."""

    def __init__(self, sem, folha: str, sem_nome_elf: bool, enderecos: bool = False):
        self.b = Brinquedo()
        self.sem, self.folha, self.sem_nome_elf, self.enderecos = sem, folha, sem_nome_elf, enderecos
        self.politica = politica(self.b, {1: (7,), 2: (3,)})
        self.estado = vr.iniciar_estado(self.politica, tabela(self.b, 1, {}), AGORA, valida=self.b.valida).estado_novo
        self.a7 = {g: arvore(folha, enderecos, 7, g, MODULOS_7) for g in (2, 3)}
        self.a3 = arvore(folha, enderecos, 3, 2, MODULOS_3)
        assert self.verificar(self.manifesto_7(2), 4).motivo == vr.OK

    def manifesto_7(self, versao: int, geracao: int = 2, **campos) -> bytes:
        return manifesto(self.b, self.enderecos, self.a7[geracao], 7, campos.pop("autoridade", 1), versao,
                         len(MODULOS_7), **campos)

    def verificar(self, man: bytes, pos: int, *, geracao: int = 2, prova: bytes = b"", modulo: bytes = b"",
                  kernel: bytes = KERNEL, agora: int = AGORA, contexto: int = 0,
                  politica_custom: bytes = b"", gravar: bool = True, arquivo: bytes = b"") -> vr.Decisao:
        prova = prova or self.a7[geracao].proof(pos)
        modulo = modulo or MODULOS_7[pos]
        decisao = vr.verificar_complementar(
            politica_custom or self.politica, self.estado, kernel, man, COMPONENTE, geracao,
            modulo, prova, agora, contexto,
            valida=self.b.valida, enderecos=self.enderecos, sem=self.sem, folha=self.folha,
            sem_nome_elf=self.sem_nome_elf, arquivo=arquivo or arquivo_do_modulo(modulo).encode(),
        )
        if gravar and decisao.estado_novo:
            self.estado = decisao.estado_novo
        return decisao


def forjada(c: Cenario) -> str:
    man = c.manifesto_7(3)
    return c.verificar(man[:-1] + bytes([man[-1] ^ 1]), 0).motivo


def kernel(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3), 0, kernel=OUTRO_KERNEL).motivo


def fora_da_arvore(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3, autoridade=2), 0).motivo


def versao_antiga(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(1), 0).motivo


def mesma_versao(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(2, permissoes=vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_LOCKDOWN), 0).motivo


def manifesto_expirado(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3, expira_em=AGORA - 1), 0).motivo


def revogacao_expirada(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(2), 0, agora=EXPIRA_REVOGACAO + 1).motivo


def relogio_regressivo(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(2), 0, agora=AGORA - 1).motivo


def posicao(c: Cenario) -> str:
    prova = struct.pack(">I", len(MODULOS_7)) + c.a7[2].proof(4)[4:]
    return c.verificar(c.manifesto_7(2), 4, prova=prova).motivo


def modulo_alterado(c: Cenario) -> str:
    alterado = montar_modulo_elf("nvidia_modeset", licenca="Dual MIT/GPL", payload=b"porta dos fundos")
    return c.verificar(c.manifesto_7(3), 2, modulo=alterado).motivo


def outra_arvore(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3), 1, prova=c.a3.proof(1), modulo=MODULOS_3[1]).motivo


def revogada(c: Cenario) -> str:
    nova = vr.atualizar_revogacao(c.politica, c.estado, tabela(c.b, 2, {COMPONENTE: 3}), AGORA, valida=c.b.valida)
    c.estado = nova.estado_novo
    return c.verificar(c.manifesto_7(2), 0).motivo


def geracao_falsa(c: Cenario) -> str:
    nova = vr.atualizar_revogacao(c.politica, c.estado, tabela(c.b, 2, {COMPONENTE: 3}), AGORA, valida=c.b.valida)
    c.estado = nova.estado_novo
    return c.verificar(c.manifesto_7(2), 0, geracao=3, prova=c.a7[2].proof(0)).motivo


def permissao(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3, permissoes=vr.ADM_CARGA_NORMAL | vr.ADM_CARGA_POS_BOOT), 0).motivo


def lockdown_sem_permissao(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(2), 0, contexto=vr.CTX_LOCKDOWN).motivo


def ext4_na_nvidia(c: Cenario) -> str:
    a_ext4 = arvore(c.folha, c.enderecos, 7, 2, [MODULO_EXT4])
    man = manifesto(c.b, c.enderecos, a_ext4, 7, 1, 3, 1)
    return c.verificar(man, 0, prova=a_ext4.proof(0), modulo=MODULO_EXT4).motivo


# (ataque, violação, regra que deveria barrar na numeração atual, função)
def ext4_pelo_arquivo(c: Cenario) -> str:
    # Módulo com nome interno autorizado no arquivo ext4.ko: o depmod o escolheria no lugar do ext4.
    return c.verificar(c.manifesto_7(3), 0, arquivo=b"updates/ext4.ko").motivo


def _alias(c: Cenario, alias: str) -> str:
    # O modprobe consulta modules.alias antes de modules.builtin: um alias= escolhe o módulo que ele carrega.
    modulo = montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=(f"alias={alias}",), payload=b"alias")
    a = arvore(c.folha, c.enderecos, 7, 2, [modulo])
    man = manifesto(c.b, c.enderecos, a, 7, 1, 3, 1)
    return c.verificar(man, 0, prova=a.proof(0), modulo=modulo).motivo


def alias_de_modulo_do_kernel(c: Cenario) -> str:
    return _alias(c, "ext4")


def alias_de_outro_fabricante(c: Cenario) -> str:
    return _alias(c, "pci:v00008086d*sv*sd*bc*sc*i*")


ATAQUES: List[Tuple[str, str, str, Callable[[Cenario], str]]] = [
    ("Manifesto com assinatura forjada", "V1", "R2", forjada),
    ("Kernel de outro sistema", "V1", "R2", kernel),
    ("Autoridade assina a árvore de outra", "V1", "R2", fora_da_arvore),
    ("Versão antiga", "V3", "R3", versao_antiga),
    ("Outro manifesto com a mesma versão", "V3", "R3", mesma_versao),
    ("Congelamento: manifesto expirado", "V3", "R3", manifesto_expirado),
    ("Congelamento: tabela de revogação expirada", "V3", "R3", revogacao_expirada),
    ("Retrocesso do relógio", "V3", "R3", relogio_regressivo),
    ("Posição fora da faixa", "V1", "R4", posicao),
    ("Módulo alterado", "V1", "R5", modulo_alterado),
    ("Prova de uma árvore com o manifesto de outra", "V1", "R5", outra_arvore),
    ("Geração revogada", "V3", "R6", revogada),
    ("Geração revogada declarada como nova", "V3", "R5 e R6", geracao_falsa),
    ("Permissão acima da autorizada", "V2", "R7", permissao),
    ("Carga em lockdown sem permissão", "V2", "R7", lockdown_sem_permissao),
    ("Autoridade NVIDIA publica módulo ext4", "V2", "R7", ext4_na_nvidia),
    ("Módulo autorizado no arquivo ext4.ko", "V2", "R7", ext4_pelo_arquivo),
    ("Alias com o nome de um módulo do kernel", "V2", "R7", alias_de_modulo_do_kernel),
    ("Alias de hardware de outro fabricante", "V2", "R7", alias_de_outro_fabricante),
]


def matriz(enderecos: bool = False) -> Dict[Tuple[str, str], str]:
    """(ataque, variante) -> motivo da decisão."""
    saida = {}
    for nome, sem, folha, sem_nome_elf in vr.lista_de_variantes():
        for ataque, _, _, funcao in ATAQUES:
            saida[(ataque, nome)] = funcao(Cenario(sem, folha, sem_nome_elf, enderecos))
    return saida


def relatorio(resultado: Dict[Tuple[str, str], str]) -> str:
    variantes = [nome for nome, _, _, _ in vr.lista_de_variantes()]
    linhas = [
        "| Ataque | Violação | Regra | " + " | ".join(variantes) + " |",
        "| --- | --- | --- |" + " --- |" * len(variantes),
    ]
    for ataque, violacao, regra, _ in ATAQUES:
        celulas = []
        for nome in variantes:
            motivo = resultado[(ataque, nome)]
            celulas.append("**aceita**" if motivo == vr.OK else motivo)
        linhas.append(f"| {ataque} | {violacao} | {regra} | " + " | ".join(celulas) + " |")
    return "\n".join(linhas)


def aceitos(resultado: Dict[Tuple[str, str], str], variante: str) -> List[str]:
    return [a for a, _, _, _ in ATAQUES if resultado[(a, variante)] == vr.OK]


def documento(resultado: Dict[Tuple[str, str], str]) -> str:
    return (
        "# Ataques contra as variantes do modelo de várias raízes\n\n"
        "Gerado por `python3 -m tools.variantes_varias_raizes --gravar`. Cada célula é a decisão "
        "do modelo em Python (`ref/varias_raizes.py`) para o ataque da linha, na variante da coluna. "
        "**aceita** quer dizer que o ataque passou. As duas compilações (padrão e com endereços) "
        "dão as mesmas decisões. As regras seguem a numeração em ordem de aplicação de `spec/README.md` "
        "(R2 autenticação/kernel, R3 frescor/versão, R4 estrutura, R5 prova de Merkle, R6 revogação, "
        "R7 escopo ELF/admissão).\n\n"
        "Todos os ataques partem do mesmo estado: a árvore 7 da autoridade 1 (componente NVIDIA) já foi "
        "aceita na versão 2. A extensão mínima representa o desenho inicial da proposta: sem controle de "
        "versão/expiração (R3), sem revogação (R6), com folha do patch e sem vínculo de nome ELF nem de `alias=`.\n\n"
        + relatorio(resultado) + "\n\n"
        "## O que a tabela mostra\n\n"
        f"- A versão completa recusa todos os {len(ATAQUES)} ataques.\n"
        f"- A extensão mínima deixa passar {len(aceitos(resultado, 'extensão mínima'))} ataques: as duas "
        "voltas de versão, os três ataques temporais/congelamento, as duas formas de geração revogada e "
        "as duas formas de sombrear o `ext4`: um módulo chamado `ext4` publicado pela autoridade da NVIDIA "
        "e um módulo com nome interno autorizado gravado como `ext4.ko`, que o depmod escolheria pelo nome do arquivo; "
        "mais as duas de `alias=`: um alias com o nome de um módulo do kernel e um alias de hardware de outro fabricante.\n"
        "- A R5 é a única que barra o módulo alterado, a prova de outra árvore e a geração declarada "
        "falsa (sem ela a geração deixa de estar comprometida na folha e R6 compara um valor escolhido pelo atacante).\n"
        "- **Sem a R4 nenhum ataque passa:** a posição fora da faixa cai na R5 com `ENOKEY`, porque a "
        "posição completa de 32 bits entra no hash da folha. Da mesma forma, sem a R2 a autoridade que "
        "assina a árvore de outra ainda cai na R7 com `COMPONENTE_NAO_AUTORIZADO`. Ambas atuam como defesa "
        "em profundidade (e fornecem diagnósticos específicos antes de gastar hashes ou expor erros genéricos).\n"
    )


def main() -> int:
    padrao, enderecos = matriz(False), matriz(True)
    if padrao != enderecos:
        print("as duas compilações deram decisões diferentes")
        return 1
    print(relatorio(padrao))
    completa = aceitos(padrao, "completa")
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(documento(padrao), encoding="utf-8")
        print(f"\ngravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    if completa:
        print(f"\nA versão completa aceitou: {completa}")
        return 1
    print(f"\na versão completa recusa os {len(ATAQUES)} ataques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
