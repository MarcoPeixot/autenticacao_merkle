"""Ataques contra o modelo de várias raízes, na versão completa e nas enfraquecidas.

Cada ataque parte de um estado honesto (árvore 7 da autoridade 1 já aceita na
versão 2) e tenta fazer o verificador aceitar o que não devia. Cada variante
desliga uma regra (``sem R2`` a ``sem R7``). A extensão mínima da proposta
registra a raiz e consulta a política, mas usa a folha do patch e não tem
versões nem revogação.

As assinaturas aqui são de brinquedo (um hash da chave e da mensagem, com o
tamanho do ML-DSA-44): o que está em teste é a lógica das regras. As assinaturas
ML-DSA de verdade entram nos vetores compartilhados (``vectors/varias-raizes.json``).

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
from ref.merkle import MerkleTree
from tools.conjuntos import ArvoreComEnderecos, folha_complementar

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "variantes-varias-raizes.md"
CONJUNTO = 44
CHAVE, ASSINATURA = vr.CONJUNTOS[CONJUNTO]
KERNEL = hashlib.sha256(b"kernel das variantes").digest()
COMPONENTE = 42
MODULOS_7 = [b"primeiro", b"segundo", b"terceiro", b"quarto", b"quinto"]
# Mesmo número de folhas da árvore 7: a prova tem o tamanho certo e só a R3 decide.
MODULOS_3 = [b"outro um", b"outro dois", b"outro tres", b"outro quatro", b"outro cinco"]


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


def politica(b: Brinquedo, arvores: Dict[int, Tuple[int, ...]]) -> bytes:
    saida = b"AMPO" + bytes([1, CONJUNTO]) + b.publica("revogacao") + struct.pack(">I", len(arvores))
    for autoridade in sorted(arvores):
        lista = sorted(arvores[autoridade])
        saida += struct.pack(">I", autoridade) + b.publica(f"autoridade {autoridade}") + struct.pack(">I", len(lista))
        saida += b"".join(struct.pack(">IIQ", a, COMPONENTE, 3) for a in lista)
    return saida


def tabela(b: Brinquedo, versao: int, geracoes: Dict[int, int]) -> bytes:
    corpo = struct.pack(">4sBQI", b"AMRV", 1, versao, len(geracoes))
    corpo += b"".join(struct.pack(">IQ", c, g) for c, g in sorted(geracoes.items()))
    return b.assinar("revogacao", corpo)


def arvore(folha: str, enderecos: bool, id_arvore: int, geracao: int, mods: List[bytes]):
    if folha == "patch":
        return MerkleTree(mods)
    f = folha_complementar(id_arvore, COMPONENTE, geracao)
    return ArvoreComEnderecos(id_arvore, [f(i, m) for i, m in enumerate(mods)]) if enderecos else MerkleTree(mods, leaf_hash=f)


def manifesto(b: Brinquedo, enderecos: bool, construida, id_arvore: int, autoridade: int, versao: int,
              folhas: int, permissoes: int = 1, assinante: str = "") -> bytes:
    raiz = construida.root
    corpo = struct.pack(">4sBIIQ32sIB32sQ", b"AMMF", 2 if enderecos else 1, id_arvore, autoridade, versao,
                        KERNEL, folhas, raiz.levels, raiz.hash, permissoes)
    return b.assinar(assinante or f"autoridade {autoridade}", corpo)


class Cenario:
    """Estado honesto: tabela inicial aceita e a árvore 7 aceita na versão 2."""

    def __init__(self, sem, folha: str, enderecos: bool = False):
        self.b = Brinquedo()
        self.sem, self.folha, self.enderecos = sem, folha, enderecos
        self.politica = politica(self.b, {1: (7,), 2: (3,)})
        self.estado = vr.iniciar_estado(self.politica, tabela(self.b, 1, {}), valida=self.b.valida).estado_novo
        self.a7 = {g: arvore(folha, enderecos, 7, g, MODULOS_7) for g in (2, 3)}
        self.a3 = arvore(folha, enderecos, 3, 2, MODULOS_3)
        assert self.verificar(self.manifesto_7(2), 4).motivo == vr.OK

    def manifesto_7(self, versao: int, geracao: int = 2, **campos) -> bytes:
        return manifesto(self.b, self.enderecos, self.a7[geracao], 7, campos.pop("autoridade", 1), versao,
                         len(MODULOS_7), **campos)

    def verificar(self, man: bytes, pos: int, *, geracao: int = 2, prova: bytes = b"", modulo: bytes = b"",
                  kernel: bytes = KERNEL, gravar: bool = True) -> vr.Decisao:
        prova = prova or self.a7[geracao].proof(pos)
        decisao = vr.verificar_complementar(
            self.politica, self.estado, kernel, man, COMPONENTE, geracao, modulo or MODULOS_7[pos], prova,
            valida=self.b.valida, enderecos=self.enderecos, sem=self.sem, folha=self.folha)
        if gravar and decisao.estado_novo:
            self.estado = decisao.estado_novo
        return decisao


def forjada(c: Cenario) -> str:
    man = c.manifesto_7(3)
    return c.verificar(man[:-1] + bytes([man[-1] ^ 1]), 0).motivo


def fora_da_arvore(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3, autoridade=2), 0).motivo


def outra_arvore(c: Cenario) -> str:
    # Um módulo da árvore 3, com a prova da árvore 3, apresentado com o manifesto da árvore 7.
    return c.verificar(c.manifesto_7(3), 1, prova=c.a3.proof(1), modulo=MODULOS_3[1]).motivo


def modulo_alterado(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3), 2, modulo=b"terceiro, com uma porta dos fundos").motivo


def permissao(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3, permissoes=9), 0).motivo


def versao_antiga(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(1), 0).motivo


def mesma_versao(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(2, permissoes=3), 0).motivo


def revogada(c: Cenario) -> str:
    nova = vr.atualizar_revogacao(c.politica, c.estado, tabela(c.b, 2, {COMPONENTE: 3}), valida=c.b.valida)
    c.estado = nova.estado_novo
    return c.verificar(c.manifesto_7(2), 0).motivo


def geracao_falsa(c: Cenario) -> str:
    # Módulo da geração 2, já revogada, apresentado como se fosse da geração 3.
    nova = vr.atualizar_revogacao(c.politica, c.estado, tabela(c.b, 2, {COMPONENTE: 3}), valida=c.b.valida)
    c.estado = nova.estado_novo
    return c.verificar(c.manifesto_7(2), 0, geracao=3, prova=c.a7[2].proof(0)).motivo


def posicao(c: Cenario) -> str:
    prova = struct.pack(">I", len(MODULOS_7)) + c.a7[2].proof(4)[4:]
    return c.verificar(c.manifesto_7(2), 4, prova=prova).motivo


def kernel(c: Cenario) -> str:
    return c.verificar(c.manifesto_7(3), 0, kernel=bytes(32)).motivo


# (ataque, violação, regra que deveria barrar, função)
ATAQUES: List[Tuple[str, str, str, Callable[[Cenario], str]]] = [
    ("Manifesto com assinatura forjada", "V1", "R2", forjada),
    ("Kernel de outro sistema", "V1", "R2", kernel),
    ("Autoridade assina a árvore de outra", "V1", "R2", fora_da_arvore),
    ("Módulo alterado", "V1", "R3", modulo_alterado),
    ("Prova de uma árvore com o manifesto de outra", "V1", "R3", outra_arvore),
    ("Posição fora da faixa", "V1", "R7", posicao),
    ("Permissão acima da autorizada", "V2", "R4", permissao),
    ("Versão antiga", "V3", "R5", versao_antiga),
    ("Outro manifesto com a mesma versão", "V3", "R5", mesma_versao),
    ("Geração revogada", "V3", "R6", revogada),
    ("Geração revogada declarada como nova", "V3", "R3 e R6", geracao_falsa),
]


def matriz(enderecos: bool = False) -> Dict[Tuple[str, str], str]:
    """(ataque, variante) -> motivo da decisão."""
    saida = {}
    for nome, sem, folha in vr.lista_de_variantes():
        for ataque, _, _, funcao in ATAQUES:
            saida[(ataque, nome)] = funcao(Cenario(sem, folha, enderecos))
    return saida


def relatorio(resultado: Dict[Tuple[str, str], str]) -> str:
    variantes = [nome for nome, _, _ in vr.lista_de_variantes()]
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
    # O texto abaixo descreve a matriz atual; tests/test_varias_raizes.py confere que ela não mudou.
    return (
        "# Ataques contra as variantes do modelo de várias raízes\n\n"
        "Gerado por `python3 -m tools.variantes_varias_raizes --gravar`. Cada célula é a decisão "
        "do modelo em Python (`ref/varias_raizes.py`) para o ataque da linha, na variante da coluna. "
        "**aceita** quer dizer que o ataque passou. As duas compilações (padrão e com endereços) "
        "dão as mesmas decisões.\n\n"
        "Todos os ataques partem do mesmo estado: a árvore 7 da autoridade 1 já foi aceita na versão 2. "
        "A extensão mínima registra a raiz e consulta a política, mas usa a folha do patch e não "
        "tem versões nem revogação. As outras variantes desligam uma regra cada. As assinaturas são "
        "de brinquedo, porque o que está em teste é a lógica das regras; as de ML-DSA estão nos "
        "vetores de `vectors/varias-raizes.json`.\n\n"
        + relatorio(resultado) + "\n\n"
        "## O que a tabela mostra\n\n"
        f"- A versão completa recusa os {len(ATAQUES)} ataques.\n"
        f"- A extensão mínima aceita {len(aceitos(resultado, 'extensão mínima'))}: as duas voltas de versão, "
        "a geração revogada e a geração revogada declarada como nova. Ela não guarda versões nem tem tabela de revogação.\n"
        "- A R3 é a única que barra o módulo alterado, a prova de outra árvore e a geração declarada "
        "falsa. Sem ela a geração deixa de estar presa à folha, e a R6 compara um número que o atacante escolhe.\n"
        "- Sem a R7, nenhum ataque passa: a posição fora da faixa cai na R3, porque a posição está na "
        "folha. Sem a R2, a autoridade que assina a árvore de outra cai na R4, porque ela não tem "
        "autorização para a árvore. São defesas em profundidade, como nas mutações do verificador em C.\n"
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
