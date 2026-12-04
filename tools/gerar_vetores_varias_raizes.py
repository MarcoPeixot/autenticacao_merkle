"""Gera os vetores compartilhados de várias raízes (``vectors/varias-raizes.json``).

Cada cenário é uma sequência de chamadas ao verificador (``iniciar``,
``revogar``, ``complementar`` e ``modulo-assinado``) sobre um mesmo estado. Cada
passo traz a linha que o verificador tem de imprimir, o SHA-256 do arquivo de
estado depois do passo e quantas assinaturas ML-DSA ele confere.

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
from ref.merkle import MerkleTree
from tools.conjuntos import ArvoreComEnderecos, OpenSSL, achar_openssl, corpo_declaracao_modulo

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "vectors" / "varias-raizes.json"

KERNEL = hashlib.sha256(b"kernel dos vetores de varias raizes").digest()
OUTRO_KERNEL = hashlib.sha256(b"kernel de outro sistema").digest()
COMPONENTE = 42
MODULOS_7 = [b"rede: driver", b"rede: firmware", b"video: driver", b"video: modeset", b"som: driver"]
COMPONENTES_7 = [COMPONENTE] * 4 + [43]  # o último módulo é de um componente sem autorização
MODULOS_3 = [b"zfs: spl", b"zfs: zfs", b"zfs: icp", b"zfs: zcommon", b"zfs: zstd"]
MODULOS_9 = [b"pacote nove: a", b"pacote nove: b"]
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
                   else vr.iniciar_estado(b("politica"), b("tabela"), valida=contador))
    elif comando == "revogar":
        decisao = vr.atualizar_revogacao(b("politica"), estado, b("tabela"), valida=contador)
    elif comando == "complementar":
        decisao = vr.verificar_complementar(
            b("politica"), estado, bytes.fromhex(passo["kernel"]), b("manifesto"), passo["componente"],
            passo["geracao"], b("modulo"), b("prova"), valida=contador, enderecos=formato == 2)
    elif comando == "modulo-assinado":
        decisao = vr.verificar_modulo_assinado(
            b("politica"), estado, bytes.fromhex(passo["kernel"]), b("declaracao"), b("modulo"), valida=contador)
    else:
        raise ValueError(f"comando desconhecido: {comando}")
    novo = decisao.estado_novo if decisao.estado_novo is not None else estado
    return decisao.linha(tem_raiz=comando == "complementar"), novo, contador.vezes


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

    def montar_politica(self, chave_da_autoridade_1: str = "autoridade 1", arvores_da_2=(3,)) -> bytes:
        """Autoridade 1 com as árvores 7 e 9; autoridade 2 com ``arvores_da_2``. Todas no componente 42."""
        p = self.a.publica
        corpo = b"AMPO" + bytes([1, self.conjunto]) + p("revogacao") + struct.pack(">I", 2)
        corpo += struct.pack(">I", 1) + p(chave_da_autoridade_1) + struct.pack(">I", 2)
        corpo += struct.pack(">IIQ", 7, COMPONENTE, 3) + struct.pack(">IIQ", 9, COMPONENTE, 3)
        corpo += struct.pack(">I", 2) + p("autoridade 2") + struct.pack(">I", len(arvores_da_2))
        corpo += b"".join(struct.pack(">IIQ", a, COMPONENTE, 3) for a in arvores_da_2)
        return corpo

    def blob(self, dados: bytes) -> str:
        ident = sha(dados)[:16]
        self.blobs[ident] = dados.hex()
        return ident

    # --- objetos assinados --------------------------------------------------------

    def tabela(self, versao: int, geracoes: Dict[int, int], assinante: str = "revogacao") -> bytes:
        corpo = struct.pack(">4sBQI", b"AMRV", 1, versao, len(geracoes))
        corpo += b"".join(struct.pack(">IQ", c, g) for c, g in sorted(geracoes.items()))
        return self.a.assinar(assinante, corpo)

    def manifesto(self, arvore: Arvore, versao: int, *, autoridade: int = 1, assinante: str = "",
                  permissoes: int = 1, kernel: bytes = KERNEL, formato: int = 0, niveis_a_mais: int = 0) -> bytes:
        raiz = arvore.raiz
        corpo = struct.pack(">4sBIIQ32sIB32sQ", b"AMMF", formato or self.formato, arvore.ident, autoridade,
                            versao, kernel, len(arvore.modulos), raiz.levels + niveis_a_mais, raiz.hash, permissoes)
        return self.a.assinar(assinante or f"autoridade {autoridade}", corpo)

    def declaracao(self, modulo: bytes, versao: int = 1, geracao: int = 2, publicacao: bytes = PUBLICACAO) -> bytes:
        corpo = corpo_declaracao_modulo(9, 1, versao, KERNEL, 1, publicacao, COMPONENTE, geracao, modulo)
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

    def gerir(self, nome: str, motivo: str, comando: str, tabela: bytes, **campos) -> None:
        self.passo(nome, motivo, comando, tabela=tabela, **campos)

    def complementar(self, nome: str, motivo: str, manifesto: bytes, arvore: Arvore, pos: int, *,
                     modulo: Optional[bytes] = None, prova: Optional[bytes] = None, geracao: Optional[int] = None,
                     kernel: bytes = KERNEL, politica: Optional[bytes] = None) -> None:
        self.passo(nome, motivo, "complementar", politica, kernel=kernel.hex(), manifesto=manifesto,
                   componente=arvore.componentes[pos], geracao=arvore.geracao if geracao is None else geracao,
                   modulo=arvore.modulos[pos] if modulo is None else modulo,
                   prova=arvore.prova(pos) if prova is None else prova)

    def modulo_assinado(self, nome: str, motivo: str, declaracao: bytes, modulo: bytes,
                        kernel: bytes = KERNEL) -> None:
        self.passo(nome, motivo, "modulo-assinado", kernel=kernel.hex(), declaracao=declaracao, modulo=modulo)

    def documento(self) -> Dict:
        return {"nome": self.nome, "conjunto": self.conjunto, "formato": self.formato, "passos": self.passos}


def completo(r: Roteiro) -> None:
    """Todos os motivos das quatro chamadas, com o estado passando do formato 1 ao 2."""
    t7, t7g3, t3 = r.t7[2], r.t7[3], r.t3
    man = r.manifesto(t7, 2)

    r.gerir("tabela inicial de outro assinante", vr.ASSINATURA_INVALIDA, "iniciar",
            r.tabela(1, {COMPONENTE: 1}, assinante="autoridade 1"))
    r.gerir("tabela inicial", vr.OK, "iniciar", r.tabela(1, {COMPONENTE: 1}))
    r.gerir("iniciar de novo", vr.ESTADO_EXISTENTE, "iniciar", r.tabela(1, {COMPONENTE: 1}))

    # Linha de base: grava um registro de 44 bytes (formato 1 do estado).
    r.modulo_assinado("linha de base aceita", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.modulo_assinado("linha de base, mesma declaração", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.modulo_assinado("linha de base, outro módulo da publicação", vr.OK, r.declaracao(MODULOS_9[1]), MODULOS_9[1])
    r.modulo_assinado("linha de base, módulo alterado", vr.ENOKEY, r.declaracao(MODULOS_9[0]), b"outro")
    r.modulo_assinado("linha de base, outra publicação com a mesma versão", vr.ROLLBACK,
                      r.declaracao(MODULOS_9[0], publicacao=bytes(32)), MODULOS_9[0])
    r.modulo_assinado("linha de base, kernel de outro sistema", vr.KERNEL_INCOMPATIVEL,
                      r.declaracao(MODULOS_9[0]), MODULOS_9[0], kernel=OUTRO_KERNEL)

    # Rota complementar: a primeira aceitação passa o estado para o formato 2.
    r.complementar("manifesto aceito", vr.OK, man, t7, 0)
    r.complementar("mesmo manifesto, comprovante reaproveitado", vr.OK, man, t7, 1)
    r.complementar("outro módulo da árvore", vr.OK, man, t7, 3)
    r.complementar("componente sem autorização", vr.COMPONENTE_NAO_AUTORIZADO, man, t7, 4)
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
    r.complementar("versão antiga", vr.ROLLBACK, r.manifesto(t7, 1), t7, 0)
    r.complementar("outro manifesto com a mesma versão", vr.ROLLBACK, r.manifesto(t7, 2, permissoes=3), t7, 0)
    r.complementar("permissão acima da autorizada", vr.PERMISSAO_NEGADA, r.manifesto(t7, 3, permissoes=9), t7, 0)
    r.complementar("prova curta", vr.ENOPKG, man, t7, 0, prova=t7.prova(0)[:-32])
    r.complementar("módulo alterado", vr.ENOKEY, man, t7, 2, modulo=b"video: driver, alterado")
    r.complementar("prova de outra árvore", vr.ENOKEY, man, t7, 1, modulo=t3.modulos[1], prova=t3.prova(1))
    r.complementar("posição fora da faixa", vr.POSICAO_INVALIDA, man, t7, 0,
                   prova=struct.pack(">I", len(t7.modulos)) + t7.prova(4)[4:])
    r.complementar("profundidade errada no manifesto", vr.FORMATO_INVALIDO,
                   r.manifesto(t7, 3, niveis_a_mais=1), t7, 0, prova=t7.prova(0) + bytes(32))
    r.complementar("geração declarada diferente da folha", vr.ENOKEY, man, t7, 0, geracao=3)

    # Revogação.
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

    # Linha de base num estado do formato 2 e uma árvore que entra antes da 7 no estado.
    r.modulo_assinado("linha de base, publicação nova", vr.OK,
                      r.declaracao(MODULOS_9[0], versao=2, geracao=3, publicacao=hashlib.sha256(b"2").digest()),
                      MODULOS_9[0])
    r.complementar("árvore de outra autoridade", vr.OK, r.manifesto(t3, 1, autoridade=2), t3, 2)


def curto(r: Roteiro) -> None:
    """Os caminhos principais, para os outros conjuntos ML-DSA."""
    t7, t7g3 = r.t7[2], r.t7[3]
    man = r.manifesto(t7, 2)
    r.gerir("tabela inicial", vr.OK, "iniciar", r.tabela(1, {COMPONENTE: 1}))
    r.modulo_assinado("linha de base aceita", vr.OK, r.declaracao(MODULOS_9[0]), MODULOS_9[0])
    r.complementar("manifesto aceito", vr.OK, man, t7, 0)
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
        "formato": 1,
        "descricao": "Cenários do verificador de várias raízes: cada passo é uma chamada ao verificador "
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
