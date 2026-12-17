"""Verificação mecânica do Lema 1 (posição) com um provador SMT.

O Lema 1 diz que aceitar um módulo numa posição diferente da publicada exige
achar uma colisão do hash em algum nó da árvore honesta. Aqui o hash não é o
SHA-256: ``folha`` e ``no`` são funções arbitrárias (símbolos não interpretados
do z3), então o que se verifica é só a redução, e vale para qualquer função.

Para cada tamanho de árvore N, com a profundidade ``d = max(1, ⌈log2 N⌉)`` da
spec, o modelo tem:

- a árvore honesta, com N módulos simbólicos, as folhas ``folha(i, m_i)`` e o
  último nó de um nível ímpar emparelhado consigo mesmo, como no patch;
- um adversário com posição ``pos'`` de 32 bits qualquer, módulo ``m'`` e ``d``
  irmãos quaisquer, que sobe ``d`` níveis como o verificador (o bit ``k`` de
  ``pos'`` diz o lado em que o hash corrente entra);
- aceitação: o caminho do adversário termina na raiz honesta.

Do topo para baixo, o nó honesto que o caminho do adversário alega ser em cada
nível é fixado pelos bits de ``pos'``. Há "colisão no nível k" quando as
entradas do hash do adversário diferem das do nó honesto e as saídas coincidem.
A verificação pede ao z3 que ache uma aceitação em que nenhum nível tem colisão
e ``(pos', m')`` não é um par publicado (``pos' < N`` e ``m' = m_{pos'}``). Se
a resposta é ``unsat``, o lema vale para aquele N: toda aceitação fora do par
publicado dá uma colisão explícita num nível.

Como controle, a mesma pergunta com a folha sem a posição, ``folha(m)``, dá
``sat``: ``pos' = pos + 2^d`` passa sem colisão. É a variante que o experimento
da posição já mostra aceitando 840 provas.

Limites: vale para N de 1 a 32 (``d`` até 5), não para todo ``d``; o passo de
indução está em ``docs/lema1-mecanizado.md``. SHA-256 e a codificação em bytes
ficam fora do modelo.

Uso, a partir da raiz do repositório (precisa do pacote ``z3-solver``):

    uv run --with z3-solver python -m tools.mecanizar_lema1 --gravar
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List

try:
    import z3
except ImportError:  # o resto do repositório roda só com a biblioteca padrão
    z3 = None

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "lema1-mecanizado.md"
TAMANHOS = range(1, 33)


def profundidade(n: int) -> int:
    return max(1, (n - 1).bit_length())


def procurar(n: int, com_posicao: bool = True, sanidade: bool = False) -> bool:
    """True se o z3 acha uma aceitação fora do par publicado e sem colisão em nenhum nível.

    Com ``sanidade``, procura só uma aceitação do par publicado (a prova honesta), que tem de existir."""
    d = profundidade(n)
    H, M = z3.DeclareSort("Hash"), z3.DeclareSort("Modulo")
    bv = lambda v: z3.BitVecVal(v, 32)  # noqa: E731
    folha_com = z3.Function("folha", z3.BitVecSort(32), M, H)
    folha_sem = z3.Function("folha_sem_posicao", M, H)
    no = z3.Function("no", H, H, H)

    def folha(pos, m):
        return folha_com(pos, m) if com_posicao else folha_sem(m)

    def escolher(termos: List, j):
        """termos[j] para j simbólico, com j já dentro da faixa."""
        saida = termos[-1]
        for i in range(len(termos) - 2, -1, -1):
            saida = z3.If(j == bv(i), termos[i], saida)
        return saida

    # Árvore honesta: nos[h][i] é o nó i do nível h; o último de um nível ímpar se emparelha consigo.
    modulos = [z3.Const(f"m{i}", M) for i in range(n)]
    nos = [[folha(bv(i), modulos[i]) for i in range(n)]]
    for _ in range(d):
        abaixo = nos[-1]
        nos.append([no(abaixo[2 * i], abaixo[2 * i + 1] if 2 * i + 1 < len(abaixo) else abaixo[2 * i])
                    for i in range((len(abaixo) + 1) // 2)])
    assert len(nos[d]) == 1

    # Adversário: posição, módulo e irmãos quaisquer.
    pos = z3.BitVec("pos", 32)
    mod = z3.Const("mod", M)
    irmaos = [z3.Const(f"s{k}", H) for k in range(1, d + 1)]
    sobe, esq, dir_ = [folha(pos, mod)], [None], [None]
    for k in range(1, d + 1):
        lado_direito = z3.Extract(k - 1, k - 1, pos) == 1
        esq.append(z3.If(lado_direito, irmaos[k - 1], sobe[k - 1]))
        dir_.append(z3.If(lado_direito, sobe[k - 1], irmaos[k - 1]))
        sobe.append(no(esq[k], dir_[k]))

    # Do topo para baixo: o nó honesto que o caminho alega ser, e a colisão em cada nível.
    colisoes = []
    j = bv(0)
    for k in range(d, 0, -1):
        filhos = nos[k - 1]
        filho_esq = escolher([filhos[2 * i] for i in range(len(nos[k]))], j)
        filho_dir = escolher([filhos[2 * i + 1] if 2 * i + 1 < len(filhos) else filhos[2 * i]
                              for i in range(len(nos[k]))], j)
        saida_igual = sobe[k] == escolher(nos[k], j)
        colisoes.append(z3.And(z3.Or(esq[k] != filho_esq, dir_[k] != filho_dir), saida_igual))
        proximo = z3.If(z3.Extract(k - 1, k - 1, pos) == 1, bv(2) * j + bv(1), bv(2) * j)
        j = z3.If(z3.UGT(proximo, bv(len(filhos) - 1)), bv(len(filhos) - 1), proximo)
    # Folha: as entradas do hash são (posição, módulo), ou só o módulo na variante de controle.
    entradas_diferem = z3.Or(pos != j, mod != escolher(modulos, j)) if com_posicao else mod != escolher(modulos, j)
    colisoes.append(z3.And(entradas_diferem, sobe[0] == escolher(nos[0], j)))

    resolvedor = z3.Solver()
    resolvedor.add(sobe[d] == nos[d][0])  # aceitação: chega à raiz honesta
    publicado = z3.And(z3.ULT(pos, bv(n)), mod == escolher(modulos, pos))
    if sanidade:
        resolvedor.add(publicado)
    else:
        resolvedor.add(z3.Not(z3.Or(*colisoes)))  # nenhum nível tem colisão
        resolvedor.add(z3.Not(publicado))  # par não publicado
    resultado = resolvedor.check()
    assert resultado in (z3.sat, z3.unsat), resultado
    return resultado == z3.sat


def documento(resultados: dict, controle: dict, sanidade: dict) -> str:
    linhas = [
        "# Lema 1 verificado por um provador SMT",
        "",
        "Gerado por `uv run --with z3-solver python -m tools.mecanizar_lema1 --gravar`. O método, o que o modelo "
        "cobre e o que fica de fora estão no cabeçalho de [`tools/mecanizar_lema1.py`](../tools/mecanizar_lema1.py).",
        "",
        "Para cada tamanho de árvore N, o z3 procura uma aceitação em que o par (posição, módulo) não foi publicado "
        "e nenhum nível do caminho tem colisão do hash. O hash é uma função qualquer. `unsat` quer dizer que não há "
        "tal aceitação: o Lema 1 vale para N.",
        "",
        "| N | Profundidade d | Com a posição na folha | Sem a posição na folha (controle) | Prova honesta aceita (sanidade) |",
        "| ---: | ---: | --- | --- | --- |",
    ]
    for n in resultados:
        com = "unsat (o lema vale)" if not resultados[n] else "**sat (o lema falha)**"
        sem = "sat (aceita sem colisão)" if controle[n] else "unsat"
        sao = "sat" if sanidade[n] else "**unsat (o modelo não aceita nada)**"
        linhas.append(f"| {n} | {profundidade(n)} | {com} | {sem} | {sao} |")
    todos = all(not v for v in resultados.values())
    linhas += [
        "",
        f"- **Resultado:** {'o lema vale para todos os N de ' + str(min(resultados)) + ' a ' + str(max(resultados)) if todos else 'o lema FALHOU em algum N'}, "
        "com posição de 32 bits e módulo quaisquer.",
        "- **Controle:** sem a posição na folha, o z3 acha uma aceitação sem colisão (por exemplo, a posição somada de "
        "2^d, que o verificador ignora nos bits de lado). Isso mostra que a verificação não é vazia.",
        "- **Sanidade:** o modelo aceita a prova honesta de algum módulo publicado, então `unsat` não vem de um "
        "modelo que recusa tudo.",
        "",
        "## O que não está provado",
        "",
        "- Só N de 1 a 32 (d até 5). Para d qualquer, o passo de indução é o seguinte: no nível k, se as entradas do "
        "hash do adversário são iguais às do nó honesto, o nó corrente do adversário é o filho que o bit k de `pos'` "
        "escolhe e o irmão é o outro filho, e o argumento recomeça um nível abaixo. Esse passo não está mecanizado.",
        "- O hash é abstrato: nada aqui diz que o SHA-256 resiste a segunda pré-imagem, nem cobre o preenchimento e a "
        "codificação em bytes.",
        "- O Teorema 1, que usa o Lema 1, continua um esboço manual.",
        "",
    ]
    return "\n".join(linhas)


def main() -> int:
    if z3 is None:
        print("pulado: instale o z3-solver (uv run --with z3-solver python -m tools.mecanizar_lema1)")
        return 0
    resultados = {n: procurar(n) for n in TAMANHOS}
    controle = {n: procurar(n, com_posicao=False) for n in TAMANHOS}
    sanidade = {n: procurar(n, sanidade=True) for n in TAMANHOS}
    texto = documento(resultados, controle, sanidade)
    if "--gravar" in sys.argv[1:]:
        SAIDA.write_text(texto, encoding="utf-8")
    ok = not any(resultados.values()) and all(controle.values()) and all(sanidade.values())
    print(f"{'gravado em docs/lema1-mecanizado.md: ' if '--gravar' in sys.argv[1:] else ''}"
          f"{len(resultados)} tamanhos, o lema {'vale em todos' if not any(resultados.values()) else 'FALHOU'}"
          f"{'' if all(controle.values()) else ', mas o controle não achou contra-exemplo'}"
          f"{'' if all(sanidade.values()) else ', mas o modelo não aceita a prova honesta'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
