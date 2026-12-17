# Lema 1 verificado por um provador SMT

Gerado por `uv run --with z3-solver python -m tools.mecanizar_lema1 --gravar`. O método, o que o modelo cobre e o que fica de fora estão no cabeçalho de [`tools/mecanizar_lema1.py`](../tools/mecanizar_lema1.py).

Para cada tamanho de árvore N, o z3 procura uma aceitação em que o par (posição, módulo) não foi publicado e nenhum nível do caminho tem colisão do hash. O hash é uma função qualquer. `unsat` quer dizer que não há tal aceitação: o Lema 1 vale para N.

| N | Profundidade d | Com a posição na folha | Sem a posição na folha (controle) | Prova honesta aceita (sanidade) |
| ---: | ---: | --- | --- | --- |
| 1 | 1 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 2 | 1 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 3 | 2 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 4 | 2 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 5 | 3 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 6 | 3 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 7 | 3 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 8 | 3 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 9 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 10 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 11 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 12 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 13 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 14 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 15 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 16 | 4 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 17 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 18 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 19 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 20 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 21 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 22 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 23 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 24 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 25 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 26 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 27 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 28 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 29 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 30 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 31 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |
| 32 | 5 | unsat (o lema vale) | sat (aceita sem colisão) | sat |

- **Resultado:** o lema vale para todos os N de 1 a 32, com posição de 32 bits e módulo quaisquer.
- **Controle:** sem a posição na folha, o z3 acha uma aceitação sem colisão (por exemplo, a posição somada de 2^d, que o verificador ignora nos bits de lado). Isso mostra que a verificação não é vazia.
- **Sanidade:** o modelo aceita a prova honesta de algum módulo publicado, então `unsat` não vem de um modelo que recusa tudo.

## O que não está provado

- Só N de 1 a 32 (d até 5). Para d qualquer, o passo de indução é o seguinte: no nível k, se as entradas do hash do adversário são iguais às do nó honesto, o nó corrente do adversário é o filho que o bit k de `pos'` escolhe e o irmão é o outro filho, e o argumento recomeça um nível abaixo. Esse passo não está mecanizado.
- O hash é abstrato: nada aqui diz que o SHA-256 resiste a segunda pré-imagem, nem cobre o preenchimento e a codificação em bytes.
- O Teorema 1, que usa o Lema 1, continua um esboço manual.
