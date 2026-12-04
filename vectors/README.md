# Vetores de teste

Um vetor é uma entrada completa do verificador com a decisão esperada. O
modelo em Python e o verificador em C leem os mesmos arquivos e têm de dar a
mesma decisão em todos.

## `raiz-unica.json`

Cem vetores do esquema do patch, com uma única raiz: 32 aceitos, 25 recusados
pelo tamanho da prova e 43 recusados pelo caminho. As árvores têm 1, 2, 3, 5, 8
e 13 módulos, mais a raiz sem módulos.

| Campo | Tipo | O que é |
| --- | --- | --- |
| `name` | texto | Nome único do caso |
| `targets` | texto | A regra que o caso mira |
| `root.levels` | inteiro | Número de níveis da árvore |
| `root.hash` | hexadecimal, 32 bytes | Hash da raiz |
| `module` | hexadecimal | Bytes do módulo |
| `proof` | hexadecimal | Prova: 4 bytes de posição em big-endian e 32 bytes por nível |
| `expected` | texto | `OK`, `ENOPKG` ou `ENOKEY` |

`ENOPKG` é a recusa pelo tamanho da prova. `ENOKEY` é a recusa porque o
caminho recalculado não chega à raiz. A checagem de tamanho vem primeiro.

## `varias-raizes.json`

Vetores da rota de várias raízes: 115 operações do verificador, cada uma com a
entrada completa, o estado inicial e a decisão esperada. O modelo em Python
(`ref/mrauth.py`) e o verificador em C leem este arquivo e têm de dar a mesma
decisão e o mesmo estado final, byte a byte. Quem confere é o teste diferencial,
`python3 -m tools.diferencial` (Docker) ou `make -C verifier diferencial`.

O estado de cada vetor vem inteiro nele, então os vetores não dependem da ordem.
Os blocos de bytes ficam em `objetos`, em hexadecimal e sem repetição, e os
vetores só citam o identificador.

| Campo | Tipo | O que é |
| --- | --- | --- |
| `nome` | texto | Nome único, `grupo/caso` |
| `mira` | lista de texto | As regras da especificação que o caso mira |
| `variante` | texto | `padrao` ou `enderecos`, a compilação do verificador |
| `operacao` | texto | `iniciar`, `revogar`, `complementar` ou `modulo-assinado` (a linha de base) |
| `entrada` | objeto | Os campos da operação, abaixo |
| `esperado` | objeto | A decisão, abaixo |

Campos da `entrada`, como na linha de comando de `verifier/`:

| Operação | Campos |
| --- | --- |
| `iniciar`, `revogar` | `politica`, `tabela`, `estado` (`null` se o arquivo de estado ainda não existe) |
| `complementar` | `politica`, `estado`, `kernel` (texto hexadecimal, como a linha de comando recebe), `manifesto`, `componente`, `geracao`, `modulo`, `prova` |
| `modulo-assinado` | `politica`, `estado`, `kernel`, `declaracao`, `modulo` |

Campos do `esperado`:

| Campo | O que é |
| --- | --- |
| `motivo` | `OK` ou o motivo da recusa, escrito à mão em cada caso |
| `raiz` | Raiz que validou a prova, em hexadecimal, ou `null` (só a rota `complementar`, depois da R2) |
| `autoridade` | Autoridade reconhecida, ou `0` quando a recusa vem antes da R2 |
| `estado` | O estado depois da operação, ou `null` se a operação não o muda. Toda recusa deixa `null` |
| `assinaturas` | Quantas verificações ML-DSA a operação faz. É onde o manifesto conferido uma vez por pacote aparece: 1 no primeiro módulo do pacote e 0 no segundo |

Os grupos de `nome`:

| Grupo | Cenário |
| --- | --- |
| `padrao-44` | A rota complementar de R2 a R7 e a tabela de revogação, na compilação padrão, em ML-DSA-44 |
| `reuso` | O comprovante da assinatura no estado: primeiro e segundo módulo, assinatura, chave, política e revogação mudando, e o estado legado |
| `base` | A linha de base, uma assinatura por módulo |
| `enderecos-44` | A variante com endereços nos nós |
| `padrao-65`, `padrao-87` | O mesmo caminho nos outros dois conjuntos |
| `bordas` | Kernel, estado e política malformados, e arquivos ausentes |

As chaves saem de sementes fixas e as assinaturas são determinísticas. A segunda
assinatura dos mesmos bytes usa uma entropia fixa. O arquivo sai igual no OpenSSL
3.5.9 do Debian 13 e no 3.6.3 do Homebrew.

Cada regra tem um vetor que falha quando ela sai do modelo. O relatório está em
[`docs/variantes-enfraquecidas.md`](../docs/variantes-enfraquecidas.md): são 24
checagens retiradas uma por vez, as mesmas das mutações do C, e 23 mudam a decisão
de algum vetor. A que sobra, zero folhas, é redundante com a profundidade e a posição.

## Regenerar

Os arquivos são gerados e não devem ser editados à mão:

```
python3 -m tools.gerar_vetores --gravar                  # raiz-unica.json
python3 -m tools.gerar_vetores_varias_raizes --gravar    # varias-raizes.json, precisa de OpenSSL 3.5 ou mais novo
python3 -m tools.variantes_enfraquecidas --gravar        # docs/variantes-enfraquecidas.md
```

Um teste falha se um arquivo estiver diferente do que o gerador produz. Os testes
de `varias-raizes.json` só rodam quando há OpenSSL 3.5 ou mais novo.

## O que falta

Os casos de concorrência, duas verificações ao mesmo tempo, ficam só nos testes do
verificador em C (`tools/testar_mrauth.py`), porque dependem do processo.
