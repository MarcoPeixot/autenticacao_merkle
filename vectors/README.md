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

Quatro cenários do verificador de várias raízes (spec v2), com 176 passos e 19
motivos distintos. Cada passo é uma chamada ao verificador sobre o estado
deixado pelo passo anterior, nos formatos da [especificação](../spec/README.md).
O cenário completo roda com ML-DSA-44, nas duas compilações (manifesto de
formato 1 e 2), e cobre todos os motivos exceto `ERRO_CRIPTOGRAFICO` e
`ERRO_PERSISTENCIA`, e os 5 comandos (`iniciar`, `revogar`, `registrar`, `complementar` e
`modulo-assinado`). Os cenários curtos cobrem ML-DSA-65 e ML-DSA-87.

| Campo | O que é |
| --- | --- |
| `assinaturas_validas` | SHA-256 de `conjunto ‖ chave pública ‖ mensagem ‖ assinatura` de cada assinatura válida. O modelo em Python confere a assinatura por esta lista; o C confere com o ML-DSA de verdade |
| `blobs` | Os bytes de cada arquivo (política `AMPO` v2, tabela `AMRV`, manifesto `AMMF`, declaração `AMMS`, módulo ELF e prova), em hexadecimal, pelos 16 primeiros dígitos do SHA-256 |
| `cenarios[].conjunto` | 44, 65 ou 87 |
| `cenarios[].formato` | 1 (compilação padrão) ou 2 (com endereços nos nós) |
| `passos[].comando` | `iniciar`, `revogar`, `registrar`, `complementar` ou `modulo-assinado`, como na linha de comando do verificador |
| `passos[].politica`, `tabela`, `manifesto`, `declaracao`, `modulo`, `prova` | Identificadores em `blobs` |
| `passos[].kernel`, `componente`, `geracao`, `agora`, `contexto` | Argumentos diretos da linha de comando (`id_kernel` `AMKI`, timestamp UTC e máscara de contexto) |
| `passos[].arquivo` | Nome com que o módulo é gravado em disco (`complementar` e `modulo-assinado`). O verificador exige que, reduzido como no kmod, ele seja o nome do ELF |
| `passos[].esperado` | A linha que o verificador imprime: `MOTIVO raiz autoridade` |
| `passos[].estado` | SHA-256 do arquivo de estado (`AMES` v3) depois do passo (`null` se ainda não existe) |
| `passos[].ml_dsa` | Quantas assinaturas ML-DSA o passo confere. É 0 quando o comprovante gravado por `registrar` ou pela primeira aceitação já cobre o manifesto |

As chaves saem de sementes fixas e a assinatura é determinística. O OpenSSL
3.5.9 do Debian 13 e o 4.1.0 do Homebrew geram o mesmo arquivo, byte a byte.
O motivo de cada passo é escrito à mão no gerador, que recusa gravar se o
modelo decidir outra coisa.

`tools/comparar_varias_raizes.py` roda cada passo no executável em C e no
modelo (`ref/varias_raizes.py`). A linha, o código de saída e o SHA-256 do
estado têm de ser iguais nos dois e iguais aos do vetor. Com o executável
instrumentado, também o número de conferências ML-DSA. Entra no
`make -C verifier test`.

## Regenerar

Os arquivos são gerados e não devem ser editados à mão:

```
python3 -m tools.gerar_vetores --gravar                 # raiz única
python3 -m tools.gerar_vetores_varias_raizes --gravar   # várias raízes, precisa de OpenSSL 3.5 ou mais novo
```

Um teste falha se um arquivo estiver diferente do que o gerador produz. O de
várias raízes só é conferido quando há um OpenSSL com ML-DSA.
