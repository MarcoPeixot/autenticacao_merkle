# Variantes enfraquecidas do modelo em Python

Gerado por `python3 -m tools.variantes_enfraquecidas --gravar`. Cada linha desliga uma checagem do modelo de várias raízes (`ref/mrauth.py`), as mesmas 24 que `tools/mutar_verificador.py` retira do C, e roda os vetores de `vectors/varias-raizes.json`. A coluna "Vetores que mudam" conta os vetores em que o modelo sem a checagem decide diferente do modelo inteiro. É o critério "cada regra tem um vetor que falha sem ela".

23 das 24 checagens retiradas mudam a decisão de pelo menos um dos 115 vetores.

| Regra | Violação | Checagem retirada | Vetores que mudam | Primeiro vetor |
| --- | --- | --- | ---: | --- |
| R1, R3 | V1 | raiz não comparada no fim do caminho | 9 | `padrao-44/modulo alterado` |
| R1, R7 | V1 | tamanho da prova não conferido com a profundidade | 2 | `padrao-44/prova alongada` |
| R2 | V1 | assinatura do manifesto não conferida | 6 | `padrao-44/assinatura alterada` |
| R2 | V1 | comprovante não inclui a assinatura do manifesto | 38 | `padrao-44/aceite` |
| R2 | V1 | comprovante não inclui a chave pública | 38 | `padrao-44/aceite` |
| R2 | V1 | autorização da autoridade para a árvore não conferida | 1 | `padrao-44/arvore fora da politica` |
| R2 | V1 | árvore com duas autoridades aceita | 1 | `padrao-44/arvore com duas autoridades` |
| R2 | V1 | manifesto complementar com árvore 0, a da imagem, aceito na leitura | 1 | `padrao-44/manifesto da arvore principal` |
| R2 | V1 | hash do kernel não conferido | 5 | `padrao-44/kernel de outra imagem` |
| R3 | V1 | folha sem o número da árvore, no C e no gerador dos testes | 26 | `padrao-44/aceite` |
| R4 | V2 | componente da autorização não conferido | 2 | `padrao-44/componente sem autorizacao` |
| R4 | V2 | permissões pedidas não conferidas com a máscara | 5 | `padrao-44/permissao acima da politica` |
| R5 | V3 | versão menor que a aceita passa | 2 | `padrao-44/versao antiga` |
| R5 | V3 | outro manifesto com a versão aceita passa | 2 | `padrao-44/mesma versao com outro manifesto` |
| R5 | V3 | versão aceita não gravada no estado | 11 | `padrao-44/aceite` |
| R6 | V3 | geração mínima não conferida | 5 | `padrao-44/geracao revogada` |
| R6 | V3 | assinatura da tabela inicial não conferida | 1 | `padrao-44/assinante errado` |
| R6 | V3 | assinatura da tabela nova não conferida | 1 | `padrao-44/tabela de outro assinante` |
| R6 | V3 | tabela com versão menor que a aceita passa | 2 | `padrao-44/tabela antiga com os mesmos minimos` |
| R6 | V3 | outra tabela com a versão aceita passa | 1 | `padrao-44/mesma versao de tabela` |
| R6 | V3 | geração mínima reduzida numa tabela nova | 1 | `padrao-44/diminuir minimo` |
| R7 | V1 | profundidade do manifesto não conferida | 1 | `padrao-44/profundidade errada` |
| R7 | V1 | árvore com zero folhas não recusada de cara | 0 | – |
| R7 | V1 | posição não conferida com o número de folhas | 2 | `padrao-44/posicao fora da faixa` |

## Redundante de propósito

- **árvore com zero folhas não recusada de cara:** a profundidade e a posição já recusam zero folhas, então nenhum vetor muda. É o mesmo que acontece com a mutação correspondente no C.
