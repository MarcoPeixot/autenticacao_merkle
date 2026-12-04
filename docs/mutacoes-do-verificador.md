# Mutações do verificador em C: resultado bruto

Gerado por `python3 -m tools.mutar_verificador --gravar` (precisa de Docker). Cada linha tira uma checagem do verificador numa cópia do repositório e roda `make -C verifier test` no Debian 13. A leitura está em `docs/argumento-de-seguranca.md`.

A coluna "Sem a checagem" diz se o ataque do caso que mudou passa (o verificador aceita) ou se outra regra ainda o recusa, com o motivo que aparece na coluna da direita.

23 de 24 mutações acusadas. Sem a checagem, o ataque passa em 18 e outra regra ainda recusa em 5.

| Regra | Violação | Checagem retirada | Sem a checagem | Primeiro caso que mudou |
| --- | --- | --- | --- | --- |
| R1, R3 | V1 | raiz não comparada no fim do caminho | o ataque passa | vetor `n1-modulo-alterado`: esperado ENOKEY, veio OK |
| R1, R7 | V1 | tamanho da prova não conferido com a profundidade | outra regra recusa | vetor `n1-prova-truncada`: esperado ENOPKG, veio ENOKEY |
| R2 | V1 | assinatura do manifesto não conferida | o ataque passa | `assinatura alterada`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | comprovante não inclui a assinatura do manifesto | o ataque passa | `assinatura alterada`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | comprovante não inclui a chave pública | o ataque passa | `chave trocada com estado aquecido`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | autorização da autoridade para a árvore não conferida | outra regra recusa | `arvore fora da politica`: esperado AUTORIDADE_NAO_AUTORIZADA, veio COMPONENTE_NAO_AUTORIZADO |
| R2 | V1 | árvore com duas autoridades aceita | o ataque passa | `arvore com duas autoridades`: esperado AUTORIDADE_NAO_AUTORIZADA, veio OK |
| R2 | V1 | manifesto complementar com árvore 0, a da imagem, aceito na leitura | outra regra recusa | `manifesto da arvore principal`: esperado FORMATO_INVALIDO, veio AUTORIDADE_NAO_AUTORIZADA |
| R2 | V1 | hash do kernel não conferido | o ataque passa | `kernel`: esperado KERNEL_INCOMPATIVEL, veio OK |
| R3 | V1 | folha sem o número da árvore, no C e no gerador dos testes | o ataque passa | `prova de outra arvore`: esperado ENOKEY, veio OK |
| R4 | V2 | componente da autorização não conferido | o ataque passa | `componente`: esperado COMPONENTE_NAO_AUTORIZADO, veio OK |
| R4 | V2 | permissões pedidas não conferidas com a máscara | o ataque passa | `permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R5 | V3 | versão menor que a aceita passa | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R5 | V3 | outro manifesto com a versão aceita passa | o ataque passa | `mesma versao com outro manifesto`: esperado ROLLBACK, veio OK |
| R5 | V3 | versão aceita não gravada no estado | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R6 | V3 | geração mínima não conferida | o ataque passa | `geracao revogada`: esperado REVOGADO, veio OK |
| R6 | V3 | assinatura da tabela inicial não conferida | o ataque passa | `assinante errado`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | assinatura da tabela nova não conferida | o ataque passa | `tabela de outro assinante`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | tabela com versão menor que a aceita passa | o ataque passa | `tabela antiga com os mesmos minimos`: esperado ROLLBACK, veio OK |
| R6 | V3 | outra tabela com a versão aceita passa | o ataque passa | `mesma versao de tabela`: esperado ROLLBACK, veio OK |
| R6 | V3 | geração mínima reduzida numa tabela nova | o ataque passa | `diminuir minimo`: esperado REVOGACAO_REGRESSIVA, veio OK |
| R7 | V1 | profundidade do manifesto não conferida | outra regra recusa | `niveis`: esperado FORMATO_INVALIDO, veio ENOPKG |
| R7 | V1 | árvore com zero folhas não recusada de cara | sobrevive, como esperado | – |
| R7 | V1 | posição não conferida com o número de folhas | outra regra recusa | `posicao`: esperado POSICAO_INVALIDA, veio ENOKEY |

## Por que sobrevive

- **árvore com zero folhas não recusada de cara:** zero folhas pede profundidade 1 e nenhuma posição é menor que zero, então R7 recusa pela profundidade ou pela posição.
