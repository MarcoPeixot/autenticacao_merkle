# Mutações do verificador em C: resultado bruto

Gerado por `python3 -m tools.mutar_verificador --local --gravar` (no host (`--local`)). Cada linha tira uma checagem do verificador numa cópia do repositório e roda `make -C verifier test`. A leitura está em `docs/argumento-de-seguranca.md`.

A coluna "Sem a checagem" diz se o ataque do caso que mudou passa (o verificador aceita) ou se outra regra ainda o recusa, com o motivo que aparece na coluna da direita.

37 de 38 mutações acusadas. Sem a checagem, o ataque passa em 32 e outra regra ainda recusa em 5.

| Regra | Violação | Checagem retirada | Sem a checagem | Primeiro caso que mudou |
| --- | --- | --- | --- | --- |
| R1, R5 | V1 | raiz não comparada no fim do caminho | o ataque passa | vetor `n1-modulo-alterado`: esperado ENOKEY, veio OK |
| R1, R4 | V1 | tamanho da prova não conferido com a profundidade | outra regra recusa | vetor `n1-prova-truncada`: esperado ENOPKG, veio ENOKEY |
| R2 | V1 | assinatura do manifesto não conferida | o ataque passa | `assinatura alterada`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | comprovante não inclui a assinatura do manifesto | o ataque passa | `assinatura alterada`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | comprovante não inclui a chave pública | o ataque passa | `chave trocada com estado aquecido`: esperado ASSINATURA_INVALIDA, veio OK |
| R2 | V1 | autorização da autoridade para a árvore não conferida | outra regra recusa | `arvore fora da politica`: esperado AUTORIDADE_NAO_AUTORIZADA, veio COMPONENTE_NAO_AUTORIZADO |
| R2 | V1 | árvore com duas autoridades aceita | o ataque passa | `arvore com duas autoridades`: esperado AUTORIDADE_NAO_AUTORIZADA, veio OK |
| R2 | V1 | manifesto complementar com árvore 0, a da imagem, aceito na leitura | outra regra recusa | `manifesto da arvore principal`: esperado FORMATO_INVALIDO, veio AUTORIDADE_NAO_AUTORIZADA |
| R2 | V1 | identificador do kernel (AMKI) não conferido | o ataque passa | `kernel`: esperado KERNEL_INCOMPATIVEL, veio OK |
| R3 | V3 | relógio regressivo na verificação não recusado | o ataque passa | `relogio regressivo`: esperado RELOGIO_REGRESSIVO, veio OK |
| R3 | V3 | expiração da tabela de revogação na carga não conferida | o ataque passa | `tabela de revogacao expirada`: esperado REVOGACAO_EXPIRADA, veio OK |
| R3 | V3 | expiração do manifesto não conferida | o ataque passa | `manifesto expirado`: esperado MANIFESTO_EXPIRADO, veio OK |
| R3 | V3 | versão menor que a aceita passa | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R3 | V3 | outro manifesto com a versão aceita passa | o ataque passa | `mesma versao com outro manifesto`: esperado ROLLBACK, veio OK |
| R3 | V3 | versão aceita não gravada no estado | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R4 | V1 | profundidade do manifesto não conferida | outra regra recusa | `niveis`: esperado FORMATO_INVALIDO, veio ENOPKG |
| R4 | V1 | árvore com zero folhas não recusada de cara | sobrevive, como esperado | – |
| R4 | V1 | posição não conferida com o número de folhas | outra regra recusa | `posicao`: esperado POSICAO_INVALIDA, veio ENOKEY |
| R5 | V1 | folha sem o número da árvore, no C e no gerador dos testes | o ataque passa | `prova de outra arvore`: esperado ENOKEY, veio OK |
| R6 | V3 | geração mínima não conferida | o ataque passa | `geracao revogada`: esperado REVOGADO, veio OK |
| R6 | V3 | assinatura da tabela inicial não conferida | o ataque passa | `assinante errado`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | expiração da tabela inicial não conferida | o ataque passa | `tabela inicial expirada`: esperado REVOGACAO_EXPIRADA, veio OK |
| R6 | V3 | assinatura da tabela nova não conferida | o ataque passa | `tabela de outro assinante`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | relógio regressivo na atualização da tabela não conferido | o ataque passa | `revogar com relogio regressivo`: esperado RELOGIO_REGRESSIVO, veio OK |
| R6 | V3 | expiração da tabela nova não conferida | o ataque passa | `revogar com tabela expirada`: esperado REVOGACAO_EXPIRADA, veio OK |
| R6 | V3 | tabela com versão menor que a aceita passa | o ataque passa | `tabela antiga com os mesmos minimos`: esperado ROLLBACK, veio OK |
| R6 | V3 | outra tabela com a versão aceita passa | o ataque passa | `mesma versao de tabela`: esperado ROLLBACK, veio OK |
| R6 | V3 | geração mínima reduzida numa tabela nova | o ataque passa | `diminuir minimo`: esperado REVOGACAO_REGRESSIVA, veio OK |
| R7 | V2 | divergência entre .modinfo e .gnu.linkonce.this_module não conferida | o ataque passa | `nome divergente em this_module`: esperado FORMATO_INVALIDO, veio OK |
| R7 | V2 | componente da autorização não conferido | o ataque passa | `componente`: esperado COMPONENTE_NAO_AUTORIZADO, veio OK |
| R7 | V2 | nome ELF do módulo não conferido na lista do componente | o ataque passa | `modulo fora do escopo na arvore nvidia`: esperado NOME_MODULO_NAO_AUTORIZADO, veio OK |
| R7 | V2 | gate de lockdown (ADM_CARGA_LOCKDOWN) não exigido | o ataque passa | `lockdown negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de pós-boot (ADM_CARGA_POS_BOOT) não exigido | o ataque passa | `pos boot negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de licença proprietária (ADM_MODULO_PROPRIETARIO) não exigido | o ataque passa | `proprietario negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de sombreamento da árvore principal (ADM_SUBSTITUIR_PRINCIPAL) não exigido | o ataque passa | `sombrear principal sem permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de livepatch (ADM_LIVEPATCH) não exigido | o ataque passa | `livepatch negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | permissões pedidas acima da máscara da política aceitas | o ataque passa | `permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | requisitos de admissão da carga não conferidos | o ataque passa | `sombrear principal sem permissao`: esperado PERMISSAO_NEGADA, veio OK |

## Por que sobrevive

- **árvore com zero folhas não recusada de cara:** zero folhas pede profundidade 1 e nenhuma posição é menor que zero, então R4 recusa pela profundidade ou pela posição.
