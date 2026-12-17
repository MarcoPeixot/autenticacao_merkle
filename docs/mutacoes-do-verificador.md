# Mutações do verificador em C: resultado bruto

Gerado por `python3 -m tools.mutar_verificador --gravar` (no Debian 13 (Docker)). Cada linha tira uma checagem do verificador numa cópia do repositório e roda `make -C verifier test`. A leitura está em `docs/argumento-de-seguranca.md`.

A coluna "Sem a checagem" diz se o ataque do caso que mudou passa (o verificador aceita) ou se outra regra ainda o recusa, com o motivo que aparece na coluna da direita.

67 de 68 mutações acusadas. Sem a checagem, o ataque passa em 49 e outra regra ainda recusa em 18.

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
| R3 | V3 | expiração do manifesto não conferida | outra regra recusa | `manifesto expirado`: esperado MANIFESTO_EXPIRADO, veio VALIDADE_EXCESSIVA |
| R3 | V3 | versão menor que a aceita passa | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R3 | V3 | outro manifesto com a versão aceita passa | o ataque passa | `mesma versao com outro manifesto`: esperado ROLLBACK, veio OK |
| R3 | V3 | versão aceita não gravada no estado | o ataque passa | `versao antiga`: esperado ROLLBACK, veio OK |
| R4 | V1 | profundidade do manifesto não conferida | outra regra recusa | `niveis`: esperado FORMATO_INVALIDO, veio ENOPKG |
| R4 | V1 | árvore com zero folhas não recusada de cara | sobrevive, como esperado | – |
| R4 | V1 | posição não conferida com o número de folhas | outra regra recusa | `posicao`: esperado POSICAO_INVALIDA, veio ENOKEY |
| R5 | V1 | folha sem o número da árvore, no C e no gerador dos testes | o ataque passa | `prova de outra arvore`: esperado ENOKEY, veio OK |
| R6 | V3 | geração mínima não conferida | o ataque passa | `geracao revogada`: esperado REVOGADO, veio OK |
| R6 | V3 | assinatura da tabela inicial não conferida | o ataque passa | `assinante errado`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | expiração da tabela inicial não conferida | outra regra recusa | `tabela inicial expirada`: esperado REVOGACAO_EXPIRADA, veio VALIDADE_EXCESSIVA |
| R6 | V3 | assinatura da tabela nova não conferida | o ataque passa | `tabela de outro assinante`: esperado ASSINATURA_INVALIDA, veio OK |
| R6 | V3 | relógio regressivo na atualização da tabela não conferido | o ataque passa | `revogar com relogio regressivo`: esperado RELOGIO_REGRESSIVO, veio OK |
| R6 | V3 | expiração da tabela nova não conferida | outra regra recusa | `revogar com tabela expirada`: esperado REVOGACAO_EXPIRADA, veio VALIDADE_EXCESSIVA |
| R6 | V3 | tabela com versão menor que a aceita passa | o ataque passa | `tabela antiga com os mesmos minimos`: esperado ROLLBACK, veio OK |
| R6 | V3 | outra tabela com a versão aceita passa | o ataque passa | `mesma versao de tabela`: esperado ROLLBACK, veio OK |
| R6 | V3 | geração mínima reduzida numa tabela nova | o ataque passa | `diminuir minimo`: esperado REVOGACAO_REGRESSIVA, veio OK |
| R7 | V2 | divergência entre .modinfo e .gnu.linkonce.this_module não conferida | outra regra recusa | `nome divergente em this_module`: esperado FORMATO_INVALIDO, veio NOME_MODULO_NAO_AUTORIZADO |
| R7 | V2 | componente da autorização não conferido | o ataque passa | `componente`: esperado COMPONENTE_NAO_AUTORIZADO, veio OK |
| R7 | V2 | nome ELF do módulo não conferido na lista do componente | o ataque passa | `modulo fora do escopo na arvore nvidia`: esperado NOME_MODULO_NAO_AUTORIZADO, veio OK |
| R7 | V2 | gate de lockdown (ADM_CARGA_LOCKDOWN) não exigido | o ataque passa | `lockdown negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de pós-boot (ADM_CARGA_POS_BOOT) não exigido | o ataque passa | `pos boot negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de licença proprietária (ADM_MODULO_PROPRIETARIO) não exigido | o ataque passa | `proprietario negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de sombreamento da árvore principal (ADM_SUBSTITUIR_PRINCIPAL) não exigido | o ataque passa | `sombrear principal sem permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | gate de livepatch (ADM_LIVEPATCH) não exigido | o ataque passa | `livepatch negado`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | permissões pedidas acima da máscara da política aceitas | o ataque passa | `permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | requisitos de admissão da carga não conferidos | o ataque passa | `sombrear principal sem permissao`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | carga normal não exige ADM_CARGA_NORMAL | o ataque passa | `carga normal sem o bit`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | livepatch= só conta com valor Y | o ataque passa | `livepatch com qualquer valor`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | alias= não conferido nos padrões da política | o ataque passa | `alias com o nome de um modulo do kernel`: esperado ALIAS_NAO_AUTORIZADO, veio OK |
| R7 | V2 | só o primeiro alias= é conferido | o ataque passa | `um alias bom e um ruim`: esperado ALIAS_NAO_AUTORIZADO, veio OK |
| R7 | V2 | padrão exato de alias tratado como prefixo | o ataque passa | `alias que estende um padrao exato`: esperado ALIAS_NAO_AUTORIZADO, veio OK |
| R7 | V2 | '*' do padrão entra na comparação do prefixo | outra regra recusa | `alias coberto pelo padrão do fabricante`: esperado OK, veio ALIAS_NAO_AUTORIZADO |
| R7 | V2 | '-' do alias não normalizado para '_' | outra regra recusa | `alias coberto pelo padrão do fabricante`: esperado OK, veio ALIAS_NAO_AUTORIZADO |
| R7 | V2 | padrão de alias sem prefixo aceito na política | o ataque passa | `politica com padrao so com curinga`: esperado FORMATO_INVALIDO, veio OK |
| R7 | V2 | curingas '*', '?', '[', ']' e '\' aceitos dentro do padrão de alias | o ataque passa | `politica com padrao com ?`: esperado FORMATO_INVALIDO, veio OK |
| R7 | V2 | byte fora de 0x21..0x7E na cauda do alias aceito | o ataque passa | `alias com quebra de linha na cauda`: esperado ALIAS_NAO_AUTORIZADO, veio OK |
| R7 | V2 | alias sem '=' ignorado | o ataque passa | `alias sem igual, que o depmod le como vazio`: esperado ALIAS_NAO_AUTORIZADO, veio OK |
| R7 | V2 | ordem dos padrões de alias não conferida | o ataque passa | `politica com padroes fora de ordem`: esperado FORMATO_INVALIDO, veio OK |
| R7 | V2 | .modinfo sem \0 final aceita | outra regra recusa | `modinfo sem nul final`: esperado FORMATO_INVALIDO, veio NOME_MODULO_NAO_AUTORIZADO |
| R7 | V2 | .modinfo duplicada aceita | outra regra recusa | `modinfo duplicada`: esperado FORMATO_INVALIDO, veio NOME_MODULO_NAO_AUTORIZADO |
| R7 | V2 | módulo sem license= não é tratado como proprietário | o ataque passa | `modulo sem licenca e proprietario`: esperado PERMISSAO_NEGADA, veio OK |
| R7 | V2 | nome só em .gnu.linkonce.this_module recusado | outra regra recusa | `nome so em this_module`: esperado OK, veio FORMATO_INVALIDO |
| R7 | V2 | nome do arquivo não conferido com o nome do ELF | o ataque passa | `arquivo ext4.ko com nome interno nvidia`: esperado NOME_MODULO_NAO_AUTORIZADO, veio OK |
| R7 | V2 | bits reservados aceitos na autorização da política | o ataque passa | `politica com bit reservado`: esperado FORMATO_INVALIDO, veio OK |
| R7 | V2 | lista de nomes da política fora de ordem aceita | o ataque passa | `politica com nomes fora de ordem`: esperado FORMATO_INVALIDO, veio OK |
| R3 | V3 | validade máxima zero aceita na política | outra regra recusa | `politica com validade maxima zero`: esperado FORMATO_INVALIDO, veio VALIDADE_EXCESSIVA |
| R3 | V3 | validade do manifesto além da máxima aceita | o ataque passa | `manifesto com validade excessiva`: esperado VALIDADE_EXCESSIVA, veio OK |
| R6 | V3 | validade da tabela inicial além da máxima aceita | o ataque passa | `tabela inicial com validade excessiva`: esperado VALIDADE_EXCESSIVA, veio OK |
| R6 | V3 | validade da tabela nova além da máxima aceita | o ataque passa | `revogar com validade excessiva`: esperado VALIDADE_EXCESSIVA, veio OK |
| R3 | V3 | manifesto recusado no instante exato da expiração | outra regra recusa | `manifesto que expira exatamente agora`: esperado OK, veio MANIFESTO_EXPIRADO |
| R3 | V3 | tabela do estado recusada no instante exato da expiração | outra regra recusa | `tabela do estado expira exatamente agora`: esperado OK, veio REVOGACAO_EXPIRADA |
| R6 | V3 | tabela nova recusada no instante exato da expiração | outra regra recusa | `tabela nova que expira exatamente agora`: esperado OK, veio REVOGACAO_EXPIRADA |
| R3, R8 | V3 | relógio não avança quando o comprovante é reaproveitado | o ataque passa | `relogio depois do reaproveitamento`: esperado RELOGIO_REGRESSIVO, veio OK |
| R3, R8 | V3 | relógio não avança no registrar com comprovante | o ataque passa | `relogio depois do registrar`: esperado RELOGIO_REGRESSIVO, veio OK |
| R3, R8 | V3 | relógio não avança na linha de base com a mesma versão | o ataque passa | `relógio depois da linha de base`: esperado RELOGIO_REGRESSIVO, veio OK |
| R4 | V1 | registrar aceita árvore vazia ou profundidade errada | o ataque passa | `registrar arvore vazia`: esperado FORMATO_INVALIDO, veio OK |

## Por que sobrevive

- **árvore com zero folhas não recusada de cara:** zero folhas pede profundidade 1 e nenhuma posição é menor que zero, então R4 recusa pela profundidade ou pela posição.
