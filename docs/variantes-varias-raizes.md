# Ataques contra as variantes do modelo de várias raízes

Gerado por `python3 -m tools.variantes_varias_raizes --gravar`. Cada célula é a decisão do modelo em Python (`ref/varias_raizes.py`) para o ataque da linha, na variante da coluna. **aceita** quer dizer que o ataque passou. As duas compilações (padrão e com endereços) dão as mesmas decisões. As regras seguem a numeração em ordem de aplicação de `spec/README.md` (R2 autenticação/kernel, R3 frescor/versão, R4 estrutura, R5 prova de Merkle, R6 revogação, R7 escopo ELF/admissão).

Todos os ataques partem do mesmo estado: a árvore 7 da autoridade 1 (componente NVIDIA) já foi aceita na versão 2. A extensão mínima representa o desenho inicial da proposta: sem controle de versão/expiração (R3), sem revogação (R6), com folha do patch e sem vínculo de nome ELF nem de `alias=`.

| Ataque | Violação | Regra | completa | extensão mínima | sem R2 | sem R3 | sem R4 | sem R5 | sem R6 | sem R7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Manifesto com assinatura forjada | V1 | R2 | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | **aceita** | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA |
| Kernel de outro sistema | V1 | R2 | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | **aceita** | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL |
| Autoridade assina a árvore de outra | V1 | R2 | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | COMPONENTE_NAO_AUTORIZADO | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA |
| Versão antiga | V3 | R3 | ROLLBACK | **aceita** | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK | ROLLBACK | ROLLBACK |
| Outro manifesto com a mesma versão | V3 | R3 | ROLLBACK | **aceita** | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK | ROLLBACK | ROLLBACK |
| Congelamento: manifesto expirado | V3 | R3 | MANIFESTO_EXPIRADO | **aceita** | MANIFESTO_EXPIRADO | **aceita** | MANIFESTO_EXPIRADO | MANIFESTO_EXPIRADO | MANIFESTO_EXPIRADO | MANIFESTO_EXPIRADO |
| Congelamento: tabela de revogação expirada | V3 | R3 | REVOGACAO_EXPIRADA | **aceita** | REVOGACAO_EXPIRADA | **aceita** | REVOGACAO_EXPIRADA | REVOGACAO_EXPIRADA | REVOGACAO_EXPIRADA | REVOGACAO_EXPIRADA |
| Retrocesso do relógio | V3 | R3 | RELOGIO_REGRESSIVO | **aceita** | RELOGIO_REGRESSIVO | **aceita** | RELOGIO_REGRESSIVO | RELOGIO_REGRESSIVO | RELOGIO_REGRESSIVO | RELOGIO_REGRESSIVO |
| Posição fora da faixa | V1 | R4 | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | ENOKEY | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA |
| Módulo alterado | V1 | R5 | ENOKEY | ENOKEY | ENOKEY | ENOKEY | ENOKEY | **aceita** | ENOKEY | ENOKEY |
| Prova de uma árvore com o manifesto de outra | V1 | R5 | ENOKEY | ENOKEY | ENOKEY | ENOKEY | ENOKEY | **aceita** | ENOKEY | ENOKEY |
| Geração revogada | V3 | R6 | REVOGADO | **aceita** | REVOGADO | REVOGADO | REVOGADO | REVOGADO | **aceita** | REVOGADO |
| Geração revogada declarada como nova | V3 | R5 e R6 | ENOKEY | **aceita** | ENOKEY | ENOKEY | ENOKEY | **aceita** | ENOKEY | ENOKEY |
| Permissão acima da autorizada | V2 | R7 | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | **aceita** |
| Carga em lockdown sem permissão | V2 | R7 | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | **aceita** |
| Autoridade NVIDIA publica módulo ext4 | V2 | R7 | NOME_MODULO_NAO_AUTORIZADO | **aceita** | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | **aceita** |
| Módulo autorizado no arquivo ext4.ko | V2 | R7 | NOME_MODULO_NAO_AUTORIZADO | **aceita** | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | NOME_MODULO_NAO_AUTORIZADO | **aceita** |
| Alias com o nome de um módulo do kernel | V2 | R7 | ALIAS_NAO_AUTORIZADO | **aceita** | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | **aceita** |
| Alias de hardware de outro fabricante | V2 | R7 | ALIAS_NAO_AUTORIZADO | **aceita** | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | ALIAS_NAO_AUTORIZADO | **aceita** |

## O que a tabela mostra

- A versão completa recusa todos os 19 ataques.
- A extensão mínima deixa passar 11 ataques: as duas voltas de versão, os três ataques temporais/congelamento, as duas formas de geração revogada e as duas formas de sombrear o `ext4`: um módulo chamado `ext4` publicado pela autoridade da NVIDIA e um módulo com nome interno autorizado gravado como `ext4.ko`, que o depmod escolheria pelo nome do arquivo; mais as duas de `alias=`: um alias com o nome de um módulo do kernel e um alias de hardware de outro fabricante.
- A R5 é a única que barra o módulo alterado, a prova de outra árvore e a geração declarada falsa (sem ela a geração deixa de estar comprometida na folha e R6 compara um valor escolhido pelo atacante).
- **Sem a R4 nenhum ataque passa:** a posição fora da faixa cai na R5 com `ENOKEY`, porque a posição completa de 32 bits entra no hash da folha. Da mesma forma, sem a R2 a autoridade que assina a árvore de outra ainda cai na R7 com `COMPONENTE_NAO_AUTORIZADO`. Ambas atuam como defesa em profundidade (e fornecem diagnósticos específicos antes de gastar hashes ou expor erros genéricos).
