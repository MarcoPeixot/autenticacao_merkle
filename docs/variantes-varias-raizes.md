# Ataques contra as variantes do modelo de várias raízes

Gerado por `python3 -m tools.variantes_varias_raizes --gravar`. Cada célula é a decisão do modelo em Python (`ref/varias_raizes.py`) para o ataque da linha, na variante da coluna. **aceita** quer dizer que o ataque passou. As duas compilações (padrão e com endereços) dão as mesmas decisões.

Todos os ataques partem do mesmo estado: a árvore 7 da autoridade 1 já foi aceita na versão 2. A extensão mínima registra a raiz e consulta a política, mas usa a folha do patch e não tem versões nem revogação. As outras variantes desligam uma regra cada. As assinaturas são de brinquedo, porque o que está em teste é a lógica das regras; as de ML-DSA estão nos vetores de `vectors/varias-raizes.json`.

| Ataque | Violação | Regra | completa | extensão mínima | sem R2 | sem R3 | sem R4 | sem R5 | sem R6 | sem R7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Manifesto com assinatura forjada | V1 | R2 | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | **aceita** | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA | ASSINATURA_INVALIDA |
| Kernel de outro sistema | V1 | R2 | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | **aceita** | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL | KERNEL_INCOMPATIVEL |
| Autoridade assina a árvore de outra | V1 | R2 | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | COMPONENTE_NAO_AUTORIZADO | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA | AUTORIDADE_NAO_AUTORIZADA |
| Módulo alterado | V1 | R3 | ENOKEY | ENOKEY | ENOKEY | **aceita** | ENOKEY | ENOKEY | ENOKEY | ENOKEY |
| Prova de uma árvore com o manifesto de outra | V1 | R3 | ENOKEY | ENOKEY | ENOKEY | **aceita** | ENOKEY | ENOKEY | ENOKEY | ENOKEY |
| Posição fora da faixa | V1 | R7 | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | POSICAO_INVALIDA | ENOKEY |
| Permissão acima da autorizada | V2 | R4 | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA | **aceita** | PERMISSAO_NEGADA | PERMISSAO_NEGADA | PERMISSAO_NEGADA |
| Versão antiga | V3 | R5 | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK |
| Outro manifesto com a mesma versão | V3 | R5 | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK | ROLLBACK | **aceita** | ROLLBACK | ROLLBACK |
| Geração revogada | V3 | R6 | REVOGADO | **aceita** | REVOGADO | REVOGADO | REVOGADO | REVOGADO | **aceita** | REVOGADO |
| Geração revogada declarada como nova | V3 | R3 e R6 | ENOKEY | **aceita** | ENOKEY | **aceita** | ENOKEY | ENOKEY | ENOKEY | ENOKEY |

## O que a tabela mostra

- A versão completa recusa os 11 ataques.
- A extensão mínima aceita 4: as duas voltas de versão, a geração revogada e a geração revogada declarada como nova. Ela não guarda versões nem tem tabela de revogação.
- A R3 é a única que barra o módulo alterado, a prova de outra árvore e a geração declarada falsa. Sem ela a geração deixa de estar presa à folha, e a R6 compara um número que o atacante escolhe.
- Sem a R7, nenhum ataque passa: a posição fora da faixa cai na R3, porque a posição está na folha. Sem a R2, a autoridade que assina a árvore de outra cai na R4, porque ela não tem autorização para a árvore. São defesas em profundidade, como nas mutações do verificador em C.
