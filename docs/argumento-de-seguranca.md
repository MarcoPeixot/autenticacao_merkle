# Argumento e formalização de segurança

Este documento formaliza as garantias do verificador de múltiplas raízes frente
ao [modelo de ameaças MR-AUTH](modelo-de-ameacas.md) e à
[especificação](../spec/README.md) (regras `R1` a `R8` numeradas na exata
ordem de aplicação). Inclui: (1) jogos de segurança para V1, V2 e V3;
(2) lemas sobre posição e busca multi-alvo; (3) revisão das hipóteses sobre
ML-DSA (EUF-CMA vs. SUF-CMA) e SHA-256 (segunda pré-imagem em mensagens longas
de Kelsey–Schneier vs. colisão); e (4) cobertura empírica por testes
diferenciais, variantes e 38 mutações do verificador em C.

## Violação, regras, hipóteses e cobertura de testes

| Violação | Regras | Hipóteses criptográficas e de sistema | Casos de teste (`tools/testar_mrauth.py`) |
| --- | --- | --- | --- |
| V1 origem | R1, R2, R4, R5 | ML-DSA EUF-CMA; segunda pré-imagem do SHA-256 (Kelsey–Schneier na folha longa; alvo único nos nós internos); colisão do SHA-256 (comprovante); I1, I2 e I3 | `assinatura alterada`, `assinatura trocada com estado aquecido`, `chave trocada com estado aquecido`, `assinatura truncada`, `autoridade desconhecida`, `autoridade fora da arvore`, `arvore fora da politica`, `arvore com duas autoridades`, `manifesto da arvore principal`, `kernel`, `formato de manifesto`, `prova de outra arvore`, `modulo alterado`, `geracao divergente`, `prova curta`, `posicao`, `niveis`, `arvore complementar vazia` |
| V2 permissão e escopo | R7, com R2 | ML-DSA EUF-CMA (quando autoridade honesta); I2 (vale mesmo sob A2) | `permissao`, `componente`, `modulo fora do escopo na arvore nvidia`, `ext4 na arvore nvidia`, `nome divergente em this_module`, `name duplicado em modinfo`, `modulo sem cabecalho elf`, `sombrear principal sem permissao`, `lockdown negado`, `pos boot negado`, `proprietario negado`, `livepatch negado` |
| V3 estado e frescor | R3, R6 e R8 (`registrar`, `revogar`) | ML-DSA EUF-CMA; colisão do SHA-256 (resumo do manifesto no estado); I3 e I5 | `versao antiga`, `mesma versao com outro manifesto`, `mesma versao reassinada`, `recusa preserva versao`, `estado depois de concorrencia`, `relogio regressivo`, `tabela de revogacao expirada`, `manifesto expirado`, `tabela inicial expirada`, `revogar com relogio regressivo`, `revogar com tabela expirada`, `v1 bloqueada apos registrar v2`, `geracao revogada`, `assinante errado`, `tabela de outro assinante`, `tabela antiga com os mesmos minimos`, `tabela antiga`, `mesma versao de tabela`, `diminuir minimo` |

Na árvore principal (`R1`), os 100 vetores de `vectors/raiz-unica.json` produzem
decisão idêntica no C, no Python e no código original do patch v5. Nas árvores
complementares, os 126 passos de `vectors/varias-raizes.json` cobrem todos os
18 motivos não dependentes do sistema de arquivos, todos os 5 comandos
(`iniciar`, `revogar`, `registrar`, `complementar`, `modulo-assinado`), os três
conjuntos ML-DSA e as duas compilações (padrão e com endereços).

## Revisão crítica das hipóteses sobre as primitivas

### 1. ML-DSA: basta EUF-CMA (SUF-CMA não é necessária)

O FIPS 204 (seção 3.1) projeta o ML-DSA para ser fortemente não forjável
(**SUF-CMA**). Entretanto, o nosso protocolo **não depende de SUF-CMA**, apenas
da não forjabilidade existencial comum (**EUF-CMA**):

- Tanto em `AMMF` quanto em `AMRV`, o verificador aceita explicitamente o mesmo
  corpo assinado acompanhado de outra assinatura válida da mesma autoridade
  (casos `mesma versao reassinada` e `repetir revogacao`).
- **Efeito sobre o `comprovante`:** o comprovante em `AMES` v3 é
  `SHA-256(conjunto || pk || manifesto_completo)`, cobrindo os bytes da
  assinatura. Se um adversário quebrar SUF-CMA (mas não EUF-CMA) produzindo uma
  nova assinatura válida $\sigma' \neq \sigma$ para um manifesto $M$ já assinado
  pela autoridade, o comprovante não coincide (*cache miss*), forçando nova
  chamada ao verificador ML-DSA, que aceita o mesmo $M$ honesto — sem produzir
  nenhuma violação V1, V2 ou V3. Portanto, a redução de segurança exige apenas
  $\mathrm{Adv}^{\text{EUF-CMA}}_{\text{ML-DSA}}$.

### 2. SHA-256: segunda pré-imagem em mensagens longas (Kelsey–Schneier) vs. colisão

O argumento separa cuidadosamente **onde** se usa segunda pré-imagem e **onde**
se usa resistência a colisão, e corrige o limite de $2^{256}$ para folhas com
módulos grandes:

1. **Folha complementar com módulo longo (`V1`, `R5`) — segunda pré-imagem sujeita a Kelsey–Schneier:**
   O SHA-256 usa a construção iterada Merkle–Damgård com blocos de 64 bytes
   ($2^6$ B) e estado interno de 256 bits igual ao tamanho da saída. Pelo ataque
   genérico de **Kelsey e Schneier (EUROCRYPT 2005)** com mensagens expansíveis,
   uma segunda pré-imagem de uma mensagem de $L = 2^k$ blocos requer apenas
   $\approx k \cdot 2^{129} + 2^{256 - k + 1}$ avaliações clássicas da função de
   compressão (e não $2^{256}$!).
   - Para um módulo `.ko` de dezenas de megabytes — como `nvidia.ko` no corpus
     Ubuntu 26.04 (pacote NVIDIA soma 25,74 MB; um módulo de 32 MB tem
     $L = 2^{25}/2^6 = 2^{19}$ blocos, $k = 19$) —, o custo clássico cai para
     $\approx 2^{256 - 19 + 1} = 2^{238}$ (perda de ~18–19 bits na própria folha).
   - No modelo quântico, a busca de ligação sobre $2^k$ estados intermediários
     reduz o termo de busca de $\Theta(2^{128})$ para $\Theta(2^{(256-k)/2}) \approx 2^{118,5}$
     consultas (além da etapa de construção de mensagens expansíveis).
   - **Contraste relevante:** a perda de ~18–19 bits causada pelo tamanho real
     de um módulo `.ko` no SHA-256 (Merkle–Damgård) é **muito maior** do que os
     4 bits perdidos pelo ataque multi-alvo entre 16 raízes na folha do patch
     ($2^{256} \to 2^{252}$). Caso se deseje recuperar 256 bits cheios contra
     segunda pré-imagem em folhas longas, a mitigação direta é substituir o hash
     da folha por uma construção *wide-pipe* ou esponja (como SHA-3-256 ou
     SHA-512/256). Mantemos SHA-256 para preservar a mesma primitiva do patch v5
     e documentamos explicitamente o limite efetivo $2^{256-k+1}$.
2. **Nós internos da árvore (`V1`, `R5`) — segunda pré-imagem em entrada curta:**
   Cada nó interno (`0x02 ‖ L ‖ R`, 65 bytes, ou `0x04 ‖ árvore ‖ nível ‖ índice ‖ L ‖ R`,
   74 bytes) ocupa exatamente 2 blocos SHA-256 ($k = 1$), onde Kelsey–Schneier
   não reduz a segurança. Como demonstrado nos Lemas 1 e 2 abaixo e em
   [`conta-multialvo.md`](conta-multialvo.md), cada consulta tem apenas 1 alvo
   útil (256 bits clássicos, $\approx 128$ bits quânticos).
3. **Resumo do manifesto no estado (`V3a`, `R3`) e comprovante da assinatura (`V1`, `R2`) — resistência a colisão (CR):**
   Em V3a, uma autoridade complementar corrompida (`A2`) pode escolher **ambos**
   os manifestos $M_1 \neq M_2$ com a mesma versão $v$; aceitar $M_2$ após $M_1$
   exige `SHA-256(M_1) = SHA-256(M_2)`, ou seja, **colisão** ($2^{128}$ clássico;
   $O(2^{85,3})$ BHT / $O(2^{102,4})$ CNS quântico — e **não** segunda pré-imagem
   de $2^{256}$). Da mesma forma, passar outro manifesto pelo `comprovante` no
   estado exige colisão de SHA-256 (ou segunda pré-imagem caso $M_1$ seja fixado
   por autoridade honesta).
4. **Separação de domínios:** os prefixos `0x01`, `0x02`, `0x03`, `0x04` e os
   marcadores ASCII (`AMKI`, `AMMF`, `AMMS`, `AMPO`, `AMRV`, `AMES`) garantem
   que folhas, nós internos, identificadores de kernel, resumos e comprovantes
   nunca colidam entre domínios distintos.

## Lemas estruturais sobre o esquema de Merkle

### Lema 1 (Invariância da posição)

*Seja uma árvore de Merkle com $N \ge 1$ folhas construída com hash de folha
$H_{\text{folha}}(t, \text{pos}, c, g, m) = \text{SHA-256}(\texttt{0x03} \parallel t \parallel \text{pos} \parallel c \parallel g \parallel m)$
(ou $\texttt{0x01} \parallel \text{pos} \parallel m$ na rota principal) e
profundidade fixa $d = \max(1, \lceil \log_2 N \rceil)$ registrada na raiz
confiável/assinada. Qualquer prova aceita para um módulo $m$ numa posição
$\text{pos}' \neq \text{pos}$ (incluindo $\text{pos}' \ge N$ ou
$\text{pos}' = \text{pos} + 2^d$) implica encontrar uma segunda pré-imagem do
SHA-256 para algum nó da árvore honesta.*

*Prova.* Na verificação, o comprimento da prova é fixado em $4 + 32d$ bytes
(`R1`/`R4`), obrigando exatamente $d$ passos até a raiz $R$. Como $\text{pos}'$
de 32 bits completos entra na entrada de $H_{\text{folha}}$, a entrada da folha
difere da entrada honesta na posição $\text{pos}'$ (ou sequer existe folha
honesta nessa posição). Comparando o caminho calculado com o caminho honesto de
cima para baixo a partir de $R$, como as raízes coincidem e as entradas nas
folhas diferem, existe um nível mais alto $\ell \in \{0, \dots, d\}$ onde as
entradas do hash diferem mas a saída coincide com o nó honesto daquele nível e
índice — uma segunda pré-imagem do SHA-256. $\square$

### Lema 2 (Alvo único intra-árvore e ganho $k$ entre árvores)

*Considere $k$ árvores honestas de mesma profundidade $d$. Para um adversário
que consulta SHA-256 para forjar uma prova aceita de um módulo não publicado:*
1. *No formato do patch (`0x01 || pos || m`), cada consulta a um nó interno ou
   folha tem no máximo $k$ alvos úteis (um por árvore, no índice fixado por
   $\text{pos}$ e pelo nível da prova), e **apenas 1 alvo útil dentro de uma
   única árvore** ($k = 1$). A vantagem clássica após $q$ consultas é limitada
   por $(q + 1)\cdot k / 2^n$ (ignorando o fator de comprimento de Kelsey–Schneier
   na folha).*
2. *No formato complementar (`0x03 || t || pos || c || g || m`), como o
   identificador da árvore $t$ entra na folha antes do caminho, cada consulta
   tem **exatamente 1 alvo útil** mesmo com $k$ árvores, reduzindo o ganho
   multi-alvo de $k$ para $1$ sem alterar o nó interno nem o tamanho da prova.*

*Prova.* Fixada uma folha candidata (com `pos` e, no formato complementar, `t`),
o comprimento fixo $4 + 32d$ determina univocamente o nível $\ell$ de cada nó
intermediário, e os bits de `pos` determinam univocamente o índice
$\lfloor \text{pos} / 2^\ell \rfloor$ em cada nível. Coincidir com qualquer
outro nó do mesmo nível ou de outro nível não permite fechar uma prova válida
sem alterar `pos` (o que invalida a folha já calculada) ou o comprimento da
prova (recusado por `R1`/`R4`). No formato do patch, `t` não entra na folha,
então a mesma cadeia pode fechar no nó $(\ell, \lfloor \text{pos} / 2^\ell \rfloor)$
de qualquer das $k$ árvores (SM-SPR com $p = k$ alvos). Incluindo `t` na folha
`0x03`, o nó alvo fica fixado numa única árvore ($p = 1$). Os dados empíricos
com hash truncado a 14 bits confirmam ganho $1{,}0\times$ (1 árvore), $4{,}0\times$
(4 árvores), $16{,}8\times$ (16 árvores no patch) e $1{,}1\times$ (16 árvores
com `t` na folha) ([`hipoteses.md`](hipoteses.md), [`conta-multialvo.md`](conta-multialvo.md)). $\square$

## Formalização das violações como jogos de segurança

Modelamos a segurança de MR-AUTH por três jogos $\mathbf{Exp}^{\text{V}1}_{\mathcal{A}}$,
$\mathbf{Exp}^{\text{V}2}_{\mathcal{A}}$ e $\mathbf{Exp}^{\text{V}3}_{\mathcal{A}}$.
O desafiante inicializa a configuração íntegra do kernel (`I1`: raiz principal,
`id_kernel`), gera chaves ML-DSA para as autoridades complementares $a \in \mathcal{U}$
e para a autoridade de revogação $r$, fixa a política íntegra $P$ (`I2`),
provisiona o estado inicial $S_0$ no tempo $T_0$ (`I3`, `I5`) e mantém conjuntos
de registro $\mathcal{H}_{\text{man}}$ (manifestos assinados por autoridades
honestas), $\mathcal{C}_{\text{aut}}$ (autoridades corrompidas) e o histórico
de versões/revogações aceitas.

O adversário $\mathcal{A}$ tem acesso aos oráculos:
- $\mathcal{O}_{\text{SignMan}}(a, \text{corpo})$: para $a \notin \mathcal{C}_{\text{aut}}$,
  assina um manifesto honesto e registra em $\mathcal{H}_{\text{man}}$;
- $\mathcal{O}_{\text{SignRev}}(\text{tabela})$: assina uma tabela `AMRV` honesta;
- $\mathcal{O}_{\text{CorruptAut}}(a)$: revela a chave secreta de $a$ e adiciona $a$ a $\mathcal{C}_{\text{aut}}$ (`A2`);
- $\mathcal{O}_{\text{CorruptRev}}()$: revela a chave secreta de revogação (`A3`);
- $\mathcal{O}_{\text{Register}}(M, T)$, $\mathcal{O}_{\text{Verify}}(M, c, g, m, \pi, T, \text{ctx})$,
  $\mathcal{O}_{\text{UpdateRev}}(R, T)$: executam o verificador sobre o estado
  persistente atual $S$ com relógio $T$ (`I3`, `I5`).

### Teorema 1 (Segurança contra V1 — Origem)

*No jogo $\mathbf{Exp}^{\text{V}1}_{\mathcal{A}}$, $\mathcal{A}$ vence se
$\mathcal{O}_{\text{Verify}}$ devolver `OK` para $(M, c, g, m, \pi, T, \text{ctx})$
em uma árvore $t$ cuja única autoridade $a$ na política $P$ satisfaz
$a \notin \mathcal{C}_{\text{aut}}$, sem que exista um manifesto honesto
$M^* \in \mathcal{H}_{\text{man}}$ para $(t, \text{id\_kernel})$ contendo a
folha `(t, pos, c, g, m)`. Sob I1, I2 e I3, para qualquer $\mathcal{A}$ que faz
no máximo $q_h$ consultas a SHA-256 sobre módulos de até $L = 2^k$ blocos:*

$$\mathrm{Adv}^{\text{V}1}(\mathcal{A}) \le |\mathcal{U}| \cdot \mathrm{Adv}^{\text{EUF-CMA}}_{\text{ML-DSA}}(\mathcal{B}_1) + \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_2) + \mathrm{Adv}^{\text{SPR-KS}}_{L,\text{SHA-256}}(\mathcal{B}_3)$$

*Esboço da redução.* Condicione no evento de vitória em $(t, a)$ com $a$ honesta:
- **Caso 1 (manifesto não assinado por $a$):** se `R2` verificou ML-DSA, então
  $M$ nunca foi emitido por $\mathcal{O}_{\text{SignMan}}(a, \cdot)$, logo
  $\mathcal{B}_1$ (adivinhando $a$ com perda $1/|\mathcal{U}|$) produz uma
  forja EUF-CMA contra ML-DSA. Se `R2` reaproveitou um `comprovante` no estado
  íntegro (`I3`), esse comprovante veio de um manifesto $M' \neq M$ previamente
  aceito com assinatura válida de $a$; como `comprovante` aplica SHA-256 sobre
  `(conjunto || pk_a || M)` completo, $\mathcal{B}_2$ obtém uma colisão de
  SHA-256.
- **Caso 2 (manifesto $M$ foi assinado por $a$, mas a folha não está na árvore):**
  então `R2` garantiu que `raiz`, `folhas` e `profundidade` são os de $M$ e
  compatíveis com `id_kernel` (`I1`). `R4` fixou o comprimento da prova e
  `pos < folhas`. Como `R5` devolveu `OK`, pelos Lemas 1 e 2 existe um nível
  mais alto onde a entrada difere da árvore honesta e o digest coincide,
  fornecendo a $\mathcal{B}_3$ uma segunda pré-imagem do SHA-256 (em entrada
  curta de 2 blocos nos nós internos ou em entrada de até $L$ blocos na folha,
  sujeita a Kelsey–Schneier). $\square$

### Teorema 2 (Segurança contra V2 — Escopo ELF e admissão pré-carga)

*No jogo $\mathbf{Exp}^{\text{V}2}_{\mathcal{A}}$, mesmo após
$\mathcal{O}_{\text{CorruptAut}}(a)$ para todas as autoridades complementares
(`A2`), $\mathcal{A}$ vence se $\mathcal{O}_{\text{Verify}}$ devolver `OK`
violando qualquer condição de V2 (componente fora da política, ELF inválido ou
divergente entre `.modinfo` e `.gnu.linkonce.this_module`, nome canônico fora
da lista do componente — ex. `ext4` na árvore da NVIDIA —, ou falta de algum
bit exigido pelo contexto/ELF na política ou manifesto). Sob I2:*

$$\mathrm{Adv}^{\text{V}2}(\mathcal{A}) = 0$$

*Prova.* Incondicional (estatística/determinística) sob `I2`: `R7` não confia
em declarações da autoridade corrompida para o nome do módulo nem para a lista
permitida. `R7` analisa diretamente os bytes do binário `m` (os mesmos bytes
autenticados em `R5`), rejeita qualquer divergência entre `.modinfo` e
`.gnu.linkonce.this_module`, consulta a lista `nomes_autorizados` e
`nomes_principais` diretamente na política íntegra `P` (`I2`), calcula
`exigidas` a partir de `contexto_carga` e dos metadados ELF e exige
`(permissoes & ~perm_pol) == 0` e `(exigidas & ~permissoes) == 0` e
`(exigidas & ~perm_pol) == 0`. Nenhuma consulta criptográfica permite contornar
essas comparações determinísticas. $\square$

### Teorema 3 (Segurança contra V3 — Estado, revogação e frescor)

*No jogo $\mathbf{Exp}^{\text{V}3}_{\mathcal{A}}$, mesmo com acesso irrestrito
a $\mathcal{O}_{\text{CorruptAut}}$ (`A2`) e $\mathcal{O}_{\text{CorruptRev}}$
(`A3`), $\mathcal{A}$ vence se ocorrer V3a (rollback ou manifesto distinto na
mesma versão), V3b (geração abaixo de mínimo já aceito) ou V3c (congelamento
além de `expira_em` ou retrocesso do relógio). Sob I3 e I5:*

$$\mathrm{Adv}^{\text{V}3}(\mathcal{A}) \le \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_4)$$

*Prova.* Sob `I3` (persistência atômica sob trava) e `I5` (relógio `agora`
confiável):
- **V3c (congelamento e relógio):** `R3` e `R6` verificam diretamente
  `agora >= estado.ultimo_tempo`, `agora <= estado.revogacao.expira_em` e
  `agora <= manifesto.expira_em`. Como `ultimo_tempo` só cresce e nunca recua
  em `AMES` v3 (`I3`), a probabilidade de V3c é $0$.
- **V3b (revogação):** `atualizar_revogacao` rejeita qualquer tabela que reduza
  o mínimo de qualquer componente (`REVOGACAO_REGRESSIVA`), mesmo assinada pela
  chave de revogação corrompida (`A3`). Em `R6`, `geracao < minimo(c)` é
  recusada, e `geracao` está comprometida na folha (`R5`). Logo V3b ocorre com
  probabilidade $0$ (ou reduz-se à folha em V1 se o atacante tentar mentir a
  geração sem mudar a folha).
- **V3a (versão):** `R3` recusa `versao < versao_anterior` deterministicamente.
  A única forma de aceitar $M_2 \neq M_1$ com a mesma versão $v$ após $M_1$ ter
  sido aceito é obter `SHA-256(M_2[0..105]) == SHA-256(M_1[0..105])`, o que dá
  a $\mathcal{B}_4$ uma colisão de SHA-256. (Analogamente, na tabela de
  revogação, a igualdade é conferida diretamente sobre os bytes assinados
  inteiros, com vantagem 0.) $\square$

## Mutações do verificador e análise de redundância

[`mutacoes-do-verificador.md`](mutacoes-do-verificador.md) remove uma checagem
por vez do verificador em C e executa `make -C verifier test`:

- **37 de 38 mutações foram acusadas** pelos testes: sem a checagem, o ataque
  passa (decisão `OK` indevida) em **32** casos, e outra regra ainda recusa em
  **5** casos (defesa em profundidade);
- **Qual condição sobreviveu e por que é redundante:** a única mutação
  sobrevivente entre as 38 é retirar `manifesto->numero_folhas == 0` em
  `conferir_caminho` (`R4`). Ela é matematicamente redundante porque
  `profundidade(0)` devolve `1`: qualquer prova apresentada ou falha na
  profundidade declarada, ou falha na checagem de posição `posicao >= 0`
  (nenhum `uint32_t` sem sinal é estritamente menor que zero). Mantemo-la no
  código como guarda explícita contra árvores complementares vazias.
- **Defesa em profundidade no ataque do `ext4`:** mesmo se o teste de nomes
  do componente falhasse, `ext4` ainda seria barrado pelo gate
  `ADM_SUBSTITUIR_PRINCIPAL` (porque consta em `nomes_principais`). Por isso
  incluímos também o teste `modulo fora do escopo na arvore nvidia` (`zfs`
  publicado pela NVIDIA), confirmando que **ambas** as camadas são
  independentemente necessárias.

## Ataques contra variantes (desligando uma regra por vez)

[`variantes-varias-raizes.md`](variantes-varias-raizes.md) executa 16 ataques
contra a versão completa, contra a extensão mínima da proposta e contra 6
variantes que desligam uma regra de cada vez (`sem R2` a `sem R7`):

- A versão completa recusa todos os 16 ataques;
- A extensão mínima aceita **8** ataques (rollback, manifesto diferente na mesma
  versão, congelamento de manifesto e de revogação, retrocesso de relógio,
  geração revogada, geração falsa e `ext4` publicado pela NVIDIA);
- **Regra cuja retirada não deixa passar nenhum ataque (`sem R4`):** desligar
  `R4` (ex-`R7` na numeração antiga: profundidade, comprimento da prova e
  `posicao < folhas`) não deixa passar nenhum ataque nos testes de variantes,
  pois a posição fora da faixa (`pos = 5` em árvore de 5 folhas) altera o hash
  da folha e continua recusada por `R5` com `ENOKEY` (Lema 1). A regra `R4`
  permanece como defesa em profundidade e diagnóstico precoce (`POSICAO_INVALIDA`,
  `ENOPKG`, `FORMATO_INVALIDO`) antes do custo de hashing do módulo.

## Registro de revisão da especificação contra o modelo

| # | Achado / Feedback | Regra | Situação |
| ---: | --- | --- | --- |
| 1 | Manifesto diferente com a mesma versão era aceito | R3 | Resolvido: estado guarda SHA-256 dos 106 bytes assinados do manifesto |
| 2 | Permissões sem significado concreto e componente sem vínculo com o nome ELF (`ext4` na árvore NVIDIA) | R7 | **Resolvido na spec v2:** parser ELF (`.modinfo` + `.gnu.linkonce.this_module`), lista explícita de nomes por `(árvore, componente)` em `AMPO` v2 e 6 bits de admissão pré-carga (incluindo `ADM_SUBSTITUIR_PRINCIPAL` contra sombreamento via `depmod`) |
| 3 | Campo "kernel compatível" definido como auto-hash impossível da imagem | R2 | **Resolvido na spec v2:** `id_kernel` (`AMKI`) derivado de `vermagic`, `vmlinux_build_id` e raiz principal em memória somente leitura, sem circularidade |
| 4 | Ataque de congelamento (manifesto e tabela de revogação) e registro tardio de versão | R3, R6, R8 | **Resolvido na spec v2:** expiração obrigatória `expira_em` em `AMMF`, `AMMS` e `AMRV` + `ultimo_tempo` monotônico em `AMES` v3 (TUF/Uptane) + operação `registrar` na instalação do pacote |
| 5 | Numeração das regras fora da ordem de execução | R1–R8 | **Resolvido:** regras renumeradas na exata ordem `R2 → R3 → R4 → R5 → R6 → R7 → R8` |
| 6 | Árvore com zero folhas coberta também por profundidade e posição | R4 | Mantida como guarda explícita; mutação sobrevive por redundância provada |
| 7 | Reetiquetamento por autoridade corrompida dentro do próprio escopo | R6 | Limite estrutural compartilhado com SBAT; mitigado removendo a chave da política |
| 8 | Avanço rápido (`UINT64_MAX`) por autoridade corrompida | R3 | Negação de serviço fora do modelo; recuperação via reprovisionamento do estado |
