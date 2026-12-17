# Argumento e formalização de segurança

Este documento formaliza as garantias do verificador de múltiplas raízes frente
ao [modelo de ameaças MR-AUTH](modelo-de-ameacas.md) e à
[especificação](../spec/README.md) (regras `R1` a `R8` numeradas na exata
ordem de aplicação). Inclui: (1) jogos de segurança para V1, V2 e V3;
(2) lemas sobre posição e busca multi-alvo; (3) revisão das hipóteses sobre
ML-DSA (EUF-CMA vs. SUF-CMA) e SHA-256 (segunda pré-imagem em mensagens longas
de Kelsey–Schneier vs. colisão); e (4) cobertura empírica por testes
diferenciais, variantes e 68 mutações do verificador em C, e (5) o Lema 1 verificado para N de 1 a 32 por um provador SMT.

## Violação, regras, hipóteses e cobertura de testes

| Violação | Regras | Hipóteses criptográficas e de sistema | Casos de teste (`tools/testar_mrauth.py`) |
| --- | --- | --- | --- |
| V1 origem | R1, R2, R4, R5 | ML-DSA EUF-CMA; segunda pré-imagem do SHA-256 quando a autoridade escolhe os módulos (Kelsey–Schneier na folha longa; alvo único nos nós internos); colisão do SHA-256 quando o adversário escolhe módulos que a autoridade assina, e no comprovante; I1, I2 e I3 | `assinatura alterada`, `assinatura trocada com estado aquecido`, `chave trocada com estado aquecido`, `assinatura truncada`, `autoridade desconhecida`, `autoridade fora da arvore`, `arvore fora da politica`, `arvore com duas autoridades`, `manifesto da arvore principal`, `kernel`, `formato de manifesto`, `prova de outra arvore`, `modulo alterado`, `geracao divergente`, `prova curta`, `posicao`, `niveis`, `arvore complementar vazia`, `registrar arvore vazia` |
| V2 permissão e escopo | R7, com R2 | ML-DSA EUF-CMA (quando autoridade honesta); I2 (vale mesmo sob A2); o carregador carrega os bytes verificados e passa o nome do arquivo | `permissao`, `componente`, `modulo fora do escopo na arvore nvidia`, `ext4 na arvore nvidia`, `nome divergente em this_module`, `name duplicado em modinfo`, `modulo sem cabecalho elf`, `sombrear principal sem permissao`, `lockdown negado`, `pos boot negado`, `proprietario negado`, `livepatch negado`, `livepatch com qualquer valor`, `modinfo sem nul final`, `modinfo duplicada`, `modulo sem licenca e proprietario`, `arquivo ext4.ko com nome interno nvidia`, `carga normal sem o bit`, `politica com bit reservado`, `politica com nomes fora de ordem`, `nome so em this_module` |
| V3 estado e frescor | R3, R6 e R8 (`iniciar`, `registrar`, `revogar`) | ML-DSA EUF-CMA; colisão do SHA-256 (resumo do manifesto no estado); I2 (`validade_maxima`), I3 e I5 | `versao antiga`, `mesma versao com outro manifesto`, `mesma versao reassinada`, `recusa preserva versao`, `estado depois de concorrencia`, `relogio regressivo`, `tabela de revogacao expirada`, `manifesto expirado`, `tabela inicial expirada`, `revogar com relogio regressivo`, `revogar com tabela expirada`, `v1 bloqueada apos registrar v2`, `geracao revogada`, `assinante errado`, `tabela de outro assinante`, `tabela antiga com os mesmos minimos`, `tabela antiga`, `mesma versao de tabela`, `diminuir minimo`, `tabela inicial com validade excessiva`, `manifesto com validade excessiva`, `revogar com validade excessiva`, `politica com validade maxima zero`, `manifesto que expira exatamente agora`, `tabela nova que expira exatamente agora`, `tabela do estado expira exatamente agora`, `relogio depois do reaproveitamento`, `relogio depois do registrar`, `relógio depois da linha de base` |

Na árvore principal (`R1`), os 100 vetores de `vectors/raiz-unica.json` produzem
decisão idêntica no C, no Python e no código original do patch v5. Nas árvores
complementares, os 192 passos de `vectors/varias-raizes.json` cobrem 20
motivos, entre eles `VALIDADE_EXCESSIVA` e `ESTADO_EXISTENTE`, que depende de
`lstat` no arquivo de estado. Ficam de fora `ERRO_CRIPTOGRAFICO` e `ERRO_PERSISTENCIA`, que exigem
falha do OpenSSL ou da gravação. Os passos cobrem também os 5 comandos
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
   - No corpus Ubuntu 26.04, o maior pacote complementar é o NVIDIA 580 Open,
     com 25.743.406 bytes somados nos 5 módulos (`bench/dados/proveniencia.csv`).
     Nenhum módulo complementar passa desse total, então
     $k \le \log_2(\text{bytes}/64) \approx 18{,}62$ e o custo clássico na folha
     fica $\ge 2^{256 - 18{,}62 + 1} \approx 2^{238{,}4}$ (perda de até 17,6 bits).
     Detalhes por pacote em [`conta-multialvo.md`](conta-multialvo.md).
   - No modelo quântico, a busca de ligação sobre $2^k$ estados intermediários
     reduz o termo de busca de $\Theta(2^{128})$ para $\Theta(2^{(256-k)/2})$,
     que fica $\ge 2^{118{,}7}$ consultas com o mesmo $k$ (além da etapa de
     construção de mensagens expansíveis).
   - **Contraste relevante:** a perda de até 17,6 bits causada pelo tamanho dos
     módulos no SHA-256 (Merkle–Damgård) é **muito maior** do que os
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
   útil (256 bits clássicos, $\approx 128$ bits quânticos). Isso vale quando a
   autoridade honesta escolheu os módulos. Se o adversário escolheu os módulos
   que ela assina, basta uma colisão (item 3).
3. **Resumo do manifesto no estado (`V3a`, `R3`) e comprovante da assinatura (`V1`, `R2`) — resistência a colisão (CR):**
   Em V3a, uma autoridade complementar corrompida (`A2`) pode escolher **ambos**
   os manifestos $M_1 \neq M_2$ com a mesma versão $v$; aceitar $M_2$ após $M_1$
   exige `SHA-256(M_1) = SHA-256(M_2)`, ou seja, **colisão** ($2^{128}$ clássico;
   $O(2^{85,3})$ BHT / $O(2^{102,4})$ CNS quântico — e **não** segunda pré-imagem
   de $2^{256}$). Da mesma forma, passar outro manifesto pelo `comprovante` no
   estado exige colisão de SHA-256 (ou segunda pré-imagem caso $M_1$ seja fixado
   por autoridade honesta). O mesmo vale para a árvore em `V1` quando o
   adversário escolhe os módulos que a autoridade honesta assina (por exemplo,
   um binário de terceiro que ela só empacota e assina): ele pode preparar duas
   entradas com o mesmo SHA-256 antes da assinatura, e forjar a prova custa uma
   colisão ($2^{128}$), não uma segunda pré-imagem.
4. **Separação de domínios:** os prefixos `0x01`, `0x02`, `0x03`, `0x04` e os
   marcadores ASCII (`AMKI`, `AMMF`, `AMMS`, `AMPO`, `AMRV`, `AMES`) garantem
   que folhas, nós internos, identificadores de kernel, resumos e comprovantes
   nunca colidam entre domínios distintos.

## Lemas estruturais sobre o esquema de Merkle

### Lema 1 (Invariância da posição)

*Verificação mecânica:* o z3 confere a redução deste lema para N de 1 a 32 folhas,
com o hash abstrato e a posição de 32 bits qualquer ([`docs/lema1-mecanizado.md`](lema1-mecanizado.md)).
A prova abaixo vale para qualquer N e continua um esboço manual; só o caso
limitado está mecanizado.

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
índice. O par é uma segunda pré-imagem do SHA-256 quando o adversário não
escolheu o nó honesto; se ele escolheu os módulos da árvore, o par é só uma
colisão (Teorema 1). $\square$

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
de registro $\mathcal{H}_{\text{man}}$ (pares manifesto e árvore assinados por
autoridades honestas), $\mathcal{C}_{\text{aut}}$ (autoridades corrompidas) e o histórico
de versões/revogações aceitas.

O adversário $\mathcal{A}$ tem acesso aos oráculos:
- $\mathcal{O}_{\text{SignMan}}(a, \text{módulos})$: para $a \notin \mathcal{C}_{\text{aut}}$,
  com $\text{módulos} = (t, [(c_1, g_1, m_1), \dots, (c_N, g_N, m_N)])$ e $t$
  uma árvore de $a$ na política. O desafiante monta a árvore com as folhas
  `0x03` nessa ordem, calcula raiz, número de folhas e profundidade, preenche
  os demais campos como a autoridade honesta faria (versão maior que a
  anterior, `expira_em`, `id_kernel`, permissões), assina e registra o par
  (manifesto, árvore) em $\mathcal{H}_{\text{man}}$. O adversário não escolhe
  a raiz;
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
$a \notin \mathcal{C}_{\text{aut}}$, e nenhum par (manifesto, árvore) em
$\mathcal{H}_{\text{man}}$ para $(t, \text{id\_kernel})$ tem a folha
$(c, g, m)$ na posição `pos` da prova. Como o desafiante montou cada árvore
registrada, essa condição está sempre definida. Sob I1, I2 e I3, para qualquer
$\mathcal{A}$ que faz no máximo $q_h$ consultas a SHA-256 sobre módulos de até
$L = 2^k$ blocos:*

$$\mathrm{Adv}^{\text{V}1}(\mathcal{A}) \le |\mathcal{U}| \cdot \mathrm{Adv}^{\text{EUF-CMA}}_{\text{ML-DSA}}(\mathcal{B}_1) + \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_2) + \varepsilon_{\text{árvore}}$$

*em que $\varepsilon_{\text{árvore}}$ depende de quem escolheu os módulos
passados a $\mathcal{O}_{\text{SignMan}}$:*
- *módulos escolhidos pela autoridade honesta, sem influência de $\mathcal{A}$
  (o caso normal: ela compila o pacote):
  $\varepsilon_{\text{árvore}} = \mathrm{Adv}^{\text{SPR-KS}}_{L,\text{SHA-256}}(\mathcal{B}_3)$,
  segunda pré-imagem com custo clássico $\approx 2^{256-k+1}$ na folha
  (Kelsey–Schneier; $\ge 2^{238{,}4}$ no corpus) e $2^{256}$ nos nós internos;*
- *módulos escolhidos por $\mathcal{A}$ e assinados pela autoridade:
  $\varepsilon_{\text{árvore}} = \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_3)$,
  colisão em um nó da árvore (folha ou nó interno), com custo genérico $2^{128}$.*

*Esboço da redução.* Condicione no evento de vitória em $(t, a)$ com $a$ honesta:
- **Caso 1 (manifesto não assinado por $a$):** se `R2` verificou ML-DSA, então
  $M$ nunca foi emitido por $\mathcal{O}_{\text{SignMan}}(a, \cdot)$, logo
  $\mathcal{B}_1$ (adivinhando $a$ com perda $1/|\mathcal{U}|$) produz uma
  forja EUF-CMA contra ML-DSA. Se `R2` reaproveitou um `comprovante` no estado
  íntegro (`I3`), esse comprovante veio de um manifesto $M' \neq M$ previamente
  aceito com assinatura válida de $a$; como `comprovante` aplica SHA-256 sobre
  `(conjunto || pk_a || M)` completo, $\mathcal{B}_2$ obtém uma colisão de
  SHA-256.
- **Caso 2 ($M$ saiu de $\mathcal{O}_{\text{SignMan}}(a, \cdot)$, mas a folha não está na árvore montada):**
  o desafiante montou essa árvore, então $\mathcal{B}_3$ conhece todos os seus
  nós. `R2` garantiu que `raiz`, `folhas` e `profundidade` são os de $M$ e que
  $M$ vale para `id_kernel` (`I1`). `R4` fixou o comprimento da prova e
  `pos < folhas`. Como `R5` devolveu `OK`, o caminho calculado fecha na raiz
  da árvore montada. Pelos Lemas 1 e 2, comparando os dois caminhos de cima
  para baixo, existe um nível mais alto em que as entradas do hash diferem e as
  saídas coincidem. $\mathcal{B}_3$ devolve esse par de entradas.
  - Se a autoridade escolheu os módulos, o nó honesto é um alvo que
    $\mathcal{A}$ não escolheu, e o par é uma segunda pré-imagem: em entrada
    de 2 blocos nos nós internos, ou de até $L$ blocos na folha, sujeita a
    Kelsey–Schneier.
  - Se $\mathcal{A}$ escolheu os módulos, ele pode ter preparado as duas
    entradas antes de consultar o oráculo, e o par é só uma colisão. $\square$

### Teorema 2 (Segurança contra V2 — Escopo ELF e admissão pré-carga)

*No jogo $\mathbf{Exp}^{\text{V}2}_{\mathcal{A}}$, mesmo após
$\mathcal{O}_{\text{CorruptAut}}(a)$ para todas as autoridades complementares
(`A2`), $\mathcal{A}$ vence se $\mathcal{O}_{\text{Verify}}$ devolver `OK`
violando qualquer condição de V2: componente fora da política; ELF inválido,
`.modinfo` sem `\0` final ou nome divergente entre `.modinfo` e
`.gnu.linkonce.this_module`; nome canônico fora da lista do componente (ex.:
`ext4` na árvore da NVIDIA); nome canônico do arquivo diferente do nome
canônico do ELF; `alias=` que nenhum padrão de alias do componente cobre; ou
falta de algum bit exigido pelo contexto ou pelo ELF na política ou no
manifesto (inclusive `ADM_LIVEPATCH` para qualquer entrada `livepatch=`). Sob I2 e a hipótese do carregador abaixo:*

$$\mathrm{Adv}^{\text{V}2}(\mathcal{A}) = 0$$

*Hipótese do carregador:* o kernel carrega exatamente os bytes `m` que o
verificador conferiu, e o carregador passa ao verificador o nome do arquivo de
onde leu `m` (o mesmo arquivo que o `depmod` indexou). Sem ela, o verificador
decide sobre um objeto e o kernel carrega outro.

*Prova.* Determinística sob `I2` e a hipótese do carregador. `R7` não usa
declarações da autoridade corrompida sobre o nome do módulo nem sobre a lista
permitida. Ela lê os bytes `m` (os mesmos autenticados em `R5` e, pela
hipótese, os mesmos que o kernel carrega), recusa `.modinfo` sem `\0` final e
divergência entre `.modinfo` e `.gnu.linkonce.this_module`, canoniza o nome do
arquivo como `path_to_modname` do kmod e exige que seja igual ao nome canônico
do ELF, consulta `nomes_autorizados` e `nomes_principais` na política íntegra
`P` (`I2`), confere cada `alias=` do `.modinfo` com os padrões de alias de `P`, calcula `exigidas` a partir de `contexto_carga` e dos metadados
ELF e exige `(permissoes & ~perm_pol) == 0`, `(exigidas & ~permissoes) == 0` e
`(exigidas & ~perm_pol) == 0`. Nenhuma consulta criptográfica contorna essas
comparações.

O resultado só tem valor se o verificador ler o módulo como o kernel e o kmod
leem. Quatro regras de `R7` garantem isso:
1. qualquer entrada `livepatch=`, com qualquer valor, exige `ADM_LIVEPATCH`,
   porque o kernel trata o módulo como livepatch pela simples presença da
   entrada (`check_modinfo_livepatch`);
2. `.modinfo` que não termina em `\0` é recusada com `FORMATO_INVALIDO`, porque
   o kernel lê o valor de `license=` com `strcmp`, que passaria do fim da seção;
3. o nome canônico do arquivo precisa ser igual ao do ELF, senão a recusa é
   `NOME_MODULO_NAO_AUTORIZADO`. O `depmod` escolhe o módulo pelo nome do
   arquivo e põe `updates/` na frente: sem essa regra, um `updates/ext4.ko` com
   nome interno autorizado (ex.: `nvidia_x`) sombrearia o `ext4`. Com ela, a
   lista de nomes e `ADM_SUBSTITUIR_PRINCIPAL` valem para o nome que o
   `depmod` usa;
4. cada entrada `alias=` do `.modinfo` tem de caber nos padrões de alias do
   componente, senão a recusa é `ALIAS_NAO_AUTORIZADO`. O `depmod` copia esses
   aliases para `modules.alias`, e o `modprobe` consulta o arquivo antes de
   `modules.builtin` e carrega todos os módulos que casam
   ([`docs/alias-e-modprobe.md`](alias-e-modprobe.md)). Sem a regra, um módulo
   autorizado só pelo nome escolheria o que o `modprobe` carrega quando o kernel
   pede `fs-ext4` ou o nome de um módulo embutido.

*Cobertura de alias.* Um padrão de `P` não tem curinga além do `*` final. Se o
alias `a` começa pelos bytes de `prefixo` (padrão `prefixo*`), esses bytes são
literais em `a`, e toda string que `a` casa começa por `prefixo`: o padrão a
casa também. Se o padrão não termina em `*` e é igual a `a`, `a` não tem
curinga e casa só ele mesmo. O `kmod` normaliza `-` para `_` nos dois lados, e
a comparação faz o mesmo. O alias também só pode ter bytes visíveis (`0x21..0x7E`), porque o `depmod` grava `alias <padrão> <módulo>` cru em `modules.alias` e uma quebra de linha na cauda de um alias coberto injetaria outra linha para quem lê o texto. A regra é conservadora: um alias com curinga antes do
fim do prefixo (`pci:v*d*`) não é provado coberto e é recusado. Ela lê os
`alias=` dos mesmos bytes `m` autenticados em `R5`, então não depende de
declaração da autoridade. O que continua fora: `modprobe.d` (`alias` e
`install`, controlados pelo dono) e `softdep=` e `depends=` do `.modinfo`, que
só fazem o `modprobe` carregar outros módulos, cada um conferido por `R7`.
$\square$

### Teorema 3 (Segurança contra V3 — Estado, revogação e frescor)

*No jogo $\mathbf{Exp}^{\text{V}3}_{\mathcal{A}}$, mesmo com acesso irrestrito
a $\mathcal{O}_{\text{CorruptAut}}$ (`A2`) e $\mathcal{O}_{\text{CorruptRev}}$
(`A3`), $\mathcal{A}$ vence se ocorrer V3a (rollback ou manifesto distinto na
mesma versão), V3b (geração abaixo de mínimo já aceito) ou V3c (congelamento:
uso de manifesto ou tabela depois de `expira_em`, aceitação de manifesto,
declaração ou tabela com `expira_em > agora + validade_maxima`, uso de tabela
mais de `validade_maxima` depois de aceita, ou retrocesso do relógio). Sob I2,
I3 e I5:*

$$\mathrm{Adv}^{\text{V}3}(\mathcal{A}) \le \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_4)$$

*Prova.* Sob `I2` (`validade_maxima` íntegra), `I3` (persistência atômica sob
trava) e `I5` (relógio `agora` confiável):
- **V3c (congelamento e relógio):** `R3` e `R6` verificam diretamente
  `agora >= estado.ultimo_tempo`, `agora <= estado.revogacao.expira_em` e
  `agora <= manifesto.expira_em`, e `ultimo_tempo` só cresce em `AMES` v3
  (`I3`). Isso basta sob `A1`, mas sob `A2` ou `A3` quem escolhe `expira_em` é
  o atacante: sem teto, uma única tabela com `expira_em = 2^64 − 1` manteria
  mínimos velhos para sempre. O teto vem da política: `R3` recusa com
  `VALIDADE_EXCESSIVA` manifesto ou declaração com
  `expira_em > agora + validade_maxima` a cada verificação, e `iniciar` e
  `revogar` recusam tabela com o mesmo excesso no instante $T_a$ da aceitação.
  Uma tabela aceita em $T_a$ tem `expira_em` $\le T_a +$ `validade_maxima` e
  deixa de valer nesse prazo; um manifesto só passa em
  $[\texttt{expira\_em} - \texttt{validade\_maxima}, \texttt{expira\_em}]$.
  Logo a probabilidade de V3c é $0$. Na prática, o atacante com a chave de
  revogação congela o verificador por no máximo `validade_maxima` com cada
  tabela que entrega. Para ir além, precisa assinar e entregar outra tabela de
  versão maior, sem reduzir mínimos, antes do fim do prazo; isso é agir como a
  autoridade de revogação dentro dos próprios limites, o que não é violação
  ([modelo de ameaças](modelo-de-ameacas.md)). Sem `validade_maxima`, V3c não
  vale sob `A3`.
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

- **67 de 68 mutações foram acusadas** pelos testes: sem a checagem, o ataque
  passa (decisão `OK` indevida) em **49** casos, e outra regra ainda recusa em
  **18** casos (defesa em profundidade). Dez mutações são da cobertura de
  `alias=` (a checagem tirada, só o primeiro alias conferido, padrão exato
  tratado como prefixo, `*` na comparação, `-` sem normalizar, bytes fora de `0x21..0x7E`, `alias` sem `=` e três regras do
  leitor dos padrões). Vinte cobrem o que a revisão do PR #8 achou sem teste: o bit de carga normal, o avanço do relógio
  com comprovante reaproveitado, o parser ELF (livepatch, `.modinfo` sem `\0`
  final ou duplicada, módulo sem licença, nome só em `this_module`), o nome do
  arquivo, a validade máxima, as bordas de expiração, a ordem e os bits
  reservados da política e a R4 do `registrar`;
- **Qual condição sobreviveu e por que é redundante:** a única mutação
  sobrevivente entre as 68 é retirar `manifesto->numero_folhas == 0` em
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

[`variantes-varias-raizes.md`](variantes-varias-raizes.md) executa 19 ataques
contra a versão completa, contra a extensão mínima da proposta e contra 6
variantes que desligam uma regra de cada vez (`sem R2` a `sem R7`):

- A versão completa recusa todos os 19 ataques;
- A extensão mínima aceita **11** ataques (rollback, manifesto diferente na mesma
  versão, congelamento de manifesto e de revogação, retrocesso de relógio,
  geração revogada, geração falsa e as duas formas de sombrear o `ext4`: um
  módulo chamado `ext4` publicado pela NVIDIA e um módulo de nome interno
  autorizado gravado como `ext4.ko`, mais um `alias=` com o nome de um módulo do
  kernel e um `alias=` de hardware de outro fabricante);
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
| 2 | Permissões sem significado concreto e componente sem vínculo com o nome ELF (`ext4` na árvore NVIDIA) | R7 | **Resolvido na spec v2 e estendido na v3 (`alias=`):** parser ELF (`.modinfo` + `.gnu.linkonce.this_module`), lista explícita de nomes por `(árvore, componente)` em `AMPO` v2 (v3 com padrões de alias) e 6 bits de admissão pré-carga (incluindo `ADM_SUBSTITUIR_PRINCIPAL` contra sombreamento via `depmod`) |
| 3 | Campo "kernel compatível" definido como auto-hash impossível da imagem | R2 | **Resolvido na spec v2:** `id_kernel` (`AMKI`) derivado de `vermagic`, `vmlinux_build_id` e raiz principal em memória somente leitura, sem circularidade |
| 4 | Ataque de congelamento (manifesto e tabela de revogação) e registro tardio de versão | R3, R6, R8 | **Resolvido na spec v2:** expiração obrigatória `expira_em` em `AMMF`, `AMMS` e `AMRV` + `ultimo_tempo` monotônico em `AMES` v3 (TUF/Uptane) + operação `registrar` na instalação do pacote |
| 5 | Numeração das regras fora da ordem de execução | R1–R8 | **Resolvido:** regras renumeradas na exata ordem `R2 → R3 → R4 → R5 → R6 → R7 → R8` |
| 6 | Árvore com zero folhas coberta também por profundidade e posição | R4 | Mantida como guarda explícita; mutação sobrevive por redundância provada |
| 7 | Reetiquetamento por autoridade corrompida dentro do próprio escopo | R6 | Limite estrutural compartilhado com SBAT; mitigado removendo a chave da política |
| 8 | Avanço rápido (`UINT64_MAX`) por autoridade corrompida | R3 | Negação de serviço fora do modelo; recuperação via reprovisionamento do estado |
| 9 | `livepatch=` com valor fora de `Y`, `y` ou `1` passava sem `ADM_LIVEPATCH`, mas o kernel trata como livepatch qualquer módulo com a entrada (`check_modinfo_livepatch`) | R7 | Resolvido no esquema: qualquer entrada `livepatch=` exige `ADM_LIVEPATCH` |
| 10 | `.modinfo` sem `\0` final: o kernel lê `license=` com `strcmp`, que passaria do fim da seção | R7 | Resolvido no esquema: recusa com `FORMATO_INVALIDO` |
| 11 | Sombreamento pelo nome do arquivo: o `depmod` escolhe o módulo pelo nome do arquivo e põe `updates/` na frente, então `updates/ext4.ko` com nome interno autorizado (`nvidia_x`) sombreava o `ext4` | R7 | Resolvido no esquema: o carregador passa o nome do arquivo, `R7` o canoniza como `path_to_modname` do kmod e exige igualdade com o nome ELF (`NOME_MODULO_NAO_AUTORIZADO`) |
| 12 | `expira_em` sem teto: com a chave de revogação (`A3`), uma tabela com prazo distante congelava o verificador sem limite; sob `A2`, o mesmo valia para manifestos | R3, `iniciar`, `revogar` | Resolvido no esquema: `validade_maxima` em `AMPO`, logo depois da chave de revogação, e motivo `VALIDADE_EXCESSIVA`; o congelamento fica limitado a `validade_maxima` mesmo sob `A3` |
| 13 | Entradas `alias=` do `.modinfo` fazem o `modprobe` carregar um módulo autorizado quando outro nome é pedido; o `modprobe` consulta `modules.alias` antes de `modules.builtin`, então o alias vence o nome de um módulo embutido | R7 | **Resolvido na spec v3:** `AMPO` v3 lista padrões de alias por componente e `R7` recusa com `ALIAS_NAO_AUTORIZADO` o `alias=` que nenhum padrão cobre (2 ataques na matriz de variantes, 10 mutações) |
| 14 | `registrar` não confere as permissões pedidas no manifesto | R7 (ausente em `registrar`) | Fora do modelo: só registra manifesto assinado pela própria autoridade da árvore; o pior efeito é avançar a versão e negar serviço, como no item 8 |
