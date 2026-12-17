# Modelo de ameaças (MR-AUTH)

O modelo define os participantes, as suposições de integridade, os poderes do
atacante e as três classes de violação (V1, V2 e V3) que o verificador de
múltiplas raízes deve impedir. Cada violação tem formalização em jogo de
segurança, redução às regras da [especificação](../spec/README.md) e cobertura
por testes automatizados e mutações em [`argumento-de-seguranca.md`](argumento-de-seguranca.md).

## Participantes

| Participante | O que faz | O que tem | Pode ser corrompido? |
| --- | --- | --- | --- |
| Autoridade principal | Compila o kernel e os módulos da árvore principal | Raiz principal, profundidade, `VERMAGIC_STRING` e `vmlinux_build_id`, residentes em memória somente leitura do kernel (identificador 0) | Não |
| Autoridade complementar | Publica uma árvore complementar por versão de pacote e assina o manifesto `AMMF` com ML-DSA | Uma chave pública na política `AMPO` v3, com escopo de árvores, componentes, nomes ELF e máscara de admissão pré-carga | Sim |
| Autoridade de revogação | Publica e renova a tabela `AMRV` com gerações mínimas e prazo `expira_em` | A chave de revogação na política | Sim |
| Dono do sistema | Provisiona a política `AMPO` v3, o estado inicial e o relógio confiável | Política e armazenamento persistente do estado | Não |
| Verificador | Decide se admite cada módulo (ou registra um manifesto / atualiza revogação) e devolve decisão, raiz, autoridade e motivo (R8) | Raiz principal, `id_kernel` (`AMKI`), política, estado e relógio confiável | Não |
| Atacante | Tenta fazer o verificador aceitar o que não devia | Os poderes A1 a A4 abaixo | — |

O estado persistente (`AMES` v3) guarda `ultimo_tempo` (marca d'água monotônica
do relógio), a última tabela de revogação `AMRV` autenticada e, para cada
árvore complementar, a maior versão aceita, o SHA-256 dos 106 bytes assinados
do manifesto e o comprovante `SHA-256(conjunto || chave_pública || manifesto_completo)`.

## Suposições de integridade

- **I1, memória confiável do kernel:** a raiz principal, a profundidade,
  `VERMAGIC_STRING` e `vmlinux_build_id` permanecem íntegros em memória somente
  leitura do kernel, permitindo derivar `id_kernel` (`AMKI`) sem circularidade
  e sem ler o disco.
- **I2, política local (`AMPO` v3):** provisionada por canal íntegro (a spec descreve três caminhos em "Como a política chega íntegra"; nenhum está implementado); o
  atacante não altera chaves, lista `nomes_principais`, listas de nomes ELF e
  padrões de alias por componente, máscaras de admissão nem `validade_maxima`, o teto de prazo do
  esquema: o verificador recusa (`VALIDADE_EXCESSIVA`) manifesto, declaração ou
  tabela de revogação com `expira_em > agora + validade_maxima`.
- **I3, estado persistente (`AMES` v3):** reside em armazenamento protegido sob
  controle do dono, com leitura e atualização sob trava e renomeação atômica.
  O protótipo simula armazenamento protegido com um arquivo local travado.
- **I4, primitivas criptográficas:** ML-DSA satisfaz não forjabilidade
  existencial sob ataque de mensagem escolhida (EUF-CMA) e SHA-256 só sofre
  ataques genéricos (incluindo segunda pré-imagem em mensagens longas de
  Kelsey–Schneier e busca de colisão).
- **I5, relógio confiável e monotônico:** o carregador fornece o instante atual
  `agora` a partir de fonte de tempo confiável (ex.: RTC autenticado/TPM ou
  serviço de tempo atestado, como em TUF e Uptane). O estado reforça a
  monotonicidade contra reinicializações de RTC por meio de `ultimo_tempo`.

## Poderes do atacante

- **A1, controlar a distribuição.** Entrega ou retém qualquer módulo, prova,
  manifesto, componente, geração ou tabela de revogação. Pode reapresentar
  artefatos antigos com assinaturas válidas originais e reter indefinidamente
  versões ou tabelas novas (ataque de congelamento).
- **A2, corromper autoridades complementares.** Com a chave privada de uma
  autoridade complementar, assina qualquer manifesto que desejar — inclusive
  tentando publicar módulos com nomes de outros componentes ou da árvore
  principal (como `ext4`).
- **A3, corromper a autoridade de revogação.** Assina qualquer tabela `AMRV`,
  mas não muda `validade_maxima` (I2) nem reduz gerações mínimas já aceitas.
  Cada tabela que entrega congela o verificador por no máximo
  `validade_maxima`; para ir além, precisa assinar e entregar outra tabela
  dentro do prazo, o que é agir como a autoridade de revogação, não violação.
- **A4, calcular hashes.** Faz consultas clássicas ou quânticas ao SHA-256.

O atacante não altera I1, I2, I3 nem I5, e não corrompe a autoridade principal
nem o dono do sistema.

## Violações

Cada violação é um evento na saída do verificador: uma decisão `OK` indevida.

**V1, origem.** O verificador aceita o módulo `m` pela árvore `t`, com posição,
componente e geração declarados, e a autoridade que a política associa a `t` é
honesta e nunca publicou para o kernel atual (`id_kernel`) um manifesto de `t`
cuja árvore contenha essa folha. Na árvore principal (`t = 0`), basta `m` não
ser o módulo daquela posição na árvore da imagem. A troca de origem entre
autoridades é caso particular de V1.

**V2, escopo e admissão pré-carga.** O verificador aceita `m` pela árvore `t`
e componente `c` em alguma das situações abaixo, **mesmo com a autoridade de `t`
corrompida (A2)**:
- `(t, c)` não consta na política da autoridade de `t`;
- `m` não é um objeto ELF válido com metadados coerentes (`.modinfo` e
  `.gnu.linkonce.this_module`), ou seu nome canônico ELF não consta na lista de
  nomes autorizados para `(t, c)` (por exemplo, a autoridade da NVIDIA publica
  um módulo chamado `ext4`);
- o nome canônico do arquivo que o carregador passa ao verificador (canonizado
  como `path_to_modname` do kmod) difere do nome canônico ELF. Como o `depmod`
  escolhe o módulo pelo nome do arquivo, sem esse vínculo um `updates/ext4.ko`
  com nome interno autorizado sombrearia o `ext4`;
- alguma permissão pedida no manifesto excede a máscara da política, ou algum
  gate de admissão exigido pelo contexto de carga (`CTX_LOCKDOWN`, `CTX_POS_BOOT`)
  ou pelos metadados ELF (`proprietário`, colisão com `nomes_principais`,
  `livepatch`) não está autorizado pela política e declarado no manifesto.

**V3, estado, revogação e frescor.** Qualquer uma das três condições, **mesmo
com autoridades complementares (A2) ou de revogação (A3) corrompidas**:
- **V3a, versão (rollback):** aceitar `m` por manifesto de versão `v` da árvore
  `t` após versão maior que `v` já ter sido registrada/aceita para `t`, ou por
  outro manifesto com a mesma versão `v`;
- **V3b, revogação:** aceitar `m` com componente `c` e geração `g` inferior à
  geração mínima de `c` em qualquer tabela `AMRV` já aceita;
- **V3c, congelamento (frescor temporal):** aceitar `m` ou atualizar tabela com
  `agora < ultimo_tempo` (retrocesso do relógio), ou quando `agora > tabela.expira_em`
  (tabela de revogação congelada além do prazo) ou `agora > manifesto.expira_em`
  (manifesto congelado além do prazo), ou aceitar manifesto, declaração ou
  tabela com `expira_em > agora + validade_maxima` (prazo acima do teto).

Uma autoridade corrompida que assina dentro dos próprios limites (árvore,
componente, nomes ELF autorizados, máscara de admissão, versão válida e prazo
não expirado) age dentro do que a política lhe concedeu, e isso não constitui
violação do verificador.

## Fora do modelo e limites honestos

- **Isolamento pós-carga em ring 0:** uma vez admitido pelo kernel Linux, um
  módulo `.ko` executa com privilégios completos de kernel. Os bits da máscara
  de admissão restringem *se e quando* o módulo entra em ring 0 (`lockdown`,
  `pós-boot`) e *quais nomes* podem ser carregados ou sobrescritos (`ext4`), mas
  não confinam acessos de memória depois da carga. Em particular, os bits
  `ADM_MODULO_PROPRIETARIO` e `ADM_LIVEPATCH` servem à governança de admissão
  contra pacotes honestos ou mal configurados; uma autoridade já comprometida e
  autorizada a carregar código em ring 0 poderia declarar `license=GPL` no
  `.modinfo` de um binário arbitrário.
- **Congelamento dentro da janela de validade e sistemas sem relógio:** o prazo
  `expira_em` limita o congelamento à duração configurada (no máximo
  `validade_maxima`; ex.: dias para a tabela de revogação), não a zero. Máquinas permanentemente desconectadas
  (*air-gapped*) exigem janelas maiores ou renovação offline, o mesmo compromisso
  documentado por TUF e Uptane.
- **Reetiquetamento por autoridade corrompida:** uma autoridade complementar
  comprometida pode republicar código vulnerável com geração acima da mínima
  dentro dos seus nomes ELF permitidos (mesmo limite do SBAT). A contenção
  nesse caso é remover a chave da autoridade da política `AMPO`.
- **Negação de serviço:** uma autoridade corrompida pode publicar a maior versão
  possível (`UINT64_MAX`) ou subir todas as gerações mínimas, exigindo
  reprovisionamento pelo dono do sistema.
- **Canais laterais e implementação do carregador em espaço de kernel:** o
  protótipo executa em espaço de usuário; integração com `kernel/module/main.c`
  e proteção contra canais laterais ficam fora do escopo do protótipo.
