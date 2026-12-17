# `alias=`, `depmod` e `modprobe`

O feedback da S4 pediu duas coisas: como o `modprobe` resolve apelidos e se a política cobre `alias=` sem depender
de declaração da autoridade. A resposta é sim, e este documento mostra o caminho. Li o código do `kmod` (ramo
`master`, em 17/12/2026); os trechos citados são de:

- [`tools/depmod.c`](https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/plain/tools/depmod.c)
- [`tools/modprobe.c`](https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/plain/tools/modprobe.c)
- [`libkmod/libkmod-module.c`](https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/plain/libkmod/libkmod-module.c)
- [`libkmod/libkmod.c`](https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/plain/libkmod/libkmod.c)

## Como os apelidos chegam ao `modprobe`

1. **`depmod`** percorre a `.modinfo` de cada módulo e guarda os valores das chaves `alias` (em `depmod.c`, `if
   (streq(key, "alias")) array_append(&mod->alias_values, value)`). `output_aliases` escreve uma linha
   `alias <padrão> <módulo>` em `modules.alias`, e `output_aliases_bin` monta o índice `modules.alias.bin`,
   com a normalização de `-` em `_` do kmod (fora de colchetes) aplicada a cada padrão. O libkmod só lê o
   `.bin`; o texto serve a outros leitores, como o BusyBox. A `MODULE_DEVICE_TABLE` e o `MODULE_ALIAS` viram `alias=`
   na `.modinfo` pelo `modpost`, então os aliases de hardware (`pci:v000010DEd...`) e de sistema de arquivos
   (`fs-ext4`) passam pelo mesmo caminho.
2. **`modprobe <nome>`** chama `kmod_module_new_from_lookup`, que tenta as fontes nesta ordem e **para na
   primeira que devolve algo**: (1) `modprobe.d` (`alias`, `install`), (2) `modules.dep`, isto é, o nome de um
   módulo, (3) `modules.symbols`, (4) comandos, (5) **`modules.alias`**, (6) `modules.builtin`, (7) os embutidos
   do kernel.
3. **Casamento:** na busca em `modules.alias.bin`, o texto pedido é comparado, com `fnmatch`, aos padrões
   guardados, que vêm dos módulos. Todo módulo cujo padrão casa entra na lista.
4. **Carga:** `modprobe` insere cada módulo da lista (`insmod_insert` num laço sobre a lista).
5. **Quem pede:** o `udev` e o kernel (`request_module`) passam o `MODALIAS` do dispositivo (`pci:...`,
   `usb:...`) ou o nome de um serviço (`fs-ext4`, `crypto-aes`, `char-major-10-229`) ao `modprobe`.

## O que isso permite a um módulo autorizado só pelo nome

- **Nome de módulo.** Um nome presente em `modules.dep` vence o apelido (passo 2 antes do 5). Mas um módulo
  **embutido** no kernel não tem entrada em `modules.dep`: nesse caso o apelido (passo 5) vem antes de
  `modules.builtin` (passo 6), e `modprobe ext4` com `ext4` embutido carregaria o módulo que declarou
  `alias=ext4`.
- **Serviços do kernel.** `fs-ext4`, `crypto-*` e `char-major-*` só existem como apelidos. Um `alias=` igual a
  um deles faz o `modprobe` carregar o módulo quando o kernel pede o serviço.
- **Hardware.** Um `alias=pci:v*d*...` largo faz o `udev` carregar o módulo para dispositivos que ele não deveria
  tratar, e como todos os módulos que casam são inseridos, ele entra junto com o driver legítimo.

A `softdep=` e a `depends=` só fazem o `modprobe` carregar **outros módulos**, e cada um passa pela `R7`. As
linhas `alias` e `install` de `modprobe.d` são do dono do sistema, fora do modelo.

## Como a política cobre os aliases

A `AMPO` v3 dá a cada autorização `(árvore, componente)` uma lista de **padrões de alias**. A `R7` lê as entradas
`alias=` da `.modinfo` do módulo, os mesmos bytes autenticados pela folha, e recusa com `ALIAS_NAO_AUTORIZADO`
qualquer uma que nenhum padrão cubra. Não há declaração da autoridade nesse caminho: a autoridade escolhe os
bytes do módulo, e a política do dono diz quais aliases esses bytes podem ter.

O padrão é `prefixo*` ou um texto exato, sem `-`, `?`, `[`, `]` nem `\`. O alias é coberto quando repete os bytes
do padrão (depois de normalizar `-` em `_`, como o `kmod`) e, para um padrão exato, tem o mesmo tamanho. O alias
também só pode ter bytes visíveis (`0x21..0x7E`): como o depmod escreve `alias <padrão> <módulo>` cru em
`modules.alias`, um espaço ou uma quebra de linha na cauda de um alias coberto por `prefixo*` injetaria outra linha
para quem lê o texto. Uma entrada `alias` sem `=` é um alias vazio no depmod, e é recusada. Como o
padrão não tem curinga fora do fim, os bytes repetidos são literais no alias, e tudo o que o alias casa começa
com o padrão. A regra é conservadora: `pci:v*d*` não é provado coberto por `pci:v000010DE*` e é recusado.

Na prática o dono escreve um padrão por fabricante (`pci:v000010DE*` para a NVIDIA) e nenhum para um pacote que
não declara alias. O padrão `*` sozinho é recusado pelo leitor da política, para que "sem restrição" não entre
por engano.

## O que foi testado

- 6 passos novos de recusa nos vetores compartilhados (alias com nome de módulo do kernel, `fs-ext4`, outro
  fabricante, curinga antes do prefixo, um alias que estende um padrão exato, um bom e um ruim) e 1 de aceitação,
  iguais no C e no Python. Casos de bytes na cauda, de `alias` sem `=` e de padrões inválidos estão nos testes
  integrados do C.
- 2 ataques novos na matriz de variantes: a extensão mínima e a variante sem a `R7` aceitam os dois.
- 10 mutações do C, todas acusadas (a regra tirada, só o primeiro alias conferido, padrão exato tratado como
  prefixo, `*` entrando na comparação, `-` sem normalizar, padrão sem prefixo, curingas no meio do padrão, ordem
  dos padrões, bytes fora de `0x21..0x7E` na cauda, `alias` sem `=` ignorado).
- 11 políticas inválidas que o leitor recusa em C.
- Uma revisão independente do código de `alias=` (cobertura contra o `fnmatch`, limites no C, diferencial C × Python) não
  achou furo explorável e levou a três ajustes: `]` fora dos padrões, bytes visíveis no alias e `alias` sem `=` lido
  como vazio.

## O que continua aberto

- **`modules.symbols`.** No `__kmod_module_new_from_lookup`, `modules.symbols` vem antes de `modules.alias`. Os símbolos
  exportados por um módulo alimentam esse índice, e o kernel tem `symbol_request()`, que pede `symbol:<nome>`. É outro
  caminho de um módulo escolher o que o `modprobe` carrega, e a `R7` não o cobre. Não conferi se o kernel alvo o usa.
- O dono precisa escrever bons padrões. Um padrão largo demais (`*` é recusado, mas `p*` não) devolve a brecha
  para o prefixo `p`.
- A cobertura é por prefixo: um alias com curinga no meio, como `pci:v000010DEd*sv*`, é aceito sob
  `pci:v000010DE*` e não sob um padrão exato por dispositivo, que o dono teria de listar um a um.
- Não medi o custo da regra com pacotes de centenas de aliases (o IPU6 e o NVIDIA do corpus têm dezenas), e a
  política não foi testada contra o `modules.alias` de uma máquina real.
