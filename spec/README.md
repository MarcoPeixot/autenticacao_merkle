# Autenticação de módulos com múltiplas raízes

Especificação do protocolo e dos formatos binários do verificador. A raiz
principal segue o patch v5 de Weißschuh. As árvores complementares usam um
manifesto assinado com ML-DSA por versão de pacote, vinculam o identificador da
árvore à folha, exigem vínculo criptográfico e estrutural entre componente e
nome ELF do módulo e ao nome do arquivo, aplicam bits de admissão pré-carga e
barram rollback e congelamento com expiração temporal limitada pela política e
relógio monotônico.

## Convenções

- `u8`, `u16`, `u32` e `u64` são inteiros sem sinal de 1, 2, 4 e 8 bytes em
  big-endian.
- `||` concatena bytes na ordem indicada, sem preenchimento. Hashes SHA-256 têm
  32 bytes. Marcadores como `AMMF` são quatro bytes ASCII. Cada objeto ocupa
  exatamente o comprimento definido pelos seus campos.
- Os identificadores de árvore e de autoridade usam `0` para a raiz principal.
  Cada árvore complementar tem um identificador único na política e pertence a
  uma única autoridade. Os identificadores de componente são `u32` e têm o
  mesmo significado na política, na folha e na tabela de revogação.
- Timestamps (`agora`, `expira_em`, `ultimo_tempo`) são inteiros positivos em
  segundos Unix UTC (`u64 > 0`).

## Identificador do kernel compatível (`AMKI`)

Um kernel em execução não consegue armazenar dentro da própria imagem o SHA-256
dos bytes completos dessa mesma imagem (isso exigiria um ponto fixo de SHA-256)
nem dispõe em memória da imagem compactada `vmlinuz` em disco. Em vez disso, o
verificador e a infraestrutura de assinatura derivam um identificador de 32
bytes exclusivamente de valores presentes na memória somente leitura do kernel
em execução e nos artefatos de compilação, sem circularidade:

```text
id_kernel = SHA-256(
    "AMKI" || 0x01 ||
    len(vermagic):u16 || vermagic ||
    len(build_id):u8 || build_id ||
    níveis_principal:u32 || raiz_principal:32
)
```

- `vermagic`: string ASCII `VERMAGIC_STRING` (`include/linux/vermagic.h`, 1 a
  255 bytes sem `\0`), já usada pelo carregador do Linux para casar ABI,
  versão e opções de compilação (`SMP`, `preempt`, `mod_unload`, `modversions`).
- `build_id`: bytes brutos de `vmlinux_build_id` (`<linux/buildid.h>`, nota ELF
  `NT_GNU_BUILD_ID`, 1 a 64 bytes — tipicamente 20 bytes SHA-1 ou 32 bytes
  SHA-256), calculados pelo linker sobre as seções de `vmlinux` excluindo o
  próprio campo da nota, eliminando qualquer circularidade.
- `níveis_principal` e `raiz_principal`: profundidade e raiz de Merkle da árvore
  principal já embutidas em `vmlinux` pelo patch v5 antes da ligação final.

Valor de conferência: com `vermagic` igual a
`"7.0.0-43-generic SMP preempt mod_unload modversions "`, `build_id` igual aos
bytes `00 01 … 13` (20 bytes), `níveis_principal = 13` e `raiz_principal` com
32 bytes `ab`, o resultado é
`217cd796acadd313c9d25157a7c8308c79c472284196c3543bf1cbcc54679b96`
(`tests/test_elf_e_sombreamento.py`).

## Árvore e prova

```text
folha principal     = SHA-256(0x01 || posição:u32 || módulo)
folha complementar  = SHA-256(0x03 || árvore:u32 || posição:u32 || componente:u32 || geração:u64 || módulo)
nó interno          = SHA-256(0x02 || hash esquerdo || hash direito)
nó com endereço     = SHA-256(0x04 || árvore:u32 || nível:u8 || índice:u32 || hash esquerdo || hash direito)
prova               = posição:u32 || hash irmão do primeiro nível || ... || hash irmão do último nível
```

A prova tem `4 + 32 × profundidade` bytes. Os bits da posição, do menos
significativo em diante, indicam se o hash atual fica à esquerda (`0`) ou à
direita (`1`) em cada nível. O construtor pareia consigo mesmo o último nó de um
nível ímpar. Uma árvore complementar tem pelo menos uma folha e profundidade
`max(1, ceil(log2(número de folhas)))`. A posição começa em zero e deve ser
menor que o número de folhas assinado no manifesto.

A raiz principal e sua profundidade vêm da configuração íntegra do protótipo,
que representa os valores embutidos no kernel. A rota principal (R1) reproduz o
patch v5 sobre bytes brutos. Na árvore principal vazia, a profundidade é zero e
a raiz tem 32 bytes zero. A variante com endereços aplica-se às árvores
complementares: `nível = 0` nos pais das folhas e aumenta a cada subida;
`índice` é a posição do nó nesse nível (`posição >> (nível + 1)`). O formato da
folha e o comprimento da prova são iguais nas duas compilações.

## Metadados ELF do módulo complementar

Para vincular o componente ao módulo real que o kernel carregará — impedindo,
por exemplo, que a autoridade da NVIDIA publique um módulo chamado `ext4` em
sua própria árvore —, todo módulo verificado na rota complementar ou na linha
de base deve ser um objeto ELF válido (ELF32 ou ELF64, little-endian ou
big-endian) contendo exatamente uma seção `.modinfo`, não vazia e terminada
por `\0`. O kernel lê os valores de `.modinfo` com `strcmp`, que passaria do
fim de uma seção sem `\0` final; recusar esse caso garante que o verificador e
o kernel leiam as mesmas entradas.

1. **Extração e canonicalização do nome:** o verificador percorre todas as
   entradas `chave=valor` terminadas por `\0` em `.modinfo`. Aceita no máximo
   uma entrada `name=`. Se `.gnu.linkonce.this_module` também estiver presente,
   lê o campo `struct module.name` no deslocamento definido por `include/linux/module.h`
   (24 bytes em ELF64, 12 bytes em ELF32; até 55 caracteres terminados por `\0`)
   e exige que ambos os nomes coincidam após canonicalização. Se `.modinfo` não
   tiver `name=`, usa `.gnu.linkonce.this_module`; se nenhum fornecer nome
   válido, recusa com `FORMATO_INVALIDO`. A canonicalização substitui `'-'` por
   `'_'`, exige comprimento entre 1 e 55 bytes e apenas caracteres `[A-Za-z0-9_]`.
2. **Licença proprietária:** o verificador examina todas as entradas `license=`
   em `.modinfo`. Se não houver nenhuma entrada ou se qualquer licença não for
   compatível com GPL segundo `license_is_gpl_compatible()` do kernel Linux
   (`"GPL"`, `"GPL v2"`, `"GPL and additional rights"`, `"Dual BSD/GPL"`,
   `"Dual MIT/GPL"`, `"Dual MPL/GPL"`), o módulo exige o bit
   `ADM_MODULO_PROPRIETARIO`.
3. **Livepatch:** se existir qualquer entrada `livepatch=`, com qualquer valor,
   o módulo exige o bit `ADM_LIVEPATCH`. É o critério de
   `check_modinfo_livepatch` no kernel, que só olha se a entrada existe.
4. **Nome do arquivo:** o carregador informa o caminho do arquivo do módulo. O
   verificador o reduz como o kmod (`path_to_modname`): nome-base até o primeiro
   `.`, com `-` trocado por `_`, e exige que o resultado seja igual ao nome
   canônico do ELF; senão recusa com `NOME_MODULO_NAO_AUTORIZADO`. O depmod
   escolhe o módulo pelo nome do arquivo e põe `updates/` antes de `kernel/`;
   sem esta regra, um `updates/ext4.ko` com nome interno autorizado sombrearia o
   `ext4` da árvore principal.
5. **`alias=`:** cada entrada `alias=` de `.modinfo` tem de caber nos padrões de
   alias que a política concede ao componente, senão a recusa é
   `ALIAS_NAO_AUTORIZADO`. O depmod copia os `alias=` de cada módulo para
   `modules.alias`, e o modprobe consulta esse arquivo antes de `modules.builtin`
   (libkmod, `__kmod_module_new_from_lookup`) e carrega todos os módulos que
   casam. Um módulo autorizado só pelo nome podia então escolher o que o modprobe
   carrega quando o kernel ou o udev pedem `fs-ext4`, `pci:v...` ou o nome de um
   módulo embutido. A leitura dos aliases e a cobertura são feitas sobre os bytes
   autenticados do módulo, sem depender de declaração da autoridade; a explicação
   completa está em [`docs/alias-e-modprobe.md`](../docs/alias-e-modprobe.md).

## Máscara de admissão pré-carga e contexto de carga

No Linux padrão, depois de carregado, um módulo `.ko` executa em ring 0 com os
mesmos privilégios do kernel; nenhuma máscara de bits no verificador consegue
confinar acessos de memória de código já carregado. Por isso, o campo
`permissoes:u64` define **gates de admissão pré-carga**, verificados antes da
execução do módulo com base no contexto do sistema e nos metadados ELF:

| Bit | Valor | Nome | Significado prático (antes da carga) |
| ---: | --- | --- | --- |
| 0 | `0x01` | `ADM_CARGA_NORMAL` | Permite admitir o módulo em operação normal (fora de lockdown). |
| 1 | `0x02` | `ADM_CARGA_LOCKDOWN` | Permite admitir o módulo quando o kernel está em modo `lockdown` (ex.: Secure Boot). Sem este bit, o código nunca entra em ring 0 sob lockdown. |
| 2 | `0x04` | `ADM_CARGA_POS_BOOT` | Permite admitir o módulo após a fase inicial de boot (initramfs). Sem este bit, módulos da autoridade só entram durante o boot inicial. |
| 3 | `0x08` | `ADM_MODULO_PROPRIETARIO` | Permite admitir módulo cuja licença em `.modinfo` não seja compatível com GPL (taint `P`). |
| 4 | `0x10` | `ADM_SUBSTITUIR_PRINCIPAL` | Permite admitir módulo cujo nome canônico conste na lista de módulos da árvore principal (`nomes_principais` na política), barrando por padrão sombreamento via `depmod`. |
| 5 | `0x20` | `ADM_LIVEPATCH` | Permite admitir módulo marcado com `livepatch=Y` em `.modinfo`. |
| 6–63 | — | Reservados | Devem ser `0`; qualquer bit reservado resulta em `FORMATO_INVALIDO`. |

O verificador recebe do carregador o byte `contexto_carga:u8`:
- bit 0 (`0x01`, `CTX_LOCKDOWN`): kernel em modo lockdown;
- bit 1 (`0x02`, `CTX_POS_BOOT`): sistema já concluiu o boot inicial;
- bits 2–7: reservados (devem ser `0`).

Na avaliação de R7, o conjunto de bits exigidos para a carga é:
- `ADM_CARGA_LOCKDOWN` se `CTX_LOCKDOWN` estiver ativo; caso contrário, `ADM_CARGA_NORMAL`;
- unido a `ADM_CARGA_POS_BOOT` se `CTX_POS_BOOT` estiver ativo;
- unido a `ADM_MODULO_PROPRIETARIO` se a licença ELF não for GPL-compatível;
- unido a `ADM_SUBSTITUIR_PRINCIPAL` se o nome canônico ELF constar em `nomes_principais`;
- unido a `ADM_LIVEPATCH` se o módulo declarar `livepatch=Y`.

Todos os bits pedidos no manifesto devem estar autorizados na política
(`(pedidas & ~autorizadas) == 0`) e todos os bits exigidos para a carga devem
estar presentes tanto no manifesto quanto na política (`(exigidas & ~pedidas) == 0`
e `(exigidas & ~autorizadas) == 0`).

## Manifesto complementar (`AMMF`)

| Campo | Codificação | Valor |
| --- | --- | --- |
| Marcador | 4 bytes | `AMMF` |
| Formato | `u8` | `1` na compilação padrão e `2` na compilação com endereços |
| Árvore | `u32` | Identificador complementar (`> 0`) |
| Autoridade | `u32` | Identificador da chave na política (`> 0`) |
| Versão da árvore | `u64` | Positiva e crescente a cada novo manifesto da árvore |
| Expira em | `u64` | Timestamp UTC Unix (`> 0`) após o qual o manifesto é recusado |
| Kernel compatível | 32 bytes | `id_kernel` (`AMKI`) do kernel alvo |
| Número de folhas | `u32` | Maior que zero |
| Profundidade | `u8` | `max(1, ceil(log2(folhas)))` |
| Raiz | 32 bytes | Raiz de Merkle |
| Permissões pedidas | `u64` | Máscara de admissão pré-carga (bits 6–63 iguais a zero) |
| Assinatura | Tamanho da tabela ML-DSA | ML-DSA sobre os 106 bytes anteriores (contexto vazio) |

A autoridade incrementa a versão ao publicar qualquer alteração nos campos
assinados. Cada compilação exige o seu formato de manifesto complementar.

## Política local (`AMPO`)

```text
política    = AMPO || 0x03 || conjunto:u8 || chave de revogação || validade máxima:u64 ||
              número de nomes principais:u32 || nomes principais ||
              número de autoridades:u32 || autoridades
nome        = comprimento:u8 (1..55) || bytes ASCII canônicos ([A-Za-z0-9_])
autoridade  = id:u32 (> 0) || chave pública || número de autorizações:u32 || autorizações
autorização = árvore:u32 (> 0) || componente:u32 || permissões:u64 ||
              número de nomes autorizados:u32 (> 0) || nomes autorizados ||
              número de padrões de alias:u32 || padrões de alias
padrão      = comprimento:u8 (1..255) || bytes ASCII visíveis (0x21..0x7E)
```

O dono do sistema provisiona essa política por canal íntegro (ver "Como a política chega íntegra", abaixo). A `validade
máxima` (`> 0`, em segundos) é o prazo mais longo que um manifesto, uma
declaração ou uma tabela de revogação pode ter à frente de `agora`. `nomes principais`
contém os nomes canônicos dos módulos da árvore principal do kernel (ordenados
lexicograficamente, sem duplicatas; pode ser vazia em testes mínimos). As
autoridades são ordenadas por `id`, as autorizações por `(árvore, componente)`
e cada lista de nomes em ordem lexicográfica estrita, sem duplicatas. Cada
autorização lista ao menos um nome de módulo permitido para aquele par
`(árvore, componente)`, e usa apenas bits de admissão conhecidos (`0x00..0x3F`).

Os padrões de alias dizem o que um módulo daquele par pode declarar em `alias=`.
A lista pode ser vazia (o módulo então não pode ter nenhum `alias=`). Um padrão
tem 1 a 255 bytes ASCII visíveis, sem `-` (o kmod normaliza `-` em `_` fora de
colchetes, e o padrão não tem colchetes, então a política já escreve na forma
normalizada), sem `?`, `[`, `]` nem `\`, e só pode ter
um `*`, no fim, depois de um prefixo que não seja vazio. Os padrões são ordenados
em ordem lexicográfica estrita, sem duplicatas. Um padrão sem `*` cobre só o
alias igual a ele; `prefixo*` cobre todo alias que comece por `prefixo`. A
comparação normaliza `-` para `_` no alias. O alias também só pode ter bytes
ASCII visíveis (`0x21..0x7E`): o depmod grava `alias <padrão> <módulo>` em
`modules.alias`, e um espaço ou uma quebra de linha na cauda de um alias coberto
por `prefixo*` injetaria outra linha para quem lê o texto. Uma entrada `alias`
sem `=` é um alias vazio, como no depmod, e é recusada. Como nenhum padrão tem curinga fora
do fim, um alias que repete os bytes do padrão os repete como literais, e tudo o
que o alias casa começa com o padrão (ou é igual a ele, quando o padrão não
termina em `*`). Um alias que o verificador não consegue provar coberto, por
exemplo `pci:v*d*`, é recusado. O dono escreve padrões por fabricante, como
`pci:v000010DE*`.

## Como a política chega íntegra

O Teorema 2 (V2) e o teto de validade do Teorema 3 dependem de `I2`: a política
que o verificador lê é a do dono do sistema. O protótipo lê um arquivo e não
verifica quem o escreveu. Numa instalação real, a política só pode vir por um
canal em que o adversário (autoridade complementar ou de revogação corrompida)
não escreve. Há três caminhos, e nenhum deles está implementado:

1. **Embutida e assinada pela distribuição.** A política vai na imagem do kernel
   ou no initramfs, que a cadeia de boot já autentica. Troca de política exige um
   kernel novo. Serve às distribuições que já fixam a raiz principal na imagem,
   e o dono do sistema não a altera.
2. **Arquivo assinado pela chave do dono.** A política (`AMPO`) vai acompanhada
   de uma assinatura ML-DSA do dono, e a chave pública dele entra no mesmo
   registro que o shim já usa para as chaves de módulos (MOK). O kernel confere a
   assinatura antes de ler a política. O dono muda a política sem recompilar o
   kernel.
3. **Política medida.** O arquivo é medido no TPM (e no IMA) e a atestação
   remota confere a medição. Detecta a troca, mas não a impede.

Nos três, uma política antiga e mais larga que a atual é um rollback da própria
política. O estado (`I3`) teria de guardar uma versão da política, como guarda a
versão de cada árvore, e recusar uma versão menor. Isso não foi especificado.
Quem controla o canal controla tudo o que o esquema decide: o ganho está em
separar quem assina os módulos de quem escreve a política, não em tirar a
necessidade de uma raiz de confiança.

| Conjunto na política | Algoritmo | Chave pública bruta | Assinatura |
| --- | --- | ---: | ---: |
| `44` | ML-DSA-44 | 1.312 bytes | 2.420 bytes |
| `65` | ML-DSA-65 | 1.952 bytes | 3.309 bytes |
| `87` | ML-DSA-87 | 2.592 bytes | 4.627 bytes |

Manifestos, declarações e tabelas de revogação usam ML-DSA puro sobre os bytes
indicados, com contexto vazio (FIPS 204, seção 5.2).

## Revogação, frescor temporal e estado (`AMRV` e `AMES`)

```text
tabela        = AMRV || 0x01 || versão:u64 || expira_em:u64 ||
                número de componentes:u32 || entradas || assinatura
entrada       = componente:u32 || geração mínima:u64
estado        = AMES || 0x03 || ultimo_tempo:u64 || tamanho da tabela:u32 ||
                tabela aceita || número de árvores:u32 || versões
versão árvore = árvore:u32 || maior versão aceita:u64 ||
                resumo do manifesto:32 || comprovante da assinatura:32
comprovante   = SHA-256(conjunto ML-DSA:u8 || chave pública bruta || manifesto completo)
```

A autoridade de revogação assina todos os campos da tabela que precedem a
assinatura (`25 + 12 × número de componentes` bytes). As entradas são ordenadas
por componente, sem duplicatas; `versão > 0` e `expira_em > 0`. Componentes
ausentes têm geração mínima zero.

O estado é íntegro e persistente (`I3`) e guarda:
- `ultimo_tempo`: o maior timestamp `agora` já aceito em qualquer operação de
  estado, impedindo retrocesso do relógio (`RELOGIO_REGRESSIVO`);
- `tabela aceita`: a última tabela de revogação autenticada;
- `versões`: lista ordenada por árvore, sem duplicatas, com registros fixos de
  76 bytes contendo a maior versão aceita, o SHA-256 dos 106 bytes assinados do
  manifesto (ou 101 bytes da publicação na linha de base) e o comprovante da
  assinatura (32 bytes zero quando ausente).

**Defesa contra congelamento (TUF/Uptane):**
1. **Expiração obrigatória:** tanto o manifesto complementar (`AMMF`) quanto a
   tabela de revogação (`AMRV`) carregam `expira_em:u64`. Se `agora < ultimo_tempo`,
   o verificador recusa com `RELOGIO_REGRESSIVO`. Se `agora > tabela.expira_em`,
   recusa com `REVOGACAO_EXPIRADA`. Se `agora > manifesto.expira_em`, recusa com
   `MANIFESTO_EXPIRADO`. Assim, um atacante que controle a distribuição (`A1`)
   não consegue congelar indefinidamente o verificador em um manifesto antigo ou
   em uma tabela de revogação desatualizada. Para renovar o prazo sem alterar
   gerações mínimas, a autoridade de revogação publica uma nova versão da tabela
   com `expira_em` estendido.
   Se `expira_em - agora` passar da `validade máxima` da política, o verificador
   recusa com `VALIDADE_EXCESSIVA` (manifesto e declaração em R3, tabela em
   `iniciar` e `revogar`). Sem esse limite, quem tivesse a chave de revogação
   (`A3`) assinaria uma tabela com `expira_em = 2^64 - 1` e, retendo as tabelas
   novas, congelaria o verificador para sempre. Como a política é íntegra
   (`I2`), o congelamento fica limitado à `validade máxima` mesmo sob `A3`.
2. **Registro na instalação (`registrar`):** além do registro automático na
   primeira aceitação de um módulo, o gerenciador de pacotes pode invocar
   `registrar` ao instalar um pacote complementar novo. A operação aplica R2,
   R3 e a verificação estrutural do manifesto em R4 e grava imediatamente no
   estado a nova versão da árvore, o resumo, o comprovante e `ultimo_tempo`
   (R8), fechando a janela entre a instalação do pacote e o primeiro `modprobe`.

**Reaproveitamento da verificação ML-DSA:** se o estado já contiver um
`comprovante` não nulo idêntico ao calculado para a chave, conjunto e manifesto
completos, R2 dispensa nova verificação ML-DSA, mas continua verificando
autorização da árvore, unicidade da autoridade, `id_kernel` e todas as regras
R3 a R7.

## Regras do verificador

As regras são numeradas na exata ordem em que são aplicadas:
- **Rota principal:** `R1 → R8`.
- **Rota complementar:** conferir formatos/comprimentos e aplicar `R2 → R3 → R4 → R5 → R6 → R7 → R8`.
- **Registro antecipado (`registrar`):** conferir formatos e aplicar `R2 → R3 → R4 (manifesto) → R8`.
- **Linha de base (`modulo-assinado`):** conferir formatos e aplicar `R2 → R3 → R5 (hash do módulo) → R6 → R7 → R8`.

A primeira falha determina o motivo. Na aceitação, a atualização de estado é
persistida atomicamente (R8) antes de devolver `OK`.

| Regra | Verificação | Motivo da recusa |
| --- | --- | --- |
| R1 | Na rota principal, usar a raiz confiável da imagem e reproduzir o patch v5 (tamanho da prova e caminho de Merkle). | `ENOPKG` ou `ENOKEY` |
| R2 | Conferir ou reaproveitar (`comprovante`) a assinatura ML-DSA sob a chave única autorizada para a árvore na política e conferir `id_kernel` (`AMKI`). | `AUTORIDADE_NAO_AUTORIZADA`, `ASSINATURA_INVALIDA` ou `KERNEL_INCOMPATIVEL` |
| R3 | Conferir monotonicidade do relógio (`agora >= ultimo_tempo`), frescor da tabela de revogação e do manifesto (`agora <= expira_em`), prazo do manifesto dentro da validade máxima da política (`expira_em - agora <= validade_maxima`) e monotonicidade de versão da árvore (recusar versão menor, ou igual com outro resumo assinado). | `RELOGIO_REGRESSIVO`, `REVOGACAO_EXPIRADA`, `MANIFESTO_EXPIRADO`, `VALIDADE_EXCESSIVA` ou `ROLLBACK` |
| R4 | Na árvore complementar, conferir `folhas > 0`, `profundidade == max(1, ceil(log2(folhas)))`, tamanho da prova (`4 + 32 × profundidade`) e `posição < folhas`. | `FORMATO_INVALIDO`, `ENOPKG` ou `POSICAO_INVALIDA` |
| R5 | Recalcular a folha complementar `0x03` vinculada à árvore, posição, componente, geração e bytes do módulo e exigir que o caminho feche na raiz assinada (na linha de base, conferir SHA-256 do módulo). | `ENOKEY` |
| R6 | Exigir `geração >= mínima(componente)` na tabela de revogação aceita. Na operação `revogar`, exigir assinatura da chave de revogação, `agora >= ultimo_tempo`, `agora <= tabela.expira_em`, `tabela.expira_em - agora <= validade_maxima`, versão superior (ou mesma tabela) e nenhuma geração mínima reduzida. | `REVOGADO`, `REVOGACAO_REGRESSIVA`, `RELOGIO_REGRESSIVO`, `REVOGACAO_EXPIRADA`, `VALIDADE_EXCESSIVA`, `ROLLBACK` ou `ASSINATURA_INVALIDA` |
| R7 | Extrair nome canônico, licença, livepatch e `alias=` do ELF do módulo; exigir que o nome do arquivo, reduzido como no kmod, seja o nome canônico do ELF; exigir autorização para `(árvore, componente)`, exigir o nome canônico na lista de nomes do componente, exigir que cada `alias=` do `.modinfo` caiba nos padrões de alias do componente e exigir cobertura da máscara de admissão pré-carga para o contexto e metadados ELF (incluindo proteção contra sombreamento da árvore principal). | `FORMATO_INVALIDO`, `COMPONENTE_NAO_AUTORIZADO`, `NOME_MODULO_NAO_AUTORIZADO`, `ALIAS_NAO_AUTORIZADO` ou `PERMISSAO_NEGADA` |
| R8 | Persistir atomicamente o estado atualizado (versão, resumo, comprovante e `ultimo_tempo`) sob trava antes de devolver decisão, raiz, autoridade reconhecida e motivo. | `ERRO_PERSISTENCIA` |

`FORMATO_INVALIDO` cobre entradas que violam a codificação binária, bits
reservados ou estrutura ELF obrigatória. Falhas operacionais do OpenSSL
resultam em `ERRO_CRIPTOGRAFICO`. Na rota complementar e em `registrar`, raiz e
autoridade ficam ausentes (`- -`) até o manifesto passar por R2.

## Linha de base com assinatura por módulo (`AMMS`)

Para comparação justa, a linha de base aplica as mesmas regras R2, R3, R6, R7 e
R8 com a mesma política `AMPO`, o mesmo `id_kernel`, o mesmo relógio `agora`,
o mesmo `contexto_carga` e a mesma tabela de revogação `AMRV`. A diferença é
assinar uma declaração ML-DSA por módulo:

```text
publicação = AMMS || 0x01 || pacote:u32 || autoridade:u32 || versão:u64 ||
             expira_em:u64 || kernel:32 || permissões:u64 || id da publicação:32
declaração = publicação || componente:u32 || geração:u64 ||
             SHA-256 do módulo:32 || assinatura ML-DSA
```

Os 101 bytes da publicação mais 44 bytes do módulo somam 145 bytes assinados.
Todos os módulos de uma publicação compartilham os mesmos 101 bytes iniciais,
cujo SHA-256 é registrado no estado (com comprovante zerado, pois a linha de
base confere a assinatura ML-DSA de cada módulo individualmente).

O modelo de ameaças está em [`docs/modelo-de-ameacas.md`](../docs/modelo-de-ameacas.md).
A formalização de segurança, lemas, jogos e cobertura de testes estão em
[`docs/argumento-de-seguranca.md`](../docs/argumento-de-seguranca.md).
