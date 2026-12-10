# Módulos de terceiros, assinatura em distribuições, `depmod` e discussões do patch (2024–2026)

Este documento contextualiza o problema no ecossistema real do Linux: (1) como
o kernel autentica módulos hoje e como as distribuições os assinam; (2) a
evolução e discussão do patch de Weißschuh até a **Linux Plumbers Conference
(LPC) 2026**; (3) o ataque de colisão de nomes via **`depmod`** (`ext4`
publicado por uma autoridade comprometida); e (4) os identificadores disponíveis
no kernel em execução (`vermagic` e `vmlinux_build_id`).

## 1. Como o kernel decide hoje e o que falta

| Keyring | O que guarda | Como a chave entra | Usado para módulos? |
| --- | --- | --- | --- |
| Do sistema (`.builtin_trusted_keys`) | Chave da compilação (`certs/signing_key.pem`) e `CONFIG_SYSTEM_TRUSTED_KEYS` | Na compilação; em runtime só se avalizada por chave presente | Sim |
| Secundário (`.secondary_trusted_keys`) | Chaves extras | Avalizadas por chave embutida, MOK ou chave já no secundário | Sim |
| Da máquina (`.machine`) | Chaves MOK (Machine Owner Key) | `mokutil --import` confirmado no console no boot | Sim |
| Da plataforma (`.platform`) | Chaves UEFI (`db`) | Firmware UEFI | Kexec e initramfs |
| Lista negra (`.blacklist`) | Chaves e hashes rejeitados | Compilação ou atualização assinada | Bloqueia módulos da lista |

Com `CONFIG_MODULE_SIG_FORCE`, `module.sig_enforce=1` ou `kernel_lockdown`,
apenas módulos autenticados por chave confiável são carregados (o kernel já
suporta ML-DSA na assinatura de módulos). Contudo, faltam três garantias:
1. **Escopo de autoridade e nome de módulo:** qualquer chave aceita nos
   keyrings pode assinar *qualquer* módulo (inclusive `ext4.ko`), sem restrição
   de componente, nome ELF ou contexto de carga (`lockdown`, `pós-boot`).
2. **Controle de versão e congelamento:** módulos antigos e vulneráveis com
   assinatura válida continuam sendo aceitos indefinidamente enquanto não forem
   inseridos manualmente na `.blacklist`.
3. **Revogação compacta por geração:** a lista negra cresce com cada binário
   vulnerável; não há mecanismo equivalente ao SBAT para módulos de terceiros.

## 2. Como as distribuições assinam módulos hoje e o ganho no lado de quem assina

Nas principais distribuições Linux, a assinatura de módulos impõe um dilema
entre **segurança de chaves** e **builds reproduzíveis**:

- **Debian (`linux` + `linux-signed`):** os nós de compilação (`buildd`) são
  infraestrutura distribuída e não recebem a chave privada de produção. O
  pacote `linux` compila os módulos e um estágio separado (`linux-signed` /
  infraestrutura de assinatura isolada e *Debusine* com HSM/PKCS#11) assina os
  binários. Isso complica a reprodutibilidade pública bit-a-bit.
- **Ubuntu (`linux-restricted-modules` + Launchpad Signing Service):** os
  drivers pré-compilados para cada kernel exato (como `linux-modules-nvidia-580-open-7.0.0-43-generic`,
  IPU6 e ZFS) são compilados no Launchpad e enviados ao serviço isolado
  `lp-signing`, que delega cada assinatura a um **HSM** via API autenticada.
- **Fedora e RHEL (`pesign` / Koji / `akmods`):** os módulos oficiais e
  pacotes pré-compilados como `kmod-nvidia-open` são assinados por servidores
  dedicados ligados a HSM (`pesign` / NSS). Para módulos compilados localmente
  (`akmods` ou DKMS), gera-se uma chave local MOK (`/var/lib/dkms/mok.key` ou
  `/etc/pki/akmods/`).
- **Arch Linux e NixOS:** historicamente forçados a escolher um lado do dilema —
  o Arch usa chaves efêmeras por compilação (mantém segurança, mas perde
  reprodutibilidade pública) e o NixOS desabilita assinatura de módulos para
  preservar reprodutibilidade.

**Ganho no lado de quem assina (HSM e pipeline):** nos nossos experimentos com
pacotes reais de dezenas de megabytes (NVIDIA + ZFS, 36,45 MB), o tempo no lado
do *verificador* é dominado pelo SHA-256 dos binários (~26,6 ms em `x86_64` nas duas rotas).
Já do **lado de quem assina**, a árvore complementar transforma $n$ chamadas ao
HSM (uma assinatura ML-DSA por `.ko`, como 14 no IPU6 ou 5 na NVIDIA, além da
alteração de cada binário `.ko`) em **uma única assinatura ML-DSA no HSM sobre
o manifesto de 106 bytes por versão do pacote**. As provas de Merkle são
determinísticas e podem ser geradas e verificadas por qualquer rebuilder
independente sem acesso à chave privada.

## 3. Evolução e discussões do patch (2024–2026, incluindo LPC 2026)

| Data | Fonte | Pontos relevantes para este trabalho |
| --- | --- | --- |
| 25/12/2024 | RFC, T. Weißschuh | Lista de hashes embutida em `vmlinux`; só cobre módulos compilados junto com o kernel. |
| 20/01/2025 | v2 | Hashes e assinatura passam a poder conviver. |
| 07/03/2025 | LWN, D. Alden | Destaca que módulos fora da árvore e DKMS ficam fora da verificação por hash e continuam dependendo de assinatura. |
| 13/01/2026 | v4 | A lista linear de hashes evolui para árvore de Merkle (descartando a tabela em memória). |
| 05/05/2026 | v5 | Raiz de Merkle única embutida em `vmlinux`; interesse de Arch Linux, Debian, Proxmox, SUSE e NixOS; pendências de interação com IMA. |
| 05–07/10/2026 | **LPC 2026** (Praga, Build Systems MC), T. Weißschuh | Palestra *"The last step to secure reproducible distribution kernels: Hash-based module integrity checking"*. Sintetiza o conflito entre segurança e reprodutibilidade em Debian, Arch e NixOS; destaca a eliminação de X.509/ASN.1 em runtime e a redução do gargalo de HSM (assinando só o núcleo); discute complexidade de ordem no Kbuild (`vmlinux` após módulos), interação com IMA e possível reuso da infraestrutura de Merkle do `fs-verity`. |

Mesmo após a v5 e a discussão na LPC 2026, o tratamento de módulos fora da
árvore continua delegado à assinatura individual sem escopo de componente,
controle de versão, defesa contra congelamento ou revogação monotônica — o
espaço exato que a nossa arquitetura cobre.

## 4. Colisão de nomes, `depmod` e o ataque do `ext4`

O que acontece no Linux real se uma autoridade complementar comprometida
(autorizada apenas para a NVIDIA) publicar, dentro da sua própria árvore, um
módulo ELF cujo nome interno (`name=` em `.modinfo` e `struct module.name` em
`.gnu.linkonce.this_module`) seja **`ext4`**?

1. **Precedência do `depmod` (`depmod.conf(5)` / `/etc/depmod.d/`):** ao indexar
   `/lib/modules/$(uname -r)/`, o `depmod` aplica a diretiva `search`, listada
   da **maior para a menor prioridade**. O padrão do `kmod` é
   `search updates built-in`, e distribuições corporativas/desktop adotam
   usualmente `search updates extra built-in weak-updates` (além da diretiva
   `override <modulo> <kernel> <subdiretorio>`).
2. **Consequência prática:** os diretórios `updates/` e `extra/` (onde pacotes
   de terceiros e DKMS instalam seus `.ko`) têm **precedência sobre `built-in`
   (`kernel/fs/ext4/ext4.ko`)**! Assim, se o verificador não vincular o
   componente ao nome ELF real do binário, `modprobe ext4` carregaria o
   `updates/ext4.ko` malicioso assinado pela chave da NVIDIA no lugar do driver
   `ext4` da árvore principal — e o verificador antigo (sem vínculo ELF) o
   aceitaria!
3. **Como o esquema v2 fecha o ataque (duas camadas em R7):**
   - **Camada 1 (vínculo componente → lista de nomes ELF):** o verificador lê
     diretamente `.modinfo` e `.gnu.linkonce.this_module` do ELF (recusando
     qualquer divergência ou duplicidade com `FORMATO_INVALIDO`) e exige que o
     nome canônico conste na lista de `AMPO` v2 para `(árvore, componente)`.
     Para a NVIDIA (`nvidia`, `nvidia_drm`, `nvidia_modeset`, `nvidia_peermem`,
     `nvidia_uvm`), `ext4` é recusado imediatamente com
     `NOME_MODULO_NAO_AUTORIZADO` (caso `ext4 na arvore nvidia`).
   - **Camada 2 (proteção contra sombreamento da árvore principal):** a política
     `AMPO` v2 lista em `nomes_principais` os módulos da árvore principal. Mesmo
     que um componente inclua explicitamente um nome presente na árvore
     principal, a carga é recusada com `PERMISSAO_NEGADA` salvo se o bit
     `ADM_SUBSTITUIR_PRINCIPAL` (`0x10`) estiver explicitamente concedido pela
     política e pedido no manifesto (caso `sombrear principal sem permissao`).

## 5. Identificadores reais do kernel em execução (`vermagic` e `vmlinux_build_id`)

Embutir o SHA-256 dos bytes completos da imagem `vmlinuz` dentro da própria
imagem é criptograficamente impossível (exigiria um ponto fixo de SHA-256), e o
kernel em execução tampouco mantém `vmlinuz` compactado em memória (o bootloader
descompacta, aplica KASLR/alternativas e descarta `.init.*`).

Os identificadores **já existentes na memória somente leitura do kernel Linux**
para casar módulos ao kernel exato são:
- **`VERMAGIC_STRING`** (`include/linux/vermagic.h`, verificado por
  `check_modinfo()` em `kernel/module/main.c`): concatena `UTS_RELEASE` com as
  opções de ABI (`SMP`, `preempt`, `mod_unload`, `modversions`, arquitetura);
- **`vmlinux_build_id`** (`include/linux/buildid.h`, `lib/buildid.c`, nota ELF
  `NT_GNU_BUILD_ID` em `__start_notes..__stop_notes`): digest calculado pelo
  linker (`ld --build-id`) sobre as seções de `vmlinux` **excluindo o próprio
  campo da nota**, eliminando qualquer circularidade;
- **`module_hashes_root` e `levels`**: a raiz principal de Merkle já inserida
  em `.rodata` do `vmlinux` pelo patch v5 antes da ligação final.

A especificação v2 combina exatamente esses três elementos no digest de 32
bytes `id_kernel` (`AMKI`), calculável sem circularidade tanto na compilação
(para assinatura de manifestos pela distribuição) quanto na memória do kernel
em execução (`I1`).

## Fontes

- Kernel Linux: [Kernel module signing facility](https://docs.kernel.org/admin-guide/module-signing.html), `include/linux/module.h`, `include/linux/license.h`, `include/linux/vermagic.h`, `include/linux/buildid.h`, `kernel/module/main.c`.
- Manual `depmod.d(5)` (`kmod`): diretivas `search` (`updates`, `extra`, `built-in`) e `override`.
- D. Alden, [Hash-based module integrity checking](https://lwn.net/Articles/1012946/), LWN, 07/03/2025.
- T. Weißschuh, séries [RFC](https://www.mail-archive.com/linux-kernel@vger.kernel.org/msg2581103.html), [v4](https://ratatoskr.run/lkml/2026/01/3365828/t), [v5](https://ratatoskr.run/linux-modules/2026/05/3544466/t) e palestra na **Linux Plumbers Conference 2026** (Build Systems Microconference, Praga, out. 2026): *"The last step to secure reproducible distribution kernels: Hash-based module integrity checking"*.
- Debian (`linux-signed` / Debusine), Ubuntu (`linux-restricted-modules` / Launchpad Signing Service `lp-signing`), Red Hat (`kmod-nvidia-open` / `pesign`).
