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

A assinatura de módulos opõe **segurança da chave** e **builds
reproduzíveis**. Uma chave gerada no build torna o pacote irreproduzível; uma
chave fixa e pública não protege nada; uma chave fixa e privada impede que
outros refaçam o build e confiram o resultado ([palestra da LPC 2026](https://lpc.events/event/20/contributions/2583/);
[LWN](https://lwn.net/Articles/1100026/)).

- **Debian:** a equipe do kernel anunciou em setembro de 2023 que os módulos
  deixariam de ser assinados com a chave de Secure Boot e passariam a usar uma
  chave criada no build e descartada depois ([anúncio de B. Blank](https://lists.reproducible-builds.org/pipermail/rb-general/2023-September/003079.html)).
  O bookworm recebeu a mudança na versão 6.1.148-1, em agosto de 2025
  ([fechamento do bug #1040901](https://lists.debian.org/debian-kernel/2025/08/msg00484.html)).
  O serviço de assinatura do Debian gera o pacote fonte `linux-signed-*` a
  partir de um template do `linux` ([README.source](https://sources.debian.org/src/linux-signed-amd64/6.12.117+1/debian/README.source));
  no `linux-signed-amd64` 6.12.117+1 do trixie, as assinaturas do sabor
  `amd64` ficam só sob `boot/`, onde fica a imagem do kernel, e não há nenhuma
  sob `lib/modules/` ([`debian/signatures/`](https://sources.debian.org/src/linux-signed-amd64/6.12.117+1/debian/signatures/linux-image-6.12.117+deb13-amd64-unsigned/)).
  Segundo o LWN, o Debian concilia segurança e reprodutibilidade com uma chave
  não pública e um empacotamento mais trabalhoso; o backport para o bookworm
  inclui um commit que guarda cifrada a chave do build ([MR !1600](https://salsa.debian.org/kernel-team/linux/-/merge_requests/1600/commits)).
- **Ubuntu:** os módulos fora da árvore que a Canonical compila para cada
  kernel exato vêm em pacotes próprios. No nosso corpus
  (`bench/dados/proveniencia.csv`), IPU6 e ZFS vêm da seção `main`, nos pacotes
  `linux-main-modules-*` do fonte `linux-main-signed`, que o Launchpad descreve
  como módulos fora da árvore assinados ([linux-main-signed](https://launchpad.net/ubuntu/+source/linux-main-signed)).
  Só a NVIDIA vem da seção `restricted`:
  `linux-modules-nvidia-580-open-7.0.0-43-generic` sai do fonte
  `linux-restricted-signatures`, que traz os módulos e as assinaturas da NVIDIA
  ([linux-restricted-signatures](https://launchpad.net/ubuntu/+source/linux-restricted-signatures));
  os objetos `linux-objects-nvidia-*` saem do `linux-restricted-modules`
  ([linux-restricted-modules](https://launchpad.net/ubuntu/+source/linux-restricted-modules)).
  O serviço de assinatura do Launchpad assina carregadores de boot, imagens de
  kernel e módulos, isola as chaves privadas do resto do Launchpad e expõe uma
  API HTTP autenticada e cifrada ([documentação](https://ubuntu.com/docs/launchpad/developer/reference/services/signing)).
  A documentação pública não diz se as chaves ficam em HSM.
- **Fedora e RHEL:** o `kernel.spec` do kernel-ark assina a imagem do kernel com `pesign`
  ([kernel-ark](https://gitlab.com/cki-project/kernel-ark/-/raw/os-build/redhat/kernel.spec.template)).
  No RHEL 10, os módulos abertos da NVIDIA vêm pré-compilados e assinados pela
  Red Hat (`kmod-nvidia-open`, no repositório Extensions) e carregam com Secure
  Boot sem registrar chave ([guia da NVIDIA](https://docs.nvidia.com/datacenter/tesla/driver-installation-guide/red-hat-enterprise-linux.html)).
- **Módulos compilados na máquina (DKMS e `akmods`):** a chave da
  distribuição não assina esses módulos. O DKMS gera uma MOK local em
  `/var/lib/dkms/mok.key` ([Debian Wiki](https://wiki.debian.org/SecureBoot)),
  e o `akmods` do RPM Fusion guarda a sua em `/etc/pki/akmods/`
  ([RPM Fusion](https://rpmfusion.org/Howto/Secure%20Boot)). Nos dois casos o
  usuário registra a chave pública com `mokutil --import`.
- **Arch Linux e NixOS:** cada um fica com um lado. O Arch assina com uma
  chave efêmera, descartada depois do build, e perde a reprodutibilidade; o
  NixOS não assina módulos ([LPC](https://lpc.events/event/20/contributions/2583/); [LWN](https://lwn.net/Articles/1100026/)).

**Ganho no lado de quem assina (HSM e pipeline):** na discussão da LPC 2026,
uma distribuição corporativa relatou que assinar milhares de módulos num HSM
deixava o build lento ([LWN](https://lwn.net/Articles/1100026/)). Nos nossos experimentos com
pacotes reais de dezenas de megabytes (NVIDIA + ZFS, 36,45 MB), o tempo no lado
do *verificador* é dominado pelo SHA-256 dos binários (~17,7 ms em `x86_64` nas duas rotas).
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
| 07/10/2026 | **[LPC 2026](https://lpc.events/event/20/contributions/2583/)** (Praga, Build Systems MC), T. Weißschuh; relato no [LWN](https://lwn.net/Articles/1100026/) (J. Edge, 21/10/2026) | Palestra *"The last step to secure reproducible distribution kernels: Hash-based module integrity checking"*. Resume o conflito entre segurança e reprodutibilidade em Debian, Arch e NixOS. Segundo o LWN, a árvore de Merkle elimina o tratamento de X.509 em runtime e só a raiz precisa de assinatura, o que alivia o gargalo do HSM; o Kbuild hoje compila `vmlinux` antes dos módulos e precisa inverter a ordem; ficam em aberto a interação com IMA e o reuso de código de Merkle do `fs-verity`/`dm-verity`, em que E. Biggers viu pouco a compartilhar além do SHA-256. |

Mesmo após a v5 e a discussão na LPC 2026, o tratamento de módulos fora da
árvore continua delegado à assinatura individual sem escopo de componente,
controle de versão, defesa contra congelamento ou revogação monotônica — o
espaço exato que a nossa arquitetura cobre. Na LPC, Biggers lembrou que o
esquema exige compilar todos os módulos com o kernel, e Weißschuh sugeriu
passar no boot uma árvore para módulos compilados depois ([LWN](https://lwn.net/Articles/1100026/)).

## 4. Colisão de nomes, `depmod` e o ataque do `ext4`

O que acontece no Linux real se uma autoridade complementar comprometida
(autorizada apenas para a NVIDIA) publicar, dentro da sua própria árvore, um
módulo que tome o lugar do **`ext4`**?

1. **Como o `depmod` escolhe:** ele indexa cada `.ko` pelo nome do arquivo,
   canonizado por `path_to_modname` (nome-base até o primeiro `.`, com `-`
   trocado por `_`), e não pelo nome interno do ELF ([`depmod.c`](https://raw.githubusercontent.com/kmod-project/kmod/master/tools/depmod.c),
   [`util.c`](https://raw.githubusercontent.com/kmod-project/kmod/master/shared/util.c)). Quando dois arquivos dão o mesmo nome, vence o que está
   no diretório listado antes na diretiva `search`. Sem configuração,
   `updates/` vem antes de `built-in`; a distribuição pode pôr outros
   diretórios na lista, e a diretiva `override` fixa a escolha para um módulo
   ([`depmod.d(5)`](https://man7.org/linux/man-pages/man5/depmod.d.5.html)).
2. **Consequência prática:** um `updates/ext4.ko` sombreia
   `kernel/fs/ext4/ext4.ko`, e `modprobe ext4` carrega o arquivo de
   `updates/`, seja qual for o nome interno do ELF. Conferir só o nome interno
   não basta: um `updates/ext4.ko` com nome interno `nvidia_uvm`, autorizado
   para a NVIDIA, passaria pela política e tomaria o lugar do `ext4`.
3. **Como o esquema fecha o ataque (três camadas em R7):**
   - **Camada 1 (nome do arquivo = nome do ELF):** o verificador recebe o nome
     do arquivo do módulo, canoniza como `path_to_modname` e exige que seja
     igual ao nome canônico do ELF. Se não for, recusa com
     `NOME_MODULO_NAO_AUTORIZADO`. Assim, as camadas seguintes valem para o
     mesmo nome que o `depmod` usa.
   - **Camada 2 (vínculo componente → lista de nomes ELF):** o verificador lê
     diretamente `.modinfo` e `.gnu.linkonce.this_module` do ELF (recusando
     com `FORMATO_INVALIDO` qualquer divergência ou duplicidade e `.modinfo`
     que não termine em `\0`) e exige que o nome canônico conste na lista de
     `AMPO` v3 para `(árvore, componente)`. Para a NVIDIA (`nvidia`,
     `nvidia_drm`, `nvidia_modeset`, `nvidia_peermem`, `nvidia_uvm`), `ext4` é
     recusado imediatamente com `NOME_MODULO_NAO_AUTORIZADO` (caso
     `ext4 na arvore nvidia`).
   - **Camada 3 (proteção contra sombreamento da árvore principal):** a política
     `AMPO` v3 lista em `nomes_principais` os módulos da árvore principal. Mesmo
     que um componente inclua explicitamente um nome presente na árvore
     principal, a carga é recusada com `PERMISSAO_NEGADA` salvo se o bit
     `ADM_SUBSTITUIR_PRINCIPAL` (`0x10`) estiver explicitamente concedido pela
     política e pedido no manifesto (caso `sombrear principal sem permissao`).
4. **`alias=`:** o `depmod` também grava em `modules.alias` as entradas `alias=`
   da `.modinfo` de cada módulo ([`depmod.c`](https://raw.githubusercontent.com/kmod-project/kmod/master/tools/depmod.c)),
   e o `modprobe` consulta esse arquivo antes de `modules.builtin`. Um módulo
   autorizado só pelo nome podia então escolher o que o `modprobe` carrega. A
   `AMPO` v3 lista os padrões de alias de cada componente, e a `R7` recusa com
   `ALIAS_NAO_AUTORIZADO` o que nenhum padrão cobre. O estudo do `kmod` e o
   desenho estão em [`alias-e-modprobe.md`](alias-e-modprobe.md).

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
- `kmod`: manual [`depmod.d(5)`](https://man7.org/linux/man-pages/man5/depmod.d.5.html) (diretivas `search` e `override`), [`tools/depmod.c`](https://raw.githubusercontent.com/kmod-project/kmod/master/tools/depmod.c) e [`shared/util.c`](https://raw.githubusercontent.com/kmod-project/kmod/master/shared/util.c) (`path_to_modname`).
- D. Alden, [Hash-based module integrity checking](https://lwn.net/Articles/1012946/), LWN, 07/03/2025.
- T. Weißschuh, séries [RFC](https://www.mail-archive.com/linux-kernel@vger.kernel.org/msg2581103.html), [v4](https://ratatoskr.run/lkml/2026/01/3365828/t), [v5](https://ratatoskr.run/linux-modules/2026/05/3544466/t) e [palestra na Linux Plumbers Conference 2026](https://lpc.events/event/20/contributions/2583/) (Build Systems Microconference, Praga, 07/10/2026): *"The last step to secure reproducible distribution kernels: Hash-based module integrity checking"*.
- J. Edge, [Hash-based module integrity for reproducible distributions](https://lwn.net/Articles/1100026/), LWN, 21/10/2026 (relato da palestra na LPC 2026).
- Debian: [anúncio da chave efêmera para módulos](https://lists.reproducible-builds.org/pipermail/rb-general/2023-September/003079.html) (B. Blank, 2023), [bug #1040901](https://lists.debian.org/debian-kernel/2025/08/msg00484.html), [MR !1600](https://salsa.debian.org/kernel-team/linux/-/merge_requests/1600/commits), `linux-signed-amd64` 6.12.117+1 ([README.source](https://sources.debian.org/src/linux-signed-amd64/6.12.117+1/debian/README.source), [`debian/signatures/`](https://sources.debian.org/src/linux-signed-amd64/6.12.117+1/debian/signatures/linux-image-6.12.117+deb13-amd64-unsigned/)), [Debian Wiki: SecureBoot](https://wiki.debian.org/SecureBoot).
- Ubuntu: Launchpad, pacotes fonte [`linux-main-signed`](https://launchpad.net/ubuntu/+source/linux-main-signed), [`linux-restricted-signatures`](https://launchpad.net/ubuntu/+source/linux-restricted-signatures) e [`linux-restricted-modules`](https://launchpad.net/ubuntu/+source/linux-restricted-modules); [serviço de assinatura do Launchpad](https://ubuntu.com/docs/launchpad/developer/reference/services/signing).
- Fedora e RHEL: [`kernel.spec.template` do kernel-ark](https://gitlab.com/cki-project/kernel-ark/-/raw/os-build/redhat/kernel.spec.template), [guia de instalação do driver NVIDIA no RHEL](https://docs.nvidia.com/datacenter/tesla/driver-installation-guide/red-hat-enterprise-linux.html), [RPM Fusion: Secure Boot](https://rpmfusion.org/Howto/Secure%20Boot).
