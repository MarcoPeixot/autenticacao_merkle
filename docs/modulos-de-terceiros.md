# Módulos de terceiros: o que o kernel faz hoje e onde a proposta entra

Hoje, um módulo de fora da compilação do kernel só é aceito por assinatura. A chave tem de estar num keyring em que o kernel confia, e qualquer chave aceita pode autorizar qualquer módulo, de qualquer versão. O patch de Weißschuh mantém esse caminho para os módulos de fora, e quem acompanha a série reconhece isso. Nas partes das discussões que lemos, ninguém propôs várias raízes. Os módulos de terceiros mais comuns em distribuições, os da NVIDIA, já chegam compilados para um kernel exato e assinados pela própria distribuição. Esse é o caso que a árvore complementar atende. O DKMS, que compila na máquina do usuário, pede outra autoridade: o dono da máquina.

## Como o kernel decide hoje

| Keyring | O que guarda | Como a chave entra | Usado para módulos? |
| --- | --- | --- | --- |
| Do sistema (`.builtin_trusted_keys`) | A chave de assinatura gerada na compilação (`certs/signing_key.pem`) e as de `CONFIG_SYSTEM_TRUSTED_KEYS` | Na compilação do kernel; em tempo de execução, só se assinada por uma chave já presente | Sim |
| Secundário (`.secondary_trusted_keys`) | Chaves extras | Se avalizada por uma chave embutida, pelo keyring da máquina ou por uma chave já no secundário | Sim, junto com o do sistema |
| Da máquina (`.machine`) | Só chaves MOK (Machine Owner Key) | O dono registra pelo shim, com `mokutil`, e confirma no console durante o boot | Sim, ligado ao secundário |
| Da plataforma (`.platform`) | Chaves da UEFI (db) | Carregadas pelo kernel a partir do firmware | O propósito declarado é kexec e initramfs |
| Lista negra (`.blacklist`) | Chaves e hashes rejeitados | Na compilação ou por atualização assinada | Recusa módulo assinado por chave da lista |

As regras de carga são três:
- Com `CONFIG_MODULE_SIG_FORCE` ou `module.sig_enforce=1`, só entra módulo assinado por chave conhecida.
- Sem isso, um módulo sem assinatura entra, mas o kernel fica marcado como contaminado (taint, com a letra `E` no módulo).
- Assinatura inválida de uma chave conhecida é sempre recusada.

Com lockdown, só entram módulos assinados ou atestados pelo IMA. No Debian, com Secure Boot, módulos sem assinatura de chave confiável são bloqueados. A assinatura de módulos já aceita ML-DSA.

No DKMS, o módulo é compilado na própria máquina. O Debian gera uma chave local (`/var/lib/dkms/mok.key` e `mok.pub`), assina o módulo com ela e pede ao usuário que registre a chave pública com `mokutil --import`. O registro é confirmado no console, no próximo boot.

### O que falta no modelo de hoje

- **Escopo:** uma chave num desses keyrings autoriza qualquer módulo. Não há como dizer que a chave da NVIDIA só vale para módulos da NVIDIA, nem com quais permissões. A nossa política faz isso (R2 e R4, violação V2).
- **Versões:** não há proteção contra versão antiga. Um módulo antigo, vulnerável e validamente assinado continua passando até a chave ou o hash dele entrar na lista negra. O nosso estado guarda a versão de cada árvore e a geração mínima de cada componente (R5 e R6, violação V3).

É isso que separa a proposta de "manter a assinatura para módulos de fora". A diferença não está só nos bytes.

## Onde o SBAT guarda o estado

O SBAT guarda a geração mínima de cada componente na variável UEFI `SbatLevel`, com uma cópia embutida no próprio shim. As gerações só sobem, e as atualizações da variável são assinadas. No nosso verificador, o equivalente é a tabela de revogação assinada, guardada no estado. A comparação completa está em [`tuf-e-sbat.md`](tuf-e-sbat.md).

## O que já se discutiu sobre o patch

| Data | Fonte | O que diz sobre módulos de fora |
| --- | --- | --- |
| 25/12/2024 | RFC, Weißschuh | A ajuda do Kconfig: só módulos compilados junto com a imagem podem ser validados assim |
| 20/01/2025 | v2 | Hash e assinatura passam a poder conviver |
| 07/03/2025 | LWN, Daroc Alden | Módulos de fora e de DKMS não podem ter o hash no kernel, e portanto não são verificados por hash. Um leitor sugere assinatura para módulos de terceiros, e Weißschuh responde que isso é possível desde a v2 |
| 29/04/2025 | v3 | Não lemos esta versão |
| 13/01/2026 | v4 | A lista de hashes vira uma árvore de Merkle |
| 05/05/2026 | v5 | Raiz de Merkle de todos os módulos da compilação; interesse do Arch Linux, Debian, Proxmox, SUSE e NixOS; compatibilidade com o IMA modsig ainda ausente; em revisão |

A resposta da série para módulos de fora é continuar com a assinatura. Nas partes que lemos, ninguém discutiu várias raízes, autoridade por árvore, versões ou revogação para módulos de terceiros. Esse é o espaço da proposta.

Limite da leitura: a thread da v4 tem 80 mensagens, e lemos só o início dela. A da v5 foi lida até o patch 8, e o resto por resumo.

## O exemplo certo: módulos pré-compilados para um kernel exato

- **Ubuntu.** O `linux-restricted-modules` gera um pacote por ramo do driver da NVIDIA e por versão do kernel, como `linux-modules-nvidia-580-6.8.0-100-generic`. Os módulos são assinados com a chave de módulos do Ubuntu. O objetivo declarado é poder assinar módulos novos para um kernel já publicado.
- **RHEL 10.** Os módulos abertos da NVIDIA vêm pré-compilados e assinados pela Red Hat, como `kmod-nvidia-open-590.48.01-6.12.0-124.31.1`, com a versão exata do kernel no nome. A Secure Boot funciona com as chaves que a Red Hat já põe no keyring. Um plugin do DNF impede a atualização para um kernel que ainda não tem o driver pré-compilado. O pacote traz 5 módulos: `nvidia.ko`, `nvidia-modeset.ko`, `nvidia-uvm.ko`, `nvidia-drm.ko` e `nvidia-peermem.ko`.

Isso muda três coisas na proposta:
1. **Quem é a autoridade.** É a distribuição, com o seu fluxo de módulos de terceiros, e não o fabricante.
2. **O campo "kernel compatível".** Ele já existe no manifesto e corresponde ao kernel-alvo do pacote.
3. **O tamanho da árvore.** Cada pacote, de um ramo do driver para um kernel, vira uma árvore pequena, com uns 5 módulos. É esse o tamanho que o cenário da frente D deve usar.

**DKMS.** Como o módulo é compilado na máquina, ninguém de fora pode publicar a árvore desse binário. A autoridade passa a ser o dono da máquina, com uma chave local na política, como já acontece hoje com a MOK. A árvore complementar é montada localmente.

## Fontes

- Kernel, [Kernel module signing facility](https://docs.kernel.org/admin-guide/module-signing.html): keyring do sistema, `sig_enforce`, taint, ML-DSA, `sign-file`.
- Kernel, [`certs/Kconfig`](https://github.com/torvalds/linux/blob/master/certs/Kconfig): keyrings do sistema, secundário e lista negra.
- Kernel, [`security/integrity/Kconfig`](https://github.com/torvalds/linux/blob/master/security/integrity/Kconfig): keyrings da plataforma e da máquina.
- E. Snowberg, série "Enroll kernel keys thru MOK", [LKML, set. 2021](https://lkml.indiana.edu/hypermail/linux/kernel/2109.2/02112.html): o keyring da máquina e o `mokutil --trust-mok`. Segundo o [blog da Oracle](https://blogs.oracle.com/linux/post/the-machine-keyring), entrou no Linux 5.18.
- [kernel_lockdown(7)](https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html): módulos sob lockdown.
- Debian, [SecureBoot](https://wiki.debian.org/SecureBoot): MOK, `mokutil` e a chave do DKMS.
- rhboot/shim, [SBAT.md](https://github.com/rhboot/shim/blob/main/SBAT.md): variável `SbatLevel`.
- D. Alden, [Hash-based module integrity checking](https://lwn.net/Articles/1012946/), LWN, 07/03/2025, e comentários.
- T. Weißschuh, [RFC](https://www.mail-archive.com/linux-kernel@vger.kernel.org/msg2581103.html), [v4](https://ratatoskr.run/lkml/2026/01/3365828/t) e [v5](https://ratatoskr.run/linux-modules/2026/05/3544466/t) da série.
- Ubuntu, [bug 1918134](https://bugs.launchpad.net/bugs/1918134) e o pacote [linux-restricted-modules 6.8.0-100.100](https://launchpad.net/ubuntu/+source/linux-restricted-modules/6.8.0-100.100).
- NVIDIA, [Driver Installation Guide, RHEL](https://docs.nvidia.com/datacenter/tesla/driver-installation-guide/red-hat-enterprise-linux.html) e [Kernel Modules](https://docs.nvidia.com/datacenter/tesla/driver-installation-guide/kernel-modules.html).
