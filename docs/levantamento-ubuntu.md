# Levantamento dos pacotes de módulos de terceiros do Ubuntu 26.04

Gerado por `python3 -m tools.levantamento_ubuntu --gravar` a partir de
`bench/dados/levantamento-ubuntu.csv` e `bench/dados/abis-ubuntu.csv`. Os dois
saem de `--baixar`: o primeiro do índice `Contents-amd64.gz` de `resolute-updates` no
[snapshot de 29/11/2026](https://snapshot.ubuntu.com/ubuntu/20261129T000000Z/dists/resolute-updates/) (SHA-256 conferido contra o
`Release`), o segundo do histórico de publicação do Launchpad, consultado em
11/12/2026.

## Pacotes do kernel `7.0.0-43-generic`

A árvore principal (`linux-modules-7.0.0-43-generic`) tem 6.901 módulos.
Fora dela, o Ubuntu publica 17 pacotes assinados de módulos de terceiros,
com 148 módulos ao todo (8,71 por pacote). Ficam de fora os pacotes
`-unsigned`, com os mesmos módulos sem assinatura, e os `linux-objects-*`, que
saem do fonte `linux-restricted-modules` e repetem os arquivos dos pacotes da
NVIDIA.

| Pacote | Componente | Módulos | Rota por pacote compensa? |
| --- | --- | ---: | --- |
| `linux-main-modules-doca-ofed-3.4` | main | 28 | sim |
| `linux-main-modules-doca-ofed-3.5` | main | 28 | sim |
| `linux-main-modules-doca-ofed-26.01` | main | 27 | sim |
| `linux-main-modules-ipu6` | main | 14 | sim |
| `linux-main-modules-iwlwifi` | main | 8 | sim |
| `linux-main-modules-ipu7` | main | 5 | sim |
| `linux-modules-nvidia-580-open` | restricted | 5 | sim |
| `linux-modules-nvidia-580-server-open` | restricted | 5 | sim |
| `linux-modules-nvidia-595-open` | restricted | 5 | sim |
| `linux-modules-nvidia-595-server-open` | restricted | 5 | sim |
| `linux-modules-nvidia-615-open` | restricted | 5 | sim |
| `linux-modules-nvidia-615-server-open` | restricted | 5 | sim |
| `linux-main-modules-usbio` | main | 3 | sim |
| `linux-main-modules-zfs` | main | 2 | sim |
| `linux-main-modules-evdi` | main | 1 | empate |
| `linux-main-modules-v4l2loopback` | main | 1 | empate |
| `linux-main-modules-vision` | main | 1 | empate |

A rota por pacote compensa a partir de dois módulos (`docs/benchmark.md`): em
14 dos 17 pacotes ela leva menos bytes e menos tempo, e nos
outros 3, de um módulo, as duas rotas empatam nos bytes e a por pacote fica
um pouco mais lenta.

## Assinaturas por ano

A cada nova ABI do kernel, os módulos de terceiros são recompilados e
assinados de novo. ABIs publicadas por ano nos pockets Release, Updates e
Security:

| Série | Fonte | Ano | ABIs |
| --- | --- | --- | ---: |
| noble | `linux-signed` | 2023 | 1 |
| noble | `linux-signed` | 2024 | 19 |
| noble | `linux-signed` | 2025 | 22 |
| noble | `linux-signed` | 2026 | 20 |
| resolute | `linux-main-signed` | 2026 | 18 |
| resolute | `linux-signed` | 2025 | 4 |
| resolute | `linux-signed` | 2026 | 23 |

O 26.04 saiu em 2026, e as contagens dele misturam o ciclo de desenvolvimento
com os primeiros meses de manutenção. Usamos como taxa o 24.04 em 2025, seu
primeiro ano completo: 22 ABIs.

| Rota | Assinaturas por ABI | Assinaturas por ano |
| --- | ---: | ---: |
| Uma por módulo (hoje) | 148 | 3.256 |
| Uma por versão da árvore de cada pacote (MR-AUTH) | 17 | 374 |

São 2.882 assinaturas a menos por ano, só no
amd64 `generic`, e nenhum `.ko` alterado depois do build. A estimativa conta
uma versão da árvore por ABI; uma correção do pacote entre duas ABIs soma uma
assinatura na rota por pacote e uma por módulo do pacote na outra.
