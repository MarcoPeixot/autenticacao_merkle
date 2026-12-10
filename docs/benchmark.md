# Benchmark: manifesto por pacote × assinatura por módulo

Gerado por `python3 -m tools.tabelas_benchmark --gravar`, exclusivamente a partir dos dados brutos de `bench/dados/` produzidos por `tools/benchmark.py`. O método está em `bench/README.md`, e o desenho antigo da S2 (divisão igual entre árvores) foi movido para `historico/s2/`.

As duas rotas recebem os mesmos módulos ELF, o mesmo kernel fixo (4.230 módulos na árvore principal), a mesma política `AMPO` v2 (com lista de nomes ELF e máscara de admissão), a mesma tabela de revogação `AMRV` com expiração e o mesmo relógio. A única diferença é a autenticação do pacote: a rota **por pacote** usa um manifesto `AMMF` assinado e uma prova de Merkle por módulo (conferindo ML-DSA uma vez por pacote via comprovante no estado); a rota **por módulo** usa uma declaração `AMMS` assinada e verificada para cada módulo. Os dados sintéticos e mistos são da especificação v2 em macOS-26.5.1-arm64-arm-64bit-Mach-O em arm64, com Apple clang version 17.0.0 (clang-1700.6.4.2) e OpenSSL 3.6.5 29 Sep 2026.

![Comparação geral: bytes por módulo e tempo complementar](figuras/comparacao-painel.svg)

## Ponto de equilíbrio e bytes de autenticação

Os bytes somam manifestos e provas na rota por pacote contra declarações assinadas na rota por módulo (o estado persistente `AMES` v3 é contado à parte). Como o custo fixo de um manifesto (`106 + |sig|`) difere apenas 39 bytes de uma declaração individual (`145 + |sig|`), e uma prova de 1 folha custa 36 bytes:

- **n = 1 módulo por pacote:** empate em bytes (`1,00×` em ML-DSA-44) e leve vantagem da assinatura direta em tempo (`0,97×` com 16 pacotes), porque a rota por pacote também calcula o caminho de 1 nível e o comprovante no estado;
- **n ≥ 2 módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes (`1,97×`) e do tempo (`1,83×` com 16 pacotes), atingindo `6,67×` em bytes e `5,86×` em tempo com 10 módulos por pacote em ML-DSA-44 — além de exigir apenas **1 assinatura ML-DSA no HSM da distribuição por versão do pacote**, em vez de `n`.

| ML-DSA | Módulos por pacote | Por pacote (bytes) | Por módulo (bytes) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 44 | 1 | 2.562 | 2.565 | 1,00 |
| 44 | 2 | 2.598 | 5.130 | 1,97 |
| 44 | 5 | 3.026 | 12.825 | 4,24 |
| 44 | 10 | 3.846 | 25.650 | 6,67 |
| 65 | 1 | 3.451 | 3.454 | 1,00 |
| 65 | 2 | 3.487 | 6.908 | 1,98 |
| 65 | 5 | 3.915 | 17.270 | 4,41 |
| 65 | 10 | 4.735 | 34.540 | 7,29 |
| 87 | 1 | 4.769 | 4.772 | 1,00 |
| 87 | 2 | 4.805 | 9.544 | 1,99 |
| 87 | 5 | 5.233 | 23.860 | 4,56 |
| 87 | 10 | 6.053 | 47.720 | 7,88 |

![Bytes de autenticação por módulo](figuras/bytes-por-modulo.svg)

## Tempo do trecho complementar

Mediana das 30 rodadas e, entre parênteses, o intervalo interquartil (Q1–Q3). A razão é o tempo por módulo dividido pelo tempo por pacote, nas medianas, sempre com duas casas decimais.

![Tempo com pacotes de 10 módulos](figuras/tempo-10-modulos.svg)

![Tempo com pacotes de 1 módulo](figuras/tempo-1-modulo.svg)

### ML-DSA-44, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,06 (0,06–0,07) | 0,05 (0,05–0,06) | 0,84 |
| 1 | 2 | 0,06 (0,06–0,07) | 0,10 (0,10–0,11) | 1,75 |
| 1 | 5 | 0,07 (0,06–0,07) | 0,26 (0,25–0,26) | 3,74 |
| 1 | 10 | 0,09 (0,08–0,09) | 0,51 (0,50–0,52) | 5,86 |
| 2 | 1 | 0,11 (0,10–0,12) | 0,10 (0,10–0,11) | 0,96 |
| 2 | 2 | 0,11 (0,11–0,12) | 0,20 (0,20–0,22) | 1,83 |
| 2 | 5 | 0,13 (0,13–0,14) | 0,50 (0,49–0,51) | 3,87 |
| 2 | 10 | 0,17 (0,16–0,17) | 1,01 (0,99–1,02) | 6,01 |
| 4 | 1 | 0,21 (0,20–0,22) | 0,21 (0,20–0,22) | 1,00 |
| 4 | 2 | 0,22 (0,22–0,23) | 0,41 (0,40–0,42) | 1,87 |
| 4 | 5 | 0,25 (0,25–0,26) | 0,99 (0,99–1,01) | 3,96 |
| 4 | 10 | 0,31 (0,31–0,32) | 1,99 (1,98–2,00) | 6,42 |
| 8 | 1 | 0,41 (0,41–0,42) | 0,40 (0,40–0,41) | 0,97 |
| 8 | 2 | 0,43 (0,43–0,44) | 0,80 (0,79–0,81) | 1,85 |
| 8 | 5 | 0,50 (0,50–0,51) | 1,99 (1,98–2,00) | 3,98 |
| 8 | 10 | 0,65 (0,64–0,66) | 4,04 (4,01–4,10) | 6,24 |
| 16 | 1 | 0,83 (0,82–0,85) | 0,80 (0,79–0,82) | 0,97 |
| 16 | 2 | 0,87 (0,86–0,89) | 1,60 (1,59–1,64) | 1,83 |
| 16 | 5 | 1,06 (1,04–1,09) | 4,04 (4,00–4,06) | 3,82 |
| 16 | 10 | 1,39 (1,37–1,42) | 8,15 (8,10–8,24) | 5,86 |

### ML-DSA-65, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,08 (0,08–0,09) | 0,08 (0,08–0,09) | 0,99 |
| 1 | 2 | 0,09 (0,08–0,09) | 0,15 (0,15–0,17) | 1,80 |
| 1 | 5 | 0,10 (0,09–0,10) | 0,39 (0,38–0,39) | 4,09 |
| 1 | 10 | 0,12 (0,11–0,12) | 0,75 (0,74–0,77) | 6,56 |
| 2 | 1 | 0,16 (0,15–0,17) | 0,15 (0,15–0,16) | 0,98 |
| 2 | 2 | 0,17 (0,16–0,17) | 0,30 (0,30–0,31) | 1,85 |
| 2 | 5 | 0,19 (0,18–0,20) | 0,77 (0,76–0,80) | 4,07 |
| 2 | 10 | 0,23 (0,22–0,23) | 1,52 (1,50–1,53) | 6,69 |
| 4 | 1 | 0,31 (0,31–0,33) | 0,31 (0,30–0,33) | 1,00 |
| 4 | 2 | 0,33 (0,32–0,33) | 0,61 (0,60–0,62) | 1,87 |
| 4 | 5 | 0,36 (0,36–0,36) | 1,49 (1,48–1,51) | 4,17 |
| 4 | 10 | 0,43 (0,43–0,44) | 2,98 (2,97–3,03) | 6,92 |
| 8 | 1 | 0,61 (0,61–0,63) | 0,60 (0,59–0,62) | 0,97 |
| 8 | 2 | 0,65 (0,64–0,66) | 1,20 (1,19–1,21) | 1,85 |
| 8 | 5 | 0,72 (0,72–0,73) | 2,99 (2,98–3,00) | 4,14 |
| 8 | 10 | 0,89 (0,88–0,91) | 6,02 (5,99–6,08) | 6,73 |
| 16 | 1 | 1,24 (1,23–1,26) | 1,21 (1,19–1,24) | 0,97 |
| 16 | 2 | 1,29 (1,28–1,30) | 2,40 (2,38–2,42) | 1,86 |
| 16 | 5 | 1,47 (1,45–1,49) | 6,05 (6,00–6,13) | 4,11 |
| 16 | 10 | 1,87 (1,84–1,91) | 12,13 (12,09–12,29) | 6,49 |

### ML-DSA-87, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,12 (0,12–0,13) | 0,12 (0,12–0,13) | 0,97 |
| 1 | 2 | 0,13 (0,12–0,14) | 0,24 (0,23–0,25) | 1,89 |
| 1 | 5 | 0,14 (0,14–0,16) | 0,59 (0,58–0,60) | 4,08 |
| 1 | 10 | 0,15 (0,15–0,16) | 1,16 (1,15–1,19) | 7,50 |
| 2 | 1 | 0,24 (0,24–0,25) | 0,24 (0,23–0,25) | 0,97 |
| 2 | 2 | 0,25 (0,24–0,26) | 0,48 (0,47–0,49) | 1,90 |
| 2 | 5 | 0,28 (0,28–0,29) | 1,18 (1,16–1,23) | 4,16 |
| 2 | 10 | 0,31 (0,31–0,32) | 2,33 (2,31–2,35) | 7,41 |
| 4 | 1 | 0,48 (0,47–0,50) | 0,47 (0,46–0,48) | 0,97 |
| 4 | 2 | 0,49 (0,49–0,51) | 0,92 (0,92–0,94) | 1,88 |
| 4 | 5 | 0,53 (0,53–0,54) | 2,30 (2,30–2,32) | 4,31 |
| 4 | 10 | 0,62 (0,61–0,63) | 4,65 (4,63–4,68) | 7,53 |
| 8 | 1 | 0,95 (0,94–0,97) | 0,93 (0,92–0,94) | 0,98 |
| 8 | 2 | 0,98 (0,97–0,99) | 1,85 (1,85–1,87) | 1,89 |
| 8 | 5 | 1,07 (1,06–1,08) | 4,67 (4,63–4,77) | 4,38 |
| 8 | 10 | 1,27 (1,26–1,29) | 9,29 (9,27–9,44) | 7,32 |
| 16 | 1 | 1,90 (1,89–1,93) | 1,88 (1,85–1,91) | 0,99 |
| 16 | 2 | 1,96 (1,94–1,99) | 3,77 (3,70–3,81) | 1,92 |
| 16 | 5 | 2,17 (2,15–2,20) | 9,38 (9,30–9,55) | 4,32 |
| 16 | 10 | 2,62 (2,59–2,65) | 18,67 (18,62–19,20) | 7,13 |

## Cargas mistas

Pacotes ELF sintéticos de tamanhos heterogêneos, verificados na ordem indicada.

| Carga (módulos por pacote) | ML-DSA | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1+2+5+10 | 44 | 12.032 | 46.170 | 0,25 (0,24–0,26) | 0,91 (0,90–0,92) | 3,70 |
| 1+2+5+10 | 65 | 15.588 | 62.172 | 0,36 (0,36–0,38) | 1,35 (1,34–1,37) | 3,73 |
| 1+2+5+10 | 87 | 20.860 | 85.896 | 0,54 (0,53–0,55) | 2,11 (2,09–2,15) | 3,90 |
| 14+5+2 | 44 | 9.998 | 53.865 | 0,21 (0,20–0,22) | 1,06 (1,04–1,07) | 5,06 |
| 14+5+2 | 65 | 12.665 | 72.534 | 0,29 (0,29–0,31) | 1,59 (1,57–1,62) | 5,41 |
| 14+5+2 | 87 | 16.619 | 100.212 | 0,43 (0,42–0,44) | 2,46 (2,45–2,49) | 5,73 |
| 2+5 | 44 | 5.624 | 17.955 | 0,13 (0,12–0,13) | 0,36 (0,35–0,37) | 2,82 |
| 2+5 | 65 | 7.402 | 24.178 | 0,17 (0,17–0,18) | 0,53 (0,52–0,55) | 3,06 |
| 2+5 | 87 | 10.038 | 33.404 | 0,26 (0,26–0,27) | 0,82 (0,81–0,85) | 3,13 |

## Pacotes reais do Ubuntu 26.04

Corpus fixo do kernel `7.0.0-43-generic` (`amd64`), com 6.901 módulos na árvore principal (`linux-modules`) e três pacotes complementares reais: IPU6 (14 módulos, 0,81 MB), NVIDIA 580 Open (5 módulos, 25,74 MB) e OpenZFS (2 módulos, 10,71 MB). A proveniência e o SHA-256 de cada `.deb` estão em `bench/dados/proveniencia.csv`. Ambiente da coleta: Debian GNU/Linux 13 (trixie) em aarch64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.9 29 Sep 2026. Nota: estes dados de pacotes reais foram coletados em `aarch64` sobre o snapshot do Ubuntu 26.04 na especificação v1 (`AMMF` 98 B / `AMMS` 137 B); a diferença para a v2 é de +8 bytes por manifesto/declaração e uma leitura de `.modinfo` ELF (~1–2 µs), desprezível frente aos 22 ms de SHA-256 dos 36,45 MB de binários. O workflow `.github/workflows/benchmark-x86_64.yml` reproduz a rodada completa em Linux `x86_64`.

| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IPU6 | 14 | 0,81 | 4.366 | 35.798 | 0,71 (0,70–0,73) | 2,17 (2,16–2,20) | 3,06 |
| NVIDIA e ZFS | 5+2 | 36,45 | 5.608 | 17.899 | 21,82 (21,80–21,83) | 22,54 (22,41–23,21) | 1,03 |
| IPU6, NVIDIA e ZFS | 14+5+2 | 37,26 | 9.974 | 53.697 | 22,48 (22,46–22,50) | 24,53 (24,51–24,55) | 1,09 |

Em pacotes com binários grandes (NVIDIA + ZFS, 36,45 MB), o tempo nas duas rotas é dominado pelo SHA-256 dos próprios módulos `.ko` (~21,8 ms). Isso evidencia que a principal contribuição da arquitetura em pacotes reais não está em economizar frações de milissegundo na verificação, mas na camada de autorização por componente/nome ELF, admissão pré-carga, anti-rollback, defesa contra congelamento, revogação monotônica e na redução de assinaturas no HSM da distribuição (1 por versão de pacote).

![Bytes de autenticação nos pacotes reais](figuras/pacotes-reais-bytes.svg)

![Tempo nos pacotes reais](figuras/pacotes-reais-tempo.svg)

## Memória e estado

Pico de memória residente do processo do medidor com 16 pacotes de 10 módulos (inclui árvore principal, entradas e `libcrypto`). No formato `AMES` v3, ambas as rotas usam registros fixos de 76 bytes por árvore (com comprovante zerado na linha de base), resultando no mesmo tamanho de estado.

| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |
| ---: | --- | ---: | ---: |
| 44 | Por pacote | 6,81 | 3.874 |
| 44 | Por módulo | 7,17 | 3.874 |
| 65 | Por pacote | 6,88 | 4.763 |
| 65 | Por módulo | 7,36 | 4.763 |
| 87 | Por pacote | 6,97 | 6.081 |
| 87 | Por módulo | 7,59 | 6.081 |

## Variante com endereços nos nós internos (`0x04`)

Razão entre o tempo da variante com endereços nos nós e o da variante padrão, nas medianas das 60 configurações da grade completa. Como os nós de 65 bytes (`0x02`) e 74 bytes (`0x04`) cabem igualmente em dois blocos SHA-256, o custo computacional é equivalente.

| Rota | Configurações | Mínima | Mediana | Máxima |
| --- | ---: | ---: | ---: | ---: |
| Por pacote | 60 | 0,93 | 1,01 | 1,13 |
| Por módulo | 60 | 0,97 | 1,00 | 1,12 |
