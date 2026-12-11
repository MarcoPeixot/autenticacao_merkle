# Benchmark: manifesto por pacote × assinatura por módulo

Gerado por `python3 -m tools.tabelas_benchmark --gravar`, exclusivamente a partir dos dados brutos de `bench/dados/` produzidos por `tools/benchmark.py`. O método está em `bench/README.md`, e o desenho antigo da S2 (divisão igual entre árvores) foi movido para `historico/s2/`.

As duas rotas recebem os mesmos módulos ELF, o mesmo kernel fixo (4.230 módulos na árvore principal), a mesma política `AMPO` v2 (com lista de nomes ELF e máscara de admissão), a mesma tabela de revogação `AMRV` com expiração e o mesmo relógio. A única diferença é a autenticação do pacote: a rota **por pacote** usa um manifesto `AMMF` assinado e uma prova de Merkle por módulo (conferindo ML-DSA uma vez por pacote via comprovante no estado); a rota **por módulo** usa uma declaração `AMMS` assinada e verificada para cada módulo. Os dados sintéticos e mistos são da especificação v2 em Debian GNU/Linux 13 (trixie) em x86_64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.10 1 Dec 2026.

## Ponto de equilíbrio e bytes de autenticação

Os bytes somam manifestos e provas na rota por pacote contra declarações assinadas na rota por módulo (o estado persistente `AMES` v3 é contado à parte). Como o custo fixo de um manifesto (`106 + |sig|`) difere apenas 39 bytes de uma declaração individual (`145 + |sig|`), e uma prova de 1 folha custa 36 bytes:

- **n = 1 módulo por pacote:** empate em bytes (`1,00×` em ML-DSA-44) e leve vantagem da assinatura direta em tempo (`0,98×` com 16 pacotes), porque a rota por pacote também calcula o caminho de 1 nível e o comprovante no estado;
- **n ≥ 2 módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes (`1,97×`) e do tempo (`1,86×` com 16 pacotes), atingindo `6,67×` em bytes e `6,00×` em tempo com 10 módulos por pacote em ML-DSA-44 — além de exigir apenas **1 assinatura ML-DSA no HSM da distribuição por versão do pacote**, em vez de `n`.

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

## Tempo do trecho complementar

Mediana das 30 rodadas e, entre parênteses, o intervalo interquartil (Q1–Q3). A razão é o tempo por módulo dividido pelo tempo por pacote, nas medianas, sempre com duas casas decimais.

### ML-DSA-44, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,14 (0,14–0,15) | 0,14 (0,14–0,14) | 1,00 |
| 1 | 2 | 0,14 (0,14–0,15) | 0,25 (0,25–0,25) | 1,72 |
| 1 | 5 | 0,16 (0,16–0,17) | 0,62 (0,61–0,63) | 3,75 |
| 1 | 10 | 0,20 (0,20–0,21) | 1,23 (1,21–1,25) | 6,15 |
| 2 | 1 | 0,26 (0,26–0,27) | 0,26 (0,25–0,26) | 0,97 |
| 2 | 2 | 0,27 (0,27–0,28) | 0,49 (0,49–0,51) | 1,80 |
| 2 | 5 | 0,31 (0,30–0,32) | 1,22 (1,21–1,24) | 3,94 |
| 2 | 10 | 0,38 (0,37–0,38) | 2,45 (2,42–2,51) | 6,51 |
| 4 | 1 | 0,50 (0,50–0,51) | 0,49 (0,49–0,50) | 0,98 |
| 4 | 2 | 0,53 (0,52–0,53) | 0,97 (0,97–0,99) | 1,84 |
| 4 | 5 | 0,60 (0,60–0,61) | 2,41 (2,41–2,44) | 3,99 |
| 4 | 10 | 0,74 (0,74–0,75) | 4,84 (4,82–4,90) | 6,51 |
| 8 | 1 | 1,00 (0,99–1,01) | 0,97 (0,97–0,98) | 0,97 |
| 8 | 2 | 1,04 (1,04–1,04) | 1,93 (1,92–1,95) | 1,86 |
| 8 | 5 | 1,20 (1,20–1,22) | 4,84 (4,82–4,86) | 4,02 |
| 8 | 10 | 1,53 (1,52–1,53) | 9,76 (9,70–9,83) | 6,39 |
| 16 | 1 | 1,99 (1,98–1,99) | 1,94 (1,93–1,94) | 0,98 |
| 16 | 2 | 2,08 (2,07–2,11) | 3,87 (3,86–3,88) | 1,86 |
| 16 | 5 | 2,46 (2,45–2,47) | 9,77 (9,76–9,79) | 3,97 |
| 16 | 10 | 3,29 (3,28–3,33) | 19,72 (19,67–19,81) | 6,00 |

### ML-DSA-65, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,21 (0,20–0,21) | 0,20 (0,20–0,21) | 0,99 |
| 1 | 2 | 0,21 (0,21–0,21) | 0,38 (0,37–0,39) | 1,82 |
| 1 | 5 | 0,23 (0,23–0,23) | 0,93 (0,92–0,94) | 4,02 |
| 1 | 10 | 0,27 (0,27–0,28) | 1,83 (1,82–1,87) | 6,69 |
| 2 | 1 | 0,39 (0,39–0,40) | 0,38 (0,37–0,39) | 0,97 |
| 2 | 2 | 0,40 (0,40–0,41) | 0,74 (0,74–0,76) | 1,85 |
| 2 | 5 | 0,44 (0,44–0,45) | 1,83 (1,82–1,85) | 4,12 |
| 2 | 10 | 0,52 (0,51–0,52) | 3,65 (3,63–3,67) | 7,07 |
| 4 | 1 | 0,76 (0,75–0,77) | 0,74 (0,73–0,74) | 0,98 |
| 4 | 2 | 0,78 (0,78–0,79) | 1,47 (1,46–1,48) | 1,88 |
| 4 | 5 | 0,87 (0,86–0,88) | 3,63 (3,62–3,66) | 4,18 |
| 4 | 10 | 1,03 (1,02–1,05) | 7,30 (7,27–7,34) | 7,09 |
| 8 | 1 | 1,50 (1,49–1,51) | 1,46 (1,45–1,49) | 0,98 |
| 8 | 2 | 1,55 (1,55–1,56) | 2,91 (2,91–2,93) | 1,87 |
| 8 | 5 | 1,74 (1,73–1,76) | 7,28 (7,26–7,31) | 4,18 |
| 8 | 10 | 2,10 (2,10–2,11) | 14,63 (14,59–14,70) | 6,95 |
| 16 | 1 | 2,99 (2,98–3,01) | 2,92 (2,91–2,93) | 0,98 |
| 16 | 2 | 3,10 (3,09–3,14) | 5,83 (5,81–5,85) | 1,88 |
| 16 | 5 | 3,54 (3,52–3,58) | 14,66 (14,61–14,73) | 4,14 |
| 16 | 10 | 4,44 (4,42–4,49) | 29,48 (29,42–29,55) | 6,64 |

### ML-DSA-87, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,31 (0,30–0,32) | 0,30 (0,29–0,30) | 0,97 |
| 1 | 2 | 0,31 (0,31–0,32) | 0,58 (0,58–0,60) | 1,86 |
| 1 | 5 | 0,34 (0,34–0,35) | 1,43 (1,41–1,47) | 4,19 |
| 1 | 10 | 0,39 (0,38–0,39) | 2,84 (2,82–2,89) | 7,37 |
| 2 | 1 | 0,59 (0,58–0,60) | 0,58 (0,57–0,59) | 0,98 |
| 2 | 2 | 0,61 (0,60–0,62) | 1,14 (1,13–1,16) | 1,86 |
| 2 | 5 | 0,66 (0,65–0,67) | 2,84 (2,82–2,88) | 4,34 |
| 2 | 10 | 0,74 (0,73–0,75) | 5,62 (5,59–5,67) | 7,63 |
| 4 | 1 | 1,15 (1,15–1,16) | 1,13 (1,12–1,13) | 0,98 |
| 4 | 2 | 1,19 (1,18–1,21) | 2,25 (2,24–2,26) | 1,90 |
| 4 | 5 | 1,28 (1,28–1,29) | 5,61 (5,59–5,63) | 4,37 |
| 4 | 10 | 1,48 (1,47–1,48) | 11,24 (11,22–11,29) | 7,62 |
| 8 | 1 | 2,29 (2,28–2,32) | 2,25 (2,25–2,28) | 0,98 |
| 8 | 2 | 2,35 (2,34–2,37) | 4,49 (4,48–4,52) | 1,91 |
| 8 | 5 | 2,58 (2,57–2,60) | 11,25 (11,24–11,31) | 4,35 |
| 8 | 10 | 2,99 (2,98–3,00) | 22,52 (22,45–22,59) | 7,54 |
| 16 | 1 | 4,59 (4,57–4,62) | 4,48 (4,47–4,49) | 0,98 |
| 16 | 2 | 4,71 (4,70–4,74) | 8,99 (8,96–9,04) | 1,91 |
| 16 | 5 | 5,21 (5,19–5,24) | 22,52 (22,48–22,60) | 4,32 |
| 16 | 10 | 6,21 (6,20–6,24) | 45,31 (45,21–45,40) | 7,30 |

## Cargas mistas

Pacotes ELF sintéticos de tamanhos heterogêneos, verificados na ordem indicada.

| Carga (módulos por pacote) | ML-DSA | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1+2+5+10 | 44 | 12.032 | 46.170 | 0,59 (0,59–0,60) | 2,17 (2,16–2,18) | 3,66 |
| 1+2+5+10 | 65 | 15.588 | 62.172 | 0,86 (0,85–0,87) | 3,28 (3,27–3,31) | 3,83 |
| 1+2+5+10 | 87 | 20.860 | 85.896 | 1,28 (1,27–1,29) | 5,05 (5,03–5,08) | 3,96 |
| 14+5+2 | 44 | 9.998 | 53.865 | 0,49 (0,49–0,50) | 2,54 (2,53–2,56) | 5,16 |
| 14+5+2 | 65 | 12.665 | 72.534 | 0,70 (0,70–0,71) | 3,83 (3,82–3,86) | 5,45 |
| 14+5+2 | 87 | 16.619 | 100.212 | 1,02 (1,02–1,03) | 5,90 (5,87–5,95) | 5,78 |
| 2+5 | 44 | 5.624 | 17.955 | 0,29 (0,28–0,29) | 0,85 (0,85–0,86) | 2,96 |
| 2+5 | 65 | 7.402 | 24.178 | 0,42 (0,41–0,43) | 1,30 (1,28–1,31) | 3,11 |
| 2+5 | 87 | 10.038 | 33.404 | 0,62 (0,62–0,63) | 1,98 (1,97–2,00) | 3,17 |

## Pacotes reais do Ubuntu 26.04

Corpus fixo do kernel `7.0.0-43-generic` (`amd64`), com 6.901 módulos na árvore principal (`linux-modules`) e três pacotes complementares reais: IPU6 (14 módulos, 0,81 MB), NVIDIA 580 Open (5 módulos, 25,74 MB) e OpenZFS (2 módulos, 10,71 MB). A proveniência e o SHA-256 de cada `.deb` estão em `bench/dados/proveniencia.csv`. Ambiente da coleta: Debian GNU/Linux 13 (trixie) em x86_64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.10 1 Dec 2026.

| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IPU6 | 14 | 0,81 | 4.374 | 35.910 | 3,98 (3,97–3,99) | 5,50 (5,48–5,52) | 1,38 |
| NVIDIA e ZFS | 5+2 | 36,45 | 5.624 | 17.955 | 26,60 (26,55–26,71) | 27,21 (27,13–27,28) | 1,02 |
| IPU6, NVIDIA e ZFS | 14+5+2 | 37,26 | 9.998 | 53.865 | 30,55 (30,45–30,60) | 32,66 (32,59–32,80) | 1,07 |

Em pacotes com binários grandes (NVIDIA + ZFS, 36,45 MB), o tempo nas duas rotas é dominado pelo SHA-256 dos próprios módulos `.ko` (~26,6 ms). Isso evidencia que a principal contribuição da arquitetura em pacotes reais não está em economizar frações de milissegundo na verificação, mas na camada de autorização por componente/nome ELF, admissão pré-carga, anti-rollback, defesa contra congelamento, revogação monotônica e na redução de assinaturas no HSM da distribuição (1 por versão de pacote).

## Memória e estado

Pico de memória residente do processo do medidor com 16 pacotes de 10 módulos (inclui árvore principal, entradas e `libcrypto`). No formato `AMES` v3, ambas as rotas usam registros fixos de 76 bytes por árvore (com comprovante zerado na linha de base), resultando no mesmo tamanho de estado.

| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |
| ---: | --- | ---: | ---: |
| 44 | Por pacote | 8,95 | 3.874 |
| 44 | Por módulo | 9,44 | 3.874 |
| 65 | Por pacote | 8,96 | 4.763 |
| 65 | Por módulo | 9,52 | 4.763 |
| 87 | Por pacote | 9,07 | 6.081 |
| 87 | Por módulo | 9,85 | 6.081 |

## Variante com endereços nos nós internos (`0x04`)

Razão entre o tempo da variante com endereços nos nós e o da variante padrão, nas medianas das 60 configurações da grade completa. Como os nós de 65 bytes (`0x02`) e 74 bytes (`0x04`) cabem igualmente em dois blocos SHA-256, o custo computacional é equivalente.

| Rota | Configurações | Mínima | Mediana | Máxima |
| --- | ---: | ---: | ---: | ---: |
| Por pacote | 60 | 0,96 | 1,00 | 1,01 |
| Por módulo | 60 | 0,95 | 1,00 | 1,02 |
