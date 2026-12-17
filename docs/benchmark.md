# Benchmark: manifesto por pacote × assinatura por módulo

Gerado por `python3 -m tools.tabelas_benchmark --gravar`, exclusivamente a partir dos dados brutos de `bench/dados/` produzidos por `tools/benchmark.py`. O método está em `bench/README.md`, e o desenho antigo da S2 (divisão igual entre árvores) foi movido para `historico/s2/`.

As duas rotas recebem os mesmos módulos ELF, o mesmo kernel fixo (4.230 módulos na árvore principal), a mesma política `AMPO` (v2 nas medições de `bench/dados/`: lista de nomes ELF e máscara de admissão; a v3 acrescentou os padrões de alias depois, ver `bench/README.md`), a mesma tabela de revogação `AMRV` com expiração e o mesmo relógio. A única diferença é a autenticação do pacote: a rota **por pacote** usa um manifesto `AMMF` assinado e uma prova de Merkle por módulo (conferindo ML-DSA uma vez por pacote via comprovante no estado); a rota **por módulo** usa uma declaração `AMMS` assinada e verificada para cada módulo. Os dados sintéticos e mistos são da especificação v2 em Debian GNU/Linux 13 (trixie) em x86_64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.10 1 Dec 2026.

## Ponto de equilíbrio e bytes de autenticação

Os bytes somam manifestos e provas na rota por pacote contra declarações assinadas na rota por módulo (o estado persistente `AMES` v3 é contado à parte). Como o custo fixo de um manifesto (`106 + |sig|`) difere apenas 39 bytes de uma declaração individual (`145 + |sig|`), e uma prova de 1 folha custa 36 bytes:

- **n = 1 módulo por pacote:** empate em bytes (`1,00×` em ML-DSA-44) e leve vantagem da assinatura direta em tempo (`0,98×` com 16 pacotes), porque a rota por pacote também calcula o caminho de 1 nível e o comprovante no estado;
- **n ≥ 2 módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes (`1,97×`) e do tempo (`1,84×` com 16 pacotes), atingindo `6,67×` em bytes e `6,42×` em tempo com 10 módulos por pacote em ML-DSA-44 — além de exigir apenas **1 assinatura ML-DSA no HSM da distribuição por versão do pacote**, em vez de `n`.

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
| 1 | 1 | 0,09 (0,09–0,09) | 0,09 (0,09–0,10) | 1,03 |
| 1 | 2 | 0,10 (0,10–0,10) | 0,18 (0,18–0,18) | 1,87 |
| 1 | 5 | 0,10 (0,10–0,11) | 0,43 (0,43–0,45) | 4,18 |
| 1 | 10 | 0,13 (0,13–0,13) | 0,93 (0,93–0,94) | 7,01 |
| 2 | 1 | 0,19 (0,19–0,20) | 0,19 (0,18–0,19) | 0,99 |
| 2 | 2 | 0,20 (0,19–0,20) | 0,37 (0,37–0,37) | 1,88 |
| 2 | 5 | 0,22 (0,21–0,22) | 0,90 (0,88–0,93) | 4,15 |
| 2 | 10 | 0,25 (0,25–0,26) | 1,72 (1,72–1,73) | 6,81 |
| 4 | 1 | 0,36 (0,35–0,37) | 0,35 (0,34–0,35) | 0,97 |
| 4 | 2 | 0,37 (0,37–0,37) | 0,70 (0,69–0,71) | 1,88 |
| 4 | 5 | 0,42 (0,42–0,45) | 1,73 (1,72–1,74) | 4,07 |
| 4 | 10 | 0,51 (0,50–0,51) | 3,48 (3,46–3,51) | 6,84 |
| 8 | 1 | 0,71 (0,71–0,72) | 0,69 (0,69–0,70) | 0,97 |
| 8 | 2 | 0,74 (0,73–0,74) | 1,38 (1,38–1,39) | 1,87 |
| 8 | 5 | 0,84 (0,84–0,84) | 3,45 (3,45–3,46) | 4,11 |
| 8 | 10 | 1,04 (1,04–1,04) | 6,95 (6,93–7,05) | 6,68 |
| 16 | 1 | 1,42 (1,41–1,42) | 1,38 (1,38–1,39) | 0,98 |
| 16 | 2 | 1,51 (1,50–1,51) | 2,77 (2,77–2,79) | 1,84 |
| 16 | 5 | 1,71 (1,70–1,71) | 7,19 (7,12–7,25) | 4,22 |
| 16 | 10 | 2,18 (2,17–2,19) | 13,99 (13,98–14,01) | 6,42 |

### ML-DSA-65, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,14 (0,14–0,14) | 0,14 (0,14–0,14) | 0,98 |
| 1 | 2 | 0,14 (0,14–0,15) | 0,27 (0,27–0,28) | 1,91 |
| 1 | 5 | 0,16 (0,16–0,16) | 0,70 (0,69–0,70) | 4,34 |
| 1 | 10 | 0,19 (0,19–0,19) | 1,41 (1,40–1,43) | 7,48 |
| 2 | 1 | 0,28 (0,28–0,29) | 0,28 (0,28–0,28) | 0,99 |
| 2 | 2 | 0,29 (0,29–0,30) | 0,56 (0,55–0,56) | 1,89 |
| 2 | 5 | 0,30 (0,30–0,31) | 1,34 (1,31–1,36) | 4,43 |
| 2 | 10 | 0,36 (0,35–0,36) | 2,68 (2,60–2,77) | 7,51 |
| 4 | 1 | 0,54 (0,53–0,54) | 0,52 (0,52–0,53) | 0,98 |
| 4 | 2 | 0,58 (0,57–0,58) | 1,09 (1,09–1,10) | 1,89 |
| 4 | 5 | 0,62 (0,61–0,63) | 2,75 (2,75–2,76) | 4,46 |
| 4 | 10 | 0,73 (0,72–0,75) | 5,21 (5,20–5,22) | 7,13 |
| 8 | 1 | 1,08 (1,06–1,10) | 1,04 (1,04–1,05) | 0,97 |
| 8 | 2 | 1,11 (1,10–1,11) | 2,14 (2,11–2,18) | 1,94 |
| 8 | 5 | 1,22 (1,21–1,22) | 5,20 (5,19–5,22) | 4,28 |
| 8 | 10 | 1,44 (1,44–1,44) | 10,43 (10,42–10,49) | 7,23 |
| 16 | 1 | 2,13 (2,13–2,15) | 2,09 (2,08–2,11) | 0,98 |
| 16 | 2 | 2,21 (2,21–2,21) | 4,22 (4,18–4,37) | 1,91 |
| 16 | 5 | 2,47 (2,47–2,50) | 10,78 (10,63–10,94) | 4,36 |
| 16 | 10 | 3,01 (3,00–3,04) | 21,09 (21,05–21,36) | 7,02 |

### ML-DSA-87, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,22 (0,21–0,22) | 0,21 (0,21–0,21) | 0,97 |
| 1 | 2 | 0,22 (0,22–0,22) | 0,42 (0,41–0,42) | 1,90 |
| 1 | 5 | 0,24 (0,24–0,24) | 1,08 (1,08–1,08) | 4,45 |
| 1 | 10 | 0,27 (0,27–0,28) | 2,16 (2,15–2,17) | 7,96 |
| 2 | 1 | 0,44 (0,43–0,44) | 0,43 (0,43–0,44) | 0,98 |
| 2 | 2 | 0,44 (0,43–0,45) | 0,85 (0,84–0,85) | 1,90 |
| 2 | 5 | 0,45 (0,45–0,46) | 2,08 (2,03–2,11) | 4,61 |
| 2 | 10 | 0,52 (0,51–0,53) | 4,01 (4,00–4,01) | 7,76 |
| 4 | 1 | 0,82 (0,82–0,85) | 0,81 (0,81–0,82) | 0,99 |
| 4 | 2 | 0,86 (0,84–0,88) | 1,61 (1,60–1,62) | 1,88 |
| 4 | 5 | 0,96 (0,94–0,97) | 4,16 (4,12–4,18) | 4,32 |
| 4 | 10 | 1,03 (1,02–1,06) | 8,06 (8,04–8,14) | 7,85 |
| 8 | 1 | 1,63 (1,62–1,63) | 1,60 (1,60–1,60) | 0,99 |
| 8 | 2 | 1,70 (1,67–1,72) | 3,20 (3,20–3,21) | 1,88 |
| 8 | 5 | 1,81 (1,81–1,81) | 8,04 (8,03–8,05) | 4,45 |
| 8 | 10 | 2,07 (2,07–2,09) | 16,01 (15,99–16,06) | 7,73 |
| 16 | 1 | 3,27 (3,26–3,28) | 3,20 (3,20–3,22) | 0,98 |
| 16 | 2 | 3,47 (3,44–3,48) | 6,41 (6,40–6,43) | 1,85 |
| 16 | 5 | 3,72 (3,66–3,79) | 16,03 (16,00–16,06) | 4,31 |
| 16 | 10 | 4,28 (4,26–4,36) | 32,53 (32,33–32,81) | 7,60 |

## Cargas mistas

Pacotes ELF sintéticos de tamanhos heterogêneos, verificados na ordem indicada.

| Carga (módulos por pacote) | ML-DSA | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1+2+5+10 | 44 | 12.032 | 46.170 | 0,41 (0,41–0,42) | 1,56 (1,56–1,57) | 3,78 |
| 1+2+5+10 | 65 | 15.588 | 62.172 | 0,64 (0,63–0,65) | 2,49 (2,47–2,50) | 3,91 |
| 1+2+5+10 | 87 | 20.860 | 85.896 | 0,91 (0,90–0,92) | 3,63 (3,62–3,66) | 3,98 |
| 14+5+2 | 44 | 9.998 | 53.865 | 0,34 (0,34–0,34) | 1,81 (1,81–1,82) | 5,37 |
| 14+5+2 | 65 | 12.665 | 72.534 | 0,49 (0,48–0,49) | 2,75 (2,75–2,78) | 5,66 |
| 14+5+2 | 87 | 16.619 | 100.212 | 0,71 (0,71–0,72) | 4,23 (4,22–4,24) | 5,92 |
| 2+5 | 44 | 5.624 | 17.955 | 0,20 (0,19–0,20) | 0,61 (0,60–0,61) | 3,09 |
| 2+5 | 65 | 7.402 | 24.178 | 0,30 (0,30–0,30) | 0,92 (0,91–0,93) | 3,11 |
| 2+5 | 87 | 10.038 | 33.404 | 0,44 (0,44–0,45) | 1,44 (1,42–1,46) | 3,28 |

## Pacotes reais do Ubuntu 26.04

Corpus fixo do kernel `7.0.0-43-generic` (`amd64`), com 6.901 módulos na árvore principal (`linux-modules`) e três pacotes complementares reais: IPU6 (14 módulos, 0,81 MB), NVIDIA 580 Open (5 módulos, 25,74 MB) e OpenZFS (2 módulos, 10,71 MB). A proveniência e o SHA-256 de cada `.deb` estão em `bench/dados/proveniencia.csv`. Ambiente da coleta: Debian GNU/Linux 13 (trixie) em x86_64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.10 1 Dec 2026.

| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IPU6 | 14 | 0,81 | 4.374 | 35.910 | 1,76 (1,71–1,80) | 2,84 (2,75–2,91) | 1,62 |
| NVIDIA e ZFS | 5+2 | 36,45 | 5.624 | 17.955 | 17,69 (17,61–18,38) | 17,98 (17,87–18,27) | 1,02 |
| IPU6, NVIDIA e ZFS | 14+5+2 | 37,26 | 9.998 | 53.865 | 19,01 (18,93–19,15) | 20,47 (20,40–20,73) | 1,08 |

Em pacotes com binários grandes (NVIDIA + ZFS, 36,45 MB), o tempo nas duas rotas é dominado pelo SHA-256 dos próprios módulos `.ko` (~17,7 ms). Isso evidencia que a principal contribuição da arquitetura em pacotes reais não está em economizar frações de milissegundo na verificação, mas na camada de autorização por componente/nome ELF, admissão pré-carga, anti-rollback, defesa contra congelamento, revogação monotônica e na redução de assinaturas no HSM da distribuição (1 por versão de pacote).

## Memória e estado

Pico de memória residente do processo do medidor com 16 pacotes de 10 módulos (inclui árvore principal, entradas e `libcrypto`). No formato `AMES` v3, ambas as rotas usam registros fixos de 76 bytes por árvore (com comprovante zerado na linha de base), resultando no mesmo tamanho de estado.

| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |
| ---: | --- | ---: | ---: |
| 44 | Por pacote | 9,41 | 3.874 |
| 44 | Por módulo | 9,64 | 3.874 |
| 65 | Por pacote | 9,30 | 4.763 |
| 65 | Por módulo | 9,81 | 4.763 |
| 87 | Por pacote | 9,47 | 6.081 |
| 87 | Por módulo | 10,10 | 6.081 |

## Variante com endereços nos nós internos (`0x04`)

Razão entre o tempo da variante com endereços nos nós e o da variante padrão, nas medianas das 60 configurações da grade completa. Como os nós de 65 bytes (`0x02`) e 74 bytes (`0x04`) cabem igualmente em dois blocos SHA-256, o custo computacional é equivalente.

| Rota | Configurações | Mínima | Mediana | Máxima |
| --- | ---: | ---: | ---: | ---: |
| Por pacote | 60 | 0,93 | 1,00 | 1,06 |
| Por módulo | 60 | 0,91 | 1,00 | 1,06 |
