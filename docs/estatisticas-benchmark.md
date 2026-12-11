# Estatísticas do benchmark

Gerado por `python3 -m tools.estatisticas_benchmark --gravar` a partir de `bench/dados/`. O IC de 95% da razão do tempo é um bootstrap percentil com 10.000 reamostragens de cada rota em separado (as rodadas das duas rotas não formam pares), com semente fixa. O coeficiente de variação (CV) usa o desvio-padrão amostral; rodada lenta é a que passa de Q3 + 3·(Q3 − Q1). O modelo linear é t = αP + βM, com P pacotes e M módulos, ajustado por mínimos quadrados sem intercepto às 20 medianas de cada rota e conjunto.

## Grade com 16 pacotes

Tempo do trecho complementar em ms, mediana (Q1–Q3) de 30 rodadas.

| ML-DSA | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão [IC 95%] |
| ---: | ---: | ---: | ---: | ---: |
| 44 | 1 | 1,42 (1,41–1,42) | 1,38 (1,38–1,39) | 0,98 [0,97; 0,98] |
| 44 | 2 | 1,51 (1,50–1,51) | 2,77 (2,77–2,79) | 1,84 [1,84; 1,85] |
| 44 | 5 | 1,71 (1,70–1,71) | 7,19 (7,12–7,25) | 4,22 [4,19; 4,23] |
| 44 | 10 | 2,18 (2,17–2,19) | 13,99 (13,98–14,01) | 6,42 [6,40; 6,44] |
| 65 | 1 | 2,13 (2,13–2,15) | 2,09 (2,08–2,11) | 0,98 [0,98; 0,99] |
| 65 | 2 | 2,21 (2,21–2,21) | 4,22 (4,18–4,37) | 1,91 [1,90; 1,96] |
| 65 | 5 | 2,47 (2,47–2,50) | 10,78 (10,63–10,94) | 4,36 [4,30; 4,41] |
| 65 | 10 | 3,01 (3,00–3,04) | 21,09 (21,05–21,36) | 7,02 [6,99; 7,05] |
| 87 | 1 | 3,27 (3,26–3,28) | 3,20 (3,20–3,22) | 0,98 [0,98; 0,98] |
| 87 | 2 | 3,47 (3,44–3,48) | 6,41 (6,40–6,43) | 1,85 [1,84; 1,86] |
| 87 | 5 | 3,72 (3,66–3,79) | 16,03 (16,00–16,06) | 4,31 [4,25; 4,37] |
| 87 | 10 | 4,28 (4,26–4,36) | 32,53 (32,33–32,81) | 7,60 [7,52; 7,66] |

## Variabilidade nas 60 configurações da grade

- Largura do IC de 95% da razão, relativa à razão: mediana de 1,9% e máxima de 6,4%.
- Com 1 módulo por pacote, o IC fica inteiro abaixo de 1 em 12 das 15 configurações.
- CV das 120 séries: mediana de 1,65% e máximo de 24,3%.

Séries com CV acima de 5%:

| ML-DSA | Pacotes | Módulos por pacote | Rota | CV | Rodadas lentas |
| ---: | ---: | ---: | --- | ---: | ---: |
| 44 | 4 | 5 | Por pacote | 24,3% | 3 |
| 44 | 8 | 1 | Por pacote | 24,3% | 4 |
| 65 | 16 | 5 | Por módulo | 22,9% | 1 |
| 44 | 16 | 1 | Por pacote | 18,3% | 2 |
| 44 | 2 | 5 | Por módulo | 13,5% | 1 |
| 44 | 2 | 2 | Por pacote | 9,1% | 2 |
| 87 | 16 | 10 | Por pacote | 8,6% | 4 |
| 87 | 4 | 10 | Por pacote | 6,0% | 1 |
| 87 | 1 | 1 | Por pacote | 5,9% | 1 |
| 44 | 16 | 2 | Por pacote | 5,6% | 1 |
| 44 | 1 | 1 | Por pacote | 5,3% | 1 |
| 87 | 2 | 10 | Por pacote | 5,2% | 1 |

## Cargas mistas e pacotes reais

| Carga | ML-DSA | Por pacote (ms) | Por módulo (ms) | Razão [IC 95%] |
| --- | ---: | ---: | ---: | ---: |
| 2 pacotes de 2+5 | 44 | 0,20 (0,19–0,20) | 0,61 (0,60–0,61) | 3,09 [3,06; 3,12] |
| 3 pacotes de 14+5+2 | 44 | 0,34 (0,34–0,34) | 1,81 (1,81–1,82) | 5,37 [5,32; 5,39] |
| 4 pacotes de 1+2+5+10 | 44 | 0,41 (0,41–0,42) | 1,56 (1,56–1,57) | 3,78 [3,76; 3,81] |
| 2 pacotes de 2+5 | 65 | 0,30 (0,30–0,30) | 0,92 (0,91–0,93) | 3,11 [3,06; 3,14] |
| 3 pacotes de 14+5+2 | 65 | 0,49 (0,48–0,49) | 2,75 (2,75–2,78) | 5,66 [5,63; 5,71] |
| 4 pacotes de 1+2+5+10 | 65 | 0,64 (0,63–0,65) | 2,49 (2,47–2,50) | 3,91 [3,85; 3,93] |
| 2 pacotes de 2+5 | 87 | 0,44 (0,44–0,45) | 1,44 (1,42–1,46) | 3,28 [3,22; 3,31] |
| 3 pacotes de 14+5+2 | 87 | 0,71 (0,71–0,72) | 4,23 (4,22–4,24) | 5,92 [5,89; 5,94] |
| 4 pacotes de 1+2+5+10 | 87 | 0,91 (0,90–0,92) | 3,63 (3,62–3,66) | 3,98 [3,95; 4,03] |
| IPU6 | 44 | 1,76 (1,71–1,80) | 2,84 (2,75–2,91) | 1,62 [1,56; 1,65] |
| NVIDIA e ZFS | 44 | 17,69 (17,61–18,38) | 17,98 (17,87–18,27) | 1,02 [0,99; 1,02] |
| IPU6, NVIDIA e ZFS | 44 | 19,01 (18,93–19,15) | 20,47 (20,40–20,73) | 1,08 [1,07; 1,08] |

## Modelo linear do custo

α é o custo por pacote e β o custo por módulo, em µs. O teto é o limite da razão do tempo quando os pacotes têm muitos módulos pequenos: β por módulo / β por pacote.

| ML-DSA | α por pacote | β por pacote | R² | α por módulo | β por módulo | R² | Teto |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 44 | 83,1 | 5,05 | 0,9992 | 0,8 | 87,49 | 0,9998 | 17,3 |
| 65 | 126,7 | 5,85 | 0,9995 | 3,3 | 131,58 | 0,9998 | 22,5 |
| 87 | 199,9 | 6,52 | 0,9995 | -4,9 | 202,90 | 0,9999 | 31,1 |

Diferença entre as rotas nos pacotes reais, prevista pelo modelo da grade e medida:

| Pacotes | ML-DSA | Prevista (ms) | Medida (ms) |
| --- | ---: | ---: | ---: |
| IPU6 | 44 | 1,07 | 1,08 |
| NVIDIA e ZFS | 44 | 0,41 | 0,29 |
| IPU6, NVIDIA e ZFS | 44 | 1,48 | 1,46 |

## Rodada anterior

Dados de `bench/dados/rodada-anterior/`: execução de 10/12/2026 (commit `965c230`), numa VM Intel Xeon Platinum 8573C e com o verificador anterior às correções. O fator é a mediana anterior sobre a atual, rota a rota.

| Dados | Séries | Fator mínimo | Fator máximo |
| --- | ---: | ---: | ---: |
| Grade | 120 | 1,30 | 1,58 |
| Pacotes reais | 6 | 1,50 | 2,26 |

Com 16 pacotes, as razões do tempo variaram no máximo 7,0% entre as duas rodadas (12 configurações).
