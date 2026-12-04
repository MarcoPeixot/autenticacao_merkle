# Comparação da S3: um manifesto por pacote contra uma assinatura por módulo

Gerado por `python3 -m tools.tabelas_s3 --gravar`, só a partir dos dados brutos de `bench/dados/s3/`, que saem de `tools/benchmark_s3.py`. O método está em `bench/README.md`.

As duas rotas recebem os mesmos módulos, o mesmo kernel (4.230 módulos na árvore principal), a mesma política e a mesma tabela de revogação, e passam pelas mesmas regras R2, R4, R5 e R6. A única diferença é a autenticação do pacote: a rota **por pacote** traz um manifesto assinado e uma prova por módulo, e confere a assinatura uma vez por pacote; a rota **por módulo** traz uma declaração assinada para cada módulo, e confere todas. O tempo é o do trecho complementar, sem a árvore principal. Os dados são de Debian GNU/Linux 13 (trixie) em aarch64, com cc (Debian 14.2.0-19) 14.2.0 e OpenSSL 3.5.9 29 Sep 2026.

## Bytes de autenticação

Os bytes somam os manifestos e as provas, na rota por pacote, e as declarações, na rota por módulo. O estado persistente é contado à parte. A razão não depende do número de pacotes, porque todos têm o mesmo tamanho. Um pacote de 1 módulo fica igual à assinatura por módulo (1,00 com ML-DSA-44), de 2 fica 2,0 vezes menor e de 5, 4,2 vezes.

| ML-DSA | Módulos por pacote | Por pacote (bytes) | Por módulo (bytes) | Razão |
| ---: | ---: | ---: | ---: | ---: |
| 44 | 1 | 2.554 | 2.557 | 1,0 |
| 44 | 2 | 2.590 | 5.114 | 2,0 |
| 44 | 5 | 3.018 | 12.785 | 4,2 |
| 44 | 10 | 3.838 | 25.570 | 6,7 |
| 65 | 1 | 3.443 | 3.446 | 1,0 |
| 65 | 2 | 3.479 | 6.892 | 2,0 |
| 65 | 5 | 3.907 | 17.230 | 4,4 |
| 65 | 10 | 4.727 | 34.460 | 7,3 |
| 87 | 1 | 4.761 | 4.764 | 1,0 |
| 87 | 2 | 4.797 | 9.528 | 2,0 |
| 87 | 5 | 5.225 | 23.820 | 4,6 |
| 87 | 10 | 6.045 | 47.640 | 7,9 |

![Bytes de autenticação por módulo](figuras/bytes-por-modulo.svg)

## Tempo do trecho complementar

Mediana das 30 rodadas e, entre parênteses, o primeiro e o terceiro quartil. A razão é o tempo por módulo dividido pelo tempo por pacote, nas medianas.

![Tempo com pacotes de 10 módulos](figuras/tempo-10-modulos.svg)

![Tempo com pacotes de 1 módulo](figuras/tempo-1-modulo.svg)

### ML-DSA-44, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,06 (0,06–0,06) | 0,06 (0,06–0,06) | 1,0 |
| 1 | 2 | 0,06 (0,06–0,06) | 0,12 (0,12–0,12) | 1,9 |
| 1 | 5 | 0,07 (0,07–0,07) | 0,30 (0,29–0,30) | 4,2 |
| 1 | 10 | 0,08 (0,08–0,08) | 0,59 (0,58–0,59) | 7,1 |
| 2 | 1 | 0,12 (0,12–0,12) | 0,12 (0,12–0,12) | 1,0 |
| 2 | 2 | 0,13 (0,12–0,13) | 0,24 (0,23–0,24) | 1,9 |
| 2 | 5 | 0,14 (0,14–0,14) | 0,59 (0,58–0,60) | 4,2 |
| 2 | 10 | 0,17 (0,17–0,18) | 1,19 (1,18–1,19) | 6,8 |
| 4 | 1 | 0,24 (0,24–0,25) | 0,24 (0,24–0,24) | 1,0 |
| 4 | 2 | 0,25 (0,25–0,25) | 0,48 (0,47–0,48) | 1,9 |
| 4 | 5 | 0,28 (0,28–0,28) | 1,15 (1,14–1,19) | 4,1 |
| 4 | 10 | 0,34 (0,33–0,34) | 2,38 (2,37–2,39) | 7,1 |
| 8 | 1 | 0,49 (0,48–0,49) | 0,48 (0,47–0,48) | 1,0 |
| 8 | 2 | 0,50 (0,50–0,51) | 0,96 (0,95–0,96) | 1,9 |
| 8 | 5 | 0,56 (0,56–0,57) | 2,37 (2,36–2,38) | 4,2 |
| 8 | 10 | 0,66 (0,66–0,66) | 4,74 (4,73–4,76) | 7,2 |
| 16 | 1 | 0,98 (0,97–0,98) | 0,92 (0,92–0,95) | 0,9 |
| 16 | 2 | 1,01 (1,01–1,01) | 1,90 (1,90–1,91) | 1,9 |
| 16 | 5 | 1,13 (1,12–1,13) | 4,74 (4,73–4,75) | 4,2 |
| 16 | 10 | 1,33 (1,32–1,34) | 9,48 (9,46–9,50) | 7,1 |

### ML-DSA-65, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,09 (0,09–0,09) | 0,09 (0,09–0,09) | 1,0 |
| 1 | 2 | 0,09 (0,09–0,10) | 0,18 (0,17–0,18) | 1,9 |
| 1 | 5 | 0,10 (0,10–0,10) | 0,44 (0,43–0,45) | 4,3 |
| 1 | 10 | 0,12 (0,11–0,12) | 0,89 (0,88–0,90) | 7,5 |
| 2 | 1 | 0,18 (0,18–0,18) | 0,18 (0,17–0,18) | 1,0 |
| 2 | 2 | 0,19 (0,18–0,19) | 0,35 (0,35–0,36) | 1,9 |
| 2 | 5 | 0,21 (0,20–0,21) | 0,89 (0,88–0,89) | 4,3 |
| 2 | 10 | 0,24 (0,23–0,24) | 1,77 (1,76–1,77) | 7,5 |
| 4 | 1 | 0,37 (0,36–0,37) | 0,36 (0,35–0,36) | 1,0 |
| 4 | 2 | 0,37 (0,37–0,37) | 0,71 (0,71–0,71) | 1,9 |
| 4 | 5 | 0,41 (0,40–0,41) | 1,77 (1,77–1,78) | 4,4 |
| 4 | 10 | 0,47 (0,46–0,47) | 3,54 (3,52–3,55) | 7,5 |
| 8 | 1 | 0,73 (0,72–0,73) | 0,71 (0,71–0,72) | 1,0 |
| 8 | 2 | 0,75 (0,74–0,75) | 1,42 (1,42–1,44) | 1,9 |
| 8 | 5 | 0,82 (0,81–0,82) | 3,57 (3,55–3,57) | 4,4 |
| 8 | 10 | 0,94 (0,93–0,94) | 7,09 (7,07–7,11) | 7,6 |
| 16 | 1 | 1,47 (1,45–1,48) | 1,42 (1,41–1,42) | 1,0 |
| 16 | 2 | 1,49 (1,48–1,49) | 2,83 (2,83–2,84) | 1,9 |
| 16 | 5 | 1,64 (1,64–1,65) | 7,10 (7,09–7,12) | 4,3 |
| 16 | 10 | 1,88 (1,88–1,89) | 14,21 (14,17–14,28) | 7,6 |

### ML-DSA-87, variante padrão

| Pacotes | Módulos por pacote | Por pacote (ms) | Por módulo (ms) | Razão |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 0,14 (0,13–0,14) | 0,14 (0,13–0,14) | 1,0 |
| 1 | 2 | 0,14 (0,14–0,14) | 0,27 (0,27–0,27) | 1,9 |
| 1 | 5 | 0,15 (0,15–0,16) | 0,68 (0,67–0,69) | 4,4 |
| 1 | 10 | 0,17 (0,16–0,17) | 1,36 (1,33–1,37) | 8,0 |
| 2 | 1 | 0,28 (0,28–0,28) | 0,27 (0,27–0,28) | 1,0 |
| 2 | 2 | 0,29 (0,28–0,29) | 0,52 (0,52–0,54) | 1,8 |
| 2 | 5 | 0,31 (0,30–0,31) | 1,37 (1,36–1,38) | 4,5 |
| 2 | 10 | 0,34 (0,34–0,34) | 2,72 (2,71–2,72) | 8,0 |
| 4 | 1 | 0,56 (0,55–0,56) | 0,55 (0,54–0,55) | 1,0 |
| 4 | 2 | 0,57 (0,57–0,57) | 1,10 (1,09–1,10) | 1,9 |
| 4 | 5 | 0,61 (0,61–0,61) | 2,73 (2,73–2,75) | 4,5 |
| 4 | 10 | 0,69 (0,68–0,69) | 5,45 (5,44–5,48) | 7,9 |
| 8 | 1 | 1,12 (1,11–1,12) | 1,09 (1,09–1,10) | 1,0 |
| 8 | 2 | 1,14 (1,14–1,15) | 2,19 (2,18–2,21) | 1,9 |
| 8 | 5 | 1,20 (1,19–1,23) | 5,46 (5,44–5,47) | 4,5 |
| 8 | 10 | 1,38 (1,37–1,39) | 10,89 (10,87–10,91) | 7,9 |
| 16 | 1 | 2,24 (2,23–2,25) | 2,18 (2,18–2,19) | 1,0 |
| 16 | 2 | 2,28 (2,27–2,28) | 4,37 (4,35–4,40) | 1,9 |
| 16 | 5 | 2,46 (2,45–2,47) | 10,92 (10,90–10,94) | 4,4 |
| 16 | 10 | 2,74 (2,73–2,75) | 21,84 (21,81–21,86) | 8,0 |

## Cargas mistas

Pacotes de tamanhos diferentes, verificados na ordem em que aparecem. Os módulos são sintéticos.

| Carga (módulos por pacote) | ML-DSA | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) | Razão do tempo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1+2+5+10 | 44 | 12.000 | 46.026 | 0,55 (0,54–0,55) | 2,09 (2,09–2,09) | 3,8 |
| 1+2+5+10 | 65 | 15.556 | 62.028 | 0,79 (0,79–0,79) | 3,12 (3,12–3,13) | 4,0 |
| 1+2+5+10 | 87 | 20.828 | 85.752 | 1,18 (1,18–1,19) | 4,80 (4,79–4,80) | 4,1 |
| 14+5+2 | 44 | 9.974 | 53.697 | 0,44 (0,44–0,45) | 2,44 (2,44–2,44) | 5,5 |
| 14+5+2 | 65 | 12.641 | 72.366 | 0,64 (0,63–0,64) | 3,64 (3,64–3,64) | 5,7 |
| 14+5+2 | 87 | 16.595 | 100.044 | 0,94 (0,94–0,94) | 5,61 (5,60–5,62) | 6,0 |
| 2+5 | 44 | 5.608 | 17.899 | 0,26 (0,26–0,27) | 0,82 (0,81–0,82) | 3,1 |
| 2+5 | 65 | 7.386 | 24.122 | 0,39 (0,38–0,39) | 1,21 (1,21–1,22) | 3,1 |
| 2+5 | 87 | 10.022 | 33.348 | 0,58 (0,58–0,58) | 1,87 (1,87–1,87) | 3,2 |

## Pacotes reais do Ubuntu

O corpus fixa o kernel `7.0.0-43-generic` do Ubuntu 26.04 amd64. A árvore principal tem os 6.901 módulos do pacote `linux-modules`, e cada pacote complementar é uma árvore. A origem e o SHA-256 de cada `.deb` estão em `bench/dados/s3/proveniencia.csv`. O tempo inclui o SHA-256 dos binários em ambas as rotas.

| Pacotes | Módulos por pacote | Binários (MB) | Por pacote (bytes) | Por módulo (bytes) | Por pacote (ms) | Por módulo (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| IPU6 | 14 | 0,81 | 4.366 | 35.798 | 0,71 (0,70–0,73) | 2,17 (2,16–2,20) |
| NVIDIA e ZFS | 5+2 | 36,45 | 5.608 | 17.899 | 21,82 (21,80–21,83) | 22,54 (22,41–23,21) |
| IPU6, NVIDIA e ZFS | 14+5+2 | 37,26 | 9.974 | 53.697 | 22,48 (22,46–22,50) | 24,53 (24,51–24,55) |

![Bytes de autenticação nos pacotes reais](figuras/pacotes-reais-bytes.svg)

![Tempo nos pacotes reais](figuras/pacotes-reais-tempo.svg)

## Memória e estado

Pico de memória residente do processo do medidor, com 16 pacotes de 10 módulos. Inclui a árvore principal, as entradas e a libcrypto, e por isso é quase igual nas duas rotas. O estado final é o que o verificador grava.

| ML-DSA | Rota | Pico de memória (MiB) | Estado final (bytes) |
| ---: | --- | ---: | ---: |
| 44 | Por pacote | 8,44 | 3.858 |
| 44 | Por módulo | 8,75 | 3.346 |
| 65 | Por pacote | 8,48 | 4.747 |
| 65 | Por módulo | 8,94 | 4.235 |
| 87 | Por pacote | 8,57 | 6.065 |
| 87 | Por módulo | 9,19 | 5.553 |

## Variante com endereços

Razão entre o tempo da variante com endereços nos nós e o da padrão, nas medianas de todas as configurações da grade.

| Rota | Configurações | Mínima | Mediana | Máxima |
| --- | ---: | ---: | ---: | ---: |
| Por pacote | 60 | 0,96 | 1,01 | 1,03 |
| Por módulo | 60 | 0,99 | 1,00 | 1,04 |
