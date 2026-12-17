# Tamanhos dos objetos e conjuntos de teste

Gerado por `python3 -m tools.conjuntos --gravar`. Os tamanhos refletem os formatos atuais de `spec/README.md` (`AMMF` de 106 bytes assinados, `AMMS` de 145 bytes assinados, `AMPO` v3 com lista de nomes ELF e padrões de alias por componente, `AMRV` com expiração e `AMES` v3 com relógio monotônico e comprovante de 32 bytes). Os dados completos estão em `bench/conjuntos.csv`.

## Bytes de autenticação por pacote (ponto de equilíbrio em n = 2)

Comparação para 1 pacote complementar entre um manifesto + provas de Merkle e uma declaração `AMMS` assinada por módulo. Com 1 módulo as rotas empatam (`1,00×`); a partir de 2 módulos por pacote a rota por pacote já reduz os bytes de autenticação quase pela metade (`1,97×` em ML-DSA-44).

| ML-DSA | Módulos por pacote | Profundidade | Prova (bytes) | Por pacote (bytes) | Por módulo (bytes) | Razão (módulo ÷ pacote) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 44 | 1 | 1 | 36 | 2.562 | 2.565 | 1,00 |
| 44 | 2 | 1 | 36 | 2.598 | 5.130 | 1,97 |
| 44 | 5 | 3 | 100 | 3.026 | 12.825 | 4,24 |
| 44 | 10 | 4 | 132 | 3.846 | 25.650 | 6,67 |
| 65 | 1 | 1 | 36 | 3.451 | 3.454 | 1,00 |
| 65 | 2 | 1 | 36 | 3.487 | 6.908 | 1,98 |
| 65 | 5 | 3 | 100 | 3.915 | 17.270 | 4,41 |
| 65 | 10 | 4 | 132 | 4.735 | 34.540 | 7,29 |
| 87 | 1 | 1 | 36 | 4.769 | 4.772 | 1,00 |
| 87 | 2 | 1 | 36 | 4.805 | 9.544 | 1,99 |
| 87 | 5 | 3 | 100 | 5.233 | 23.860 | 4,56 |
| 87 | 10 | 4 | 132 | 6.053 | 47.720 | 7,88 |

## Metadados locais na máquina (pacotes de 5 módulos)

Política `AMPO` v3 (incluindo os nomes canônicos ELF de cada pacote), tabela de revogação `AMRV` e estado `AMES` v3 depois de aceitar todas as árvores. A variante com endereços nos nós internos tem exatamente os mesmos tamanhos.

| Pacotes | Módulos/pacote | ML-DSA | Manifesto (cada) | Política AMPO v3 | Revogação AMRV | Estado AMES v3 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5 | 44 | 2.526 | 2.733 | 2.457 | 2.554 |
| 1 | 5 | 65 | 3.415 | 4.013 | 3.346 | 3.443 |
| 1 | 5 | 87 | 4.733 | 5.293 | 4.664 | 4.761 |
| 4 | 5 | 44 | 2.526 | 6.930 | 2.493 | 2.818 |
| 4 | 5 | 65 | 3.415 | 10.130 | 3.382 | 3.707 |
| 4 | 5 | 87 | 4.733 | 13.330 | 4.700 | 5.025 |
| 16 | 5 | 44 | 2.526 | 23.753 | 2.637 | 3.874 |
| 16 | 5 | 65 | 3.415 | 34.633 | 3.526 | 4.763 |
| 16 | 5 | 87 | 4.733 | 45.513 | 4.844 | 6.081 |

Para referência, tamanho bruto de uma assinatura ML-DSA (FIPS 204), em bytes: ML-DSA-44: 2.420, ML-DSA-65: 3.309, ML-DSA-87: 4.627.
