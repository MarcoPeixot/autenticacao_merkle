# Medições

Benchmark do verificador em C, conjuntos de teste e dados brutos. É a pasta da frente D.

| Arquivo | O que é | Gerado por |
| --- | --- | --- |
| `tamanhos-de-prova.csv` | Bytes de prova por módulo nas 12 configurações | `python3 -m tools.tamanhos_de_prova --gravar` |
| `conjuntos.csv` | Bytes de provas, manifestos, política, revogação e estado, por variante, configuração e conjunto ML-DSA, com um resumo das raízes | `python3 -m tools.conjuntos --gravar` |
| `medir.c` | Medidor ligado ao verificador de `verifier/` | (código) |
| `dados/` | Dados brutos da grade da S2, em `dados/`, e da comparação da S3, em `dados/s3/` | `tools.benchmark --gravar` e `tools.benchmark_s3` |
| `conjuntos/`, `build/` | Entradas geradas e executáveis, fora do git | `tools.conjuntos --arquivos`, `tools.benchmark --local` |

Os dois CSV de tamanhos são determinísticos e entram no `reproduzir.py`. A pasta `dados/` tem a primeira rodada completa, feita no Docker em 27/11/2026, e as tabelas dela estão em `docs/benchmark.md`. Esta grade é do desenho da S2, substituído pela comparação da S3 (abaixo). O verificador em C já passa nos vetores compartilhados de várias raízes (`vectors/varias-raizes.json`), o que foi cumprido em 04/12/2026.

## Conjuntos de teste

128, 1.024, 4.096 e 8.192 módulos, cada um dividido em 1, 4 e 16 árvores de mesmo tamanho. As escolhas abaixo são padrões e podem ser revistas pelo grupo.

- **Árvore 0, a principal.** Está no formato do patch, e a raiz dela vem da configuração íntegra. Com uma raiz só, o conjunto é o caso do patch.
- **Árvores 1 a R-1, as complementares.** Estão no formato de `spec/README.md`. A árvore `i` tem a autoridade `i` e o componente `i`, com versão 1, geração 1 e permissão 1. A política dá a cada autoridade só a própria árvore e o próprio componente. A tabela de revogação inicial exige geração mínima 1 de cada componente, então todo módulo é aceito.
- **Módulos.** Vêm de `ref/exemplos.py`, com índice global, e são os mesmos bytes da tabela de tamanhos de prova. Têm dezenas de bytes, então o tempo medido é o do esquema, não o do hash de um arquivo grande. Módulos do tamanho dos reais ficam para depois.
- **Variantes.** A `padrao` usa o manifesto de formato 1 e o nó do patch. A `enderecos` usa o formato 2, com árvore, nível e índice em cada nó complementar. Os tamanhos são iguais, e as raízes mudam.
- **ML-DSA.** São medidos os três conjuntos (44, 65 e 87), porque a escolha ainda está aberta.
- **Kernel compatível.** `SHA-256("kernel do benchmark")`.
- **Chaves e assinaturas.** As chaves saem de sementes fixas (`openssl genpkey -pkeyopt hexseed:…`) e a assinatura é determinística (`pkeyutl -pkeyopt deterministic:1`). As entradas saem iguais byte a byte em toda execução. São chaves de teste, não segredo.

`python3 -m tools.conjuntos --arquivos` grava as entradas em `bench/conjuntos/<variante>/<N>x<R>/`. Precisa de OpenSSL 3.5 ou mais novo, que vem da variável `OPENSSL`, do PATH ou do Homebrew. O `openssl` do macOS é o LibreSSL e não serve.

| Arquivo | Conteúdo |
| --- | --- |
| `raiz.bin` | Raiz principal: níveis em `u32` e hash |
| `kernel.bin` | Digest do kernel compatível |
| `casos.bin` | Um registro por módulo: árvore `u32`, componente `u32`, geração `u64`, tamanho `u32`, módulo, tamanho `u32`, prova |
| `ml-dsa-XX/politica.bin`, `revogacao.bin`, `manifesto-<árvore>.bin` | Metadados das árvores complementares, com R > 1 |

## Benchmark

```
python3 -m tools.benchmark                 # Debian 13 pelo Docker, resumo no terminal
python3 -m tools.benchmark --gravar        # também grava bench/dados/
python3 -m tools.tabelas_benchmark --gravar  # docs/benchmark.md, só a partir de bench/dados/
```

`tools.benchmark` faz quatro passos:

1. gera os conjuntos;
2. compila `medir.c` com o verificador, uma vez por variante (`-O2 -Wall -Wextra -Wpedantic`);
3. roda uma configuração por processo;
4. registra o ambiente: arquitetura, compilador, OpenSSL e sistema.

O ambiente oficial é o mesmo Debian 13 da comparação com o patch e da medição do ML-DSA. O repositório entra só para leitura, e tudo é gerado no `/tmp` do container.

`--local` roda na própria máquina. Serve para desenvolver: no macOS os tempos caem ao longo das rodadas, porque a frequência da CPU vai subindo. `--rodadas`, `--modulos`, `--raizes`, `--variantes` e `--ml-dsa` restringem a rodada.

### O que o medidor mede

Antes de medir, cada caso passa uma vez por cada operação e tem de ser aceito. Se algum não for, nada é medido. O estado é criado em memória com `iniciar_estado`. Uma verificação de cada árvore deixa a versão já aceita, e assim as rodadas não regravam o estado.

| Operação | O que cronometra | Por |
| --- | --- | --- |
| `principal` | `verificar_raiz_unica` | módulo da árvore principal |
| `caminho_complementar` | `verificar_prova_complementar`, só o caminho até a raiz do manifesto | módulo complementar |
| `manifesto` | Conferência ML-DSA do manifesto, como a de `verifier/mrauth.c` | árvore complementar |
| `complementar` | `verificar_complementar` inteiro, regras R2 a R8 | módulo complementar |

Cada operação tem uma passada de aquecimento e depois 30 rodadas. Uma rodada cronometra o lote inteiro, repetido até durar pelo menos 1 ms, e divide o tempo pelo número de itens. As tabelas usam a mediana e o intervalo interquartil.

A memória é o pico de memória residente de cada processo, com as entradas carregadas. No Linux ela vem do `VmHWM` de `/proc/self/status`, porque o `ru_maxrss` sobrevive ao `exec` e traria o pico do Python que chama o medidor. No macOS vem do `ru_maxrss`. Também ficam registrados os bytes das entradas e do estado. A medida inclui o processo e a libcrypto e deve ser revista com a frente C.

Os dados brutos de 27/11 medem a implementação que conferia ML-DSA a cada
módulo. A tabela inclui uma estimativa da conferência por raiz. Desde a S3,
a operação `complementar` deste medidor usa o comprovante já registrado
durante o provisionamento. A medição por lote abaixo inclui o custo da primeira
verificação de cada pacote.

### Dados brutos

| Arquivo | Colunas |
| --- | --- |
| `dados/verificador.csv` | `variante, modulos, raizes, ml_dsa, operacao, itens, repeticoes, rodada, microssegundos` |
| `dados/memoria.csv` | `variante, modulos, raizes, ml_dsa, pico_bytes, entradas_bytes, estado_bytes` |
| `dados/ambiente.txt` | Arquitetura, compilador, OpenSSL, sistema, rodadas, avisos ao compilar e máquina |

Com uma raiz só não há ML-DSA, e `ml_dsa` fica 0.

## Comparação da S3

A grade sintética mantém 4.230 módulos na árvore principal, a contagem
usada no plano para o Debian 13. As duas rotas complementares recebem os
mesmos módulos, kernel, autoridades, parâmetros ML-DSA, política e tabela de
revogação. Uma rota recebe manifesto e provas e a outra recebe declarações
individuais assinadas. Cada rota roda em um processo próprio.

```sh
python3 -m tools.benchmark_s3 --ml-dsa 44 --pacotes 1 --modulos-por-pacote 1,5 > piloto-s3.csv
python3 -m tools.benchmark_s3 --variantes padrao,enderecos --pacotes 1,2,4,8,16 \
  --modulos-por-pacote 1,2,5,10 > benchmark-s3.csv
```

O relatório tem uma linha por rodada e rota. O medidor provisiona a mesma
tabela antes de cronometrar e faz uma passada de aquecimento. Em cada rodada,
o lote parte de um estado em memória com versões vazias. O tempo do lote
inclui a verificação da árvore principal, a primeira assinatura de cada pacote
ou as assinaturas individuais e as atualizações de estado em memória. A coluna
`complementares_us` mede o trecho após a árvore principal. Geração, assinatura
e leitura dos arquivos ocorrem fora do cronômetro.

Os bytes de autenticação complementar somam manifestos e provas na rota por
pacote e as declarações assinadas na rota individual. O estado persistente
é contado à parte. O pico de RSS inclui o processo, as entradas, o estado e
a libcrypto, e aparece repetido nas linhas do mesmo processo. O CSV registra
arquitetura, compilador, OpenSSL e sistema.

### Cargas mistas e binários do Ubuntu

A opção `--carga` recebe o número de módulos de cada pacote, na ordem em que
eles serão verificados. A raiz principal sintética continua com 4.230 módulos.

```sh
python3 -m tools.benchmark_s3 --carga 2+5 --carga 1+2+5+10 --carga 14+5+2 > cargas-mistas.csv
```

O corpus real vem do Ubuntu 26.04 amd64 e fixa o kernel `7.0.0-43-generic`,
versão de pacote `7.0.0-43.43`. O script usa o snapshot de 29/11/2026,
confere o SHA-256 de cada `.deb` e gera `proveniencia.csv` com URLs, hashes,
contagens e bytes. A árvore principal contém os 6.901 arquivos de
`linux-modules-7.0.0-43-generic`. A imagem assinada do Ubuntu fornece
o digest de compatibilidade referenciado pelas duas rotas.

| Pacote complementar | Módulos |
| --- | ---: |
| Intel IPU6 (câmera) | 14 |
| NVIDIA 580 Open | 5 |
| OpenZFS | 2 |

Os arquivos `.ko` são descompactados, preservando os bytes que estavam dentro
da compressão do pacote. O verificador em espaço de usuário trata esses
binários amd64 como dados. A execução mede o custo criptográfico do
protótipo em Debian 13. A leitura, a descompressão e o carregamento no kernel
ficam fora do cronômetro. O cenário usa chaves ML-DSA de teste e uma árvore
complementar por pacote, inclusive quando a distribuição publica vários
pacotes usando sua própria infraestrutura de assinatura.

```sh
python3 -m tools.corpus_ubuntu_s3 bench/build/corpus-ubuntu-s3
python3 -m tools.benchmark_s3 --dados-reais bench/build/corpus-ubuntu-s3 \
  --ml-dsa 44 --pacote-real ipu6 > s3-ipu6.csv
python3 -m tools.benchmark_s3 --dados-reais bench/build/corpus-ubuntu-s3 \
  --ml-dsa 44 --pacote-real nvidia --pacote-real zfs > s3-nvidia-zfs.csv
python3 -m tools.benchmark_s3 --dados-reais bench/build/corpus-ubuntu-s3 \
  --ml-dsa 44 > s3-todos.csv
```

A preparação usa `curl`, `ar` e `zstd`. Cada cenário real roda 30 rodadas por
rota por padrão. O CSV registra a origem dos módulos, o SHA-256 da imagem e
o volume de binários por grupo. As métricas de autenticação continuam
separadas dos bytes dos módulos e do estado.

Na rodada local de 02/12/2026, o medidor rodou em Debian 13 aarch64. As tabelas e os gráficos saem só dos dados brutos, com `python3 -m tools.tabelas_s3 --gravar`, e estão em [`docs/benchmark-s3.md`](../docs/benchmark-s3.md). Em ML-DSA-44, o pacote do IPU6 (14 módulos) autentica com 4.366 bytes contra 35.798 da assinatura por módulo, e o trecho complementar leva 0,71 ms contra 2,17 ms. Com NVIDIA e ZFS, que somam 36,45 MB de binários, o tempo fica quase igual (21,8 ms contra 22,5 ms), porque as duas rotas precisam calcular o SHA-256 dos mesmos bytes. No tempo do lote completo, a árvore principal é a maior parcela.

Os resultados finais do artigo dependem de uma rodada com o verificador
atual, que já passa nos vetores compartilhados de várias raízes. A primeira
rodada de 27/11 fica registrada em `bench/dados/`.
