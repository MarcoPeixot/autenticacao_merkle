# Medições e benchmark

Benchmark pareado do verificador em C (`verifier/`), tamanhos dos formatos e
dados brutos. O desenho antigo da Sprint 2 (divisão igual entre árvores) foi
arquivado em [`historico/s2/`](../historico/s2/).

| Arquivo | O que é | Gerado por |
| --- | --- | --- |
| `tamanhos-de-prova.csv` | Bytes de prova de Merkle por módulo | `python3 -m tools.tamanhos_de_prova --gravar` |
| `conjuntos.csv` | Tamanhos binários da spec v2 (`AMMF`, `AMMS`, `AMPO` v3, `AMRV`, `AMES` v3) | `python3 -m tools.conjuntos --gravar` |
| `medir.c` | Medidor em C ligado diretamente a `verifier/` | (código) |
| `dados/grade-completa.csv` | 120 configurações (2 variantes × 3 ML-DSA × 5 contagens de pacotes × 4 de módulos/pacote), 30 rodadas por rota | `tools.benchmark` |
| `dados/cargas-mistas.csv` | Cargas heterogêneas (`2+5`, `1+2+5+10`, `14+5+2`), 30 rodadas por rota | `tools.benchmark` |
| `dados/pacotes-reais.csv` | Pacotes reais do Ubuntu 26.04 (IPU6, NVIDIA 580 Open, OpenZFS) | `tools.benchmark --dados-reais` |
| `dados/proveniencia.csv` | URLs e SHA-256 dos `.deb` do corpus Ubuntu 26.04 | `tools.corpus_ubuntu` |

## Desenho experimental

A árvore principal do kernel fica fixa (4.230 módulos no cenário Debian 13;
6.901 no corpus Ubuntu 26.04). As duas rotas complementares recebem os mesmos
módulos ELF `.ko`, o mesmo `id_kernel` (`AMKI`), a mesma política `AMPO`
(v2 nas medições de `dados/`: lista de nomes ELF e máscara de admissão; v3 com padrões de alias nas execuções novas), a mesma tabela `AMRV` com
expiração e o mesmo relógio:

- **`pacote`:** 1 manifesto `AMMF` (106 B + assinatura ML-DSA) + provas de
  Merkle, verificando ML-DSA uma vez por pacote via comprovante no estado;
- **`assinado`:** 1 declaração `AMMS` (145 B + assinatura ML-DSA) por módulo,
  verificando ML-DSA individualmente.

Cada rota roda em processo próprio, com 1 rodada de aquecimento seguida de 30
rodadas cronometradas a partir de estado inicial com lista de versões vazia.

## Reproduzir (incluindo Linux x86_64)

```sh
# Grade completa e cargas mistas (no Docker Debian 13; adicione --local para rodar no host)
python3 -m tools.benchmark --variantes padrao,enderecos \
  --pacotes 1,2,4,8,16 --modulos-por-pacote 1,2,5,10 > bench/dados/grade-completa.csv
python3 -m tools.benchmark --variantes padrao \
  --carga 2+5 --carga 1+2+5+10 --carga 14+5+2 > bench/dados/cargas-mistas.csv

# Corpus real do Ubuntu 26.04 (kernel 7.0.0-43-generic)
python3 -m tools.corpus_ubuntu bench/build/corpus-ubuntu
python3 -m tools.benchmark --dados-reais bench/build/corpus-ubuntu --ml-dsa 44 --pacote-real ipu6 > /tmp/ipu6.csv
python3 -m tools.benchmark --dados-reais bench/build/corpus-ubuntu --ml-dsa 44 --pacote-real nvidia --pacote-real zfs > /tmp/nvidia-zfs.csv
python3 -m tools.benchmark --dados-reais bench/build/corpus-ubuntu --ml-dsa 44 > /tmp/todos.csv
cat /tmp/ipu6.csv > bench/dados/pacotes-reais.csv
tail -n +2 /tmp/nvidia-zfs.csv >> bench/dados/pacotes-reais.csv
tail -n +2 /tmp/todos.csv >> bench/dados/pacotes-reais.csv

# Regenerar docs/benchmark.md (tabelas)
python3 -m tools.tabelas_benchmark --gravar

# Regenerar docs/estatisticas-benchmark.md (IC, CV, modelo linear, rodada anterior)
python3 -m tools.estatisticas_benchmark --gravar
```

Para medir em **Linux `x86_64`** sem máquina local `x86_64`, o repositório
inclui o workflow [`.github/workflows/benchmark-x86_64.yml`](../.github/workflows/benchmark-x86_64.yml),
que roda numa VM `ubuntu-latest` do GitHub Actions, com container Debian 13.
As medições de `dados/` saíram da [execução 48799965969](https://github.com/MarcoPeixot/autenticacao_merkle/actions/runs/48799965969)
(commit `456e3a5`, 11/12/2026, já com as correções do verificador, mas com a política `AMPO` v2 e sem a regra de
`alias=`): imagem
`ubuntu-26.04`, 4 vCPUs, AMD EPYC 9V45. A VM muda a cada execução (a de
10/12 caiu num Intel Xeon Platinum 8573C, com tempos de 1,3 a 2,3 vezes maiores,
guardada em `dados/rodada-anterior/`);
compare só números da mesma execução.

A regra de `alias=` (`AMPO` v3) entrou depois dessas medições. Os módulos sintéticos não têm `alias=`, então ela não
muda o trabalho da grade; nos pacotes reais cada módulo tem seus aliases conferidos nas duas rotas. Uma execução do
workflow com o código novo ([execução 50090881424](https://github.com/MarcoPeixot/autenticacao_merkle/actions/runs/50090881424),
commit `462a402`, AMD EPYC 9V74) aceitou todos os pacotes reais e deu razões do tempo na faixa das de `dados/`: com 10
módulos por pacote em ML-DSA-44, 6,40 contra 6,42; no IPU6, 1,71 contra 1,62; em NVIDIA e ZFS, 1,03 contra 1,02. As
razões mudaram no máximo 15% por configuração da grade (mediana de 2%) e 6% nos pacotes reais, e os tempos absolutos
ficaram de 1,2 a 1,8 vez maiores, o que cabe na variação entre VMs. Os dados de `dados/` não foram trocados.
