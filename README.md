# Autenticação de módulos do kernel Linux com múltiplas raízes de Merkle

Trabalho de Tópicos Avançados de Criptografia.

Marco Peixoto, Wildisley Filho, Giovanna Britto, Leonardo Fischel. Orientador: Bryan Ferreira.

## Ideia

O [patch v5 do Weißschuh](https://lkml.iu.edu/2605.0/04798.html) autentica módulos do kernel com uma árvore de Merkle em vez de assinar um por um. A raiz vai dentro da imagem do kernel, então só vale para o que foi compilado junto.

```
folha = SHA-256(0x01 || posição || módulo)
nó    = SHA-256(0x02 || esquerdo || direito)
prova = posição (4 bytes) + um hash irmão por nível (32 bytes cada)
```

Queremos estender isso para módulos compilados depois (driver da NVIDIA, ZFS via DKMS), usando outras árvores, cada uma com sua raiz e sua autoridade.

## Primeira entrega (23/11/2026)

Ficou pronto o esquema de raiz única, igual ao do patch. Múltiplas raízes ainda não.

1. **Modelo em Python** (`ref/merkle.py`). Lemos `kernel/module/hashes.c` e `scripts/modules-merkle-tree.c` e reescrevemos a construção da árvore, a geração da prova e a verificação. As funções têm o mesmo nome das do patch, para conferir lado a lado.
2. **Testes** (`tests/`). São 45: as duas fórmulas de hash, árvores pequenas conferidas na mão, quantidade ímpar de módulos, árvore vazia e tudo que o verificador tem que recusar (módulo alterado, prova cortada ou comprida demais, irmão trocado, prova de outro módulo, raiz errada).
3. **Teste dos testes** (`tools/mutacoes.py`). Quebramos o modelo de 8 jeitos, um por vez, para ver se os testes percebem.
4. **Primeira hipótese de ataque** (`docs/hipoteses.md`). Testamos se dá para abusar do campo de posição da prova.
5. **Tamanho da prova** (`docs/tamanhos-de-prova.md`). Medimos nas 12 configurações da proposta.
6. **Vetores de teste** (`vectors/raiz-unica.json`). São 100 casos com entrada e resposta esperada, que o verificador em C vai usar depois.

## Segunda entrega (24/11/2026)

Testamos a hipótese que faltava, a multi-alvo. Agora as duas têm veredito.

1. **Experimento** (`tools/experimento_multialvo.py`). Busca com o hash truncado a 14 bits contra todos os nós internos, em 1, 4 e 16 árvores e em três formatos de folha.
2. **Modelo** (`ref/merkle.py`, `ref/variantes.py`). A árvore e o verificador passaram a aceitar outro hash de nó, para o mesmo código rodar com hash truncado. Entraram duas variantes: hash truncado e folha com o número da árvore.
3. **Testes** (`tests/test_multialvo.py`). Mais 15, agora são 60.
4. **Registro** (`docs/hipoteses.md`). O que testamos, o resultado e os limites.

## Terceira entrega (25/11/2026)

Rodamos o código do próprio patch num container Linux e comparamos com o modelo. Até aqui a conferência tinha sido só lendo o código.

1. **Código do patch** (`patch-v5/`). Os arquivos de que a ferramenta e o verificador precisam, sem nenhuma alteração. Cada um bate com o hash de blob do diff.
2. **Comparação** (`tools/comparar_com_patch.py`). Compila a ferramenta de compilação e o verificador do kernel num Debian 13 pelo Docker, gera as mesmas árvores do modelo e compara byte a byte.
3. **Apoio** (`tools/patch_no_linux/`). Para o `hashes.c` compilar fora do kernel, trocamos o SHA-256, as macros e os códigos de erro do kernel pelos equivalentes em espaço de usuário. O `hashes.c` não muda.
4. **Testes** (`tests/test_comparacao_com_patch.py`). Mais 6, agora são 66. Um deles confere os arquivos de `patch-v5/` a cada rodada.

## Quarta entrega (25/11/2026)

Conferimos que o ambiente tem ML-DSA, que é o que vai assinar os manifestos, e medimos os três conjuntos do FIPS 204.

1. **Medição** (`tools/ml_dsa/medir.c`, `tools/medir_ml_dsa.py`). Roda no mesmo Debian 13 da comparação. Gera as chaves, confere os tamanhos com o FIPS 204, confere que assinatura alterada não passa e mede o tempo de gerar a chave, assinar e verificar.
2. **Testes** (`tests/test_ml_dsa.py`). Mais 13, agora são 79.
3. **Resultado** (`docs/ml-dsa.md`).

## Quinta entrega (27/11/2026)

Entraram a especificação e o verificador em C de várias raízes, da frente C, e o modelo de segurança, da frente A.

1. **Especificação** (`spec/README.md`). Formatos do manifesto, da política, da tabela de revogação e do estado, byte a byte, e as regras R1 a R8 na ordem em que o verificador as aplica.
2. **Verificador em C** (`verifier/`). Raiz principal igual à do patch e árvores complementares com ML-DSA, política, versões e revogação, mais a variante com endereços nos nós. Os testes rodam pelo Docker (`tools/testar_verificador.py`).
3. **Modelo de ameaças** (`docs/modelo-de-ameacas.md`). Participantes, o que é íntegro, o que o atacante pode fazer e as três violações.
4. **Argumento de segurança** (`docs/argumento-de-seguranca.md`). Liga cada violação às regras, às hipóteses sobre o SHA-256 e o ML-DSA e aos casos de teste, e revisa a especificação contra o modelo.
5. **Conta do multi-alvo** (`docs/conta-multialvo.md`), clássica e quântica, com os limites de Hülsing, Rijneveld e Song.
6. **TUF e SBAT** (`docs/tuf-e-sbat.md`). O que aproveitamos de cada um e o que ficou de fora.
7. **Mutações do verificador** (`tools/mutar_verificador.py`). Tira uma checagem do C por vez e confere que algum teste acusa a falta dela.
8. **Testes**. Agora são 97 em Python (eram 79) e 98 checagens de várias raízes no C.

## Sexta entrega (27/11/2026)

Entraram os conjuntos de teste, o benchmark e uma primeira rodada de medições, da frente D. Os números valem de vez quando o C passar nos vetores compartilhados de várias raízes.

1. **Conjuntos de teste** (`tools/conjuntos.py`). São 128 a 8.192 módulos em 1, 4 e 16 raízes, nas duas variantes. Cada configuração traz as entradas completas do verificador, no formato da especificação: provas, manifestos assinados nos três conjuntos ML-DSA, política e tabela de revogação. As chaves saem de sementes fixas e a assinatura é determinística, então as entradas saem sempre iguais.
2. **Tamanhos** (`docs/conjuntos.md`, `bench/conjuntos.csv`). Agora entram os bytes dos manifestos, da política, da tabela de revogação e do estado.
3. **Benchmark** (`bench/medir.c`, `tools/benchmark.py`). O medidor é ligado ao próprio verificador de `verifier/`. Ele confere que todo caso é aceito antes de medir e mede a raiz principal, o caminho complementar, o manifesto e a verificação complementar completa. São 30 rodadas depois do aquecimento, mais a memória. Roda no Debian 13 pelo Docker.
4. **Tabelas** (`tools/tabelas_benchmark.py`). Saem só dos dados brutos de `bench/dados/`, com mediana e intervalo interquartil. Incluem a comparação entre a variante padrão e a com endereços, que `docs/conta-multialvo.md` pede.
5. **Testes** (`tests/test_conjuntos.py`, `tests/test_benchmark.py`). Mais 31, agora são 128. As árvores complementares batem com o modelo e com as provas dos testes do C, e os formatos batem com a especificação.
6. **Primeira rodada** (`bench/dados/`, `docs/benchmark.md`). Benchmark completo no Docker, preliminar até o C passar nos vetores compartilhados.

## Sétima entrega (30/11/2026)

Ajustes da frente A pedidos no feedback da proposta.

1. **Módulos de terceiros** (`docs/modulos-de-terceiros.md`). Como o kernel aceita hoje um módulo de fora: keyrings, MOK, `sig_enforce`, lockdown e o estado do SBAT. O que já se discutiu sobre o patch, do RFC à v5. E o exemplo que encaixa na proposta: módulos pré-compilados pela distribuição para um kernel exato, como os da NVIDIA no Ubuntu e no RHEL 10, no lugar do DKMS.
2. **Posição** (`docs/hipoteses.md`). A hipótese passa a ser descartada por argumento direto, e o teste exaustivo fica como confirmação.
3. **Mutações** (`tools/mutar_verificador.py`). O relatório separa as checagens sem as quais o ataque passa das que outra regra ainda cobre (5). Com as duas do comprovante, que a frente C acrescentou, são 24 checagens e 18 em que o ataque passa.

## Oitava entrega (04/12/2026)

Fechou o que faltava para as medições valerem: o modelo em Python de várias raízes, os vetores compartilhados e o teste diferencial com o C, da frente B, e as tabelas e os gráficos da comparação da S3, da frente D. O manifesto conferido uma vez por pacote, a linha de base justa e o benchmark com o kernel fixo vieram da frente C.

1. **Modelo de várias raízes** (`ref/mrauth.py`, `ref/ml_dsa.py`). A extensão mínima do modelo do patch: R2 a R8 na mesma ordem e com os mesmos motivos do C, o estado byte a byte (inclusive o comprovante da assinatura do manifesto) e a contagem de verificações ML-DSA. O ML-DSA vem do `openssl` 3.5 ou mais novo, porque o Python não tem.
2. **Variantes enfraquecidas** (`tools/variantes_enfraquecidas.py`, `docs/variantes-enfraquecidas.md`). O modelo tem 24 fraquezas, uma por mutação do C. Em 23 delas algum vetor muda de decisão, e a que sobra, zero folhas, é redundante, como no C.
3. **Vetores compartilhados** (`vectors/varias-raizes.json`, `tools/gerar_vetores_varias_raizes.py`). São 115 operações com entrada completa, estado inicial e decisão esperada, escrita à mão. As chaves e as assinaturas são determinísticas, e o arquivo sai igual no OpenSSL 3.5.9 do Debian e no 3.6.3 do Homebrew. O formato está em `vectors/README.md`.
4. **Teste diferencial** (`tools/diferencial.py`, alvo `diferencial` do `verifier/Makefile`). Roda os vetores no C e no Python e compara a linha de decisão, o estado final e a contagem de verificações ML-DSA, nas duas compilações e com os sanitizadores. Também entra no `make test`, então as mutações do C o aproveitam. Contra três defeitos plantados no C, ele acusou os três.
5. **Argumento de segurança** (`docs/argumento-de-seguranca.md`). Conferido contra o código. O passo 1 de V1 supunha uma assinatura verificada em todo módulo, e o código a dispensa com o comprovante. Foi reescrito (achado 9), e V1 passa a depender também de I3.
6. **Tabelas e gráficos da S3** (`tools/tabelas_s3.py`, `docs/benchmark-s3.md`, `docs/figuras/`). Saem só dos dados brutos de `bench/dados/s3/`, com mediana e intervalo interquartil, e entram no `reproduzir.py`. Os testes conferem a fórmula de bytes contra as 8.460 linhas dos dados.
7. **Testes** (`tests/test_mrauth.py`, `tests/test_vetores_varias_raizes.py`, `tests/test_tabelas_s3.py`). Mais 49, agora são 181.

## Resultados

### Testes

181 de 181 passando em Python 3.9 (os testes que precisam do OpenSSL 3.5 só rodam quando ele existe). No teste de mutação do modelo em Python os testes pegaram os 8 defeitos. No do verificador em C, acusaram 23 das 24 checagens retiradas: sem a checagem, o ataque passa em 18 e outra regra ainda recusa em 5. A que sobra é redundante.

### Comparação com o código do patch: igual

| | Iguais | Total |
| ------------------------------------------------------------ | ---------: | ---------: |
| Raízes geradas pela ferramenta do patch | 76 | 76 |
| Provas geradas pela ferramenta do patch | 23.154 | 23.154 |
| Provas da ferramenta aceitas pelo verificador do kernel | 23.154 | 23.154 |
| Vetores em que o verificador do kernel decide como esperado | 100 | 100 |

As árvores vão de 0 a 64 módulos e depois de 100 a 8.192, passando pelas bordas das potências de 2 e pelos 4.230 módulos do kernel do Debian 13.

Para ver se a comparação acusa erro, rodamos também com o modelo gravando a posição em little-endian: 74 das 76 raízes saíram diferentes.

Rodou em Linux aarch64. Não testamos em x86_64.

### Hipótese da posição: descartada

A posição inteira entra no hash da folha. Uma posição errada muda a folha, e a prova só fecharia com uma segunda pré-imagem do SHA-256. O teste exaustivo confirma isso.

Tentamos todo módulo com toda posição e com os irmãos de toda prova, em árvores de 1 a 32 módulos. Só deveria passar a posição certa com a prova certa.

| | Patch | Sem posição na folha |
| --- | ---: | ---: |
| Combinações testadas | 680.764 | 680.764 |
| Aceitas indevidamente | 0 | 840 |

No patch nada passa, porque a posição entra no hash da folha. Tirando a posição da folha, o mesmo módulo passa em posições erradas: com 3 módulos, o módulo 2 passa também na posição 3.

O teste só reaproveita provas e módulos legítimos. Buscar colisão é a outra hipótese, a multi-alvo.

### Hipótese multi-alvo: só vale entre árvores

O nó interno não diz de que nível, índice ou árvore ele é. Na proposta usamos como pior caso que um hash do atacante valesse contra todos os nós, cerca de 2^14, o que levaria uma segunda pré-imagem de 2^256 para 2^242.

Truncamos o hash para 14 bits e deixamos o atacante comparar cada tentativa com todos os nós internos de todas as árvores (64 módulos por árvore, 1.048.576 tentativas). Com um alvo só, o esperado é 64 provas aceitas.

| Formato da folha | Árvores | Nós comparados | Coincidências | Provas aceitas | Ganho |
| ------------------------- | --------: | --------------: | --------------: | --------------: | ------: |
| Patch | 1 | 63 | 4.001 | 62 | 1,0 |
| Patch | 4 | 252 | 16.115 | 259 | 4,0 |
| Patch | 16 | 1.008 | 64.175 | 1.077 | 16,8 |
| Sem posição | 16 | 1.008 | 64.539 | 32.801 | 512,5 |
| Com o número da árvore | 16 | 1.008 | 64.166 | 69 | 1,1 |

Dentro de uma árvore o atacante não ganha nada: a coincidência aparece, mas a prova só fecha no nó que fica acima da posição declarada. Entre árvores ganha, e o ganho é o número de raízes. Com 16 raízes são 4 bits, perto de 2^252, e não 2^242.

Colocar o número da árvore na folha tira esse ganho sem mudar os nós internos nem o tamanho da prova.

O experimento é de busca clássica com hash truncado. Pelos limites de Hülsing, Rijneveld e Song, o caso quântico segue a mesma proporção: com 16 raízes no formato do patch, cerca de 2^126 consultas em vez de 2^128, e com o número da árvore na folha, 2^128. A conta está em `docs/conta-multialvo.md`.

### Tamanho da prova

Bytes de prova por módulo:

| Módulos | 1 raiz | 4 raízes | 16 raízes |
| ---: | ---: | ---: | ---: |
| 128 | 228 | 164 | 100 |
| 1.024 | 324 | 260 | 196 |
| 4.096 | 388 | 324 | 260 |
| 8.192 | 420 | 356 | 292 |

A assinatura ML-DSA mais curta (ML-DSA-44) tem 2.420 bytes, 5,8 vezes a maior prova da tabela. A ML-DSA-65 tem 3.309 e a ML-DSA-87 tem 4.627.

Cada raiz extra traz um manifesto de 98 bytes mais a assinatura. Somando a parte de cada módulo nos manifestos, com 16 raízes, em bytes por módulo:

| Módulos | Só a prova | Com manifestos, ML-DSA-44 | Com manifestos, ML-DSA-87 |
| ---: | ---: | ---: | ---: |
| 128 | 100 | 395 | 654 |
| 1.024 | 196 | 233 | 265 |
| 8.192 | 292 | 297 | 301 |

Os manifestos acrescentam de 37 a 69 bytes por módulo com 1.024 módulos, e menos de 9 com 8.192. Só pesam no conjunto de 128. Mesmo ali, com ML-DSA-87, o custo por módulo é 7 vezes menor que o de uma assinatura por módulo. A tabela completa está em `docs/conjuntos.md`, com a política, a tabela de revogação e o estado, que ficam na máquina e não acompanham os módulos. Com 16 raízes e ML-DSA-87, a política tem 41.842 bytes.

### ML-DSA no ambiente: os três conjuntos funcionam

O OpenSSL 3.5.9 do Debian 13 tem ML-DSA-44, 65 e 87. Nos três, os tamanhos batem com o FIPS 204 e a assinatura válida passa. Mensagem alterada, assinatura alterada, assinatura cortada e chave de outro par não passam.

| Conjunto | Categoria do NIST | Chave pública (bytes) | Assinatura (bytes) | Assinar (µs) | Verificar (µs) |
| -------------- | ----------: | -------------: | -------------: | -----------: | -----------: |
| ML-DSA-44 | 2 | 1.312 | 2.420 | 306 | 57 |
| ML-DSA-65 | 3 | 1.952 | 3.309 | 460 | 86 |
| ML-DSA-87 | 5 | 2.592 | 4.627 | 556 | 134 |

Os tempos são a mediana de 30 rodadas, com uma mensagem de 128 bytes. Os quartis estão em `docs/ml-dsa.md`.

Para o kernel o que pesa é verificar. Se cada raiz extra tiver um manifesto verificado uma vez, 16 raízes com ML-DSA-87 somam uns 2 ms. Assinar fica com a autoridade, fora da máquina, e varia mais porque o ML-DSA repete uma etapa interna um número aleatório de vezes.

Qual conjunto usar ainda é decisão do grupo. Estes números entram nela.

Os tempos são de um Apple M5 rodando Linux aarch64 no Docker. Servem para comparar os conjuntos entre si, não como valor absoluto. Não medimos em x86_64.

O `openssl` que vem no macOS é o LibreSSL 3.3.6, que não tem ML-DSA. No Mac, use o Docker, como aqui, ou o OpenSSL do Homebrew.

Para ver se a medição acusa erro, rodamos uma cópia do programa que não alterava a assinatura. Nos três conjuntos a assinatura "alterada" passou e o script apontou o problema.

### Verificador em C: igual ao Python

Nos 100 vetores de raiz única e nos 115 de várias raízes, o verificador em C dá a mesma decisão do modelo em Python, o mesmo estado final byte a byte e a mesma contagem de verificações ML-DSA, nas duas compilações. Os casos de integração do C somam 98 checagens nos três conjuntos do ML-DSA, com e sem endereços nos nós. Compila sem avisos e passa com AddressSanitizer e UBSan.

### Benchmark: um manifesto por pacote contra uma assinatura por módulo

A comparação da S3 corrige os dois problemas que o feedback da proposta descontou. A árvore do kernel fica fixa, com os 4.230 módulos do Debian 13, e o que varia é o número de pacotes de terceiros (1 a 16) e os módulos por pacote (1, 2, 5 e 10). A linha de base passa pelas mesmas regras R2, R4, R5 e R6, com o mesmo kernel, a mesma política e a mesma tabela de revogação. A única diferença é uma assinatura ML-DSA por pacote contra uma por módulo. Os dados brutos estão em `bench/dados/s3/`, com 30 rodadas por rota, e as tabelas e os gráficos em [`docs/benchmark-s3.md`](docs/benchmark-s3.md).

Bytes de autenticação por pacote e tempo do trecho complementar, em ML-DSA-44 (as razões são por módulo ÷ por pacote):

| Módulos por pacote | Bytes por pacote | Bytes por módulo | Razão dos bytes | Razão do tempo, 16 pacotes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 2.554 | 2.557 | 1,0 | 0,9 |
| 2 | 2.590 | 5.114 | 2,0 | 1,9 |
| 5 | 3.018 | 12.785 | 4,2 | 4,2 |
| 10 | 3.838 | 25.570 | 6,7 | 7,1 |

Um pacote de 1 módulo não ganha nada, e o ganho cresce com os módulos do pacote. O artigo não pode mais dizer "de 3,7 a 10,6 vezes". Com ML-DSA-87 a razão em bytes com 10 módulos é 7,9. O tempo acompanha os bytes porque o custo é a verificação ML-DSA: 62,6 µs em ML-DSA-44 contra 1,8 µs da subida do caminho, na rodada da S2.

Com pacotes reais do Ubuntu 26.04 (kernel `7.0.0-43-generic`), em ML-DSA-44:

| Pacotes | Módulos | Por pacote | Por módulo | Tempo por pacote | Tempo por módulo |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPU6 | 14 | 4.366 bytes | 35.798 bytes | 0,71 ms | 2,17 ms |
| NVIDIA e ZFS | 5 + 2 | 5.608 bytes | 17.899 bytes | 21,8 ms | 22,5 ms |

Os bytes seguem a conta, mas o tempo do NVIDIA e do ZFS fica quase igual nas duas rotas, porque as duas calculam o SHA-256 dos 36 MB de binários. Quando o módulo é grande, o hash dele domina, e a economia do ML-DSA aparece só nos bytes. O caminho da variante com endereços leva de 0,96 a 1,03 vez o da padrão. O estado da rota por pacote é 512 bytes maior com 16 pacotes, por causa do comprovante.

Os números de `docs/benchmark.md`, da S2, dividiam os módulos igualmente entre as árvores e medem o verificador antigo. Ficam como histórico. O tempo foi medido num Apple M4, em Linux aarch64 no Docker, e não em x86_64.

### Hipótese da troca de origem: descartada no verificador

Testamos os seis jeitos de uma autoridade tentar passar um módulo pela árvore de outra. Todos foram recusados, e cada checagem envolvida tem um teste que acusa a falta dela. O registro está em `docs/hipoteses.md` (H3).

### Modelo de segurança: cada violação tem regra e teste

| Violação | O que é | Regras | Hipóteses |
| --- | --- | --- | --- |
| V1 origem | Aceitar módulo que a autoridade honesta da árvore não publicou | R1, R2, R3, R7 | ML-DSA não forjável; segunda pré-imagem do SHA-256 |
| V2 permissão | Dar ao módulo permissão fora da máscara da política | R4, com R2 | ML-DSA não forjável |
| V3 estado | Aceitar versão antiga, outro manifesto com a mesma versão ou geração revogada | R5, R6 | ML-DSA não forjável; colisão do SHA-256 |

Tiramos do verificador 24 checagens, uma por vez, e rodamos os testes:
- 23 foram acusadas, e em 18 delas o ataque passa sem a checagem;
- a que sobra é a de zero folhas, que a profundidade e a posição já cobrem;
- na primeira rodada, duas sobreviveram e mostraram buracos nos testes: uma árvore sem dono na política e o `revogar` com tabela de outro assinante. Ganharam testes, junto com o de tabela antiga com os mesmos mínimos.

A revisão da especificação contra o modelo deixou dois pontos para o grupo. O primeiro é o congelamento: a versão de uma árvore só sobe quando um módulo da versão nova é carregado. O segundo é o reetiquetamento: uma autoridade corrompida pode republicar código antigo com geração nova, como no SBAT. Os dois estão em `docs/argumento-de-seguranca.md`.

## Rodar

Só precisa de Python 3.9 ou mais novo.

```
git clone https://github.com/MarcoPeixot/autenticacao_merkle.git
cd autenticacao_merkle
python3 reproduzir.py
```

Leva uns 10 segundos e a saída é esta:

```
ok      testes                     0.1s   OK
ok      teste de mutação           1.4s   8 de 8 defeitos detectados
ok      experimento da posição     2.9s   gravado em docs/experimento-posicao.md
ok      experimento multi-alvo     3.6s   gravado em docs/experimento-multialvo.md
ok      tabela de tamanhos         0.1s   gravado em docs/ e bench/
ok      vetores de teste           0.0s   gravado em vectors/raiz-unica.json
ok      conjuntos de teste         0.3s   gravado em docs/conjuntos.md e bench/conjuntos.csv

tudo certo em 8.5s
```

Os arquivos em `docs/`, `bench/` e `vectors/` são regravados e têm de sair iguais (`git status` fica limpo).

Não tem dependência externa hoje. O `requirements.txt` está vazio e fica pronto para quando tiver:

```
pip install -r requirements.txt
```

Para rodar uma parte só:

```
python3 -m unittest                             # testes
python3 -m tools.mutacoes                       # teste de mutação dos testes
python3 -m tools.experimento_posicao --gravar   # experimento da posição
python3 -m tools.experimento_multialvo --gravar # experimento multi-alvo
python3 -m tools.tamanhos_de_prova --gravar     # tabela de tamanhos
python3 -m tools.gerar_vetores --gravar         # vetores de teste
python3 -m tools.conjuntos --gravar             # tamanhos dos conjuntos de teste
python3 -m tools.tabelas_s3 --gravar            # tabelas e gráficos da S3, a partir de bench/dados/s3/
```

A comparação com o código do patch, a medição do ML-DSA, os testes e as mutações do verificador em C e o benchmark ficam fora do `reproduzir.py` porque precisam de Docker. Na primeira vez entra também o download da imagem do Debian.

```
python3 -m tools.comparar_com_patch --gravar   # menos de um minuto
python3 -m tools.medir_ml_dsa --gravar         # uns 10 segundos
python3 -m tools.testar_verificador            # uns 10 segundos, inclui o diferencial
python3 -m tools.diferencial                   # só o teste diferencial, C contra Python
python3 -m tools.mutar_verificador --gravar    # uns 10 segundos
python3 -m tools.benchmark --gravar            # benchmark do verificador em C, em bench/dados/
python3 -m tools.tabelas_benchmark --gravar    # tabelas do benchmark da S2, só a partir de bench/dados/
python3 -m tools.benchmark_s3 > s3.csv         # comparação da S3 (ver bench/README.md)
```

Os vetores de várias raízes, as variantes enfraquecidas e o teste diferencial precisam do OpenSSL 3.5 ou mais novo, que o Debian 13 tem. Sem ele, os testes correspondentes são pulados.

```
python3 -m tools.gerar_vetores_varias_raizes --gravar   # vectors/varias-raizes.json
python3 -m tools.variantes_enfraquecidas --gravar       # docs/variantes-enfraquecidas.md
```

O método do benchmark, os conjuntos de teste e o formato dos dados brutos estão em [`bench/`](bench/README.md).

Na medição do ML-DSA, tamanhos e checagens saem sempre iguais. Os tempos mudam um pouco a cada execução.

### Verificador em C

`python3 -m tools.testar_verificador` compila o verificador padrão e a
variante com endereços nos hashes internos, no mesmo Debian 13. O teste
compara a raiz única com o Python nos 100 vetores existentes e exercita os
fluxos de múltiplas raízes. Roda duas vezes, a segunda com sanitizadores.

Num Linux com OpenSSL 3.5 ou mais novo, dá para rodar direto com
`make -C verifier test`. A interface está em [`verifier/`](verifier/README.md).
Os formatos e as regras estão em [`spec/`](spec/README.md).

## Falta

- refazer a rodada final do benchmark da S3 no Docker, numa máquina só, para conferir a rodada de 02/12
- escolha do conjunto ML-DSA (os números por conjunto estão em `docs/benchmark-s3.md`)
- decisão sobre o congelamento (a versão só sobe quando um módulo da versão nova é carregado)
- revisão cruzada dos PRs e do artigo, e a apresentação
