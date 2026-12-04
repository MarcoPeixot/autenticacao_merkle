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
3. **Mutações** (`tools/mutar_verificador.py`). O relatório separa as checagens sem as quais o ataque passa (16) das que outra regra ainda cobre (5).

## Oitava entrega (04/12/2026)

Teste diferencial e testes adversariais da frente B.

1. **Modelo em Python** (`ref/varias_raizes.py`). O verificador de várias raízes em Python: as quatro chamadas da linha de comando, as regras na ordem da especificação e o estado byte a byte, com o comprovante. A conferência do ML-DSA é um parâmetro, então o modelo testa a lógica das regras.
2. **Vetores compartilhados** (`vectors/varias-raizes.json`). São 110 passos em 4 cenários, com ML-DSA de verdade nos três conjuntos e nos dois formatos de manifesto. Cada passo traz a linha esperada, o SHA-256 do estado e quantas assinaturas ML-DSA são conferidas. O OpenSSL 3.5.9 e o 4.1.0 geram o mesmo arquivo.
3. **Comparação com o C** (`tools/comparar_varias_raizes.py`). Entra no `make -C verifier test`. Nos 110 passos, o C e o Python imprimem a mesma linha, gravam o mesmo estado e conferem o mesmo número de assinaturas.
4. **Ataques contra variantes** (`tools/variantes_varias_raizes.py`, `docs/variantes-varias-raizes.md`). São 11 ataques contra a versão completa, a extensão mínima da proposta e uma variante para cada regra desligada.
5. **Mutações** (`docs/mutacoes-do-verificador.md`). O relatório foi refeito com as 24 checagens. Só os vetores compartilhados já acusam 23 delas.
6. **Testes** (`tests/test_varias_raizes.py`, `tests/test_vetores_varias_raizes.py`). Mais 17, agora são 149.

## Resultados

### Testes

149 de 149 passando, em Python 3.9 e 3.15. No teste de mutação do modelo em Python os testes pegaram os 8 defeitos. No do verificador em C, acusaram 23 das 24 checagens retiradas: sem a checagem, o ataque passa em 18 e outra regra ainda recusa em 5. A que sobra é redundante.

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

Nos 100 vetores de raiz única, o verificador em C dá a mesma decisão do modelo em Python, nas duas compilações. Nos 110 passos dos vetores de várias raízes, os dois imprimem a mesma linha, deixam o mesmo arquivo de estado, byte a byte, e conferem o mesmo número de assinaturas ML-DSA. Os passos cobrem os 14 motivos de decisão que não dependem do sistema de arquivos, os três conjuntos do ML-DSA e as duas compilações. Os casos de integração somam mais 98 checagens. Compila sem avisos e passa com AddressSanitizer e UBSan.

### Ataques contra as variantes: cada regra barra o seu ataque

Rodamos 11 ataques no modelo em Python, todos a partir do mesmo estado honesto. A extensão mínima é a da proposta: registra a raiz e consulta a política, mas usa a folha do patch e não tem versões nem revogação.

| Variante | Ataques aceitos | Quais |
| --- | ---: | --- |
| Completa | 0 | – |
| Extensão mínima | 4 | versão antiga, outro manifesto com a mesma versão, geração revogada, geração revogada declarada como nova |
| Sem R2 | 2 | assinatura forjada, kernel de outro sistema |
| Sem R3 | 3 | módulo alterado, prova de outra árvore, geração revogada declarada como nova |
| Sem R4 | 1 | permissão acima da autorizada |
| Sem R5 | 2 | versão antiga, outro manifesto com a mesma versão |
| Sem R6 | 1 | geração revogada |
| Sem R7 | 0 | – |

Sem a R7, a posição fora da faixa cai na R3, porque a posição está na folha. A geração declarada só é confiável porque está dentro da folha: sem a R3, a R6 compara um número que o atacante escolhe. A tabela completa está em `docs/variantes-varias-raizes.md`.

### Benchmark: primeira rodada, preliminar

O medidor roda o verificador em C nas 12 configurações, nas duas variantes e nos três conjuntos ML-DSA. Antes de medir, confere que todo caso é aceito. A primeira rodada completa foi feita no Debian 13 pelo Docker, num Apple M4, com 30 rodadas por operação. Os dados brutos estão em `bench/dados/` e as tabelas em `docs/benchmark.md`. O C passa nos vetores compartilhados de várias raízes desde a oitava entrega.

`verificar_complementar` confere a assinatura ML-DSA do manifesto a cada módulo, e não uma vez por raiz, como supõe a conta da seção do ML-DSA. Por isso, a conferência do manifesto fica com 94% a 99% do tempo de cada verificação complementar. Tempo para verificar 8.192 módulos com 16 raízes:

| | ML-DSA-44 | ML-DSA-87 |
| --- | ---: | ---: |
| Uma raiz, como o patch | 19,0 ms | 19,0 ms |
| Manifesto conferido a cada módulo, como o verificador faz hoje | 499,1 ms | 1.130,9 ms |
| Manifesto conferido uma vez por raiz | 16,0 ms | 17,5 ms |

O caminho da variante com endereços leva de 0,91 a 1,10 vez o da padrão, com mediana de 1,01, nas 24 configurações com raízes complementares. O pico de memória do medidor vai de 5,8 a 10,0 MiB, e quase toda a diferença são as entradas carregadas. Fica para a frente C decidir se o verificador guarda o manifesto já conferido.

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
- só os vetores compartilhados, sem os casos de integração, já acusam as mesmas 23;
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

Leva uns 20 segundos e a saída é esta:

```
ok      testes                     0.1s   OK
ok      teste de mutação           1.4s   8 de 8 defeitos detectados
ok      experimento da posição     2.9s   gravado em docs/experimento-posicao.md
ok      experimento multi-alvo     3.6s   gravado em docs/experimento-multialvo.md
ok      tabela de tamanhos         0.1s   gravado em docs/ e bench/
ok      vetores de teste           0.0s   gravado em vectors/raiz-unica.json
ok      vetores de várias raízes   0.4s   4 cenários, 110 passos, 14 motivos diferentes, 53 assinaturas válidas, 408 KiB
ok      ataques às variantes       0.1s   a versão completa recusa os 11 ataques
ok      conjuntos de teste         0.3s   gravado em docs/conjuntos.md e bench/conjuntos.csv

tudo certo em 19.2s
```

Os arquivos em `docs/`, `bench/` e `vectors/` são regravados e têm de sair iguais (`git status` fica limpo). Sem um OpenSSL 3.5 ou mais novo, o passo dos vetores de várias raízes só avisa e não regrava o arquivo.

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
python3 -m tools.gerar_vetores_varias_raizes --gravar  # vetores de várias raízes
python3 -m tools.variantes_varias_raizes --gravar      # ataques contra as variantes
python3 -m tools.conjuntos --gravar             # tamanhos dos conjuntos de teste
```

A comparação com o código do patch, a medição do ML-DSA, os testes e as mutações do verificador em C e o benchmark ficam fora do `reproduzir.py` porque precisam de Docker. Na primeira vez entra também o download da imagem do Debian.

```
python3 -m tools.comparar_com_patch --gravar   # menos de um minuto
python3 -m tools.medir_ml_dsa --gravar         # uns 10 segundos
python3 -m tools.testar_verificador            # uns 10 segundos
python3 -m tools.mutar_verificador --gravar    # uns 10 segundos
python3 -m tools.benchmark --gravar            # benchmark do verificador em C, em bench/dados/
python3 -m tools.tabelas_benchmark --gravar    # tabelas do benchmark, só a partir de bench/dados/
```

O método do benchmark, os conjuntos de teste e o formato dos dados brutos estão em [`bench/`](bench/README.md).

Na medição do ML-DSA, tamanhos e checagens saem sempre iguais. Os tempos mudam um pouco a cada execução.

### Verificador em C

`python3 -m tools.testar_verificador` compila o verificador padrão e a
variante com endereços nos hashes internos, no mesmo Debian 13. O teste
compara a raiz única com o Python nos 100 vetores, roda os casos de
integração de várias raízes e compara o C com o Python nos 110 passos de
`vectors/varias-raizes.json`. Roda duas vezes, a segunda com sanitizadores.

Num Linux com OpenSSL 3.5 ou mais novo, dá para rodar direto com
`make -C verifier test`. A interface está em [`verifier/`](verifier/README.md).
Os formatos e as regras estão em [`spec/`](spec/README.md).

## Falta

- escolha do conjunto ML-DSA
- decisão sobre o congelamento (a versão só sobe quando um módulo da versão nova é carregado)
- medições de tempo e memória: refazer a rodada com o comprovante, agora que o C passa nos vetores compartilhados
- decisão sobre conferir o manifesto uma vez por raiz em vez de a cada módulo
- artigo e apresentação
