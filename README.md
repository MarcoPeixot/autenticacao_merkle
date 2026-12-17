# Autenticação de módulos do kernel Linux com múltiplas raízes de Merkle

Trabalho de Tópicos Avançados de Criptografia (Inteli).  
Marco Peixoto, Wildisley Filho, Giovanna Britto, Leonardo Fischel. Orientador: Bryan Ferreira.

## Visão geral

O [patch v5 de Thomas Weißschuh](https://lkml.iu.edu/2605.0/04798.html) (discutido
também na Linux Plumbers Conference 2026) autentica módulos compilados junto com
o kernel usando uma árvore de Merkle cuja raiz é embutida em `vmlinux`,
conciliando integridade e builds reproduzíveis. Módulos de terceiros publicados
após a compilação do kernel (como drivers NVIDIA, IPU6 ou OpenZFS empacotados
por distribuições) continuam dependendo de assinaturas individuais sem escopo
de componente, sem proteção contra rollback ou congelamento e sem revogação
compacta por geração.

Este repositório especifica, formaliza, implementa em C11/OpenSSL 3.5+ (com
modelo diferencial em Python) e avalia **MR-AUTH**, uma extensão com **árvores
de Merkle complementares** que adiciona:

1. **Autorização com escopo de árvore, componente e nome ELF:** a política local
   (`AMPO` v3) vincula cada `(árvore, componente)` a uma lista explícita de nomes e de padrões de alias
   canônicos de módulos extraídos diretamente das seções `.modinfo` e
   `.gnu.linkonce.this_module` do ELF `.ko`, barrando o sombreamento de módulos
   da árvore principal via `depmod` (como uma autoridade da NVIDIA tentando
   publicar `ext4.ko`). Como o `depmod` escolhe o módulo pelo nome do arquivo e
   põe `updates/` na frente, o verificador também recebe esse nome e exige que,
   canonizado como o kmod faz (`path_to_modname`), seja igual ao nome do ELF
   (`NOME_MODULO_NAO_AUTORIZADO`). Cada `alias=` da `.modinfo` tem de caber nos
   padrões de alias do componente (`ALIAS_NAO_AUTORIZADO`): o `modprobe` consulta
   `modules.alias` antes de `modules.builtin`, então um alias poderia escolher o
   que ele carrega ([`docs/alias-e-modprobe.md`](docs/alias-e-modprobe.md)).
2. **Máscara de admissão pré-carga:** reconhece que módulos `.ko` carregados
   executam em ring 0 sem confinamento pós-carga e define 6 gates concretos
   verificados *antes* da execução (`ADM_CARGA_NORMAL`, `ADM_CARGA_LOCKDOWN`,
   `ADM_CARGA_POS_BOOT`, `ADM_MODULO_PROPRIETARIO`, `ADM_SUBSTITUIR_PRINCIPAL`
   e `ADM_LIVEPATCH`). Qualquer entrada `livepatch=` exige `ADM_LIVEPATCH`, e
   `.modinfo` que não termina em `\0` é recusada.
3. **Vínculo não circular ao kernel em execução (`AMKI`):** substitui o hash da
   imagem em disco por `SHA-256("AMKI" || 0x01 || vermagic || vmlinux_build_id || níveis_principal || raiz_principal)`,
   calculável diretamente a partir da memória somente leitura do kernel em
   execução e dos artefatos de compilação.
4. **Anti-rollback, revogação monotônica e defesa contra congelamento (TUF/Uptane/SBAT):**
   manifestos (`AMMF`) e tabelas de revogação (`AMRV`) carregam `expira_em`, o
   estado (`AMES` v3) mantém `ultimo_tempo` monotônico, e a operação `registrar`
   permite gravar a versão e o comprovante ML-DSA já na instalação do pacote.
   A política (`AMPO`) traz `validade_maxima`: manifesto, declaração ou tabela
   com `expira_em` além de `agora + validade_maxima` é recusado
   (`VALIDADE_EXCESSIVA`). Isso limita o congelamento mesmo com a chave de
   revogação vazada.
5. **Ganho no lado de quem assina e amortização em pacotes multimódulo:** uma
   única assinatura ML-DSA no HSM da distribuição por versão do pacote (em vez
   de uma assinatura por `.ko`), com provas determinísticas reproduzíveis e
   ponto de equilíbrio a partir de **2 módulos por pacote**.

## Arquitetura do protocolo

```text
folha principal     = SHA-256(0x01 || posição:u32 || módulo)
folha complementar  = SHA-256(0x03 || árvore:u32 || posição:u32 || componente:u32 || geração:u64 || módulo)
nó interno          = SHA-256(0x02 || esquerdo || direito)
nó com endereço     = SHA-256(0x04 || árvore:u32 || nível:u8 || índice:u32 || esquerdo || direito)
id_kernel (AMKI)    = SHA-256("AMKI" || 0x01 || vermagic || build_id || níveis_principal || raiz_principal)
```

As regras são numeradas na exata ordem de aplicação ([`spec/README.md`](spec/README.md)):
- **Rota principal:** `R1 → R8` (compatível byte a byte com o patch v5);
- **Rota complementar:** `R2` (assinatura ML-DSA / comprovante, autoridade única, `id_kernel`) → `R3` (relógio monotônico, expiração de revogação e manifesto, versão) → `R4` (estrutura e limites da árvore) → `R5` (prova de Merkle) → `R6` (revogação por geração) → `R7` (metadados ELF, vínculo de nome e admissão pré-carga) → `R8` (persistência atômica e saída);
- **Registro antecipado (`registrar`):** `R2 → R3 → R4 (manifesto) → R8`.

## Resultados principais

### Verificação, compatibilidade e mutações

| Evidência | Resultado | Referência |
| --- | --- | --- |
| Compatibilidade com patch v5 | 76/76 raízes e 23.154/23.154 provas idênticas byte a byte; 100/100 vetores | [`docs/comparacao-com-patch.md`](docs/comparacao-com-patch.md) |
| Teste diferencial C × Python | 100 vetores de raiz única + 192 passos de várias raízes (20 motivos, 5 comandos, ML-DSA-44/65/87, 2 compilações) com decisão, estado e contagem ML-DSA idênticos | [`vectors/varias-raizes.json`](vectors/varias-raizes.json) |
| Testes integrados do C (ASan/UBSan) | 510 checagens (incluindo o ataque `ext4` pelo nome do ELF e pelo nome do arquivo, `alias=` fora dos padrões, políticas com padrões inválidos, divergência `this_module`, `livepatch=` com qualquer valor, `.modinfo` sem `\0` final, 6 bits de admissão, `registrar`, expiração, validade máxima e equivalência pareada) | [`tools/testar_mrauth.py`](tools/testar_mrauth.py) |
| Mutações do verificador em C | **67 de 68 acusadas** (49 deixam ataque passar, 18 defesa em profundidade); única sobrevivente (`zero folhas`) é redundante por profundidade/posição | [`docs/mutacoes-do-verificador.md`](docs/mutacoes-do-verificador.md) |
| Pacotes de terceiros do Ubuntu 26.04 | 17 pacotes assinados com 148 módulos fora da árvore no kernel `7.0.0-43-generic`; a rota por pacote compensa em 14. Com 22 ABIs por ano, a distribuição faria 374 assinaturas em vez de 3.256 | [`docs/levantamento-ubuntu.md`](docs/levantamento-ubuntu.md) |
| Fuzzing do verificador em C | 4,0 horas de CPU (1.808 s em 8 processos), 1,7 bilhão de execuções no leitor de ELF e nas quatro operações do verificador, com libFuzzer, ASan e UBSan: nenhuma falha, estouro de memória ou tempo esgotado | [`docs/fuzzing.md`](docs/fuzzing.md) |
| Ataques contra variantes | Versão completa recusa **19 de 19** ataques; extensão mínima deixa passar 11; desligar R4 não deixa passar nenhum (coberto por R5) | [`docs/variantes-varias-raizes.md`](docs/variantes-varias-raizes.md) |
| Multi-alvo e Kelsey–Schneier | 1 alvo útil intra-árvore; ganho $k$ entre árvores no patch eliminado por `árvore` na folha `0x03`; nenhum módulo do corpus passa de 25,7 MB (o pacote NVIDIA inteiro), então a folha SHA-256 perde até 17,6 bits por Kelsey–Schneier ($\ge 2^{238,4}$ clássico) | [`docs/conta-multialvo.md`](docs/conta-multialvo.md) |
| Lema 1 (posição) verificado por um provador SMT | Para N de 1 a 32 folhas, com o hash abstrato e a posição de 32 bits qualquer, o z3 não acha aceitação fora do par publicado sem colisão num nível; sem a posição na folha, acha. Só esse caso limitado está mecanizado | [`docs/lema1-mecanizado.md`](docs/lema1-mecanizado.md) (`uv run --with z3-solver python -m tools.mecanizar_lema1 --gravar`) |

### Benchmark pareado (manifesto por pacote × assinatura por módulo)

Medido numa **VM `ubuntu-latest` do GitHub Actions** ([execução 48799965969](https://github.com/MarcoPeixot/autenticacao_merkle/actions/runs/48799965969), com o código do commit `456e3a5`, que ainda lia a política `AMPO` v2 e não tinha a regra de `alias=`: 4 vCPUs, AMD EPYC 9V45, `x86_64`), em container Debian GNU/Linux 13 *trixie*, com GCC 14.2.0 e OpenSSL 3.5.10 (mesmo ambiente usado em [`docs/ml-dsa.md`](docs/ml-dsa.md), [`docs/comparacao-com-patch.md`](docs/comparacao-com-patch.md) e [`docs/mutacoes-do-verificador.md`](docs/mutacoes-do-verificador.md)). Com árvore principal fixa (4.230 módulos) e regras idênticas R2–R8 nas duas rotas (spec v2, 30 rodadas por rota; tempos como mediana (Q1–Q3); tabelas completas em [`docs/benchmark.md`](docs/benchmark.md)):

| Módulos/pacote | ML-DSA-44 bytes (pacote / módulo, razão) | ML-DSA-44 tempo em 16 pacotes (ms, pacote / módulo, razão) | ML-DSA-87 bytes (pacote / módulo, razão) | ML-DSA-87 tempo em 16 pacotes (ms, pacote / módulo, razão) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 2.562 / 2.565 B (`1,00`) | 1,42 (1,41–1,42) / 1,38 (1,38–1,39) (`0,98`) | 4.769 / 4.772 B (`1,00`) | 3,27 (3,26–3,28) / 3,20 (3,20–3,22) (`0,98`) |
| 2 *(equilíbrio)* | 2.598 / 5.130 B (`1,97`) | 1,51 (1,50–1,51) / 2,77 (2,77–2,79) (`1,84`) | 4.805 / 9.544 B (`1,99`) | 3,47 (3,44–3,48) / 6,41 (6,40–6,43) (`1,85`) |
| 5 | 3.026 / 12.825 B (`4,24`) | 1,71 (1,70–1,71) / 7,19 (7,12–7,25) (`4,22`) | 5.233 / 23.860 B (`4,56`) | 3,72 (3,66–3,79) / 16,03 (16,00–16,06) (`4,31`) |
| 10 | 3.846 / 25.650 B (`6,67`) | 2,18 (2,17–2,19) / 13,99 (13,98–14,01) (`6,42`) | 6.053 / 47.720 B (`7,88`) | 4,28 (4,26–4,36) / 32,53 (32,33–32,81) (`7,60`) |

Nos pacotes reais do Ubuntu 26.04 (`7.0.0-43-generic`, spec v2 em Debian 13 `x86_64`, ML-DSA-44, 6.901 módulos na árvore principal):
- **IPU6** (14 módulos, 0,81 MB): 4.374 B vs. 35.910 B (`8,21×`); 1,76 (1,71–1,80) ms vs. 2,84 (2,75–2,91) ms (`1,62×`);
- **NVIDIA + ZFS** (5 + 2 módulos, 36,45 MB): 5.624 B vs. 17.955 B (`3,19×`); 17,69 (17,61–18,38) ms vs. 17,98 (17,87–18,27) ms (`1,02×`) — o tempo é dominado pelo SHA-256 dos binários, reforçando que o ganho central em pacotes reais está na camada de autorização/estado/revogação e na redução para 1 assinatura no HSM por versão de pacote;
- **IPU6 + NVIDIA + ZFS** (14 + 5 + 2 módulos, 37,26 MB): 9.998 B vs. 53.865 B (`5,39×`); 19,01 (18,93–19,15) ms vs. 20,47 (20,40–20,73) ms (`1,08×`).

Intervalos de confiança, variabilidade e modelo de custo estão em [`docs/estatisticas-benchmark.md`](docs/estatisticas-benchmark.md) (`python3 -m tools.estatisticas_benchmark --gravar`):
- **IC de 95% da razão do tempo** (bootstrap com 10.000 reamostragens de cada rota, semente fixa): `6,42 [6,40; 6,44]` com 10 módulos por pacote em ML-DSA-44, `1,62 [1,56; 1,65]` no IPU6 e `1,02 [0,99; 1,02]` em NVIDIA + ZFS;
- **Modelo t = αP + βM** nas medianas da grade (R² ≥ 0,999): em ML-DSA-44, a rota por pacote custa 83,1 µs por pacote e 5,05 µs por módulo, e a por módulo, 87,5 µs por módulo. O modelo prevê a diferença medida entre as rotas no IPU6 (1,07 contra 1,08 ms) e nos três pacotes (1,48 contra 1,46 ms), mas não em NVIDIA + ZFS (0,41 contra 0,29 ms);
- **Rodada anterior** (10/12, Intel Xeon Platinum 8573C, dados em `bench/dados/rodada-anterior/`): tempos de 1,30 a 1,58 vez maiores na grade e de 1,50 a 2,26 nos pacotes reais; as razões com 16 pacotes mudaram no máximo 7,0%.

## Limites e trabalho futuro

- **Verificador dentro do carregador do kernel (trabalho futuro).** O protótipo roda em espaço de usuário, com política e
  estado em arquivos. Levá-lo ao carregador, mesmo que num protótipo, exige o patch v5 aplicado, um gancho em
  `load_module` que entregue ao verificador os bytes do módulo, o nome do arquivo e o contexto (lockdown, pós-boot), a
  verificação ML-DSA no kernel e um lugar para política e estado (initramfs, variável UEFI ou NV do TPM). Só então dá
  para testar a hipótese do carregador do Teorema 2 e medir o boot em hardware real, inclusive em máquinas mais lentas.
  Não está feito e é o passo que mais fortaleceria o trabalho.
- **Como a política chega íntegra.** `I2` é uma suposição. A spec descreve três caminhos (política embutida e assinada
  pela distribuição, arquivo assinado pela chave do dono, política medida no TPM), nenhum implementado
  ([`spec/README.md`](spec/README.md), "Como a política chega íntegra").
- **Provas.** Os Teoremas 1 a 3 são esboços manuais. O Lema 1 está verificado por um provador SMT só para N de 1 a 32 e com o
  hash abstrato ([`docs/lema1-mecanizado.md`](docs/lema1-mecanizado.md)).
- **`alias=`.** A cobertura depende dos padrões que o dono escreve e é por prefixo
  ([`docs/alias-e-modprobe.md`](docs/alias-e-modprobe.md)).
- **Medições.** Uma única VM `x86_64` de nuvem, com tempos absolutos que mudam entre execuções.

## Estrutura do repositório

| Caminho | Conteúdo |
| --- | --- |
| [`spec/README.md`](spec/README.md) | Especificação binária e regras R1–R8 em ordem de aplicação |
| [`verifier/`](verifier/README.md) | Verificador em C11 (`merkle.c`, `mrauth.c`, `formatos.c`, `elf.c`, `arquivos.c`, `main.c`) |
| [`ref/`](ref/) | Modelo de referência em Python (`merkle.py`, `varias_raizes.py`, `elf_modulo.py`) |
| [`docs/`](docs/) | Modelo de ameaças, formalização com lemas e jogos, análise multi-alvo/Kelsey–Schneier, TUF/Uptane/SBAT, ecossistema/LPC 2026/`depmod`, mutações, variantes e benchmark |
| [`bench/`](bench/README.md) | Medidor em C (`medir.c`), dados brutos atuais (`bench/dados/`) e tamanhos |
| [`vectors/`](vectors/README.md) | Vetores compartilhados de raiz única e várias raízes |
| [`patch-v5/`](patch-v5/README.md) | Arquivos originais do patch v5 usados na comparação byte a byte |
| [`tools/`](tools/) | Scripts de benchmark, tabelas, mutações, testes diferenciais e corpus Ubuntu |
| [`tests/`](tests/) | Suíte de testes unitários em Python |
| [`historico/s2/`](historico/s2/README.md) | Desenho experimental antigo da S2 (divisão igual entre árvores), separado do desenho atual |
| [`.github/workflows/benchmark-x86_64.yml`](.github/workflows/benchmark-x86_64.yml) | Workflow que mede em Linux `x86_64` numa VM do GitHub Actions |

## Reproduzir

### 1. Testes em Python, experimentos, vetores e tabelas (sem Docker)

Requer Python 3.9+ (e OpenSSL 3.5+ para regenerar os vetores ML-DSA; sem ele,
os vetores existentes são conferidos diretamente):

```sh
python3 reproduzir.py
```

### 2. Verificador em C (compilação, UBSan/ASan e teste diferencial)

Com OpenSSL 3.5+ instalado localmente:

```sh
make -C verifier test
make -C verifier BUILD_DIR=build/ubsan \
  CFLAGS='-O1 -g -Werror -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer' test
python3 -m tools.mutar_verificador --local --gravar
```

Ou no container Debian 13 via Docker (também executa ASan e comparação com o patch v5):

```sh
python3 -m tools.testar_verificador
python3 -m tools.mutar_verificador --gravar
python3 -m tools.comparar_com_patch --gravar
python3 -m tools.fuzzing --segundos 1800 --processos 8 --gravar
```

### 3. Benchmark (incluindo x86_64)

Ver [`bench/README.md`](bench/README.md) para os comandos da grade completa,
cargas mistas, corpus real do Ubuntu 26.04 e execução em Linux `x86_64` no GitHub Actions.
