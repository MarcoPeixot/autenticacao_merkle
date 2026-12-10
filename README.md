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
   (`AMPO` v2) vincula cada `(árvore, componente)` a uma lista explícita de nomes
   canônicos de módulos extraídos diretamente das seções `.modinfo` e
   `.gnu.linkonce.this_module` do ELF `.ko`, barrando o sombreamento de módulos
   da árvore principal via `depmod` (como uma autoridade da NVIDIA tentando
   publicar `ext4.ko`).
2. **Máscara de admissão pré-carga:** reconhece que módulos `.ko` carregados
   executam em ring 0 sem confinamento pós-carga e define 6 gates concretos
   verificados *antes* da execução (`ADM_CARGA_NORMAL`, `ADM_CARGA_LOCKDOWN`,
   `ADM_CARGA_POS_BOOT`, `ADM_MODULO_PROPRIETARIO`, `ADM_SUBSTITUIR_PRINCIPAL`
   e `ADM_LIVEPATCH`).
3. **Vínculo não circular ao kernel em execução (`AMKI`):** substitui o hash da
   imagem em disco por `SHA-256("AMKI" || 0x01 || vermagic || vmlinux_build_id || níveis_principal || raiz_principal)`,
   calculável diretamente a partir da memória somente leitura do kernel em
   execução e dos artefatos de compilação.
4. **Anti-rollback, revogação monotônica e defesa contra congelamento (TUF/Uptane/SBAT):**
   manifestos (`AMMF`) e tabelas de revogação (`AMRV`) carregam `expira_em`, o
   estado (`AMES` v3) mantém `ultimo_tempo` monotônico, e a operação `registrar`
   permite gravar a versão e o comprovante ML-DSA já na instalação do pacote.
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
| Teste diferencial C × Python | 100 vetores de raiz única + 126 passos de várias raízes (18 motivos, 5 comandos, ML-DSA-44/65/87, 2 compilações) com decisão, estado e contagem ML-DSA idênticos | [`vectors/varias-raizes.json`](vectors/varias-raizes.json) |
| Testes integrados do C (UBSan) | 413 checagens (incluindo ataque `ext4`, divergência `this_module`, 6 bits de admissão, `registrar`, expiração e equivalência pareada) | [`tools/testar_mrauth.py`](tools/testar_mrauth.py) |
| Mutações do verificador em C | **37 de 38 acusadas** (32 deixam ataque passar, 5 defesa em profundidade); única sobrevivente (`zero folhas`) é redundante por profundidade/posição | [`docs/mutacoes-do-verificador.md`](docs/mutacoes-do-verificador.md) |
| Ataques contra variantes | Versão completa recusa **16 de 16** ataques; extensão mínima deixa passar 8; desligar R4 não deixa passar nenhum (coberto por R5) | [`docs/variantes-varias-raizes.md`](docs/variantes-varias-raizes.md) |
| Multi-alvo e Kelsey–Schneier | 1 alvo útil intra-árvore; ganho $k$ entre árvores no patch eliminado por `árvore` na folha `0x03`; módulos de ~32 MB perdem ~18 bits na folha SHA-256 ($2^{238}$ clássico) | [`docs/conta-multialvo.md`](docs/conta-multialvo.md) |

### Benchmark pareado (manifesto por pacote × assinatura por módulo)

Com árvore principal fixa (4.230 módulos) e regras idênticas R2–R8 nas duas
rotas (spec v2, 30 rodadas por rota; dados completos e dispersão Q1–Q3 em
[`docs/benchmark.md`](docs/benchmark.md)):

| Módulos por pacote | ML-DSA-44 (pacote / módulo) | Razão bytes | ML-DSA-87 (pacote / módulo) | Razão bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 2.562 / 2.565 B | 1,00 | 4.769 / 4.772 B | 1,00 |
| 2 *(equilíbrio)* | 2.598 / 5.130 B | 1,97 | 4.805 / 9.544 B | 1,99 |
| 5 | 3.026 / 12.825 B | 4,24 | 5.233 / 23.860 B | 4,56 |
| 10 | 3.846 / 25.650 B | 6,67 | 6.053 / 47.720 B | 7,88 |

Nos pacotes reais do Ubuntu 26.04 (`7.0.0-43-generic`, ML-DSA-44):
- **IPU6** (14 módulos, 0,81 MB): 4.366 B vs. 35.798 B; 0,71 ms vs. 2,17 ms (3,06×);
- **NVIDIA + ZFS** (5 + 2 módulos, 36,45 MB): 5.608 B vs. 17.899 B; 21,82 ms vs. 22,54 ms (1,03×) — o tempo é dominado pelo SHA-256 dos binários, reforçando que o ganho central em pacotes reais está na camada de autorização/estado/revogação e na redução para 1 assinatura no HSM por versão de pacote.

## Estrutura do repositório

| Caminho | Conteúdo |
| --- | --- |
| [`spec/README.md`](spec/README.md) | Especificação binária e regras R1–R8 em ordem de aplicação |
| [`verifier/`](verifier/README.md) | Verificador em C11 (`merkle.c`, `mrauth.c`, `formatos.c`, `elf.c`, `arquivos.c`, `main.c`) |
| [`ref/`](ref/) | Modelo de referência em Python (`merkle.py`, `varias_raizes.py`, `elf_modulo.py`) |
| [`docs/`](docs/) | Modelo de ameaças, formalização com lemas e jogos, análise multi-alvo/Kelsey–Schneier, TUF/Uptane/SBAT, ecossistema/LPC 2026/`depmod`, mutações, variantes, benchmark e figuras SVG |
| [`bench/`](bench/README.md) | Medidor em C (`medir.c`), dados brutos atuais (`bench/dados/`) e tamanhos |
| [`vectors/`](vectors/README.md) | Vetores compartilhados de raiz única e várias raízes |
| [`patch-v5/`](patch-v5/README.md) | Arquivos originais do patch v5 usados na comparação byte a byte |
| [`tools/`](tools/) | Scripts de benchmark, tabelas/figuras, mutações, testes diferenciais e corpus Ubuntu |
| [`tests/`](tests/) | Suíte de testes unitários em Python |
| [`historico/s2/`](historico/s2/README.md) | Desenho experimental antigo da S2 (divisão igual entre árvores), separado do desenho atual |
| [`.github/workflows/benchmark-x86_64.yml`](.github/workflows/benchmark-x86_64.yml) | Workflow para coletar medições nativas em Linux `x86_64` |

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
```

### 3. Benchmark (incluindo x86_64)

Ver [`bench/README.md`](bench/README.md) para os comandos da grade completa,
cargas mistas, corpus real do Ubuntu 26.04 e execução nativa em Linux `x86_64`.
