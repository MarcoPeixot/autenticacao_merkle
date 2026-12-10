# Guia para o artigo final (aplicação dos feedbacks das Sprints 2 e 3)

Este guia consolida todo o material pronto (textos, lemas, jogos de segurança,
tabelas com dispersão, referências e checklist) para levar ao artigo em LaTeX /
Overleaf, mantendo 100% de coerência com o código e os dados deste repositório.

---

## 1. Resumo (Abstract) — foco deslocado para autorização, estado, revogação e ganho de quem assina

> **Sugestão de resumo pronto para o artigo:**
>
> A proposta de integridade baseada em árvore de Merkle para módulos do kernel
> Linux (série v5 de Weißschuh, discutida na Linux Plumbers Conference 2026)
> concilia verificação criptográfica e compilação reproduzível para módulos
> compilados junto com `vmlinux`, mas mantém módulos de terceiros dependentes
> de assinaturas individuais em keyrings sem escopo de componente, sem proteção
> contra rollback ou congelamento e sem revogação compacta. Este trabalho
> propõe, formaliza e implementa **MR-AUTH**, uma arquitetura de múltiplas
> raízes de Merkle complementares assinadas com ML-DSA (FIPS 204) por versão
> de pacote. O esquema introduz: (i) política local (`AMPO` v2) que vincula
> cada par `(árvore, componente)` a uma lista explícita de nomes canônicos
> extraídos do ELF do módulo (`.modinfo` e `.gnu.linkonce.this_module`) e a
> seis gates concretos de admissão pré-carga, impedindo sombreamento de módulos
> da árvore principal via `depmod` (como `ext4`); (ii) identificador de kernel
> compatível não circular (`AMKI`) calculável em memória a partir de `vermagic`,
> `vmlinux_build_id` e da raiz principal; e (iii) proteção contra rollback,
> congelamento indefinido e revogação regressiva por meio de expiração temporal
> (`expira_em`) em manifestos e tabelas de revogação, marca d'água monotônica
> de relógio (`ultimo_tempo`) e registro antecipado na instalação do pacote.
> Formalizamos as três classes de violação como jogos de segurança reduzidos à
> EUF-CMA do ML-DSA e à resistência a segunda pré-imagem (considerando ataques
> de Kelsey–Schneier em módulos longos) e colisão do SHA-256, além de provar
> lemas de invariância de posição e alvo único intra-árvore. O verificador em
> C11 coincide byte a byte com o patch v5 na rota principal (76 raízes, 23.154
> provas), passa em 126 passos diferenciais contra o modelo em Python e acusa
> 37 de 38 mutações (sendo a única sobrevivente uma guarda provadamente
> redundante). Em medições pareadas contra assinatura individual por módulo, a
> rota por pacote atinge o ponto de equilíbrio a partir de 2 módulos por pacote
> (1,97× menos bytes em ML-DSA-44; até 6,67× com 10 módulos) e reduz o trabalho
> da infraestrutura de assinatura da distribuição a uma única chamada ao HSM
> por versão de pacote; em pacotes reais com binários de dezenas de megabytes
> (NVIDIA + ZFS, 36,45 MB), o tempo de verificação é dominado pelo SHA-256 dos
> binários (~22 ms), evidenciando que o principal ganho prático reside na
> governança de autorização, estado, revogação e no pipeline de assinatura.

---

## 2. Motivação, LPC 2026, assinatura nas distribuições e ataque `depmod` (`ext4`)

Pontos obrigatórios a atualizar na Introdução e em Trabalhos Relacionados
(detalhes e fontes completas em [`docs/modulos-de-terceiros.md`](modulos-de-terceiros.md)):

1. **Atualizar a motivação para o 2º semestre de 2026:** além da cobertura do
   LWN (mar. 2025) e da v5 (mai. 2026), citar a palestra de Thomas Weißschuh na
   **Linux Plumbers Conference (LPC) 2026** (Praga, 5–7 out. 2026, Build Systems
   Microconference), *"The last step to secure reproducible distribution kernels:
   Hash-based module integrity checking"*. Destacar:
   - o dilema real das distribuições: Arch Linux usa chaves efêmeras (seguro,
     porém não reproduzível), NixOS desabilita assinatura (reproduzível, porém
     sem verificação) e Debian usa chave estática com reprodutibilidade não pública;
   - os desafios debatidos em Praga: reordenação de Kbuild (`vmlinux` após
     módulos), interação com IMA e eventual reuso de Merkle do `fs-verity`.
2. **Como as distribuições assinam módulos hoje e o ganho no assinador:**
   - **Debian:** `buildd` compila sem chaves; estágio isolado `linux-signed` /
     Debusine assina via HSM.
   - **Ubuntu:** `linux-restricted-modules` (NVIDIA, IPU6, ZFS) compila no
     Launchpad e solicita assinaturas ao *Launchpad Signing Service* (`lp-signing`)
     apoiado em HSM.
   - **RHEL / Fedora:** servidores dedicados com `pesign`/Koji/HSM para pacotes
     oficiais (`kmod-nvidia-open`) e `akmods`/MOK para compilação local.
   - **Nosso ganho no assinador:** 1 operação ML-DSA no HSM sobre 106 bytes por
     versão do pacote, em vez de $n$ assinaturas modificando cada `.ko`,
     mantendo provas determinísticas verificáveis por qualquer rebuilder.
3. **Ataque de sombreamento via `depmod` (`ext4` pela autoridade NVIDIA):**
   - Por padrão (`depmod.conf(5)`), `depmod` aplica `search updates built-in`
     (ou `search updates extra built-in weak-updates`), dando **precedência** a
     `updates/` e `extra/` sobre `kernel/` (`built-in`).
   - Sem vínculo entre componente e nome ELF, uma autoridade comprometida da
     NVIDIA publica `ext4.ko` na sua árvore e o verificador aceita; no boot ou
     `modprobe ext4`, o kernel carrega o `ext4.ko` malicioso em vez do módulo
     da árvore principal.
   - Nossa correção em `R7`: extração obrigatória do nome canônico de `.modinfo`
     com verificação de consistência em `.gnu.linkonce.this_module`, confronto
     com a lista de nomes do componente em `AMPO` v2 (`NOME_MODULO_NAO_AUTORIZADO`)
     e bloqueio padrão contra colisão com `nomes_principais` (`ADM_SUBSTITUIR_PRINCIPAL`).

---

## 3. Tabela 1 renumerada (ordem exata de aplicação)

Usar exatamente esta tabela no artigo (número = ordem de execução: `R1 → R8` na
rota principal; `R2 → R3 → R4 → R5 → R6 → R7 → R8` na rota complementar):

```latex
\begin{table}[t]
\centering
\caption{Regras do verificador MR-AUTH numeradas na exata ordem de aplicação.}
\label{tab:regras}
\begin{tabular}{clp{4.2cm}}
\toprule
Regra & Verificação executada & Motivos de recusa \\
\midrule
R1 & Rota principal: raiz confiável da imagem, tamanho da prova e caminho (patch v5). & \texttt{ENOPKG}, \texttt{ENOKEY} \\
R2 & Autenticação ML-DSA (ou reaproveitamento via \texttt{comprovante}), autoridade única da árvore e \texttt{id\_kernel} (\texttt{AMKI}). & \texttt{AUTORIDADE\_NAO\_AUTORIZADA}, \texttt{ASSINATURA\_INVALIDA}, \texttt{KERNEL\_INCOMPATIVEL} \\
R3 & Relógio monotônico ($\texttt{agora} \ge \texttt{ultimo\_tempo}$), expiração da tabela \texttt{AMRV} e do manifesto \texttt{AMMF} ($\texttt{agora} \le \texttt{expira\_em}$) e versão não regressiva. & \texttt{RELOGIO\_REGRESSIVO}, \texttt{REVOGACAO\_EXPIRADA}, \texttt{MANIFESTO\_EXPIRADO}, \texttt{ROLLBACK} \\
R4 & Invariantes estruturais da árvore complementar: $\text{folhas} > 0$, profundidade exata, tamanho da prova e $\text{pos} < \text{folhas}$. & \texttt{FORMATO\_INVALIDO}, \texttt{ENOPKG}, \texttt{POSICAO\_INVALIDA} \\
R5 & Folha complementar \texttt{0x03} (árvore, posição, componente, geração, módulo) e caminho de Merkle até a raiz assinada (ou SHA-256 na linha de base). & \texttt{ENOKEY} \\
R6 & Geração mínima na tabela \texttt{AMRV} aceita (e validação monotônica de novas tabelas em \texttt{revogar}). & \texttt{REVOGADO}, \texttt{REVOGACAO\_REGRESSIVA} \\
R7 & Parsing ELF (\texttt{.modinfo} e \texttt{.gnu.linkonce.this\_module}), vínculo $(\text{árvore}, \text{componente}) \to \text{nome ELF}$ e máscara de admissão pré-carga (6 bits). & \texttt{FORMATO\_INVALIDO}, \texttt{COMPONENTE\_NAO\_AUTORIZADO}, \texttt{NOME\_MODULO\_NAO\_AUTORIZADO}, \texttt{PERMISSAO\_NEGADA} \\
R8 & Persistência atômica sob trava (\texttt{AMES} v3) antes de devolver decisão, raiz, autoridade e motivo. & \texttt{ERRO\_PERSISTENCIA} \\
\bottomrule
\end{tabular}
\end{table}
```

### Detalhe dos 3 ajustes estruturais do esquema (pontos descontados nas S2/S3)

1. **Permissões e vínculo de componente (`R7`):** explicar explicitamente que
   módulos carregados executam em ring 0 sem sandbox; portanto os 6 bits da
   máscara (`ADM_CARGA_NORMAL`, `ADM_CARGA_LOCKDOWN`, `ADM_CARGA_POS_BOOT`,
   `ADM_MODULO_PROPRIETARIO`, `ADM_SUBSTITUIR_PRINCIPAL`, `ADM_LIVEPATCH`)
   restringem **admissão pré-carga** antes de qualquer instrução executar,
   separando o que confina autoridade corrompida (`lockdown`, `pós-boot`,
   lista de nomes ELF e `ADM_SUBSTITUIR_PRINCIPAL`) do que é governança de
   conformidade (`proprietário`, `livepatch`).
2. **Kernel compatível (`AMKI`, `R2`):** explicar por que `SHA-256(vmlinuz)`
   embutido na própria imagem é impossível (ponto fixo de SHA-256 + imagem
   compactada indisponível em memória após o boot) e apresentar a definição
   não circular:
   $$\text{id\_kernel} = \text{SHA-256}(\texttt{"AMKI"} \parallel \texttt{0x01} \parallel |v|_{16} \parallel v \parallel |b|_8 \parallel b \parallel d_0 \parallel R_0)$$
   onde $v = \texttt{VERMAGIC\_STRING}$, $b = \texttt{vmlinux\_build\_id}$
   (`NT_GNU_BUILD_ID`) e $(d_0, R_0)$ são a profundidade e a raiz principal.
3. **Congelamento (`V3c`, `R3` e `R6`):** justificar pela literatura
   (TUF v1.0.37 §1.5.2/§4.3/§5.4.4 e Uptane v2.1) por que registro na
   instalação sozinho não barra retenção de metadados na rede (`A1`); adotar
   expiração obrigatória (`expira_em`) em `AMMF`, `AMMS` e `AMRV` + marca
   d'água monotônica `ultimo_tempo` em `AMES` v3 (sob `I5`) **combinada** com
   o comando `registrar` na instalação do pacote.

---

## 4. Lemas, análise criptográfica e jogos de segurança (LaTeX pronto)

Copie diretamente os **Lemas 1 e 2**, os **Teoremas 1, 2 e 3** (jogos
$\mathbf{Exp}^{\text{V}1}$, $\mathbf{Exp}^{\text{V}2}$, $\mathbf{Exp}^{\text{V}3}$)
e a discussão de **EUF-CMA** e **Kelsey–Schneier** de:
- [`docs/argumento-de-seguranca.md`](argumento-de-seguranca.md)
- [`docs/conta-multialvo.md`](conta-multialvo.md)

Pontos-chave que o orientador pediu para destacar no texto:
- **Por que EUF-CMA basta:** o verificador aceita reassinatura do mesmo corpo
  (`AMMF`/`AMRV`), e uma quebra apenas de SUF-CMA sobre o `comprovante` provoca
  apenas *cache miss* sem violação V1/V2/V3.
- **Por que $2^{256}$ NÃO se sustenta na folha longa:** para um `.ko` de 32 MB
  ($L = 2^{19}$ blocos SHA-256), Kelsey–Schneier reduz a segunda pré-imagem
  clássica na folha Merkle–Damgård para $\approx 2^{238}$ (perda de ~18 bits,
  muito acima dos 4 bits de multi-alvo entre 16 raízes). Para os resumos de
  manifesto (`R3`) e comprovante (`R2`), a hipótese correta é **colisão**
  ($2^{128}$ clássico), não segunda pré-imagem.
- **Mutações (37/38) e Variantes (16/16):**
  - Explicar explicitamente que a única mutação sobrevivente entre as 38 é
    retirar `numero_folhas == 0` em `R4`, pois `profundidade(0) == 1` e nenhum
    `uint32_t` satisfaz `posicao < 0` (redundância provada).
  - Explicar que desligar `R4` (antiga `R7`) nas variantes deixa passar **0**
    ataques porque `R5` recalcula a folha com os 32 bits completos de `posicao`
    e recusa com `ENOKEY` (Lema 1), atuando `R4` como defesa em profundidade e
    diagnóstico precoce.

---

## 5. Experimentos, Figura 1 e repetição em x86_64

1. **Consistência numérica (adeus `0,9` vs. `0,94`):** todas as razões em
   [`docs/benchmark.md`](benchmark.md) usam agora **2 casas decimais** tanto
   nas tabelas quanto no texto.
2. **Dispersão nas tabelas:** todas as células de tempo em
   [`docs/benchmark.md`](benchmark.md) já trazem `mediana (Q1–Q3)` das 30
   rodadas — levar o formato `mediana (Q1–Q3)` diretamente para as tabelas do
   artigo.
3. **Ponto de equilíbrio explícito:** destacar que em $n = 1$ módulo por pacote
   as rotas empatam em bytes (`1,00×`) e a assinatura direta tem leve vantagem
   no tempo (`0,97×` em 16 pacotes ML-DSA-44 na spec v2); o ganho começa em
   **$n = 2$ módulos por pacote** (`1,97×` em bytes, `1,83×` em tempo) e cresce
   até `6,67×` (bytes) / `5,86×` (tempo) com 10 módulos (e `7,88×` / `7,13×` em
   ML-DSA-87).
4. **Figura 1 sem sobreposição de rótulos:** usar
   [`docs/figuras/comparacao-painel.svg`](figuras/comparacao-painel.svg) (ou os
   SVGs individuais atualizados), que impõem separação mínima de 22 px com
   linhas-guia entre a ponta de cada curva e o rótulo, validada automaticamente
   pelo teste `test_figuras_sao_svg_validos_sem_sobreposicao_de_rotulos`.
5. **Coleta definitiva em `x86_64` (ação necessária em máquina Linux `x86_64` ou GitHub Actions):**
   - Os dados sintéticos/mistos atuais em `bench/dados/` foram medidos no
     verificador v2 em `arm64` (macOS, Apple Clang 17, OpenSSL 3.6.5), e os
     pacotes reais do Ubuntu ainda estão da rodada anterior em `aarch64` (Debian 13).
   - Para obter números definitivos em **Linux `x86_64` nativo** (e garantir
     que o hardware reportado no artigo e no `README.md` seja 100% idêntico!),
     basta acionar o workflow [`.github/workflows/benchmark-x86_64.yml`](../.github/workflows/benchmark-x86_64.yml)
     no GitHub Actions (ou executar os comandos de [`bench/README.md`](../bench/README.md)
     em um PC/VM Linux `x86_64`), baixar o artefato `benchmark-x86_64` e
     substituir `bench/dados/`, `docs/benchmark.md` e `docs/figuras/`.

---

## 6. Substituição da antiga Seção 7 (Limitações, Trabalhos Futuros e Conclusão)

Remover qualquer texto de "andamento / próximas etapas" da Seção 7 do artigo e
substituir por:

- **Limitações e ameaças à validade:**
  1. *Execução em ring 0:* o verificador controla a admissão pré-carga e o
     escopo de nomes ELF, mas não isola módulos depois de carregados;
     `ADM_MODULO_PROPRIETARIO` e `ADM_LIVEPATCH` são gates de conformidade e
     não confinam uma autoridade já comprometida com permissão de carga.
  2. *Relógio confiável (`I5`):* a defesa contra congelamento pressupõe fonte
     de tempo confiável e impõe política de janela de renovação em sistemas
     desconectados (*air-gapped*).
  3. *Reetiquetamento sob `A2`:* como no SBAT, uma autoridade comprometida pode
     elevar a geração de um binário vulnerável dentro dos seus próprios nomes
     ELF; a revogação da autoridade exige atualização da política `AMPO`.
  4. *Mensagens longas em SHA-256:* folhas de dezenas de megabytes sofrem perda
     de ~18 bits frente a $2^{256}$ por Kelsey–Schneier; a troca do hash de
     folha para SHA-3-256 ou SHA-512/256 fica como trabalho futuro.
  5. *Protótipo em espaço de usuário:* armazenamento protegido (`I3`) é
     simulado por arquivo com trava; integração direta em `kernel/module/main.c`
     e proteção de armazenamento (TPM NV / UEFI autenticado) ficam como
     trabalhos futuros.
- **Conclusão:** resumir que MR-AUTH fecha a lacuna deixada pela série v5 do
  patch de Weißschuh para módulos de terceiros pré-compilados, entregando
  autorização granular vinculada ao ELF, admissão pré-carga, vínculo não
  circular ao kernel, anti-rollback, defesa contra congelamento e revogação
  monotônica, com redução para 1 assinatura ML-DSA no HSM por versão de pacote
  e verificação formal e empírica de ponta a ponta.

---

## 7. Checklist de rastreabilidade contra os feedbacks (Sprint 2 e Sprint 3)

| Item do feedback (S2 / S3) | Onde foi resolvido | Status |
| --- | --- | --- |
| Permissões com significado prático pré-carga | `spec/README.md`, `verifier/mrauth.c`, `ref/varias_raizes.py`, `tools/testar_mrauth.py` | Concluído |
| Vínculo componente ↔ nome ELF + teste `ext4` + análise `depmod` | `verifier/elf.c`, `ref/elf_modulo.py`, `AMPO` v2, `docs/modulos-de-terceiros.md`, testes + mutações | Concluído |
| Kernel compatível não circular (`vermagic` + `vmlinux_build_id` + raiz) | `AMKI` em `spec/README.md`, `verifier/mrauth.c`, `ref/varias_raizes.py` | Concluído |
| Congelamento na V3 (manifesto + tabela de revogação) + momento do registro | `expira_em` (`AMMF`/`AMMS`/`AMRV`) + `ultimo_tempo` (`AMES` v3) + comando `registrar` | Concluído |
| Manifesto conferido uma vez por pacote no verificador | `comprovante` em `AMES` v3 + `registrar` + contador ML-DSA | Concluído |
| Renumerar regras da Tabela 1 para coincidir com a ordem de aplicação | `R1` a `R8` em `spec/README.md`, código, testes, mutações e guia | Concluído |
| Discussão do patch em conferências do 2º semestre de 2026 (LPC 2026) | `docs/modulos-de-terceiros.md` + seção 2 deste guia | Concluído |
| Como distribuições assinam módulos hoje + ganho no lado de quem assina | `docs/modulos-de-terceiros.md` + seção 1/2 deste guia | Concluído |
| Lemas de posição e alvo único intra-árvore + jogos formais V1/V2/V3 | `docs/argumento-de-seguranca.md` + `docs/conta-multialvo.md` | Concluído |
| Kelsey–Schneier em mensagens longas + revisão SPR vs. CR + EUF-CMA vs. SUF-CMA | `docs/argumento-de-seguranca.md` + `docs/conta-multialvo.md` | Concluído |
| Explicar mutação sobrevivente (`zero folhas`) e regra sem ataque (`R4`) | `docs/argumento-de-seguranca.md`, `docs/mutacoes-do-verificador.md`, `docs/variantes-varias-raizes.md` | Concluído |
| Separar desenho S2 (divisão igual) do desenho atual + README sem diário | `historico/s2/`, `tools/benchmark.py`, `docs/benchmark.md`, `README.md` | Concluído |
| Consistência de arredondamento (`0,9` vs. `0,94`), dispersão e Figura 1 sem sobreposição | `tools/tabelas_benchmark.py`, `docs/figuras/comparacao-painel.svg`, teste automatizado de sobreposição | Concluído |
| Repetir medições em hardware Linux `x86_64` | Workflow `.github/workflows/benchmark-x86_64.yml` + `bench/README.md` prontos (rodar em runner/PC `x86_64`) | Pronto p/ rodar em `x86_64` |
| Substituir Seção 7 por Limitações e Conclusão no artigo | Seção 6 deste guia pronta para colar no artigo | Pronto p/ colar no artigo |
