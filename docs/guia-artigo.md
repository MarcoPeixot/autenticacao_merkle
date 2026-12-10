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
> redundante). Em medições pareadas contra assinatura individual por módulo em
> Linux `x86_64` (Debian 13, Intel Xeon Platinum 8573C, OpenSSL 3.5.10), a rota
> por pacote atinge o ponto de equilíbrio a partir de 2 módulos por pacote
> (1,97× menos bytes e 1,86× menos tempo em ML-DSA-44; até 6,67× / 6,00× com 10
> módulos e 7,88× / 7,30× em ML-DSA-87) e reduz o trabalho da infraestrutura de
> assinatura da distribuição a uma única chamada ao HSM por versão de pacote;
> em pacotes reais do Ubuntu 26.04 com binários de dezenas de megabytes
> (NVIDIA + ZFS, 36,45 MB), o tempo de verificação é dominado pelo SHA-256 dos
> binários (~26,6 ms, razão 1,02×), evidenciando que o principal ganho prático
> reside na governança de autorização, estado, revogação e no pipeline de
> assinatura.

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

## 5. Experimentos, Figura 1 e medições definitivas em Linux `x86_64`

1. **Ambiente unificado (mesmo hardware no artigo e no `README.md`):**
   - **Máquina:** Intel Xeon Platinum 8573C (`x86_64`, Linux, Ubuntu 26.04.1 LTS, 4 vCPUs);
   - **Container de execução:** Debian GNU/Linux 13 (*trixie*), `x86_64`;
   - **Compilador e biblioteca criptográfica:** `gcc (Debian 14.2.0-19) 14.2.0`, `OpenSSL 3.5.10 1 Dec 2026`;
   - **Microbenchmark ML-DSA (`docs/ml-dsa.md`, 30 rodadas, mediana e Q1–Q3):**
     - ML-DSA-44: gerar `103,8 (102,7–105,5) µs`, assinar `556,6 (537,1–579,6) µs`, verificar `112,3 (111,9–112,8) µs`;
     - ML-DSA-65: gerar `185,2 (183,6–186,3) µs`, assinar `895,5 (865,7–964,7) µs`, verificar `172,6 (171,8–173,3) µs`;
     - ML-DSA-87: gerar `256,4 (254,4–258,3) µs`, assinar `1.079,2 (1.027,0–1.104,8) µs`, verificar `270,6 (269,4–271,6) µs`.
2. **Consistência numérica (adeus `0,9` vs. `0,94`):** todas as razões em
   [`docs/benchmark.md`](benchmark.md) usam agora **2 casas decimais** tanto
   nas tabelas quanto no texto.
3. **Dispersão nas tabelas:** todas as células de tempo em
   [`docs/benchmark.md`](benchmark.md) já trazem `mediana (Q1–Q3)` das 30
   rodadas — levar o formato `mediana (Q1–Q3)` diretamente para as tabelas do
   artigo.
4. **Ponto de equilíbrio explícito (spec v2, Debian 13 `x86_64`, 16 pacotes):**
   - **$n = 1$ módulo por pacote:** empate em bytes (`1,00×`, `2.562` vs. `2.565 B` em ML-DSA-44) e leve vantagem da assinatura direta no tempo (`0,98×`: `1,99 (1,98–1,99)` vs. `1,94 (1,93–1,94) ms`), pois a rota por pacote também executa a prova de 1 nível e o comprovante no estado;
   - **$n = 2$ módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes (`1,97×`) e do tempo (`1,86×`: `2,08 (2,07–2,11)` vs. `3,87 (3,86–3,88) ms` em ML-DSA-44; `1,91×` em ML-DSA-87);
   - **$n = 10$ módulos por pacote:** atinge `6,67×` em bytes e `6,00×` em tempo em ML-DSA-44 (`3,29 (3,28–3,33)` vs. `19,72 (19,67–19,81) ms`) e `7,88×` / `7,30×` em ML-DSA-87 (`6,21 (6,20–6,24)` vs. `45,31 (45,21–45,40) ms`).
   - **Endereços nos nós internos (`0x04`):** razão mediana exatamente `1,00` (`0,96–1,01` por pacote, `0,95–1,02` por módulo nas 60 configurações).
   - **Pacotes reais do Ubuntu 26.04 (`7.0.0-43-generic`, spec v2 em `x86_64`, ML-DSA-44, 6.901 `nomes_principais` em `AMPO` v2):**
     - **IPU6** (`14` módulos, `0,81 MB`): `4.374` vs. `35.910 B` (`8,21×`), `3,98 (3,97–3,99)` vs. `5,50 (5,48–5,52) ms` (`1,38×`; inclui a leitura da lista de 6.901 nomes principais em `AMPO` v2 nas duas rotas);
     - **NVIDIA + ZFS** (`5+2` módulos, `36,45 MB`): `5.624` vs. `17.955 B` (`3,19×`), `26,60 (26,55–26,71)` vs. `27,21 (27,13–27,28) ms` (`1,02×`);
     - **IPU6 + NVIDIA + ZFS** (`14+5+2` módulos, `37,26 MB`): `9.998` vs. `53.865 B` (`5,39×`), `30,55 (30,45–30,60)` vs. `32,66 (32,59–32,80) ms` (`1,07×`).
5. **Figura 1 (artigo):** montar externamente em `matplotlib` a partir dos
   dados brutos de `bench/dados/grade-completa.csv` e `bench/dados/pacotes-reais.csv`,
   garantindo espaçamento vertical nos rótulos do painel direito para eliminar
   a sobreposição apontada na Sprint 3 (o repositório mantém apenas os dados
   brutos e os scripts de medição/tabelas, sem imagens geradas).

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
| Consistência de arredondamento (`0,9` vs. `0,94`), dispersão nas tabelas e remoção de SVGs | `tools/tabelas_benchmark.py`, `docs/benchmark.md`, `bench/dados/*.csv` (figuras do artigo feitas separadamente com `matplotlib`) | Concluído |
| Repetir medições em hardware Linux `x86_64` | `bench/dados/*.csv`, `docs/benchmark.md`, `docs/ml-dsa.md`, `docs/comparacao-com-patch.md`, `docs/mutacoes-do-verificador.md` (Intel Xeon Platinum 8573C, Debian 13 `x86_64`) | Concluído |
| Substituir Seção 7 por Limitações e Conclusão no artigo | Seção 6 deste guia pronta para colar no artigo | Pronto p/ colar no artigo |
