# Guia para o artigo final (aplicação dos feedbacks das Sprints 2, 3 e 4)

Este guia consolida todo o material pronto (textos, lemas, jogos de segurança,
tabelas com dispersão, referências e checklist) para levar ao artigo em LaTeX /
Overleaf, coerente com o código e os dados deste repositório.

---

## 1. Resumo (Abstract) — autorização, versão, revogação e ganho de quem assina

O limite da SBC é de 10 linhas (cerca de 150 palavras). Sugestão com 148
palavras:

> O patch v5 de Weißschuh autentica com uma raiz de Merkle os módulos compilados
> com o kernel Linux, mas não cobre módulos de terceiros, como NVIDIA e ZFS.
> Propomos o MR-AUTH, que acrescenta árvores complementares, cada versão com um
> manifesto assinado com ML-DSA. Uma política local define quais árvores,
> componentes e nomes de módulo cada autoridade pode publicar e com quais bits de
> admissão. O verificador confere o nome no ELF e o nome do arquivo, o que impede
> o sombreamento via `depmod`. Um estado persistente recusa versões antigas e
> revogações regressivas, e um teto de validade na política limita o
> congelamento. Reduzimos a segurança à EUF-CMA do ML-DSA e à segunda pré-imagem
> e colisão do SHA-256. Quem assina faz uma assinatura por versão da árvore, não
> uma por módulo. Com dois módulos por pacote, a autenticação já ocupa cerca de
> metade dos bytes da assinatura por módulo.

---

## 2. Motivação, LPC 2026, assinatura nas distribuições e ataque `depmod` (`ext4`)

Pontos obrigatórios a atualizar na Introdução e em Trabalhos Relacionados
(detalhes e fontes completas em [`docs/modulos-de-terceiros.md`](modulos-de-terceiros.md)):

1. **Atualizar a motivação para o 2º semestre de 2026:** além da cobertura do
   LWN (mar. 2025) e da v5 (mai. 2026), citar a palestra de Thomas Weißschuh na
   **Linux Plumbers Conference (LPC) 2026** (Praga, 7 out. 2026, Build Systems
   Microconference), *"The last step to secure reproducible distribution kernels:
   Hash-based module integrity checking"*, e o relato no LWN (J. Edge,
   21/10/2026). Destacar:
   - o conflito entre segurança da chave e build reproduzível: o Arch assina
     com chave efêmera e perde a reprodutibilidade, o NixOS não assina módulos
     e o Debian usa uma chave não pública com empacotamento mais trabalhoso;
   - que, na LPC, Weißschuh sugeriu passar no boot uma árvore para módulos
     compilados depois: é a lacuna que o MR-AUTH cobre;
   - o que ficou em aberto: ordem do Kbuild (`vmlinux` depois dos módulos) e
     interação com IMA.
2. **Como as distribuições assinam módulos hoje e o ganho no assinador** (só
   o que tem fonte em `docs/modulos-de-terceiros.md`):
   - **Debian:** desde 2023 os módulos são assinados com uma chave criada no
     build e descartada; a chave de Secure Boot assina só a imagem.
   - **Ubuntu:** IPU6 e ZFS vêm de `linux-main-signed` e a NVIDIA de
     `linux-restricted-signatures`; o serviço de assinatura do Launchpad
     assina kernels e módulos com as chaves isoladas do resto do Launchpad.
   - **RHEL:** os módulos abertos da NVIDIA vêm pré-compilados e assinados
     pela Red Hat (`kmod-nvidia-open`).
   - **DKMS e `akmods`:** o módulo é assinado na máquina com uma MOK local.
   - **Nosso ganho no assinador:** na LPC, uma distribuição relatou que
     assinar milhares de módulos no HSM deixava o build lento. O MR-AUTH
     troca $n$ assinaturas por uma assinatura ML-DSA sobre o manifesto de 106
     bytes por versão do pacote, com provas determinísticas que qualquer
     rebuilder confere sem a chave.
3. **Ataque de sombreamento via `depmod` (`ext4` pela autoridade NVIDIA):**
   - O `depmod` indexa cada `.ko` pelo nome do arquivo (`path_to_modname`) e,
     sem configuração, põe `updates/` antes de `built-in` (`depmod.d(5)`); a
     distribuição pode acrescentar diretórios à diretiva `search`.
   - Sem vínculo entre componente e nome ELF, uma autoridade comprometida da
     NVIDIA publica `ext4.ko` na sua árvore e o verificador aceita; no boot ou
     `modprobe ext4`, o kernel carrega o `ext4.ko` malicioso em vez do módulo
     da árvore principal.
   - Nossa correção em `R7`: extração obrigatória do nome canônico de `.modinfo`
     com verificação de consistência em `.gnu.linkonce.this_module`, confronto
     com a lista de nomes do componente em `AMPO` v3 (`NOME_MODULO_NAO_AUTORIZADO`)
     e bloqueio padrão contra colisão com `nomes_principais` (`ADM_SUBSTITUIR_PRINCIPAL`).
   - Vínculo com o nome do arquivo: o `depmod` escolhe o módulo pelo nome do
     arquivo, não pelo nome no ELF. Sem esse vínculo, um `updates/ext4.ko` com
     nome interno autorizado (ex.: `nvidia_x`) sombrearia o `ext4`. O carregador
     passa o nome do arquivo, `R7` o canoniza como `path_to_modname` do kmod e
     exige igualdade com o nome ELF (`NOME_MODULO_NAO_AUTORIZADO`).
   - Vínculo com `alias=`: o `depmod` copia os `alias=` de cada módulo para
     `modules.alias`, e o `modprobe` consulta esse arquivo antes de
     `modules.builtin`; um alias pode então escolher o que ele carrega (nome de
     módulo embutido, `fs-ext4`, hardware). A `AMPO` v3 dá a cada componente
     uma lista de padrões de alias (`prefixo*` ou texto exato), e `R7` recusa
     com `ALIAS_NAO_AUTORIZADO` o `alias=` que nenhum padrão cobre, lendo os
     bytes autenticados do módulo e sem depender da autoridade
     (`docs/alias-e-modprobe.md`).

---

## 3. Tabela 1 renumerada (ordem exata de aplicação)

Usar exatamente esta tabela no artigo (número = ordem de execução: `R1 → R8` na
rota principal; `R2 → R3 → R4 → R5 → R6 → R7 → R8` na rota complementar):

```latex
\begin{table}[t]
\centering
\caption{Regras do verificador MR-AUTH numeradas na exata ordem de aplicação.}
\label{tab:regras}
\footnotesize
\begin{tabular}{@{}c>{\raggedright\arraybackslash}p{7.2cm}>{\raggedright\arraybackslash}p{5.8cm}@{}}
\toprule
Regra & Verificação executada & Motivos de recusa \\
\midrule
R1 & Rota principal: raiz confiável da imagem, tamanho da prova e caminho (patch v5). & \texttt{ENOPKG}, \texttt{ENOKEY} \\
R2 & Autenticação ML-DSA (ou reaproveitamento via \texttt{comprovante}), autoridade única da árvore e \texttt{id\_kernel} (\texttt{AMKI}). & \texttt{AUTORIDADE\_NAO\_AUTORIZADA}, \texttt{ASSINATURA\_INVALIDA}, \texttt{KERNEL\_INCOMPATIVEL} \\
R3 & Relógio monotônico ($\texttt{agora} \ge \texttt{ultimo\_tempo}$), expiração da tabela \texttt{AMRV} e do manifesto \texttt{AMMF} ($\texttt{agora} \le \texttt{expira\_em}$), prazo do manifesto ou declaração até $\texttt{agora} + \texttt{validade\_maxima}$ e versão não regressiva. & \texttt{RELOGIO\_REGRESSIVO}, \texttt{REVOGACAO\_EXPIRADA}, \texttt{MANIFESTO\_EXPIRADO}, \texttt{VALIDADE\_EXCESSIVA}, \texttt{ROLLBACK} \\
R4 & Invariantes estruturais da árvore complementar: $\text{folhas} > 0$, profundidade exata, tamanho da prova e $\text{pos} < \text{folhas}$. & \texttt{FORMATO\_INVALIDO}, \texttt{ENOPKG}, \texttt{POSICAO\_INVALIDA} \\
R5 & Folha complementar \texttt{0x03} (árvore, posição, componente, geração, módulo) e caminho de Merkle até a raiz assinada (ou SHA-256 na linha de base). & \texttt{ENOKEY} \\
R6 & Geração mínima na tabela \texttt{AMRV} aceita (e, em \texttt{revogar}, validação monotônica de novas tabelas com prazo até $\texttt{agora} + \texttt{validade\_maxima}$). & \texttt{REVOGADO}, \texttt{REVOGACAO\_REGRESSIVA}, \texttt{VALIDADE\_EXCESSIVA} \\
R7 & Parsing ELF (\texttt{.modinfo} terminada em \texttt{\textbackslash 0} e \texttt{.gnu.linkonce.this\_module}), nome do arquivo igual ao nome ELF, vínculo $(\text{árvore}, \text{componente}) \to \text{nome ELF}$ e máscara de admissão pré-carga (6 bits). & \texttt{FORMATO\_INVALIDO}, \texttt{COMPONENTE\_NAO\_AUTORIZADO}, \texttt{NOME\_MODULO\_NAO\_AUTORIZADO}, \texttt{PERMISSAO\_NEGADA} \\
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
   o comando `registrar` na instalação do pacote. Como `expira_em` é escolhido
   por quem assina, a política fixa o teto `validade_maxima`
   (`VALIDADE_EXCESSIVA`): mesmo com a chave de revogação vazada (`A3`), cada
   tabela congela o verificador por no máximo `validade_maxima`.

---

## 4. Lemas, análise criptográfica e jogos de segurança

O artigo tem limite de 7 páginas, então a formalização se divide assim:
- **Entra no artigo:** os enunciados dos Lemas 1 e 2 e dos Teoremas 1, 2 e 3
  (jogos $\mathbf{Exp}^{\text{V}1}$, $\mathbf{Exp}^{\text{V}2}$,
  $\mathbf{Exp}^{\text{V}3}$, com os dois casos do limite do Teorema 1), a
  Tabela 1 nova (seção 3) e as limitações em poucas linhas (seção 6).
- **Fica só no repositório:** as provas completas, a conta de Kelsey–Schneier
  por pacote e o registro de revisão da spec, em
  [`docs/argumento-de-seguranca.md`](argumento-de-seguranca.md) e
  [`docs/conta-multialvo.md`](conta-multialvo.md). O artigo cita esses arquivos.

Pontos-chave que o orientador pediu para destacar no texto:
- **Por que EUF-CMA basta:** o verificador aceita reassinatura do mesmo corpo
  (`AMMF`/`AMRV`), e uma quebra apenas de SUF-CMA sobre o `comprovante` provoca
  apenas *cache miss* sem violação V1/V2/V3.
- **Por que $2^{256}$ NÃO se sustenta na folha longa:** nenhum módulo
  complementar do corpus passa de 25.743.406 bytes (total do pacote NVIDIA 580
  Open em `bench/dados/proveniencia.csv`), então
  $k \le \log_2(\text{bytes}/64) \approx 18{,}62$ e Kelsey–Schneier deixa a
  segunda pré-imagem clássica na folha Merkle–Damgård em $\ge 2^{238{,}4}$
  (perda de até 17,6 bits, muito acima dos 4 bits de multi-alvo entre 16
  raízes). Para os resumos de manifesto (`R3`) e comprovante (`R2`), e para a
  árvore quando o adversário escolhe os módulos que a autoridade assina, a
  hipótese correta é **colisão** ($2^{128}$ clássico), não segunda pré-imagem.
- **Mutações (67/68) e Variantes (19/19):**
  - Explicar explicitamente que a única mutação sobrevivente entre as 68 é
    retirar `numero_folhas == 0` em `R4`, pois `profundidade(0) == 1` e nenhum
    `uint32_t` satisfaz `posicao < 0` (redundância provada).
  - Explicar que desligar `R4` (antiga `R7`) nas variantes deixa passar **0**
    ataques porque `R5` recalcula a folha com os 32 bits completos de `posicao`
    e recusa com `ENOKEY` (Lema 1), atuando `R4` como defesa em profundidade e
    diagnóstico precoce.

---

## 5. Experimentos, Figura 1 e medições definitivas em Linux `x86_64`

1. **Ambiente unificado (mesmo hardware no artigo e no `README.md`):**
   - **Máquina:** VM do GitHub Actions com AMD EPYC 9V45 (`x86_64`, Linux, Ubuntu 26.04.1 LTS, 4 vCPUs; execução 48799965969, commit `456e3a5`);
   - **Container de execução:** Debian GNU/Linux 13 (*trixie*), `x86_64`;
   - **Compilador e biblioteca criptográfica:** `gcc (Debian 14.2.0-19) 14.2.0`, `OpenSSL 3.5.10 1 Dec 2026`;
   - **Microbenchmark ML-DSA (`docs/ml-dsa.md`, 30 rodadas, mediana e Q1–Q3):**
     - ML-DSA-44: gerar `71,5 (71,1–71,8) µs`, assinar `413,3 (392,0–433,4) µs`, verificar `80,4 (80,3–81,8) µs`;
     - ML-DSA-65: gerar `128,9 (128,7–130,4) µs`, assinar `661,3 (645,1–699,7) µs`, verificar `123,1 (123,0–123,5) µs`;
     - ML-DSA-87: gerar `177,1 (176,6–178,1) µs`, assinar `771,0 (732,2–801,8) µs`, verificar `191,7 (191,4–192,3) µs`.
2. **Consistência numérica (adeus `0,9` vs. `0,94`):** todas as razões em
   [`docs/benchmark.md`](benchmark.md) usam agora **2 casas decimais** tanto
   nas tabelas quanto no texto.
3. **Dispersão nas tabelas:** todas as células de tempo em
   [`docs/benchmark.md`](benchmark.md) já trazem `mediana (Q1–Q3)` das 30
   rodadas — levar o formato `mediana (Q1–Q3)` diretamente para as tabelas do
   artigo.
4. **Ponto de equilíbrio explícito (spec v2, Debian 13 `x86_64`, 16 pacotes):**
   - **$n = 1$ módulo por pacote:** empate em bytes (`1,00×`, `2.562` vs. `2.565 B` em ML-DSA-44) e leve vantagem da assinatura direta no tempo (`0,98×`: `1,42 (1,41–1,42)` vs. `1,38 (1,38–1,39) ms`), pois a rota por pacote também executa a prova de 1 nível e o comprovante no estado;
   - **$n = 2$ módulos por pacote (ponto de equilíbrio):** a rota por pacote já economiza quase metade dos bytes (`1,97×`) e do tempo (`1,84×`: `1,51 (1,50–1,51)` vs. `2,77 (2,77–2,79) ms` em ML-DSA-44; `1,85×` em ML-DSA-87);
   - **$n = 10$ módulos por pacote:** atinge `6,67×` em bytes e `6,42×` em tempo em ML-DSA-44 (`2,18 (2,17–2,19)` vs. `13,99 (13,98–14,01) ms`) e `7,88×` / `7,60×` em ML-DSA-87 (`4,28 (4,26–4,36)` vs. `32,53 (32,33–32,81) ms`).
   - **Endereços nos nós internos (`0x04`):** razão mediana exatamente `1,00` (`0,93–1,06` por pacote, `0,91–1,06` por módulo nas 60 configurações).
   - **Pacotes reais do Ubuntu 26.04 (`7.0.0-43-generic`, spec v2 em `x86_64`, ML-DSA-44, 6.901 `nomes_principais` em `AMPO` v3):**
     - **IPU6** (`14` módulos, `0,81 MB`): `4.374` vs. `35.910 B` (`8,21×`), `1,76 (1,71–1,80)` vs. `2,84 (2,75–2,91) ms` (`1,62×`; inclui a leitura da lista de 6.901 nomes principais em `AMPO` v3 nas duas rotas);
     - **NVIDIA + ZFS** (`5+2` módulos, `36,45 MB`): `5.624` vs. `17.955 B` (`3,19×`), `17,69 (17,61–18,38)` vs. `17,98 (17,87–18,27) ms` (`1,02×`);
     - **IPU6 + NVIDIA + ZFS** (`14+5+2` módulos, `37,26 MB`): `9.998` vs. `53.865 B` (`5,39×`), `19,01 (18,93–19,15)` vs. `20,47 (20,40–20,73) ms` (`1,08×`).
5. **Figura 1 (artigo):** o `artigo.tex` já desenha a figura com `pgfplots`
   (`groupplot` 2×1). Falta trocar as coordenadas pelos números `x86_64` de
   [`docs/benchmark.md`](benchmark.md) e usar `xmode=log, log basis x=2` no
   painel direito: no eixo linear, os pontos de 1 e 2 pacotes ficam sobrepostos.
   Com `log ticks with fixed point`, os rótulos saem como 1, 2, 4, 8, 16. Os
   bytes por módulo são os bytes do pacote divididos pelos módulos por pacote; o
   tempo é a mediana com 10 módulos por pacote:
   ```latex
   % painel esquerdo: bytes por módulo
   \addplot[plasmaA, mark=*] coordinates {(1,2562) (2,1299) (5,605.2) (10,384.6)};
   \addplot[plasmaB, mark=*] coordinates {(1,2565) (2,2565) (5,2565) (10,2565)};
   \addplot[plasmaA, mark=*, dashed] coordinates {(1,4769) (2,2402.5) (5,1046.6) (10,605.3)};
   \addplot[plasmaB, mark=*, dashed] coordinates {(1,4772) (2,4772) (5,4772) (10,4772)};
   % painel direito: tempo (ms) de pacotes de 10 módulos
   \nextgroupplot[xlabel={pacotes de 10 módulos}, ylabel={tempo (ms)}, xtick={1,2,4,8,16},
     xmode=log, log basis x=2, log ticks with fixed point]
   \addplot[plasmaA, mark=*] coordinates {(1,0.13) (2,0.25) (4,0.51) (8,1.04) (16,2.18)};
   \addplot[plasmaB, mark=*] coordinates {(1,0.93) (2,1.72) (4,3.48) (8,6.95) (16,13.99)};
   \addplot[plasmaA, mark=*, dashed] coordinates {(1,0.27) (2,0.52) (4,1.03) (8,2.07) (16,4.28)};
   \addplot[plasmaB, mark=*, dashed] coordinates {(1,2.16) (2,4.01) (4,8.06) (8,16.01) (16,32.53)};
   ```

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
  4. *Mensagens longas em SHA-256:* no maior pacote do corpus (25,74 MB), a
     folha perde até 17,6 bits frente a $2^{256}$ por Kelsey–Schneier
     ($\ge 2^{238{,}4}$); a troca do hash de folha para SHA-3-256 ou
     SHA-512/256 fica como trabalho futuro.
  5. *Protótipo em espaço de usuário:* armazenamento protegido (`I3`) é
     simulado por arquivo com trava. **Trabalho futuro, o ponto que mais
     fortaleceria o trabalho:** levar o verificador ao carregador do kernel
     (`kernel/module/main.c`), mesmo num protótipo, com o patch v5 aplicado, o
     nome do arquivo e o contexto entregues ao verificador, ML-DSA no kernel e
     política e estado em initramfs, UEFI ou NV do TPM. Só assim se testa a
     hipótese do carregador do Teorema 2 e se mede o boot em hardware real,
     inclusive em máquinas mais lentas, onde a vantagem deve crescer.
  6. *Expiração da tabela de revogação sem rede:* se a tabela `AMRV` expira
     numa máquina sem rede, o verificador recusa todos os módulos
     complementares (`REVOGACAO_EXPIRADA`), inclusive drivers já instalados e
     necessários no boot. O esquema troca disponibilidade por frescor; o prazo
     das tabelas, limitado por `validade_maxima`, define quanto tempo a
     máquina aguenta desconectada.
  7. *Política dos aliases:* a cobertura de `alias=` vale o que valem os
     padrões que o dono escreve (um prefixo largo devolve a brecha) e é por
     prefixo; um padrão por dispositivo teria de ser listado um a um.
  8. *Como a política chega íntegra (`I2`):* o Teorema 2 e o teto de validade
     dependem dela. Três caminhos (embutida e assinada pela distribuição,
     arquivo assinado pela chave do dono registrada como MOK, política medida
     no TPM), nenhum implementado, e uma política antiga e mais larga seria um
     rollback que o estado ainda não detecta (`spec/README.md`).
  9. *Provas:* os Teoremas 1 a 3 são esboços manuais; o Lema 1 está verificado
     por um provador SMT só para N de 1 a 32 e com o hash abstrato
     (`docs/lema1-mecanizado.md`).
- **Conclusão:** resumir que MR-AUTH fecha a lacuna deixada pela série v5 do
  patch de Weißschuh para módulos de terceiros pré-compilados, entregando
  autorização granular vinculada ao ELF, admissão pré-carga, vínculo não
  circular ao kernel, anti-rollback, defesa contra congelamento e revogação
  monotônica, com redução para 1 assinatura ML-DSA no HSM por versão de pacote
  e verificação formal e empírica de ponta a ponta.

---

## 7. Checklist de rastreabilidade contra os feedbacks (Sprint 2 e Sprint 3)

"Concluído" só quando está feito no repositório. A coluna do artigo diz o que
falta levar ao `artigo.tex`.

| Item do feedback (S2 / S3) ou correção | Onde no repositório | Repositório | Artigo |
| --- | --- | --- | --- |
| Permissões com significado prático pré-carga | `spec/README.md`, `verifier/mrauth.c`, `ref/varias_raizes.py`, `tools/testar_mrauth.py` | Concluído | No artigo, a fazer |
| Vínculo componente ↔ nome ELF + teste `ext4` + análise `depmod` | `verifier/elf.c`, `ref/elf_modulo.py`, `AMPO` v3, `docs/modulos-de-terceiros.md`, testes + mutações | Concluído | No artigo, a fazer |
| Kernel compatível não circular (`vermagic` + `vmlinux_build_id` + raiz) | `AMKI` em `spec/README.md`, `verifier/mrauth.c`, `ref/varias_raizes.py` | Concluído | No artigo, a fazer |
| Congelamento na V3 (manifesto + tabela de revogação) + momento do registro | `expira_em` (`AMMF`/`AMMS`/`AMRV`) + `ultimo_tempo` (`AMES` v3) + comando `registrar` | Concluído | No artigo, a fazer |
| Manifesto conferido uma vez por pacote no verificador | `comprovante` em `AMES` v3 + `registrar` + contador ML-DSA | Concluído | No artigo, a fazer |
| Renumerar regras da Tabela 1 para coincidir com a ordem de aplicação | `R1` a `R8` em `spec/README.md`, código, testes, mutações e seção 3 deste guia | Concluído | No artigo, a fazer (o `artigo.tex` ainda usa a numeração antiga) |
| Discussão do patch em conferências do 2º semestre de 2026 (LPC 2026) | `docs/modulos-de-terceiros.md` + seção 2 deste guia | Concluído | No artigo, a fazer |
| Como distribuições assinam módulos hoje + ganho no lado de quem assina | `docs/modulos-de-terceiros.md` + seções 1 e 2 deste guia | Concluído | No artigo, a fazer |
| Lemas de posição e alvo único intra-árvore + jogos formais V1/V2/V3 | `docs/argumento-de-seguranca.md` + `docs/conta-multialvo.md` | Concluído | No artigo, a fazer (só enunciados; seção 4) |
| Kelsey–Schneier em mensagens longas + revisão SPR vs. CR + EUF-CMA vs. SUF-CMA | `docs/argumento-de-seguranca.md` + `docs/conta-multialvo.md` | Concluído | No artigo, a fazer |
| Explicar mutação sobrevivente (`zero folhas`) e regra sem ataque (`R4`) | `docs/argumento-de-seguranca.md`, `docs/mutacoes-do-verificador.md`, `docs/variantes-varias-raizes.md` | Concluído | No artigo, a fazer |
| Separar desenho S2 (divisão igual) do desenho atual + README sem diário | `historico/s2/`, `tools/benchmark.py`, `docs/benchmark.md`, `README.md` | Concluído | No artigo, a fazer (descrever só o desenho atual) |
| Consistência de arredondamento (`0,9` vs. `0,94`), dispersão nas tabelas e remoção de SVGs | `tools/tabelas_benchmark.py`, `docs/benchmark.md`, `bench/dados/*.csv` | Concluído | No artigo, a fazer (tabelas com 2 casas e Q1–Q3; Figura 1 em `pgfplots`, seção 5) |
| Repetir medições em hardware Linux `x86_64` | `bench/dados/*.csv`, `docs/benchmark.md`, `docs/ml-dsa.md`, `docs/comparacao-com-patch.md`, `docs/mutacoes-do-verificador.md` (AMD EPYC 9V45, Debian 13 `x86_64`) | Concluído | No artigo, a fazer (o `artigo.tex` ainda traz os números antigos) |
| Substituir Seção 7 por Limitações e Conclusão no artigo | Seção 6 deste guia | Texto pronto neste guia | No artigo, a fazer |
| Qualquer entrada `livepatch=` exige `ADM_LIVEPATCH` | `spec/README.md`, verificador em C, modelo em Python, testes | Concluído | No artigo, a fazer |
| `.modinfo` sem `\0` final recusada com `FORMATO_INVALIDO` | `spec/README.md`, verificador em C, modelo em Python, testes | Concluído | No artigo, a fazer |
| Nome do arquivo igual ao nome ELF (`path_to_modname` do kmod) | `spec/README.md`, verificador em C, modelo em Python, testes | Concluído | No artigo, a fazer |
| `validade_maxima` em `AMPO` e motivo `VALIDADE_EXCESSIVA` | `spec/README.md`, verificador em C, modelo em Python, testes | Concluído | No artigo, a fazer |
| Cobertura de `alias=` por padrões na política (`ALIAS_NAO_AUTORIZADO`) | `spec/README.md`, `AMPO` v3, verificador em C, modelo em Python, `docs/alias-e-modprobe.md`, vetores, variantes e 10 mutações | Concluído | No artigo, a fazer |
| Como a política chega íntegra | `spec/README.md` ("Como a política chega íntegra"), `docs/modelo-de-ameacas.md` | Descrito, não implementado | No artigo, a fazer |
| Mecanizar o Lema 1 | `tools/mecanizar_lema1.py`, `docs/lema1-mecanizado.md` | Concluído para N de 1 a 32 | No artigo, a fazer |
| Verificador no carregador do kernel, boot em hardware real | `README.md` ("Limites e trabalho futuro") | **Trabalho futuro** | No artigo, em trabalhos futuros |
