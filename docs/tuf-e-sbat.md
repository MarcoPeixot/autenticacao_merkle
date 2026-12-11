# TUF, Uptane e SBAT: o que aproveitamos e como resolvemos o congelamento

Do **TUF** e de sua adaptação embarcada **Uptane**, aproveitamos o controle
monotônico de versões dos metadados assinados e a **defesa contra ataques de
congelamento por expiração temporal (`expira_em`) verificada contra relógio
confiável e monotônico**. Do **SBAT**, aproveitamos a revogação compacta por
número de geração mínima por componente. Ficaram de fora apenas assinaturas com
limiar (*threshold*) entre múltiplas chaves por papel.

## Como TUF e Uptane tratam o congelamento (escolha de projeto)

Na especificação do TUF (v1.0.37, seções 1.5.2, 4.3 e 5.4.4) e no padrão
Uptane (v2.0/v2.1), existem duas fontes distintas de defasagem de versão:

1. **Janela local entre instalação e primeiro uso:** se a versão de uma árvore
   só é gravada no estado quando um módulo dela é carregado pela primeira vez,
   um pacote atualizado e instalado em disco ainda permite o replay da versão
   anterior até o primeiro `modprobe`.
2. **Ataque de congelamento indefinido na distribuição (`A1`):** mesmo gravando
   a versão na instalação, um atacante que controle o espelho ou a rede pode
   simplesmente **reter tanto o manifesto novo quanto a tabela de revogação
   nova**, entregando indefinidamente artefatos antigos com assinaturas válidas.

A literatura de atualização segura (Samuel et al., CCS 2010; Kuppusamy et al.,
Uptane) mostra que **o registro na instalação sozinho não barra congelamento na
rede**: a única forma de limitar o congelamento indefinido é atribuir **prazo
de expiração (`expira_em`)** aos metadados e verificá-lo contra um **relógio
confiável**, combinando isso a uma marca d'água monotônica contra retrocesso de
RTC (problema clássico em sistemas embarcados e boot inicial tratado pelo Uptane).

**Solução adotada na especificação v2:** combinamos os dois mecanismos:
- **`expira_em:u64` obrigatório no manifesto (`AMMF`), na declaração (`AMMS`) e
  na tabela de revogação (`AMRV`)**, verificado em `R3` e `R6` contra `agora`
  (hipótese `I5`), mais **`ultimo_tempo:u64` persistido em `AMES` v3** para
  recusar retrocessos do relógio (`RELOGIO_REGRESSIVO`). A tabela de revogação
  atua com janela mais curta (análoga ao papel `timestamp` do TUF ou `nextUpdate`
  de CRL): se o atacante retiver atualizações de revogação além de `expira_em`,
  a carga de módulos complementares é bloqueada (`REVOGACAO_EXPIRADA`) até a
  chegada de uma tabela renovada (que pode manter os mesmos mínimos com versão
  incrementada e novo `expira_em`).
- **Teto de validade (`validade_maxima:u64` em `AMPO`):** quem assina escolhe
  `expira_em`, e uma chave vazada poderia assinar uma tabela de revogação com
  `expira_em` distante e congelar os mínimos por anos. Por isso o verificador
  recusa com `VALIDADE_EXCESSIVA` manifesto, declaração ou tabela de revogação
  com `expira_em > agora + validade_maxima`. Mesmo com a chave de revogação
  vazada, cada tabela congela o verificador por no máximo `validade_maxima`.
- **Operação `registrar` na instalação do pacote:** fecha imediatamente a janela
  entre a instalação do pacote complementar e o primeiro `modprobe`, gravando
  versão, resumo, comprovante ML-DSA e `ultimo_tempo` no estado (`R2 → R3 → R4 → R8`).

**Compromisso assumido e justificado:** a defesa contra congelamento exige uma
fonte de tempo confiável (`I5`, ex.: RTC protegido/TPM ou tempo autenticado em
rede). Em ambientes permanentemente desconectados (*air-gapped*), o operador
configura `validade_maxima` mais longa ou renovação periódica offline — o
mesmo compromisso inerente ao TUF e ao Uptane.

## Mapeamento contra os ataques do TUF (v1.0.37, seção 1.5.2)

| Ataque no TUF | Equivalente no verificador | Regra | Situação |
| --- | --- | --- | --- |
| Instalação arbitrária | Módulo que nenhuma autoridade autorizou (V1) | R2, R5 | Coberto |
| Rollback | Manifesto ou tabela de revogação mais antigos (V3a, V3b) | R3, R6 | Coberto |
| Congelamento indefinido | Reter manifestos ou tabelas novos além do prazo (V3c) | R3, R6 (`expira_em` + `validade_maxima` + `ultimo_tempo` + `registrar`) | **Coberto** (sob I5; com chave vazada, limitado a `validade_maxima`) |
| Mix-and-match | Prova de outra árvore; manifesto de outro kernel | R5 (árvore na folha), R2 (`id_kernel` `AMKI`) | Coberto |
| Software errado | Módulo de outro componente ou outro nome ELF (ex. `ext4` na NVIDIA) | R7 (`AMPO` v2 + `.modinfo`/`.gnu.linkonce.this_module`) | **Coberto** |
| Comprometimento de chave | Autoridade complementar corrompida (`A2`) | R2, R7 (presa às árvores, componentes, nomes ELF e máscara pré-carga) | Parcial: sem limiar (*threshold*) |
| Avanço rápido | Autoridade corrompida assina `UINT64_MAX` | — | Negação de serviço (recuperação reprovisionando o estado, como TUF §5.3.11) |
| Dados sem fim | Manifesto, política ou tabela malformados/enormes | Formatos com comprimento exato (`FORMATO_INVALIDO`) | Parcial: tamanho do módulo `.ko` não é limitado |

Diferença de detalhe frente ao TUF: como não temos um metadado `snapshot` acima
dos manifestos, o estado guarda o SHA-256 dos 106 bytes assinados de cada
manifesto aceito, recusando outro manifesto na mesma versão com `ROLLBACK` (`R3`).

## Comparação com o SBAT

| Aspecto | SBAT (UEFI / shim) | Nosso verificador |
| --- | --- | --- |
| Onde fica a geração | Seção `.sbat` do binário | Na folha complementar `0x03`, comprometida pela raiz assinada |
| Onde fica o mínimo | Variável UEFI `SbatLevel` (com cópia no shim) | Tabela `AMRV` assinada e com `expira_em`, guardada em `AMES` v3 |
| Monotonicidade | Gerações mínimas nunca descem | `REVOGACAO_REGRESSIVA` se qualquer mínimo diminuir; versão e `ultimo_tempo` só sobem |
| Motivação de espaço | `dbx` UEFI é pequena (~32 KiB; só BootHole ocupou ~10 KiB) | Evitar assinaturas ML-DSA individuais (2,4 a 4,6 KiB) e listas de hashes revogados crescentes |
| Limite compartilhado | Fabricante comprometido pode republicar binário vulnerável com geração maior | Autoridade complementar comprometida dentro dos próprios nomes ELF pode subir a geração; contenção requer remover a chave da política `AMPO` |

## Fontes

- [The Update Framework Specification](https://theupdateframework.github.io/specification/latest/), versão 1.0.37, 8 out. 2026: seções 1.5.2, 4.3, 5.3.11, 5.4.4, 5.5.4 e 5.6.4.
- J. Samuel, N. Mathewson, J. Cappos e R. Dingledine, "Survivable Key Compromise in Software Update Systems", ACM CCS 2010.
- T. K. Kuppusamy et al., "Uptane: Securing Software Updates for Automobiles", escar / IEEE Vehicular Technology Magazine, e [Uptane Standard v2.1](https://uptane.org/).
- rhboot/shim, [SBAT.md](https://github.com/rhboot/shim/blob/main/SBAT.md): formato `.sbat` e variável `SbatLevel`.
