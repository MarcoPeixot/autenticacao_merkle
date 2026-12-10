# Conta do ataque multi-alvo e segunda pré-imagem em mensagens longas

Este documento reúne a análise quantitativa da resistência à segunda pré-imagem
do esquema de Merkle: (1) por que o ataque multi-alvo dentro de uma árvore não
dá ganho e entre $k$ árvores dá ganho $k$ apenas na folha do patch; (2) os
limites clássico e quântico de Hülsing, Rijneveld e Song (PKC 2016); e (3) o
efeito dos ataques genéricos de segunda pré-imagem em mensagens longas
(**Kelsey e Schneier, EUROCRYPT 2005**) quando os módulos `.ko` têm dezenas de
megabytes.

## 1. Alvo único intra-árvore e ganho $k$ entre árvores

Numa prova aceita (`R1` ou `R4`+`R5`), o verificador recalcula a folha com a
posição `pos` declarada (32 bits) e sobe exatamente $d = \max(1, \lceil \log_2 N \rceil)$
níveis até a raiz assinada. Comparando de cima para baixo com a árvore honesta,
no nível mais alto $\ell$ em que a entrada difere e a saída coincide, o atacante
encontra uma segunda pré-imagem do nó honesto no nível $\ell$ e índice
$\lfloor \text{pos} / 2^\ell \rfloor$.

- **Dentro de uma árvore ($k = 1$):** como `pos` entra integralmente na folha e
  $d$ é fixo, o alvo de cada consulta fica determinado antes dela. Coincidir com
  outro nó do mesmo nível ou de outro nível não fecha a prova (Lemas 1 e 2 em
  [`argumento-de-seguranca.md`](argumento-de-seguranca.md)). O problema é SPR de
  alvo único: vantagem clássica $(q + 1)/2^n$ e quântica $\Theta((q + 1)^2/2^n)$
  (Hülsing, Rijneveld e Song, PKC 2016, tabela 1).
- **Entre $k$ árvores:** na folha do patch (`0x01 ‖ pos ‖ módulo`), o número da
  árvore não entra na folha, logo uma mesma cadeia pode visar o nó daquela
  posição em qualquer uma das $k$ árvores de mesma profundidade (SM-SPR com
  $p = k$ alvos): vantagem clássica $(q + 1)\cdot k / 2^n$ e quântica
  $\Theta((q + 1)^2 \cdot k / 2^n)$.
- **Com o número da árvore na folha complementar (`0x03 ‖ árvore ‖ pos ‖ componente ‖ geração ‖ módulo`):**
  cada consulta volta a ter um único alvo útil ($p = 1$), eliminando o ganho
  multi-alvo entre árvores sem modificar os nós internos nem aumentar a prova.

| Folha | Alvos úteis por consulta ($p$) | Ganho medido (16 árvores, 14 bits) | Nós internos (clássico / quântico) |
| --- | ---: | ---: | --- |
| Patch (`0x01 ‖ pos ‖ m`) | $k$ ($16$ com 16 raízes) | 16,8 | $2^{252}$ / $\approx 2^{126}$ |
| Sem posição (controle experimental) | $k \cdot N/2$ ($512$) | 512,5 | $2^{247}$ / $\approx 2^{123,5}$ |
| Complementar (`0x03 ‖ t ‖ pos ‖ c ‖ g ‖ m`) | $1$ | 1,1 | $2^{256}$ / $\approx 2^{128}$ |

## 2. Segunda pré-imagem em mensagens longas (Kelsey–Schneier, 2005)

O limite nominal de $2^{256}$ consultas clássicas **não se sustenta** para a
folha quando o módulo `.ko` é grande, porque o SHA-256 segue a construção
iterada Merkle–Damgård (estado interno de $n = 256$ bits igual à saída, blocos
de 64 bytes = $2^6$ B).

Para uma mensagem-alvo de $L = 2^k$ blocos de compressão, **Kelsey e Schneier
(EUROCRYPT 2005)** constroem mensagens expansíveis de comprimentos variáveis
que colidem num estado intermediário $h_{\text{exp}}$ (custo $\approx k \cdot 2^{n/2 + 1}$)
e buscam um bloco de ligação que atinja qualquer um dos $2^k$ estados
encadeados intermediários da mensagem original (custo $\approx 2^{n - k + 1}$):

$$W_{\text{clássico}}(n, k) \approx k \cdot 2^{n/2 + 1} + 2^{n - k + 1}$$

Aplicando aos módulos reais do corpus Ubuntu 26.04 (`kernel 7.0.0-43-generic`):

| Tamanho do módulo `.ko` | Blocos SHA-256 ($L = \lceil (M+21)/64 \rceil$) | $k = \log_2 L$ | Custo clássico Kelsey–Schneier | Perda frente a $2^{256}$ |
| --- | ---: | ---: | --- | ---: |
| 64 KB (driver pequeno, ex. IPU6) | $\approx 1.024$ | $10{,}0$ | $\approx 2^{247}$ | $\approx 9$ bits |
| 1 MB (módulo médio) | $\approx 16.384$ | $14{,}0$ | $\approx 2^{243}$ | $\approx 13$ bits |
| 10,7 MB (OpenZFS, `zfs.ko`) | $\approx 175.000$ | $17{,}4$ | $\approx 2^{240}$ | $\approx 16$ bits |
| 25,7 MB (pacote NVIDIA 580 Open) | $\approx 402.000$ | $18{,}6$ | $\approx 2^{238}$ | $\approx 18$ bits |
| 32 MB (módulo único grande) | $524.288 = 2^{19}$ | $19{,}0$ | $\approx 2^{238}$ | $\approx 18$ bits |

**Implicações diretas para o esquema:**
1. **Nós internos vs. folha:** nos nós internos (`0x02` de 65 B ou `0x04` de
   74 B), cada entrada cabe em apenas $L = 2$ blocos ($k = 1$), portanto
   Kelsey–Schneier não se aplica e o custo permanece em $2^{256}$ clássico.
   A redução ocorre exclusivamente no **hash da folha** sobre o binário `.ko`
   completo.
2. **Magnitude relativa:** em um módulo de ~32 MB, o efeito de mensagem longa
   do próprio SHA-256 reduz a margem em ~18 bits ($2^{256} \to 2^{238}$), mais
   de quatro vezes a perda de 4 bits que o multi-alvo entre 16 raízes causaria
   na folha do patch ($2^{256} \to 2^{252}$). No caso quântico, a ligação aos
   $2^k$ estados encadeados por busca de Grover reduz a etapa de busca de
   $\Theta(2^{128})$ para $\Theta(2^{(256-k)/2}) \approx 2^{118,5}$ consultas
   (além da construção de mensagens expansíveis).
3. **Elo de colisão no estado:** além da folha, o resumo de manifesto (`R3`) e
   o comprovante (`R2`) dependem de resistência a **colisão** de SHA-256
   ($2^{128}$ clássico), que é o elo mais baixo do lado de hash — compatível
   com ML-DSA-44 (categoria 2 do NIST) e ML-DSA-65 (categoria 3), e inferior à
   categoria 5 (ML-DSA-87, 256 bits clássicos).
4. **Mitigação para folhas longas (trabalhos futuros):** trocar apenas o hash
   da folha por uma função *wide-pipe* ou esponja (SHA-3-256, SHAKE256 ou
   SHA-512/256) elimina o ataque de Kelsey–Schneier mantendo a prova de 32 bytes.
   Mantemos SHA-256 no protótipo para reutilizar a mesma primitiva do patch v5
   e reportamos o limite efetivo $2^{256-k+1}$ em vez de $2^{256}$.

## 3. Variante com endereços nos nós (`0x04`)

A variante `0x04 ‖ árvore ‖ nível ‖ índice ‖ esquerdo ‖ direito` (74 bytes + 9
bytes de padding = 83 bytes) ocupa os mesmos 2 blocos SHA-256 do nó `0x02`
(65 + 9 = 74 bytes). Como confirmado no [`benchmark.md`](benchmark.md), sua
razão mediana de tempo frente à variante padrão é $1{,}01\times$. Ela coloca os
nós internos diretamente no regime MM-SPR (função distinta por alvo), tornando
a prova de segurança nos nós mais direta sem alterar o tamanho da prova — mas
não altera o limite de Kelsey–Schneier na folha.

## Fontes

- A. Hülsing, J. Rijneveld e F. Song, "Mitigating Multi-Target Attacks in Hash-based Signatures", PKC 2016, LNCS 9614, p. 387–416. [ePrint 2015/1256](https://eprint.iacr.org/2015/1256).
- J. Kelsey e B. Schneier, "Second Preimages on $n$-Bit Hash Functions for Much Less than $2^n$ Work", EUROCRYPT 2005, LNCS 3494, p. 474–490. [ePrint 2004/304](https://eprint.iacr.org/2004/304).
- NIST, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), 2024: seção 3.1 (SUF-CMA) e seção 4 (categorias 2, 3 e 5).
- Experimento multi-alvo: [`hipoteses.md`](hipoteses.md) (H1) e [`experimento-multialvo.md`](experimento-multialvo.md).
