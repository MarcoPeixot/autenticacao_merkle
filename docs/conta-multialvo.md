# Conta do ataque multi-alvo e segunda pré-imagem em mensagens longas

Este documento reúne a análise quantitativa da resistência à segunda pré-imagem
do esquema de Merkle: (1) por que o ataque multi-alvo dentro de uma árvore não
dá ganho e entre $k$ árvores dá ganho $k$ apenas na folha do patch; (2) os
limites clássico e quântico de Hülsing, Rijneveld e Song (PKC 2016); e (3) o
efeito dos ataques genéricos de segunda pré-imagem em mensagens longas
(**Kelsey e Schneier, EUROCRYPT 2005**) quando os módulos `.ko` são longos.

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

Aplicando ao corpus Ubuntu 26.04 (`kernel 7.0.0-43-generic`):
`bench/dados/proveniencia.csv` registra o total de bytes `.ko` (descompactados)
de cada pacote, não o tamanho de cada módulo. Nenhum módulo passa do total do
próprio pacote, então o total é um teto para $L$ e, portanto, para $k$. O
prefixo de 21 bytes da folha `0x03` e o padding não mudam a segunda casa
decimal de $k$.

| Pacote complementar | Módulos | Bytes somados (teto do maior módulo) | $k \le \log_2(\text{bytes}/64)$ | Custo clássico $\ge 2^{256-k+1}$ | Perda máxima frente a $2^{256}$ |
| --- | ---: | ---: | ---: | --- | ---: |
| IPU6 | 14 | 809.428 | $13{,}63$ | $2^{243{,}4}$ | 12,6 bits |
| OpenZFS | 2 | 10.711.260 | $17{,}35$ | $2^{239{,}6}$ | 16,4 bits |
| NVIDIA 580 Open | 5 | 25.743.406 | $18{,}62$ | $2^{238{,}4}$ | 17,6 bits |

O NVIDIA 580 Open é o maior pacote complementar, então nenhum módulo
complementar do corpus passa de 25.743.406 bytes: $k \le 18{,}62$ e o custo
clássico de Kelsey–Schneier na folha fica $\ge 2^{238{,}4}$. Cada total soma
vários módulos (14, 2 e 5), então o maior módulo de cada pacote é menor que o
total e o custo real é maior que o da tabela. Para a árvore principal, o arquivo
só registra o total dos 6.901 módulos (682.949.451 bytes), que não dá um teto
útil por módulo.

**Implicações diretas para o esquema:**
1. **Nós internos vs. folha:** nos nós internos (`0x02` de 65 B ou `0x04` de
   74 B), cada entrada cabe em apenas $L = 2$ blocos ($k = 1$), portanto
   Kelsey–Schneier não se aplica e o custo permanece em $2^{256}$ clássico.
   A redução ocorre exclusivamente no **hash da folha** sobre o binário `.ko`
   completo.
2. **Magnitude relativa:** no teto do corpus (25.743.406 bytes), o efeito de
   mensagem longa do próprio SHA-256 reduz a margem em até 17,6 bits
   ($2^{256} \to 2^{238{,}4}$), mais de quatro vezes a perda de 4 bits que o
   multi-alvo entre 16 raízes causaria na folha do patch ($2^{256} \to 2^{252}$).
   No caso quântico, a ligação aos $2^k$ estados encadeados por busca de Grover
   reduz a etapa de busca de $\Theta(2^{128})$ para $\Theta(2^{(256-k)/2})$,
   que fica $\ge 2^{118{,}7}$ consultas com $k \le 18{,}62$ (além da construção
   de mensagens expansíveis).
3. **Elo de colisão:** além da folha, o resumo de manifesto (`R3`) e o
   comprovante (`R2`) dependem de resistência a **colisão** de SHA-256
   ($2^{128}$ clássico), assim como a própria árvore quando o adversário escolhe
   os módulos que a autoridade honesta assina (Teorema 1 em
   [`argumento-de-seguranca.md`](argumento-de-seguranca.md)). É o elo mais baixo
   do lado de hash. A busca de colisão em SHA-256 define a categoria 2 do NIST:
   o elo empata com o ML-DSA-44 (categoria 2) e fica abaixo do ML-DSA-65
   (categoria 3) e do ML-DSA-87 (categoria 5).
4. **Mitigação para folhas longas (trabalhos futuros):** trocar apenas o hash
   da folha por uma função *wide-pipe* ou esponja (SHA-3-256, SHAKE256 ou
   SHA-512/256) elimina o ataque de Kelsey–Schneier mantendo a prova de 32 bytes.
   Mantemos SHA-256 no protótipo para reutilizar a mesma primitiva do patch v5
   e reportamos o limite efetivo $2^{256-k+1}$ em vez de $2^{256}$.

## 3. Variante com endereços nos nós (`0x04`)

A variante `0x04 ‖ árvore ‖ nível ‖ índice ‖ esquerdo ‖ direito` (74 bytes + 9
bytes de padding = 83 bytes) ocupa os mesmos 2 blocos SHA-256 do nó `0x02`
(65 + 9 = 74 bytes). Como confirmado no [`benchmark.md`](benchmark.md), sua
razão mediana de tempo frente à variante padrão é $1{,}00\times$. Ela coloca os
nós internos diretamente no regime MM-SPR (função distinta por alvo), tornando
a prova de segurança nos nós mais direta sem alterar o tamanho da prova — mas
não altera o limite de Kelsey–Schneier na folha.

## Fontes

- A. Hülsing, J. Rijneveld e F. Song, "Mitigating Multi-Target Attacks in Hash-based Signatures", PKC 2016, LNCS 9614, p. 387–416. [ePrint 2015/1256](https://eprint.iacr.org/2015/1256).
- J. Kelsey e B. Schneier, "Second Preimages on $n$-Bit Hash Functions for Much Less than $2^n$ Work", EUROCRYPT 2005, LNCS 3494, p. 474–490. [ePrint 2004/304](https://eprint.iacr.org/2004/304).
- NIST, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), 2024: seção 3.1 (SUF-CMA) e seção 4 (categorias 2, 3 e 5).
- Experimento multi-alvo: [`hipoteses.md`](hipoteses.md) (H1) e [`experimento-multialvo.md`](experimento-multialvo.md).
