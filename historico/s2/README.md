# Histórico: desenho experimental da Sprint 2 (divisão igual entre árvores)

Esta pasta preserva o desenho experimental anterior, usado na Sprint 2, em que
conjuntos de 128 a 8.192 módulos sintéticos (dezenas de bytes) eram divididos
igualmente entre 1, 4 ou 16 árvores de mesmo tamanho e medidos contra a primeira
versão do verificador (sem comprovante de assinatura em cache, sem vínculo ELF
e sem expiração temporal).

Esse desenho foi substituído pelo benchmark atual na raiz (`tools/benchmark.py`,
`tools/tabelas_benchmark.py`, `bench/dados/` e `docs/benchmark.md`), que fixa a
árvore principal do kernel (4.230 módulos do Debian 13 ou 6.901 do Ubuntu 26.04),
varia o número de pacotes complementares (1 a 16) e módulos por pacote (1, 2, 5
e 10) e compara de forma pareada um manifesto por pacote contra uma declaração
ML-DSA por módulo com as mesmas regras de política, versão, frescor e revogação.
