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

## Regerar as tabelas

Da raiz do repositório:

    python3 -m historico.s2.tabelas_s2            # tabelas no terminal
    python3 -m historico.s2.tabelas_s2 --gravar   # regrava historico/s2/benchmark-s2.md

As tabelas saem só de `historico/s2/dados/`. Rodar o arquivo direto
(`python3 historico/s2/tabelas_s2.py`) não funciona, porque ele importa de `tools/`.

## Medir de novo

Os dados foram medidos no commit `dde2323`, em que `benchmark_s2.py` era
`tools/benchmark.py`. Depois dele, `tools/conjuntos.py`, `bench/medir.c` e
`verifier/` mudaram, e `python3 -m historico.s2.benchmark_s2` só mostra a ajuda e
para. Para medir de novo, use aquele commit, com Docker:

    git worktree add ../s2 dde2323
    cd ../s2 && python3 -m tools.benchmark --gravar

e copie `bench/dados/` de lá para `historico/s2/dados/`.
