# Fuzzing do verificador em C

Gerado por `python3 -m tools.fuzzing --segundos 1800 --processos 8 --gravar` em 11/12/2026.
O alvo é `verifier/fuzz.c`, compilado com clang, libFuzzer, AddressSanitizer e
UBSan, num Debian 13 pelo Docker. Ele exercita o leitor de ELF e as quatro
operações do verificador (`complementar`, `modulo-assinado`, `registrar` e
`iniciar`/`revogar`) sobre a política, o estado, o manifesto ou a tabela, o
módulo, o nome do arquivo e a prova. A verificação ML-DSA é trocada por um stub que sempre aceita,
para o fuzzer chegar às regras de R3 a R7; o ML-DSA em si é o do OpenSSL e não
está em teste.

Além dos sanitizadores, o alvo aborta em dois casos: o leitor de ELF devolve um
nome fora da forma canônica, ou o verificador grava um estado que ele mesmo não
consegue ler.

| | |
| --- | ---: |
| Tempo | 1808 s em 8 processos (4,0 horas de CPU) |
| Execuções | 1.507.293.207 |
| Arestas cobertas | 522 |
| Recursos (features) | 1.167 |
| Sementes (passos dos vetores e módulos ELF) | 192 |
| Corpus no fim | 333 |
| Falhas, estouros de memória e tempos esgotados | 0, 0 e 0 |

Nenhuma falha, estouro de memória ou tempo esgotado.

O fuzzing não diz nada sobre a lógica das regras, que os testes, os vetores e
as mutações cobrem. Ele mostra que entradas malformadas não levam a acesso
fora dos limites, comportamento indefinido nem estado ilegível.
