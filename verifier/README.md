# Verificador em C

O verificador de raiz única reproduz o patch v5 (`merkle.h`). `mrauth.h` expõe
a rota complementar, o registro antecipado de manifesto (`registrar`), a linha
de base por módulo e as operações de estado/revogação. `elf.h` extrai e valida
metadados ELF (`.modinfo` e `.gnu.linkonce.this_module`) para o vínculo entre
componente e nome de módulo e para a máscara de admissão pré-carga. O
verificador usa SHA-256 e ML-DSA via EVP do OpenSSL.

## Compilar e testar

É preciso ter compilador C11, Make, `pkg-config` e OpenSSL 3.5 ou mais novo
com `libcrypto`, além de Python 3.9+ e `openssl` para assinar entradas de teste.
A partir da raiz do repositório:

```sh
make -C verifier test
```

Para rodar também com AddressSanitizer e UBSan:

```sh
make -C verifier BUILD_DIR=build/sanitizado \
  CFLAGS='-O1 -g -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer' test
```

Em máquinas com Docker (Linux Debian 13), `python3 -m tools.testar_verificador`
executa as duas rodadas no container.

## Interface de linha de comando

### Rota principal (R1)

Sem argumentos, `verifier/build/verificar` lê linhas `níveis raiz módulo prova`
em stdin e escreve `OK`, `ENOPKG`, `ENOKEY` ou `ERRO_CRIPTOGRAFICO` por linha.

### Árvores complementares, registro antecipado e revogação

Use os formatos binários descritos em [`spec/README.md`](../spec/README.md).
`kernel_hex` é o `id_kernel` de 32 bytes (`AMKI`), `agora` é o timestamp UTC
(`u64 > 0`) do relógio confiável e `contexto` é a máscara de contexto de carga
(`0` = boot normal, `1` = lockdown, `2` = pós-boot, `3` = lockdown + pós-boot).

```sh
verifier/build/verificar iniciar politica.bin estado.bin revogacao.bin "$agora"
verifier/build/verificar registrar politica.bin estado.bin "$kernel_hex" manifesto.bin "$agora"
verifier/build/verificar complementar politica.bin estado.bin "$kernel_hex" manifesto.bin "$componente" "$geracao" modulo.ko prova.bin "$agora" "$contexto"
verifier/build/verificar revogar politica.bin estado.bin revogacao-nova.bin "$agora"
```

- `iniciar`: valida a assinatura e o frescor (`agora <= expira_em`) da tabela
  inicial e cria o estado (`AMES` formato 3) com `ultimo_tempo = agora`.
- `registrar`: autentica o manifesto complementar (R2), confere frescor,
  relógio monotônico e versão (R3) e estrutura da árvore (R4), e persiste
  imediatamente versão, resumo, comprovante ML-DSA e `ultimo_tempo` (R8) no
  momento da instalação do pacote.
- `complementar`: aplica R2 → R3 → R4 → R5 → R6 → R7 → R8, incluindo parsing
  ELF do `.ko`, vínculo do nome canônico à lista do componente e gates de
  admissão pré-carga. O caminho do módulo conta: o nome do arquivo, reduzido
  como no kmod (até o primeiro `.`, com `-` trocado por `_`), tem de ser o nome
  do ELF, porque é por ele que o depmod escolhe o módulo.
- `revogar`: valida assinatura, relógio monotônico, frescor (`agora <= expira_em`),
  versão crescente e gerações mínimas não decrescentes.

A saída das operações é `motivo raiz autoridade` (`OK` retorna status 0;
qualquer recusa retorna status 1). Raiz e autoridade ficam `- -` até R2 passar.
O arquivo de estado é atualizado sob trava (`.lock`) e renomeação atômica.

### Linha de base por módulo (`AMMS`)

```sh
verifier/build/verificar modulo-assinado politica.bin estado-assinado.bin "$kernel_hex" declaracao.bin modulo.ko "$agora" "$contexto"
```

Aplica as mesmas regras R2, R3, R6, R7 e R8 (com conferência ML-DSA por módulo
e verificação de SHA-256 do módulo em R5).
