# ML-DSA no ambiente: resultado bruto

Gerado por `python3 -m tools.medir_ml_dsa --gravar` (precisa de Docker). A leitura do resultado está no `README.md`. Tamanhos e checagens saem sempre iguais; os tempos mudam um pouco a cada execução e dependem da máquina.

Mensagem de 128 bytes. A verificação usa só a chave pública, importada dos bytes. Cada rodada cronometra um lote (50 chaves, 100 assinaturas, 200 verificações) e divide pelo tamanho do lote; antes das rodadas há uma de aquecimento, fora da conta.

## Ambiente

- arquitetura: x86_64
- compilador: gcc (Debian 14.2.0-19) 14.2.0
- openssl: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
- imagem: Debian GNU/Linux 13 (trixie)
- máquina: AMD EPYC 9V45 96-Core Processor, x86_64, Linux; Ubuntu 26.04.1 LTS, 4 CPUs
- avisos ao compilar `medir.c` com `-Wall -Wextra`: nenhum

## Tamanhos (bytes)

| Conjunto | Categoria do NIST | Chave pública | Chave privada | Assinatura | Igual ao FIPS 204 |
| --- | ---: | ---: | ---: | ---: | --- |
| ML-DSA-44 | 2 | 1.312 | 2.560 | 2.420 | sim |
| ML-DSA-65 | 3 | 1.952 | 4.032 | 3.309 | sim |
| ML-DSA-87 | 5 | 2.592 | 4.896 | 4.627 | sim |

## Checagens

| Caso | Esperado | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- | --- |
| Assinatura válida | aceita | aceita | aceita | aceita |
| Mensagem com um bit trocado | recusa | recusa | recusa | recusa |
| Assinatura com um bit trocado | recusa | recusa | recusa | recusa |
| Assinatura sem o último byte | recusa | recusa | recusa | recusa |
| Chave pública de outro par | recusa | recusa | recusa | recusa |

## Tempo por operação (µs)

Mediana das 30 rodadas e, entre parênteses, o primeiro e o terceiro quartil.

| Conjunto | Gerar a chave | Assinar | Verificar |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 71,5 (71,1–71,8) | 413,3 (392,0–433,4) | 80,4 (80,3–81,8) |
| ML-DSA-65 | 128,9 (128,7–130,4) | 661,3 (645,1–699,7) | 123,1 (123,0–123,5) |
| ML-DSA-87 | 177,1 (176,6–178,1) | 771,0 (732,2–801,8) | 191,7 (191,4–192,3) |
