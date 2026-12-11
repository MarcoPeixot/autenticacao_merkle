# ML-DSA no ambiente: resultado bruto

Gerado por `python3 -m tools.medir_ml_dsa --gravar` (precisa de Docker). A leitura do resultado está no `README.md`. Tamanhos e checagens saem sempre iguais; os tempos mudam um pouco a cada execução e dependem da máquina.

Mensagem de 128 bytes. A verificação usa só a chave pública, importada dos bytes. Cada rodada cronometra um lote (50 chaves, 100 assinaturas, 200 verificações) e divide pelo tamanho do lote; antes das rodadas há uma de aquecimento, fora da conta.

## Ambiente

- arquitetura: x86_64
- compilador: gcc (Debian 14.2.0-19) 14.2.0
- openssl: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
- imagem: Debian GNU/Linux 13 (trixie)
- máquina: INTEL(R) XEON(R) PLATINUM 8573C, x86_64, Linux; Ubuntu 26.04.1 LTS, 4 CPUs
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
| ML-DSA-44 | 103,8 (102,7–105,5) | 556,6 (537,1–579,6) | 112,3 (111,9–112,8) |
| ML-DSA-65 | 185,2 (183,6–186,3) | 895,5 (865,7–964,7) | 172,6 (171,8–173,3) |
| ML-DSA-87 | 256,4 (254,4–258,3) | 1.079,2 (1.027,0–1.104,8) | 270,6 (269,4–271,6) |
