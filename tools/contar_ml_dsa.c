/* Ligado apenas no binário de teste. */
#undef EVP_PKEY_verify
#include <openssl/evp.h>
#include <stdio.h>

int contar_ml_dsa(EVP_PKEY_CTX *contexto, const unsigned char *assinatura, size_t tamanho_assinatura,
                  const unsigned char *mensagem, size_t tamanho_mensagem)
{
    fputs("ML-DSA\n", stderr);
    return EVP_PKEY_verify(contexto, assinatura, tamanho_assinatura, mensagem, tamanho_mensagem);
}
