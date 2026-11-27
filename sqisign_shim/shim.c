#include <stddef.h>
#include <api.h>
#define EXPORT __declspec(dllexport)
EXPORT int shim_pk_bytes(void) { return CRYPTO_PUBLICKEYBYTES; }
EXPORT int shim_sk_bytes(void) { return CRYPTO_SECRETKEYBYTES; }
EXPORT int shim_sig_bytes(void) { return CRYPTO_BYTES; }
EXPORT int shim_keypair(unsigned char *pk, unsigned char *sk) { return crypto_sign_keypair(pk, sk); }
EXPORT int shim_sign(unsigned char *sig, unsigned long long *siglen, const unsigned char *m,
                     unsigned long long mlen, const unsigned char *sk) {
    return crypto_sign_signature(sig, siglen, m, mlen, sk);
}
EXPORT int shim_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m,
                       unsigned long long mlen, const unsigned char *pk) {
    return crypto_sign_verify(sig, siglen, m, mlen, pk);
}
