#ifndef NA_CRYPTO_H
#define NA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

void na_md5_hex(const void* data, size_t len, char out_lower_hex[33]);
void na_aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void na_aes128_decrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/* The caller frees the returned string. Plaintext is NUL-terminated protocol text. */
char* na_hunan_encrypt_hex(const char* plain, size_t len);
char* na_hunan_decrypt_hex(const char* hex, size_t* out_len);

#endif
