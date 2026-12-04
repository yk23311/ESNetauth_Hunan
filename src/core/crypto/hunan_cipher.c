#include "crypto/crypto.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t key1[16] = {
    0x76, 0x62, 0x24, 0x49, 0x3b, 0x48, 0x4e, 0x6d, 0x6e, 0x28, 0x60, 0x28, 0x22, 0x23, 0x72, 0x62
};
static const uint8_t key2[16] = {
    0x57, 0x42, 0x21, 0x58, 0x3c, 0x4c, 0x73, 0x40, 0x50, 0x78, 0x48, 0x24, 0x7b, 0x72, 0x57, 0x7e
};
static const uint8_t iv[16] = {
    0x28, 0x7b, 0x4c, 0x77, 0x69, 0x7c, 0x6e, 0x4d, 0x74, 0x47, 0x78, 0x7b, 0x64, 0x69, 0x44, 0x61
};

static void encrypt_layer(const uint8_t key[16], uint8_t* bytes, size_t len)
{
    memcpy(bytes, iv, 16);
    for (size_t i = 16; i < len; i += 16) {
        for (unsigned j = 0; j < 16; ++j) bytes[i + j] ^= bytes[i - 16 + j];
        na_aes128_encrypt_block(key, bytes + i, bytes + i);
    }
}

static void decrypt_layer(const uint8_t key[16], uint8_t* bytes, size_t len)
{
    /* Working backwards preserves the previous ciphertext block in place. */
    for (size_t i = len - 16; i != 0; i -= 16) {
        na_aes128_decrypt_block(key, bytes + i, bytes + i);
        for (unsigned j = 0; j < 16; ++j) bytes[i + j] ^= bytes[i - 16 + j];
    }
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

char* na_hunan_encrypt_hex(const char* plain, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    if (len / 16 + 3 > (SIZE_MAX - 1) / 32 ||
        (len != 0 && (plain == NULL || memchr(plain, 0, len) != NULL))) return NULL;
    const size_t bytes_len = (len / 16 + 3) * 16;
    uint8_t* bytes = calloc(bytes_len, 1);
    if (bytes == NULL) return NULL;
    if (len != 0) memcpy(bytes + 32, plain, len);
    encrypt_layer(key1, bytes + 16, bytes_len - 16);
    encrypt_layer(key2, bytes, bytes_len);

    char* hex = malloc(bytes_len * 2 + 1);
    if (hex != NULL) {
        for (size_t i = 0; i < bytes_len; ++i) {
            hex[2 * i] = digits[bytes[i] >> 4];
            hex[2 * i + 1] = digits[bytes[i] & 15];
        }
        hex[bytes_len * 2] = '\0';
    }
    free(bytes);
    return hex;
}

char* na_hunan_decrypt_hex(const char* hex, size_t* out_len)
{
    if (out_len != NULL) *out_len = 0;
    if (hex == NULL) return NULL;
    const size_t len = strlen(hex);
    if (len < 96 || len % 32 != 0) return NULL;
    uint8_t* bytes = malloc(len / 2);
    if (bytes == NULL) return NULL;

    for (size_t i = 0; i < len / 2; ++i) {
        const int high = hex_digit(hex[2 * i]);
        const int low = hex_digit(hex[2 * i + 1]);
        if (high < 0 || low < 0) goto invalid;
        bytes[i] = (uint8_t)(16 * high + low);
    }
    if (memcmp(bytes, iv, 16) != 0) goto invalid;
    decrypt_layer(key2, bytes, len / 2);
    if (memcmp(bytes + 16, iv, 16) != 0) goto invalid;
    decrypt_layer(key1, bytes + 16, len / 2 - 16);

    const size_t padded_len = len / 2 - 32;
    const uint8_t* end = memchr(bytes + 32, 0, padded_len);
    if (end == NULL) goto invalid;
    const size_t plain_len = (size_t)(end - (bytes + 32));
    if (padded_len - plain_len > 16) goto invalid;
    for (size_t i = plain_len + 1; i < padded_len; ++i) {
        if (bytes[32 + i] != 0) goto invalid;
    }
    memmove(bytes, bytes + 32, plain_len + 1);
    if (out_len != NULL) *out_len = plain_len;
    return (char*)bytes;

invalid:
    free(bytes);
    return NULL;
}

#include "dynamic/dynamic_impl.inc"
