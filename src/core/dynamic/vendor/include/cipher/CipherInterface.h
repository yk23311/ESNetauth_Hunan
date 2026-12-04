#ifndef ESURFINGCLIENT_CIPHERINTERFACE_H
#define ESURFINGCLIENT_CIPHERINTERFACE_H

#include <stdbool.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>

#define ALGO_ID_LEN 37

typedef struct cipherInterface
{
    char* (*encrypt)(struct cipherInterface* self, const char* text);
    char* (*decrypt)(struct cipherInterface* self, const char* hex);
    void (*destroy)(struct cipherInterface* self);
    void* private_data;
} cipher_interface_t;

typedef struct
{
    char algo_id[ALGO_ID_LEN];
    uint8_t* key;
    size_t key_len;
    uint8_t* iv;
    size_t iv_len;
    char* js;
} ios_zsm_blob_t;

cipher_interface_t* create_snow3g_variant_android_cipher(
    const uint8_t* key,
    const uint8_t* iv);

cipher_interface_t* create_tea_triple_ecb_android_cipher(
    const uint8_t* key);

cipher_interface_t* create_tea_triple_cbc_android_cipher(
    const uint8_t* key,
    const uint8_t* iv);

cipher_interface_t* create_sm4_variant_cbc_android_cipher(
    const uint8_t* key,
    const uint8_t* iv);

cipher_interface_t* create_sm4_variant_ecb_android_cipher(
    const uint8_t* key);

cipher_interface_t* create_aes_double_cbc_android_cipher(
    const uint8_t* key,
    const uint8_t* iv);

cipher_interface_t* create_aes_double_ecb_android_cipher(
    const uint8_t* key);

cipher_interface_t* create_desede_double_cbc_android_cipher(
    const uint8_t* key,
    const uint8_t* iv);

cipher_interface_t* create_des_ecb_six_android_cipher(
    const uint8_t* key);

cipher_interface_t* na_vendor_ios_zsm(const uint8_t* data, size_t length, char* algo_id_out);

#endif
