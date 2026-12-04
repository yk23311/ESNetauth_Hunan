/* The regular desktop and Android targets already compile hunan_cipher.c. */
#include "dynamic/dynamic.h"
#include "vendor/src/cipher/CipherUtils.c"
#include "vendor/src/utils/sim/SimEvpAes.c"
#include "vendor/src/utils/sim/SimEvpDes3.c"
#include "vendor/src/utils/sim/SimEvpCipher.c"
#include "vendor/src/cipher/algo/android/aes_double_cbc_android.c"
#include "vendor/src/cipher/algo/android/aes_double_ecb_android.c"
#include "vendor/src/cipher/algo/android/des_ecb_six_android.c"
#include "vendor/src/cipher/algo/android/desede_double_cbc_android.c"
#include "vendor/src/cipher/algo/android/sm4_variant_cbc_android.c"
#include "vendor/src/cipher/algo/android/sm4_variant_ecb_android.c"
#include "vendor/src/cipher/algo/android/snow3g_variant_android.c"
#include "vendor/src/cipher/algo/android/tea_triple_cbc_android.c"
#include "vendor/src/cipher/algo/android/tea_triple_ecb_android.c"
#include "vendor/third_party/7z/LzmaDec.c"
#include "vendor/src/cipher/algo/ios/ios_zsm.c"

struct na_dynamic {
    cipher_interface_t* cipher;
    char id[ALGO_ID_LEN];
};

na_dynamic_t* na_dynamic_load(const uint8_t* bytes, size_t len)
{
    if (bytes == NULL || len < 15 || len > NA_DYNAMIC_MODULE_LIMIT || memcmp(bytes, "001", 3) != 0) return NULL;
    na_dynamic_t* handle = malloc(sizeof(*handle));
    if (handle == NULL) return NULL;
    handle->cipher = na_vendor_ios_zsm(bytes, len, handle->id);
    if (handle->cipher == NULL) {
        free(handle);
        return NULL;
    }
    return handle;
}

char* na_dynamic_encrypt(na_dynamic_t* handle, const char* text)
{
    if (handle == NULL || text == NULL || *text == '\0' || strlen(text) > 131072u) return NULL;
    return handle->cipher->encrypt(handle->cipher, text);
}

char* na_dynamic_decrypt(na_dynamic_t* handle, const char* hex)
{
    if (handle == NULL || hex == NULL) return NULL;
    const size_t len = strlen(hex);
    if (len < 16 || len > 262144u || len % 2 != 0 || strspn(hex, "0123456789abcdefABCDEF") != len) return NULL;
    return handle->cipher->decrypt(handle->cipher, hex);
}

const char* na_dynamic_id(const na_dynamic_t* handle)
{
    return handle != NULL ? handle->id : NULL;
}

void na_dynamic_free(na_dynamic_t* handle)
{
    if (handle == NULL) return;
    handle->cipher->destroy(handle->cipher);
    free(handle);
}

const na_dynamic_ops_t na_dynamic_ops = {
    .load = na_dynamic_load, .encrypt = na_dynamic_encrypt, .decrypt = na_dynamic_decrypt,
    .id = na_dynamic_id, .release = na_dynamic_free
};
