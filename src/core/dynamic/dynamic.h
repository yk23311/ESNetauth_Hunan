#ifndef NA_DYNAMIC_H
#define NA_DYNAMIC_H

#include <stddef.h>
#include <stdint.h>

#define NA_DYNAMIC_MODULE_LIMIT 65536u
#define NA_DYNAMIC_USER_AGENT "CCTP/iOSdy/4023"
#define NA_DYNAMIC_INIT_ID "00000000-0000-0000-0000-000000000000"

typedef struct na_dynamic na_dynamic_t;

na_dynamic_t* na_dynamic_load(const uint8_t* bytes, size_t len);
/* Encryption returns ASCII hex. The caller frees the returned strings. */
char* na_dynamic_encrypt(na_dynamic_t* handle, const char* text);
char* na_dynamic_decrypt(na_dynamic_t* handle, const char* hex);
const char* na_dynamic_id(const na_dynamic_t* handle);
void na_dynamic_free(na_dynamic_t* handle);

typedef struct {
    na_dynamic_t* (*load)(const uint8_t* bytes, size_t len);
    char* (*encrypt)(na_dynamic_t* handle, const char* text);
    char* (*decrypt)(na_dynamic_t* handle, const char* hex);
    const char* (*id)(const na_dynamic_t* handle);
    void (*release)(na_dynamic_t* handle);
} na_dynamic_ops_t;

extern const na_dynamic_ops_t na_dynamic_ops;

#endif
