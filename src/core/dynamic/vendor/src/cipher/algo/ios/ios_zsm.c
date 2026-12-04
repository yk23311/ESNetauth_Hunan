#include "dynamic/vendor/include/cipher/CipherInterface.h"
#include "dynamic/vendor/include/cipher/CipherUtils.h"

#include "dynamic/vendor/third_party/7z/LzmaDec.h"

/* Protocol diagnostics belong to the caller. */
static void zsm_log(const char* fmt, ...) { (void)fmt; }

#define ZSM_TEA_KEY "Rirn53a;feb#UXES5ZrRBTGmYwml:fRt"
#define ZSM_TEA_DELTA 0x61C88647u
#define ZSM_JS_OFFSET 0x103
#define ZSM_MAX_UNPACKED 1048576u

static void* lzma_alloc(const ISzAllocPtr p, const size_t size)
{
    (void)p;
    return s_malloc(size);
}

static void lzma_free(const ISzAllocPtr p, void* address)
{
    (void)p;
    free(address);
}

static const ISzAlloc g_lzma_alloc = { .Alloc = lzma_alloc, .Free = lzma_free };

static void zsm_tean_decrypt_block(const uint8_t key16[16], uint8_t block[8])
{
    uint32_t k[4];

    for (uint8_t i = 0; i < 4; i++)
    {
        k[i] = bytes_2_uint32_le(key16 + (size_t)i * 4);
    }
    uint32_t v0 = bytes_2_uint32_le(block);
    uint32_t v1 = bytes_2_uint32_le(block + 4);
    uint32_t sum = ZSM_TEA_DELTA * (uint32_t)(-32); /* 0xC6EF3720 */
    do
    {
        v1 -= ((v0 << 4) ^ (v0 >> 5)) + (k[(sum >> 11) & 3] + (v0 ^ sum));
        sum += ZSM_TEA_DELTA;
        v0 -= k[sum & 3] + (v1 ^ sum) + ((v1 << 4) ^ (v1 >> 5));
    } while (sum != 0);
    uint32_2_bytes_le(v0, block);
    uint32_2_bytes_le(v1, block + 4);
}

static void zsm_tea_decrypt_buffer(uint8_t* data, const size_t length)
{
    static const uint8_t key[] = ZSM_TEA_KEY;

    for (size_t off = 0; off < length; off += 8)
    {
        zsm_tean_decrypt_block(key, data + off);
        zsm_tean_decrypt_block(key + 16, data + off);
    }
}

static bool zsm_copy_uuid(char* dst, const uint8_t* src, const size_t len)
{
    if (dst == NULL || src == NULL || len != 36)
    {
        return false;
    }
    for (size_t i = 0; i < 36; i++)
    {
        const unsigned char c = src[i];
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? c != '-' : !isxdigit(c))
        {
            return false;
        }
        dst[i] = (char)toupper(c);
    }
    dst[36] = '\0';
    return true;
}

static bool is_js_ident_start(const unsigned char c)
{
    return isalpha(c) || c == '_' || c == '$';
}

static bool is_js_ident_cont(const unsigned char c)
{
    return isalnum(c) || c == '_' || c == '$';
}

static void skip_js_ws_and_comments(const char** pp)
{
    const char* p = *pp;
    while (*p)
    {
        if (isspace((unsigned char)*p))
        {
            p++;
            continue;
        }
        if (p[0] == '/' && p[1] == '/')
        {
            p += 2;
            while (*p && *p != '\n')
            {
                p++;
            }
            continue;
        }
        if (p[0] == '/' && p[1] == '*')
        {
            p += 2;
            while (*p && !(p[0] == '*' && p[1] == '/'))
            {
                p++;
            }
            if (*p)
            {
                p += 2;
            }
            continue;
        }
        break;
    }
    *pp = p;
}

static bool parse_js_int(const char* s, const char** end, int8_t* out)
{
    long v;
    char* parsed = NULL;

    if (s == NULL || *s == '\0')
    {
        return false;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
    {
        v = strtol(s, &parsed, 16);
    }
    else if (isdigit((unsigned char)*s))
    {
        v = strtol(s, &parsed, 10);
    }
    else
    {
        return false;
    }
    if (parsed == s || v > 32)
    {
        return false;
    }
    *out = (int8_t)v;
    if (end)
    {
        *end = parsed;
    }
    return true;
}

static int8_t lookup_js_int_var(const char* js, const char* name, const size_t name_len)
{
    const char* p = js;
    int8_t last = -1;

    if (js == NULL || name == NULL || name_len == 0)
    {
        return -1;
    }
    while ((p = strstr(p, name)) != NULL)
    {
        const char* q;
        int8_t n;
        const char* end;

        if (p > js && is_js_ident_cont((unsigned char)p[-1]))
        {
            p += name_len;
            continue;
        }
        if (is_js_ident_cont((unsigned char)p[name_len]))
        {
            p += name_len;
            continue;
        }
        q = p + name_len;
        skip_js_ws_and_comments(&q);
        if (*q != '=')
        {
            p += name_len;
            continue;
        }
        q++;
        skip_js_ws_and_comments(&q);
        if (parse_js_int(q, &end, &n) == false)
        {
            p += name_len;
            continue;
        }
        last = n;
        p = end;
    }
    return last;
}

static int8_t parse_cdy_type(const char* js)
{
    const char* p = js;
    int8_t first = -1;

    if (p == NULL)
    {
        return -1;
    }

    /*
     * PacketTunnel 下发的模块几乎都是:
     *   var codex = 0x05;
     *   function e(v) { return cdy(codex, 0, cdckey, cdciv, v); }
     * 第一参数是变量, 不是字面量. 同时兼容 cdy(5, ...) / cdy(0x05, ...).
     */
    const int8_t from_codex = lookup_js_int_var(js, "codex", 5);
    if (from_codex >= 1)
    {
        zsm_log("iOS ZSM JS codex = %d (0x%02X)", from_codex, from_codex);
    }

    while ((p = strstr(p, "cdy")) != NULL)
    {
        const char* q = p + 3;
        int8_t n = -1;
        const char* end;

        if (p > js && is_js_ident_cont((unsigned char)p[-1]))
        {
            p += 3;
            continue;
        }
        if (is_js_ident_cont((unsigned char)*q))
        {
            p += 3;
            continue;
        }
        skip_js_ws_and_comments(&q);
        if (*q != '(')
        {
            p += 3;
            continue;
        }
        q++;
        skip_js_ws_and_comments(&q);
        if (parse_js_int(q, &end, &n))
        {
            q = end;
        }
        else if (is_js_ident_start((unsigned char)*q))
        {
            const char* id = q;
            while (is_js_ident_cont((unsigned char)*q))
            {
                q++;
            }
            const size_t id_len = (size_t)(q - id);
            if (id_len == 5 && memcmp(id, "codex", 5) == 0 && from_codex >= 0)
            {
                n = from_codex;
            }
            else
            {
                n = lookup_js_int_var(js, id, id_len);
            }
        }
        p += 3;
        if (n < 1 || n > 32)
        {
            continue;
        }
        if (first < 0)
        {
            first = n;
        }
        else if (first != n)
        {
            zsm_log("ZSM JS 中存在多个 cdy 类型: %d 和 %d, 使用 %d", first, n, first);
        }
    }
    if (first < 0 && from_codex >= 1 && from_codex <= 32)
    {
        return from_codex;
    }
    return first;
}

static void copy_padded(uint8_t* dst, const size_t dst_len, const uint8_t* src, const size_t src_len, const char* what)
{
    memset(dst, 0, dst_len);
    if (src == NULL || src_len == 0)
    {
        zsm_log("iOS ZSM %s 为空, 按 %zu 字节零填充", what, dst_len);
        return;
    }
    if (src_len != dst_len)
    {
        zsm_log("iOS ZSM %s 长度 %zu, 算法需要 %zu, 将截断或补零", what, src_len, dst_len);
    }
    memcpy(dst, src, src_len < dst_len ? src_len : dst_len);
}

static cipher_interface_t* create_ios_ocode_cipher(const int8_t type, const uint8_t* key, const size_t key_len, const uint8_t* iv, const size_t iv_len)
{
    uint8_t key_buf[48];
    uint8_t iv_buf[16];
    uint8_t rotated[48];

    switch (type)
    {
    case 1: /* 双层 AES-128-ECB */
        copy_padded(key_buf, 32, key, key_len, "key");
        return create_aes_double_ecb_android_cipher(key_buf);
    case 2: /* 双层 AES-128-CBC */
        copy_padded(key_buf, 32, key, key_len, "key");
        copy_padded(iv_buf, 16, iv, iv_len, "iv");
        return create_aes_double_cbc_android_cipher(key_buf, iv_buf);
    case 3: /* 六轮 DES-ECB: iOS 顺序是 K4,K5,K6,K1,K2,K3, 旋转后复用 Android 实现 */
        copy_padded(key_buf, 48, key, key_len, "key");
        memcpy(rotated, key_buf + 24, 24);
        memcpy(rotated + 24, key_buf, 24);
        return create_des_ecb_six_android_cipher(rotated);
    case 4: /* 双层 3DES-CBC, 第一轮 key[24:48], 第二轮 key[0:24] */
        copy_padded(key_buf, 48, key, key_len, "key");
        copy_padded(iv_buf, 8, iv, iv_len, "iv");
        return create_desede_double_cbc_android_cipher(key_buf, iv_buf);
    case 5: /* 三层改 TEA-ECB */
        copy_padded(key_buf, 48, key, key_len, "key");
        return create_tea_triple_ecb_android_cipher(key_buf);
    case 6: /* 三层改 TEA-CBC */
        copy_padded(key_buf, 48, key, key_len, "key");
        copy_padded(iv_buf, 8, iv, iv_len, "iv");
        return create_tea_triple_cbc_android_cipher(key_buf, iv_buf);
    case 7: /* SM4-ECB */
        copy_padded(key_buf, 16, key, key_len, "key");
        return create_sm4_variant_ecb_android_cipher(key_buf);
    case 8: /* SM4-CBC */
        copy_padded(key_buf, 16, key, key_len, "key");
        copy_padded(iv_buf, 16, iv, iv_len, "iv");
        return create_sm4_variant_cbc_android_cipher(key_buf, iv_buf);
    case 9: /* SNOW3G 变体 */
        copy_padded(key_buf, 16, key, key_len, "key");
        copy_padded(iv_buf, 16, iv, iv_len, "iv");
        return create_snow3g_variant_android_cipher(key_buf, iv_buf);
    default:
        return NULL;
    }
}

static void log_zsm_prefix(const uint8_t* data, const size_t length)
{
    /* Modified 2026-10-10: diagnostic blobs may contain session key material. */
    (void)data;
    zsm_log("ZSM 数据长度: %zu（不记录原始内容）", length);
}

static bool unwrap_ios_zsm(const uint8_t* data, const size_t length, ios_zsm_blob_t* out)
{
    uint8_t* cipher = NULL;
    SizeT src_len;
    SizeT dest_len;
    uint8_t* unpacked = NULL;
    ELzmaStatus status;

    memset(out, 0, sizeof(*out));
    if (data == NULL || length < 15)
    {
        zsm_log("iOS ZSM 太短: %zu", length);
        if (data && length)
        {
            log_zsm_prefix(data, length);
        }
        return false;
    }
    log_zsm_prefix(data, length);

    size_t offset = 3;
    const uint8_t len1 = data[offset++];
    if (offset + len1 + 1 > length)
    {
        zsm_log("iOS ZSM str1 越界");
        return false;
    }
    offset += len1;
    const uint8_t len2 = data[offset++];
    if (offset + len2 > length)
    {
        zsm_log("iOS ZSM str2 越界");
        return false;
    }
    const uint8_t* str2 = data + offset;
    if (zsm_copy_uuid(out->algo_id, str2, len2))
    {
        zsm_log("iOS ZSM Algo-ID: %s", out->algo_id);
    }
    else
    {
        return false;
    }
    offset += len2;
    const size_t remain = length - offset;
    if (remain <= 9)
    {
        zsm_log("iOS ZSM 剩余长度不足: %zu", remain);
        return false;
    }

    const uint8_t* props = data + offset;
    const uint32_t packed = bytes_2_uint32_le(props + 5);
    const uint32_t type_nibble = packed >> 28;
    const uint32_t unpacked_size = packed & 0x0FFFFFFFu;
    if (type_nibble != 2 || unpacked_size == 0 || unpacked_size > ZSM_MAX_UNPACKED)
    {
        zsm_log("iOS ZSM packed 头非法: type=%u size=%u remain=%zu props=%02X %02X %02X %02X %02X",
                  type_nibble, unpacked_size, remain,
                  props[0], props[1], props[2], props[3], props[4]);
        return false;
    }

    const size_t cipher_len = remain - 9;
    if (cipher_len == 0 || cipher_len % 8 != 0) return false;
    cipher = s_calloc(1, cipher_len + 8);
    if (!cipher) return false;
    memcpy(cipher, props + 9, cipher_len);
    zsm_tea_decrypt_buffer(cipher, cipher_len);

    const uint8_t pad = cipher_len ? cipher[cipher_len - 1] : 0;
    if (pad > cipher_len)
    {
        zsm_log("iOS ZSM TEA 填充长度非法: %u / %zu", pad, cipher_len);
        s_free(cipher);
        return false;
    }
    src_len = cipher_len - pad;
    dest_len = (SizeT)unpacked_size;
    unpacked = s_calloc(1, (size_t)unpacked_size + 1);
    if (!unpacked) { s_free(cipher); return false; }
    const SRes lzma_ret = LzmaDecode(unpacked, &dest_len, cipher, &src_len, props, 5,
                               LZMA_FINISH_ANY, &status, &g_lzma_alloc);
    s_free(cipher);
    cipher = NULL;
    if (lzma_ret != SZ_OK || dest_len != unpacked_size || dest_len <= ZSM_JS_OFFSET)
    {
        zsm_log("iOS ZSM LZMA 解压失败: %d", lzma_ret);
        s_free(unpacked);
        return false;
    }

    const uint8_t key_off = unpacked[0xFF];
    const uint8_t key_len = unpacked[0xFC];
    const uint8_t iv_len = unpacked[0xFA];
    if ((unsigned)key_off + (unsigned)key_len + (unsigned)iv_len >= 0xFA || dest_len <= ZSM_JS_OFFSET)
    {
        zsm_log("iOS ZSM 明文头非法: key_off=%u key_len=%u iv_len=%u unpacked=%u",
                  key_off, key_len, iv_len, (unsigned)dest_len);
        s_free(unpacked);
        return false;
    }

    const uint8_t* key_ptr = unpacked + key_off + 1;
    const uint8_t* iv_ptr = key_ptr + key_len;
    const char* js = (const char*)(unpacked + ZSM_JS_OFFSET);

    out->key_len = key_len;
    out->key = s_malloc(key_len + 1);
    if (!out->key) { s_free(unpacked); zsm_blob_free(out); return false; }
    memcpy(out->key, key_ptr, key_len);
    out->key[key_len] = 0;

    if (iv_len == 0 || (iv_len == 4 && memcmp(iv_ptr, "noiv", 4) == 0))
    {
        out->iv = NULL;
        out->iv_len = 0;
    }
    else
    {
        out->iv_len = iv_len;
        out->iv = s_malloc(iv_len + 1);
        if (!out->iv) { s_free(unpacked); zsm_blob_free(out); return false; }
        memcpy(out->iv, iv_ptr, iv_len);
        out->iv[iv_len] = 0;
    }

    out->js = s_malloc(strlen(js) + 1);
    if (!out->js) { s_free(unpacked); zsm_blob_free(out); return false; }
    memcpy(out->js, js, strlen(js) + 1);
    s_free(unpacked);

    zsm_log("iOS ZSM 解包成功: key_len=%zu iv_len=%zu js_len=%zu",
             out->key_len, out->iv_len, strlen(out->js));
    zsm_log("iOS ZSM JS 已加载（不记录原始内容）");
    if (strstr(out->js, "pxs") || strstr(out->js, "txs"))
    {
        zsm_log("iOS ZSM JS 调用了 pxs/txs, 当前只执行 cdy 加解密, 若认证失败需要把 JS 贴出来");
    }
    return true;
}

cipher_interface_t* na_vendor_ios_zsm(const uint8_t* data, const size_t length, char* algo_id_out)
{
    ios_zsm_blob_t blob;
    if (!unwrap_ios_zsm(data, length, &blob)) return NULL;

    const int8_t type = parse_cdy_type(blob.js);
    cipher_interface_t* cipher = create_ios_ocode_cipher(type, blob.key, blob.key_len, blob.iv, blob.iv_len);
    if (cipher != NULL) memcpy(algo_id_out, blob.algo_id, ALGO_ID_LEN);
    zsm_blob_free(&blob);
    return cipher;
}
