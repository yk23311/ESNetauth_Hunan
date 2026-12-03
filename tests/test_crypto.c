#include "crypto/crypto.h"
#include "protocol/protocol.h"
#include "test.h"

static void md5(void)
{
    static const char* const inputs[] = {
        "", "a", "abc", "message digest", "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890"
    };
    static const char* const hashes[] = {
        "d41d8cd98f00b204e9800998ecf8427e", "0cc175b9c0f1b6a831c399e269772661",
        "900150983cd24fb0d6963f7d28e17f72", "f96b697d7cb7938d525a2f31aaf161d0",
        "c3fcd3d76192e4007dfb496cca67e13b", "d174ab98d277d9f5a5611c2c9f419d9f",
        "57edf4a22be3c955ac49da2e2107b67a"
    };
    for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); ++i) {
        char hex[33];
        na_md5_hex(inputs[i], strlen(inputs[i]), hex);
        CHECK(strcmp(hex, hashes[i]) == 0);
    }
    char hex[33];
    na_md5_hex(NULL, 0, hex);
    CHECK(strcmp(hex, hashes[0]) == 0);
}

static void aes(void)
{
    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t plain[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t cipher[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t block[16];
    na_aes128_encrypt_block(key, plain, block);
    CHECK(memcmp(block, cipher, sizeof(block)) == 0);
    na_aes128_decrypt_block(key, block, block);
    CHECK(memcmp(block, plain, sizeof(block)) == 0);
}

static void roundtrip(void)
{
    const char* const texts[] = {"", "test", "012345678901234", "0123456789012345", "<request/>"};
    for (size_t i = 0; i < sizeof(texts) / sizeof(*texts); ++i) {
        const size_t length = strlen(texts[i]);
        char* hex = na_hunan_encrypt_hex(texts[i], length);
        CHECK(hex != NULL && strlen(hex) == (length / 16 + 3) * 32);
        CHECK(strspn(hex, "0123456789abcdef") == strlen(hex));
        size_t n = SIZE_MAX;
        char* plain = na_hunan_decrypt_hex(hex, &n);
        CHECK(plain != NULL && n == length && memcmp(plain, texts[i], n + 1) == 0);
        hex[0] = 'F';
        free(plain);
        CHECK(na_hunan_decrypt_hex(hex, &n) == NULL && n == 0);
        free(hex);
    }
    CHECK(na_hunan_decrypt_hex("bad", NULL) == NULL);
    CHECK(na_hunan_encrypt_hex("x", SIZE_MAX) == NULL);
}

static size_t read_vector(const char* name, const char* suffix, char out[2048])
{
    char path[64];
    CHECK(snprintf(path, sizeof(path), "%s.%s", name, suffix) > 0);
    FILE* fp = fopen(path, "rb");
    CHECK(fp != NULL);
    size_t len = fread(out, 1, 2048, fp);
    CHECK(len < 2048 && !ferror(fp) && fclose(fp) == 0);
    out[len] = '\0';
    return len;
}

static void rebuild_xml(const char* name, const char* xml, size_t len)
{
    na_values_t fields = {0};
    const struct { const char* tag; const char** value; } tags[] = {
        {"local-time", &fields.local_time}, {"ticket", &fields.ticket}, {"passwd", &fields.passwd},
        {"userid", &fields.userid}, {"client-id", &fields.client_id}, {"user-agent", &fields.user_agent},
        {"excheck-args", &fields.excheck_args}, {"mac", &fields.mac}, {"ipv6", &fields.ipv6},
        {"ipv4", &fields.ipv4}
    };
    char* parsed[sizeof(tags) / sizeof(*tags)];
    for (size_t i = 0; i < sizeof(tags) / sizeof(*tags); ++i) {
        parsed[i] = na_xml_tag(xml, tags[i].tag);
        *tags[i].value = parsed[i];
    }
    na_endpoint_t endpoint = NA_EP_STATE;
    if (strcmp(name, "auth") == 0) endpoint = NA_EP_AUTH;
    if (strcmp(name, "keep_first") == 0) endpoint = NA_EP_KEEP;
    char* rebuilt = na_build_xml(endpoint, &fields);
    CHECK(rebuilt != NULL && strlen(rebuilt) == len && memcmp(rebuilt, xml, len) == 0);
    free(rebuilt);
    for (size_t i = 0; i < sizeof(tags) / sizeof(*tags); ++i) free(parsed[i]);
}

static void capture(const char* name)
{
    char xml[2048];
    char hex[2048];
    size_t xml_len = read_vector(name, "xml", xml);
    size_t hex_len = read_vector(name, "hex", hex);
    size_t n;
    char* plain = na_hunan_decrypt_hex(hex, &n);
    CHECK(plain != NULL && xml_len == n && memcmp(plain, xml, n) == 0);
    char* encrypted = na_hunan_encrypt_hex(plain, n);
    CHECK(encrypted != NULL && strlen(encrypted) == hex_len && memcmp(encrypted, hex, hex_len) == 0);
    rebuild_xml(name, plain, n);
    for (size_t i = 0; i < hex_len; ++i) {
        if (hex[i] >= 'a' && hex[i] <= 'f') hex[i] -= 'a' - 'A';
    }
    char* wire_plain = na_hunan_decrypt_hex(hex, &n);
    CHECK(wire_plain != NULL && n == xml_len && memcmp(wire_plain, xml, n) == 0);
    free(wire_plain);
    free(plain);
    free(encrypted);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (!strcmp(argv[1], "md5")) md5();
    else if (!strcmp(argv[1], "aes")) aes();
    else if (!strcmp(argv[1], "roundtrip")) roundtrip();
    else capture(argv[1]);
    return EXIT_SUCCESS;
}
