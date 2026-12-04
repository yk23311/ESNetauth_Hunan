#include "dynamic/dynamic.h"
#include "vectors/synthetic_modules.h"

static void dynamic_xml(void)
{
    const na_values_t values = {
        .client_id = "fixture", .local_time = "2026-12-04 21:05:06", .host_name = "Example & Host",
        .ipv4 = "192.0.2.9", .ipv6 = "::1", .mac = "886c60c10320", .gwip = "192.0.2.1",
        .ticket = "ticket", .userid = "a<b", .passwd = "x\"y", .ostag = "ignored"
    };
#define ENVELOPE "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<request>\n" \
                 "    <user-agent>CCTP/iOSdy/4023</user-agent>\n    <client-id>fixture</client-id>\n"
#define TIME "    <local-time>2026-12-04 21:05:06</local-time>\n"
#define HOST "    <host-name>Example &amp; Host</host-name>\n    <ipv4>192.0.2.9</ipv4>\n"
#define LINK "    <ipv6></ipv6>\n    <mac>88-6C-60-C1-03-20</mac>\n    <ostag>iPhone iOS 17.0</ostag>\n"
#define TICKET "    <ticket>ticket</ticket>\n"
#define END "</request>\n"
    static const char* const expected[] = {
        ENVELOPE TIME HOST LINK "    <gwip>192.0.2.1</gwip>\n" END,
        ENVELOPE TICKET TIME "    <userid>a&lt;b</userid>\n    <passwd>x&quot;y</passwd>\n" END,
        ENVELOPE TICKET TIME END,
        ENVELOPE TIME HOST TICKET LINK END,
        ENVELOPE TIME HOST TICKET LINK END
    };
#undef ENVELOPE
#undef TIME
#undef HOST
#undef LINK
#undef TICKET
#undef END
    for (size_t i = 0; i < sizeof(expected) / sizeof(*expected); ++i) {
        char* actual = na_build_dynamic_xml((na_endpoint_t)i, &values);
        CHECK(actual != NULL && strcmp(actual, expected[i]) == 0);
        free(actual);
    }
}

static void dynamic_modules(void)
{
    uint8_t bad[sizeof(synthetic_type_5)];
    CHECK(na_dynamic_load(NULL, 0) == NULL);
    CHECK(na_dynamic_load(synthetic_type_5, 65537) == NULL);
    for (size_t i = 0; i < 50; ++i) CHECK(na_dynamic_load(synthetic_type_5, i) == NULL);
    memcpy(bad, synthetic_type_5, sizeof(bad));
    bad[0] = '9';
    CHECK(na_dynamic_load(bad, sizeof(bad)) == NULL);
    bad[0] = '0';
    bad[3] = 0xff;
    CHECK(na_dynamic_load(bad, sizeof(bad)) == NULL);
    bad[3] = 0;
    bad[5 + 8] = 'x';
    CHECK(na_dynamic_load(bad, sizeof(bad)) == NULL);
    bad[5 + 8] = '-';
    bad[49] = 0x2f;
    CHECK(na_dynamic_load(bad, sizeof(bad)) == NULL);

    static const struct { const uint8_t* data; size_t len; } modules[] = {
        {synthetic_type_1, sizeof(synthetic_type_1)}, {synthetic_type_2, sizeof(synthetic_type_2)},
        {synthetic_type_3, sizeof(synthetic_type_3)}, {synthetic_type_4, sizeof(synthetic_type_4)},
        {synthetic_type_5, sizeof(synthetic_type_5)}, {synthetic_type_6, sizeof(synthetic_type_6)},
        {synthetic_type_7, sizeof(synthetic_type_7)}, {synthetic_type_8, sizeof(synthetic_type_8)},
        {synthetic_type_9, sizeof(synthetic_type_9)}
    };
    na_dynamic_t* concurrent = na_dynamic_load(synthetic_type_5, sizeof(synthetic_type_5));
    CHECK(concurrent != NULL);
    for (size_t i = 0; i < sizeof(modules) / sizeof(*modules); ++i) {
        const char* text = "<request><ticket>fixture</ticket></request>";
        na_dynamic_t* handle = na_dynamic_load(modules[i].data, modules[i].len);
        CHECK(handle != NULL && strcmp(na_dynamic_id(handle), "00000000-0000-0000-0000-000000000005") == 0);
        CHECK(na_dynamic_decrypt(handle, "not hex") == NULL);
        char* encrypted = na_dynamic_encrypt(handle, text);
        CHECK(encrypted != NULL && strcmp(encrypted, text) != 0);
        char* decrypted = na_dynamic_decrypt(handle, encrypted);
        CHECK(decrypted != NULL && strcmp(decrypted, text) == 0);
        free(encrypted);
        free(decrypted);
        na_dynamic_free(handle);
    }
    char* still_live = na_dynamic_encrypt(concurrent, "still live");
    CHECK(still_live != NULL);
    free(still_live);
    na_dynamic_free(concurrent);
}
