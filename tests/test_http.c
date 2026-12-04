#include "http/http_client.h"
#include "platform_if/platform.h"
#include "test.h"

struct na_pf_tcp { int unused; };
static struct na_pf_tcp fake;
static const char* incoming;
static size_t incoming_len;
static size_t received;
static size_t outgoing_len;
static char outgoing[4096];
static bool connected;
static const char* expected_source;
static unsigned expected_index;
static bool bound_connect_fails;
static int send_failure;
static int recv_failure;

uint64_t na_pf_monotonic_ms(void) { return 0; }

static na_pf_tcp_t* connect_fake(const char* host, uint16_t port, uint32_t timeout_ms)
{
    CHECK(strcmp(host, "portal.invalid") == 0 && port == 10001 && timeout_ms > 0 && !connected);
    connected = true;
    received = outgoing_len = 0;
    return &fake;
}

na_pf_tcp_t* na_pf_tcp_connect(const char* host, uint16_t port, uint32_t timeout_ms)
{
    CHECK(expected_source == NULL && expected_index == 0);
    return connect_fake(host, port, timeout_ms);
}

na_pf_tcp_t* na_pf_tcp_connect_from(const char* host, uint16_t port, const char* source_ipv4,
                                    unsigned interface_index, uint32_t timeout_ms)
{
    CHECK(interface_index == expected_index);
    if (expected_source == NULL) CHECK(source_ipv4 == NULL);
    else CHECK(source_ipv4 != NULL && strcmp(source_ipv4, expected_source) == 0);
    return bound_connect_fails ? NULL : connect_fake(host, port, timeout_ms);
}

int na_pf_tcp_send(na_pf_tcp_t* tcp, const void* data, size_t len, uint32_t timeout_ms)
{
    CHECK(connected && tcp == &fake && timeout_ms > 0);
    if (send_failure != 0) return send_failure;
    if (len > 7) len = 7;
    CHECK(outgoing_len + len < sizeof(outgoing));
    memcpy(outgoing + outgoing_len, data, len);
    outgoing_len += len;
    outgoing[outgoing_len] = '\0';
    return (int)len;
}

int na_pf_tcp_recv(na_pf_tcp_t* tcp, void* data, size_t cap, uint32_t timeout_ms)
{
    CHECK(connected && tcp == &fake && timeout_ms > 0);
    if (recv_failure != 0) return recv_failure;
    size_t len = (incoming_len != 0 ? incoming_len : strlen(incoming)) - received;
    if (len > cap) len = cap;
    if (len > 3) len = 3;
    memcpy(data, incoming + received, len);
    received += len;
    return (int)len;
}

void na_pf_tcp_close(na_pf_tcp_t* tcp)
{
    CHECK(tcp == &fake && connected);
    connected = false;
}

static const na_http_request_t request = {
    .host = "portal.invalid", .port = 10001, .target = "/keep.cgi", .client_id = "test-id",
    .body = "abc", .body_len = 3, .timeout_ms = 500
};

static void length(void)
{
    incoming = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\neRRor-cODE: \t14 \r\n"
               "CDC-Checksum: 900150983CD24FB0D6963F7D28E17F72\r\n\r\nabc";
    na_http_response_t r = {0};
    CHECK(na_http_post(&request, &r));
    CHECK(!connected && r.status == 200 && r.error_code_valid && r.error_code == 14 && r.checksum_valid);
    CHECK(r.body_len == 3 && strcmp(r.body, "abc") == 0);
    CHECK(strstr(outgoing, "POST /keep.cgi HTTP/1.1\r\nConnection: close\r\n") == outgoing);
    CHECK(strstr(outgoing, "\r\nHost: portal.invalid:10001\r\n") != NULL);
    CHECK(strstr(outgoing, "\r\nClient-ID: test-id\r\n") && strstr(outgoing, "\r\nAlgo-ID: " NA_ALGO_ID "\r\n"));
    CHECK(strstr(outgoing, "\r\nUser-Agent: " NA_USER_AGENT "\r\n"
                          "Content-Type: text/plain; charset=utf-8\r\n"));
    CHECK(strstr(outgoing, "\r\nCDC-Checksum: 900150983cd24fb0d6963f7d28e17f72\r\n"));
    CHECK(strstr(outgoing, "\r\nContent-Length: 3\r\n") && strstr(outgoing, "\r\n\r\nabc"));
    na_http_response_free(&r);
    CHECK(r.body == NULL);
}

static void binary(void)
{
    static const char reply[] = "HTTP/1.1 200 OK\r\nError-Code: 200\r\nContent-Length: 5\r\n\r\n001\0\xff";
    na_http_request_t raw = request;
    raw.algo_id = "00000000-0000-0000-0000-000000000000";
    raw.user_agent = "CCTP/iOSdy/4023";
    raw.body = NULL;
    raw.body_len = 0;
    incoming = reply;
    incoming_len = sizeof(reply) - 1;
    na_http_response_t r = {0};
    CHECK(na_http_post(&raw, &r));
    CHECK(r.status == 200 && r.error_code_valid && r.error_code == 200);
    CHECK(r.body_len == 5 && memcmp(r.body, "001\0\xff", 5) == 0);
    CHECK(strstr(outgoing, "\r\nUser-Agent: CCTP/iOSdy/4023\r\n"));
    CHECK(strstr(outgoing, "\r\nContent-Type: application/octet-stream\r\n"));
    CHECK(strstr(outgoing, "\r\nAlgo-ID: 00000000-0000-0000-0000-000000000000\r\n"));
    CHECK(strstr(outgoing, "\r\nCDC-Checksum: d41d8cd98f00b204e9800998ecf8427e\r\n"));
    CHECK(strstr(outgoing, "\r\nContent-Length: 0\r\n"));
    CHECK(strlen(strstr(outgoing, "\r\n\r\n")) == 4);
    na_http_response_free(&r);

    raw.body = "a\0b";
    raw.body_len = 3;
    CHECK(na_http_post(&raw, &r));
    const char* posted = strstr(outgoing, "\r\n\r\n");
    CHECK(posted != NULL);
    posted += 4;
    CHECK(outgoing_len - (size_t)(posted - outgoing) == 3 && memcmp(posted, raw.body, 3) == 0);
    na_http_response_free(&r);

    static const char headers[] = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
    char* full = calloc(sizeof(headers) - 1 + 65536, 1);
    CHECK(full != NULL);
    memcpy(full, headers, sizeof(headers) - 1);
    incoming = full;
    incoming_len = sizeof(headers) - 1 + 65536;
    CHECK(na_http_post(&raw, &r) && r.body_len == 65536 && r.body[65535] == '\0');
    na_http_response_free(&r);
    free(full);

    incoming_len = 0;
    incoming = "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n";
    CHECK(!na_http_post(&raw, &r) && r.body == NULL);
    incoming = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n";
    CHECK(!na_http_post(&raw, &r) && r.body == NULL);
}

static void chunked(void)
{
    incoming = "HTTP/1.1 100 Continue\r\nError-Code: 99\r\n\r\nHTTP/1.1 200 OK\r\n"
               "Transfer-Encoding: chunked\r\nError-Code: 0\r\n\r\n"
               "1;a=b\r\na\r\n2\r\nbc\r\n0\r\nX-Ignored: z\r\n\r\n";
    na_http_response_t r = {0};
    CHECK(na_http_post(&request, &r));
    CHECK(!connected && r.error_code_valid && r.error_code == 0 && !r.checksum_valid);
    CHECK(r.body_len == 3 && strcmp(r.body, "abc") == 0);
    na_http_response_free(&r);

    incoming = "HTTP/1.0 200 OK\r\n\r\nclose-delimited";
    CHECK(na_http_post(&request, &r) && !r.error_code_valid && strcmp(r.body, "close-delimited") == 0);
    na_http_response_free(&r);

    incoming = "HTTP/1.1 204 No Content\r\nError-Code: 0\r\n\r\n";
    CHECK(na_http_post(&request, &r) && r.error_code_valid && r.body_len == 0);
    na_http_response_free(&r);
}

static void invalid(void)
{
    static const char* const bad[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\nabc\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        incoming = bad[i];
        na_http_response_t r = {0};
        CHECK(!na_http_post(&request, &r) && !connected && r.body == NULL);
    }
    incoming = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nError-Code: 14\r\nError-Code: 0\r\n\r\n";
    na_http_response_t r = {0};
    CHECK(na_http_post(&request, &r) && !r.error_code_valid && r.error_code == NA_CODE_MISSING);
    na_http_response_free(&r);
    na_http_request_t injection = request;
    injection.client_id = "literal\r\nX-Extra: injected";
    CHECK(!na_http_post(&injection, &r) && !connected);
    injection = request;
    injection.user_agent = "literal\r\nX-Extra: injected";
    CHECK(!na_http_post(&injection, &r) && !connected);
}

static void binding(void)
{
    incoming = "HTTP/1.1 204 No Content\r\n\r\n";
    na_http_request_t q = request;
    na_http_response_t r = {0};
    q.interface_index = expected_index = 77;
    CHECK(na_http_post_ex(&q, &r) == NA_HTTP_RECEIVED);
    na_http_response_free(&r);

    q.source_ipv4 = expected_source = "127.0.0.1";
    CHECK(na_http_post_ex(&q, &r) == NA_HTTP_RECEIVED);
    na_http_response_free(&r);

    bound_connect_fails = true;
    outgoing_len = 0;
    CHECK(na_http_post_ex(&q, &r) == NA_HTTP_FAILED && !connected && outgoing_len == 0);
}

static void timeout(void)
{
    na_http_response_t response;
    send_failure = NA_PF_TCP_TIMEOUT;
    CHECK(na_http_post_ex(&request, &response) == NA_HTTP_TIMEOUT && !connected);
    send_failure = 0;
    recv_failure = NA_PF_TCP_TIMEOUT;
    CHECK(na_http_post_ex(&request, &response) == NA_HTTP_TIMEOUT && !connected);
    recv_failure = NA_PF_TCP_ERROR;
    CHECK(na_http_post_ex(&request, &response) == NA_HTTP_FAILED && !connected);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (!strcmp(argv[1], "length")) { length(); binary(); }
    else if (!strcmp(argv[1], "chunked")) chunked();
    else if (!strcmp(argv[1], "invalid")) invalid();
    else if (!strcmp(argv[1], "binding")) binding();
    else if (strcmp(argv[1], "timeout") == 0) timeout();
    else CHECK(0);
    return EXIT_SUCCESS;
}
