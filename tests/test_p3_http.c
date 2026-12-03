#include "p3_http_client.h"
#include "http/embedded_portal.h"
#include "platform_if/platform.h"
#include "test.h"

static void echo(const na_http_request_in_t* q, na_http_reply_t* r, void* ctx)
{
    (void)ctx;
    na_http_reply_copy(r, 200, "text/plain", q->body, q->body_len);
}

static void empty(const na_http_request_in_t* q, na_http_reply_t* r, void* ctx)
{
    (void)q;
    (void)ctx;
    na_http_reply_copy(r, 204, "text/plain", "ignored", 7);
}

static void files(const na_http_request_in_t* q, na_http_reply_t* r, void* ctx)
{
    na_http_serve_static(q, r, ctx, NULL);
}

int main(int argc, char** argv)
{
    CHECK(argc == 3);
    if (strcmp(argv[1], "resource_table") == 0) {
        CHECK(na_portal_asset_count() > 0);
        const na_portal_asset_t* index = na_portal_lookup("/");
        CHECK(index != NULL && index->size > 0);
        return EXIT_SUCCESS;
    }
    na_http_server_t* server = na_http_server_open(0);
    CHECK(server != NULL && na_http_server_port(server) != 0);
    CHECK(na_http_server_route(server, "POST", "/echo", echo, NULL));
    CHECK(na_http_server_route(server, "GET", "/empty", empty, NULL));
    na_http_server_fallback(server, files, argv[2]);
    struct response r;
    const char* name = argv[1];
    if (strcmp(name, "index") == 0 || strcmp(name, "js") == 0) {
        const bool index = strcmp(name, "index") == 0;
        const char* file = index ? "index.html" : "assets/js/app.js";
        char path[4096], wire[256];
        CHECK(snprintf(path, sizeof(path), "%s/%s", argv[2], file) > 0);
        snprintf(wire, sizeof(wire), "GET /%s HTTP/1.1\r\nHost: localhost\r\n\r\n", index ? "" : file);
        p3_exchange(server, wire, &r);
        CHECK(r.status == 200 && strstr(r.wire, index ? "\r\nContent-Type: text/html"
                                                      : "\r\nContent-Type: application/javascript"));
        char* expected;
        size_t len;
        CHECK(na_pf_file_read(path, sizeof(r.wire), &expected, &len));
        CHECK(r.body_len == len && memcmp(r.body, expected, len) == 0);
        free(expected);
    } else if (strcmp(name, "missing") == 0) {
        p3_exchange(server, "GET /assets/missing.css HTTP/1.1\r\nHost: localhost\r\n\r\n", &r);
        CHECK(r.status == 404);
        p3_exchange(server, "GET /assets/../index.html HTTP/1.1\r\nHost: localhost\r\n\r\n", &r);
        CHECK(r.status == 404);
    } else if (strcmp(name, "body") == 0) {
        SOCKET client = p3_client(server);
        p3_send(client, "POST /echo HTTP/1.1\r\nHost: localhost\r\ncontent-len");
        na_http_server_poll(server);
        p3_send(client, "gth: 5\r\n\r\nhe");
        na_http_server_poll(server);
        p3_exchange(server, "GET /empty HTTP/1.1\r\nHost: localhost\r\n\r\n", &r);
        CHECK(r.status == 204);
        p3_send(client, "llo");
        for (unsigned i = 0; i < 8; ++i) na_http_server_poll(server);
        p3_read(client, &r);
        CHECK(r.status == 200 && r.body_len == 5 && memcmp(r.body, "hello", 5) == 0);
    } else if (strcmp(name, "framing") == 0) {
        p3_exchange(server, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\ncontent-length: 1\r\n\r\nx", &r);
        CHECK(r.status == 400);
        p3_exchange(server, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n", &r);
        CHECK(r.status == 413);
        p3_exchange(server, "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n", &r);
        CHECK(r.status == 400);
    } else {
        CHECK(strcmp(name, "empty") == 0);
        p3_exchange(server, "GET /empty HTTP/1.1\r\nHost: localhost\r\n\r\n", &r);
        CHECK(r.status == 204 && r.body_len == 0 && strstr(r.wire, "\r\nContent-Length:") == NULL);
    }
    na_http_server_close(server);
    return EXIT_SUCCESS;
}
