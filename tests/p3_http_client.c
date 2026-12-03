#include "p3_http_client.h"
#include "test.h"

SOCKET p3_client(na_http_server_t* server)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET);
    const int timeout = 1500;
    CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) == 0);
    struct sockaddr_in address = {
        .sin_family = AF_INET, .sin_port = htons(na_http_server_port(server)),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    CHECK(connect(s, (const struct sockaddr*)&address, sizeof(address)) == 0);
    return s;
}

void p3_send(SOCKET client, const char* message)
{
    size_t len = strlen(message);
    while (len != 0) {
        const int n = send(client, message, (int)len, 0);
        CHECK(n > 0);
        message += n;
        len -= (size_t)n;
    }
}

void p3_read(SOCKET client, struct response* r)
{
    size_t len = 0;
    for (;;) {
        CHECK(len + 1 < sizeof(r->wire));
        int n = recv(client, r->wire + len, (int)(sizeof(r->wire) - 1 - len), 0);
        CHECK(n >= 0);
        if (n == 0) break;
        len += (size_t)n;
    }
    closesocket(client);
    r->wire[len] = '\0';
    CHECK(sscanf(r->wire, "HTTP/1.1 %d", &r->status) == 1);
    r->body = strstr(r->wire, "\r\n\r\n");
    CHECK(r->body != NULL);
    r->body += 4;
    r->body_len = len - (size_t)(r->body - r->wire);
}

void p3_exchange(na_http_server_t* server, const char* request, struct response* response)
{
    SOCKET s = p3_client(server);
    p3_send(s, request);
    for (unsigned i = 0; i < 8; ++i) na_http_server_poll(server);
    p3_read(s, response);
}

void p3_post(na_http_server_t* server, const char* path, const char* body, struct response* response)
{
    char request[8192];
    const int n = snprintf(request, sizeof(request),
        "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
        path, strlen(body), body);
    CHECK(n > 0 && (size_t)n < sizeof(request));
    p3_exchange(server, request, response);
}
