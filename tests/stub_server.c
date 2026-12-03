#include <winsock2.h>
#include <windows.h>

#include "stub_server.h"
#include "test.h"

struct stub_server {
    SOCKET listener;
    HANDLE thread;
    const struct stub_reply* script;
    size_t count;
};

static SOCKET bind_loopback(uint16_t* port)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(sock != INVALID_SOCKET);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(sock, (const struct sockaddr*)&addr, sizeof(addr)) == 0);
    int len = sizeof(addr);
    CHECK(getsockname(sock, (struct sockaddr*)&addr, &len) == 0);
    *port = ntohs(addr.sin_port);
    return sock;
}

void stub_refused_port(uint16_t* port, uintptr_t* bound_socket)
{
    *bound_socket = bind_loopback(port);
}

void stub_close_port(uintptr_t bound_socket)
{
    closesocket((SOCKET)bound_socket);
    WSACleanup();
}

static void read_request(SOCKET peer, char* request, size_t cap)
{
    size_t used = 0;
    for (;;) {
        CHECK(used + 1 < cap);
        int n = recv(peer, request + used, (int)(cap - used - 1), 0);
        CHECK(n > 0);
        used += (size_t)n;
        request[used] = '\0';
        char* body = strstr(request, "\r\n\r\n");
        if (body == NULL) continue;
        const char* length = strstr(request, "\r\nContent-Length: ");
        size_t body_len = length == NULL || length >= body ? 0 : strtoul(length + 18, NULL, 10);
        if (used >= (size_t)(body + 4 - request) + body_len) return;
    }
}

static void send_bytes(SOCKET peer, const char* data, size_t len)
{
    while (len) {
        int n = send(peer, data, (int)len, 0);
        CHECK(n > 0);
        len -= (size_t)n;
        data += n;
    }
}

static DWORD WINAPI serve(void* arg)
{
    const struct stub_server* server = arg;
    for (size_t i = 0; i < server->count; ++i) {
        const struct stub_reply* reply = &server->script[i];
        SOCKET peer = accept(server->listener, NULL, NULL);
        CHECK(peer != INVALID_SOCKET);
        DWORD timeout = 2500;
        CHECK(setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) == 0);
        char request[8192];
        read_request(peer, request, sizeof(request));
        CHECK(strncmp(request, reply->method_target, strlen(reply->method_target)) == 0);
        if (reply->check_request != NULL) reply->check_request(request);
        if (reply->response != NULL) {
            size_t len = strlen(reply->response);
            CHECK(reply->split_at <= len);
            send_bytes(peer, reply->response, reply->split_at);
            if (reply->delay_ms != 0) Sleep(reply->delay_ms);
            send_bytes(peer, reply->response + reply->split_at, len - reply->split_at);
        }
        if (reply->hold_until_close) {
            char byte;
            CHECK(recv(peer, &byte, 1, 0) == 0);
        }
        closesocket(peer);
    }
    return 0;
}

struct stub_server* stub_start(const struct stub_reply* script, size_t count, uint16_t* port)
{
    struct stub_server* server = malloc(sizeof(*server));
    CHECK(server != NULL);
    server->listener = bind_loopback(port);
    CHECK(listen(server->listener, 4) == 0);
    server->script = script;
    server->count = count;
    server->thread = CreateThread(NULL, 0, serve, server, 0, NULL);
    CHECK(server->thread != NULL);
    return server;
}

void stub_finish(struct stub_server* server)
{
    CHECK(WaitForSingleObject(server->thread, 4000) == WAIT_OBJECT_0);
    CloseHandle(server->thread);
    stub_close_port(server->listener);
    free(server);
}
