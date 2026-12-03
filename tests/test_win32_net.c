#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "http/http_client.h"
#include "platform_if/platform.h"
#include "test.h"
#include "win32_internal.h"

#include <limits.h>

static SOCKET bind_loopback(int type, struct sockaddr_in* local)
{
    SOCKET socket_handle = socket(AF_INET, type, 0);
    CHECK(socket_handle != INVALID_SOCKET);
    *local = (struct sockaddr_in){0};
    local->sin_family = AF_INET;
    local->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(socket_handle, (const struct sockaddr*)local, sizeof(*local)) == 0);
    int len = sizeof(*local);
    CHECK(getsockname(socket_handle, (struct sockaddr*)local, &len) == 0);
    return socket_handle;
}

static void set_recv_timeout(SOCKET socket_handle)
{
    DWORD timeout = 2000;
    CHECK(setsockopt(socket_handle, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) == 0);
}

static DWORD WINAPI stub_server(LPVOID arg)
{
    SOCKET client = accept(*(const SOCKET*)arg, NULL, NULL);
    CHECK(client != INVALID_SOCKET);
    set_recv_timeout(client);
    char request[2048];
    const char* body = NULL;
    size_t received = 0;
    while (body == NULL || received - (size_t)(body - request) < 3) {
        CHECK(received < sizeof(request) - 1);
        int n = recv(client, request + received, (int)(sizeof(request) - received - 1), 0);
        CHECK(n > 0);
        received += (size_t)n;
        request[received] = '\0';
        body = strstr(request, "\r\n\r\n");
        if (body != NULL) body += 4;
    }
    CHECK(strstr(request, "POST /keep.cgi HTTP/1.1\r\n") == request && strcmp(body, "abc") == 0);
    static const char reply[] =
        "HTTP/1.1 200 OK\r\nError-Code: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
        "2\r\nok\r\n0\r\n\r\n";
    const char* remaining = reply;
    while (*remaining) {
        const int count = send(client, remaining, (int)strlen(remaining), 0);
        CHECK(count > 0);
        remaining += count;
    }
    CHECK(closesocket(client) == 0);
    return 0;
}

static void tcp(void)
{
    struct sockaddr_in local;
    SOCKET listener = bind_loopback(SOCK_STREAM, &local);
    CHECK(listen(listener, 1) == 0);
    HANDLE thread = CreateThread(NULL, 0, stub_server, &listener, 0, NULL);
    CHECK(thread != NULL);

    const na_http_request_t q = {
        .host = "127.0.0.1", .port = ntohs(local.sin_port), .target = "/keep.cgi",
        .client_id = "loopback", .body = "abc", .body_len = 3, .timeout_ms = 2000
    };
    na_http_response_t r = {0};
    CHECK(na_http_post(&q, &r) && r.error_code_valid && r.status == 200 &&
          r.error_code == 0 && r.body_len == 2 && memcmp(r.body, "ok", 2) == 0);
    na_http_response_free(&r);

    CHECK(WaitForSingleObject(thread, 2000) == WAIT_OBJECT_0);
    na_pf_tcp_t* quiet = na_pf_tcp_connect(q.host, q.port, q.timeout_ms);
    CHECK(quiet != NULL);
    char byte;
    CHECK(na_pf_tcp_recv(quiet, &byte, sizeof(byte), 30) == NA_PF_TCP_TIMEOUT);
    na_pf_tcp_close(quiet);
    CHECK(CloseHandle(thread) && closesocket(listener) == 0);
}

static void tcp_bound(void)
{
    struct sockaddr_in local;
    SOCKET listener = bind_loopback(SOCK_STREAM, &local);
    CHECK(listen(listener, 1) == 0);
    const uint16_t port = ntohs(local.sin_port);
    CHECK(na_pf_tcp_connect_from("127.0.0.1", port, "invalid", 0, 1000) == NULL);
    CHECK(na_pf_tcp_connect_from("127.0.0.1", port, NULL, UINT_MAX, 1000) == NULL);

    const char* const sources[] = {"127.0.0.1", ""};
    for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
        na_pf_tcp_t* client = na_pf_tcp_connect_from("127.0.0.1", port, sources[i], 0, 1000);
        CHECK(client != NULL);
        struct sockaddr_in peer;
        int len = sizeof(peer);
        SOCKET accepted = accept(listener, (struct sockaddr*)&peer, &len);
        CHECK(accepted != INVALID_SOCKET && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(closesocket(accepted) == 0);
        na_pf_tcp_close(client);
    }
    CHECK(closesocket(listener) == 0);
}

static void udp(void)
{
    struct sockaddr_in local;
    SOCKET receiver = bind_loopback(SOCK_DGRAM, &local);
    set_recv_timeout(receiver);
    CHECK(na_pf_udp_send("127.0.0.1", ntohs(local.sin_port), "127.0.0.1", 0, "ping", 4, 1000));
    char bytes[8];
    struct sockaddr_in from;
    int len = sizeof(from);
    const int received = recvfrom(receiver, bytes, sizeof(bytes), 0, (struct sockaddr*)&from, &len);
    CHECK(received == 4 && memcmp(bytes, "ping", 4) == 0 && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    CHECK(closesocket(receiver) == 0);
}

struct pump_probe {
    unsigned calls;
    DWORD sleep_ms;
};

static void record_pump(void* ctx)
{
    struct pump_probe* probe = ctx;
    ++probe->calls;
    if (probe->sleep_ms != 0) Sleep(probe->sleep_ms);
}

static void wait_pump_deadline(void)
{
    struct sockaddr_in local;
    SOCKET listener = bind_loopback(SOCK_STREAM, &local);
    CHECK(listen(listener, 1) == 0);
    na_pf_tcp_t* client = na_pf_tcp_connect("127.0.0.1", ntohs(local.sin_port), 1000);
    CHECK(client != NULL);
    SOCKET peer = accept(listener, NULL, NULL);
    CHECK(peer != INVALID_SOCKET);

    char byte;
    /* An already-due pump must not fire when the outbound deadline has already elapsed. */
    struct pump_probe probe = {0};
    na_win32_set_wait_pump(record_pump, &probe, 10);
    Sleep(25);
    CHECK(na_pf_tcp_recv(client, &byte, sizeof(byte), 0) == NA_PF_TCP_TIMEOUT);
    CHECK(probe.calls == 0);

    /* A pump due after the deadline must not fire once the wait expires. */
    probe = (struct pump_probe){0};
    na_win32_set_wait_pump(record_pump, &probe, 150);
    CHECK(na_pf_tcp_recv(client, &byte, sizeof(byte), 20) == NA_PF_TCP_TIMEOUT);
    CHECK(probe.calls == 0);

    /* Normal cadence still dispatches while before the deadline. */
    probe = (struct pump_probe){0};
    na_win32_set_wait_pump(record_pump, &probe, 15);
    CHECK(na_pf_tcp_recv(client, &byte, sizeof(byte), 100) == NA_PF_TCP_TIMEOUT);
    CHECK(probe.calls >= 1);

    /* If a pump call pushes past the deadline, no second pump is dispatched. */
    probe = (struct pump_probe){.sleep_ms = 90};
    na_win32_set_wait_pump(record_pump, &probe, 15);
    CHECK(na_pf_tcp_recv(client, &byte, sizeof(byte), 80) == NA_PF_TCP_TIMEOUT);
    CHECK(probe.calls == 1);

    na_win32_set_wait_pump(NULL, NULL, 0);
    na_pf_tcp_close(client);
    CHECK(closesocket(peer) == 0 && closesocket(listener) == 0);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    if (strcmp(argv[1], "tcp") == 0) tcp();
    else if (strcmp(argv[1], "tcp_bound") == 0) tcp_bound();
    else if (strcmp(argv[1], "udp") == 0) udp();
    else if (strcmp(argv[1], "wait_pump_deadline") == 0) wait_pump_deadline();
    else CHECK(0);
    CHECK(WSACleanup() == 0);
    return EXIT_SUCCESS;
}
