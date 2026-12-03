#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include "platform_if/http_socket.h"
#include "win32_internal.h"

static void report_wsa(const char* context, int error)
{
    wchar_t message[512];
    char* description = NULL;
    if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
                       (DWORD)error, 0, message, sizeof(message) / sizeof(*message), NULL) != 0) {
        wchar_t* newline = wcspbrk(message, L"\r\n");
        if (newline != NULL) *newline = L'\0';
        description = na_win32_utf8(message);
    }
    char line[1800];
    snprintf(line, sizeof(line), "%s（WSA %d）：%s", context, error,
             description != NULL ? description : "系统错误说明不可用");
    free(description);
    na_win32_console_line(line);
}

bool na_socket_start(void)
{
    WSADATA wsa;
    const int error = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (error != 0) report_wsa("错误：无法初始化 Winsock", error);
    return error == 0;
}

void na_socket_stop(void)
{
    WSACleanup();
}

static bool nonblocking(SOCKET socket_handle)
{
    u_long enable = 1;
    return ioctlsocket(socket_handle, FIONBIO, &enable) == 0;
}

na_socket_t na_socket_listen_loopback(uint16_t* port, bool ipv6)
{
    union {
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } address;
    int length;
    if (ipv6) {
        address.v6 = (struct sockaddr_in6){
            .sin6_family = AF_INET6, .sin6_port = htons(*port), .sin6_addr = IN6ADDR_LOOPBACK_INIT
        };
        length = sizeof(address.v6);
    } else {
        address.v4 = (struct sockaddr_in){
            .sin_family = AF_INET, .sin_port = htons(*port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
        };
        length = sizeof(address.v4);
    }

    const int enable = 1;
    const char* operation = "socket";
    int error;
    SOCKET listener = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) goto failed;
    operation = "ioctlsocket";
    if (!nonblocking(listener)) goto failed;
    operation = "setsockopt";
    if (setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&enable, sizeof(enable)) != 0 ||
        (ipv6 && setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&enable, sizeof(enable)) != 0)) goto failed;
    operation = "bind";
    if (bind(listener, (const struct sockaddr*)&address, length) != 0) goto failed;
    operation = "listen";
    if (listen(listener, SOMAXCONN) != 0) goto failed;
    operation = "getsockname";
    if (getsockname(listener, (struct sockaddr*)&address, &length) != 0) goto failed;
    *port = ntohs(ipv6 ? address.v6.sin6_port : address.v4.sin_port);
    return (na_socket_t)listener;

failed:
    error = WSAGetLastError();
    na_socket_close((na_socket_t)listener);
    char context[160];
    snprintf(context, sizeof(context), "%s：监听 %s:%u 失败，%s%s",
             ipv6 ? "警告" : "错误", ipv6 ? "[::1]" : "127.0.0.1", (unsigned)*port, operation,
             ipv6 ? "，IPv4 服务继续运行" : "");
    report_wsa(context, error);
    return NA_INVALID_SOCKET;
}

bool na_socket_bound_external(na_socket_t listener)
{
    if (listener == NA_INVALID_SOCKET) return false;
    union {
        SOCKADDR_STORAGE storage;
        SOCKADDR_IN ipv4;
        SOCKADDR_IN6 ipv6;
    } address;
    int len = sizeof(address);
    if (getsockname((SOCKET)listener, (SOCKADDR*)&address, &len) != 0) return false;
    if (address.storage.ss_family == AF_INET) return (ntohl(address.ipv4.sin_addr.s_addr) >> 24) != 127;
    if (address.storage.ss_family == AF_INET6) {
        const IN6_ADDR* ip = &address.ipv6.sin6_addr;
        return !IN6_IS_ADDR_LOOPBACK(ip) && !(IN6_IS_ADDR_V4MAPPED(ip) && ip->s6_addr[12] == 127);
    }
    return false;
}

na_socket_t na_socket_accept(na_socket_t listener)
{
    if (listener == NA_INVALID_SOCKET) return NA_INVALID_SOCKET;
    SOCKET client = accept((SOCKET)listener, NULL, NULL);
    if (client == INVALID_SOCKET) return NA_INVALID_SOCKET;
    if (nonblocking(client)) return (na_socket_t)client;
    closesocket(client);
    return NA_INVALID_SOCKET;
}

static int io_result(int result)
{
    if (result != SOCKET_ERROR) return result;
    return WSAGetLastError() == WSAEWOULDBLOCK ? NA_SOCKET_AGAIN : -1;
}

int na_socket_read(na_socket_t handle, void* data, size_t bytes)
{
    return io_result(recv((SOCKET)handle, data, bytes > INT_MAX ? INT_MAX : (int)bytes, 0));
}

int na_socket_write(na_socket_t handle, const void* data, size_t bytes)
{
    return io_result(send((SOCKET)handle, data, bytes > INT_MAX ? INT_MAX : (int)bytes, 0));
}

void na_socket_close(na_socket_t handle)
{
    if (handle != NA_INVALID_SOCKET) closesocket((SOCKET)handle);
}
