#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "platform_if/platform.h"
#include "win32_internal.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* These are Windows 8+ exports. Some MinGW header versions omit the declarations. */
WINSOCK_API_LINKAGE INT WSAAPI GetAddrInfoExCancel(LPHANDLE handle);
WINSOCK_API_LINKAGE INT WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED overlapped);

struct na_pf_tcp {
    SOCKET socket;
};

struct dns_lookup {
    wchar_t* host;
    wchar_t service[6];
    ADDRINFOEXW hints;
    ADDRINFOEXW* addresses;
    OVERLAPPED completion;
    PTP_WAIT cleanup;
};

static _Thread_local struct {
    void (*fn)(void*);
    void* ctx;
    unsigned interval_ms;
    uint64_t due;
} wait_pump;

void na_win32_set_wait_pump(void (*pump)(void*), void* ctx, unsigned interval_ms)
{
    wait_pump.fn = interval_ms != 0 ? pump : NULL;
    wait_pump.ctx = ctx;
    wait_pump.interval_ms = interval_ms;
    wait_pump.due = na_pf_monotonic_ms() + interval_ms;
}

static uint32_t remaining_ms(uint64_t deadline)
{
    const uint64_t now = na_pf_monotonic_ms();
    return now < deadline ? (uint32_t)(deadline - now) : 0;
}

static DWORD wait_slice(uint64_t deadline)
{
    uint64_t now = na_pf_monotonic_ms();
    if (now >= deadline) return 0;
    if (wait_pump.fn == NULL) return (DWORD)(deadline - now);
    if (now >= wait_pump.due) {
        wait_pump.due = now + wait_pump.interval_ms;
        wait_pump.fn(wait_pump.ctx);
        now = na_pf_monotonic_ms();
        if (now >= deadline) return 0;
        if (wait_pump.fn == NULL) return (DWORD)(deadline - now);
    }
    const DWORD remaining = (DWORD)(deadline - now);
    const DWORD until_pump = now < wait_pump.due ? (DWORD)(wait_pump.due - now) : 1;
    return remaining > until_pump ? until_pump : remaining;
}

static DWORD wait_dns(HANDLE event, uint64_t deadline)
{
    for (;;) {
        DWORD wait_ms = wait_slice(deadline);
        if (wait_ms == INFINITE) --wait_ms;
        const DWORD result = WaitForSingleObject(event, wait_ms);
        if (result != WAIT_TIMEOUT || remaining_ms(deadline) == 0 || wait_pump.fn == NULL) return result;
    }
}

static int wait_socket(SOCKET socket, bool writing, bool connecting, uint64_t deadline)
{
    for (DWORD remaining = wait_slice(deadline); remaining != 0; remaining = wait_slice(deadline)) {
        struct timeval wait = {(long)(remaining / 1000), (long)(remaining % 1000) * 1000};
        fd_set ready, failed;
        FD_ZERO(&ready);
        FD_ZERO(&failed);
        FD_SET(socket, &ready);
        FD_SET(socket, &failed);
        const int result = select(0, writing ? NULL : &ready, writing ? &ready : NULL,
                                  connecting ? &failed : NULL, &wait);
        if (result > 0) return 1;
        if (result == SOCKET_ERROR) {
            return WSAGetLastError() == WSAETIMEDOUT ? NA_PF_TCP_TIMEOUT : NA_PF_TCP_ERROR;
        }
        /* The wait can expire just before the Windows monotonic tick advances. */
    }
    return NA_PF_TCP_TIMEOUT;
}

static SOCKET open_socket(const ADDRINFOEXW* addr)
{
    SOCKET socket_handle = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
    if (socket_handle != INVALID_SOCKET) {
        u_long nonblocking = 1;
        if (ioctlsocket(socket_handle, FIONBIO, &nonblocking) != 0) {
            closesocket(socket_handle);
            socket_handle = INVALID_SOCKET;
        }
    }
    return socket_handle;
}

static void free_lookup(struct dns_lookup* lookup)
{
    if (lookup->addresses != NULL) FreeAddrInfoExW(lookup->addresses);
    if (lookup->completion.hEvent != NULL) CloseHandle(lookup->completion.hEvent);
    if (lookup->cleanup != NULL) CloseThreadpoolWait(lookup->cleanup);
    free(lookup->host);
    free(lookup);
    WSACleanup();
}

static VOID CALLBACK on_dns_canceled(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_WAIT wait,
                                     TP_WAIT_RESULT result)
{
    (void)instance;
    (void)wait;
    (void)result;
    free_lookup(context);
}

static ADDRINFOEXW* resolve(const char* host, uint16_t port, int socket_type, int family, uint64_t deadline)
{
    wchar_t* wide = na_win32_wide(host);
    if (wide == NULL) return NULL;
    wchar_t service[6] = {0};
    swprintf(service, sizeof(service) / sizeof(*service), L"%u", (unsigned)port);
    ADDRINFOEXW hints = {0};
    hints.ai_family = family;
    hints.ai_socktype = socket_type;
    hints.ai_protocol = socket_type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
    hints.ai_flags = AI_NUMERICSERV;
    IN6_ADDR numeric;
    if (InetPtonW(AF_INET, wide, &numeric) == 1 || InetPtonW(AF_INET6, wide, &numeric) == 1) {
        hints.ai_flags |= AI_NUMERICHOST;
        ADDRINFOEXW* addresses = NULL;
        const int status = GetAddrInfoExW(wide, service, NS_DNS, NULL, &hints, &addresses, NULL, NULL, NULL, NULL);
        free(wide);
        if (status == 0) return addresses;
        if (addresses != NULL) FreeAddrInfoExW(addresses);
        return NULL;
    }

    struct dns_lookup* lookup = calloc(1, sizeof(*lookup));
    WSADATA wsa;
    if (lookup == NULL || WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        free(lookup);
        free(wide);
        return NULL;
    }
    /* The lookup can outlive the caller and owns a Winsock reference until completion. */
    lookup->host = wide;
    wmemcpy(lookup->service, service, sizeof(service) / sizeof(*service));
    lookup->hints = hints;
    lookup->completion.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    lookup->cleanup = CreateThreadpoolWait(on_dns_canceled, lookup, NULL);
    if (lookup->completion.hEvent == NULL || lookup->cleanup == NULL) {
        free_lookup(lookup);
        return NULL;
    }

    HANDLE cancel = NULL;
    int status = GetAddrInfoExW(lookup->host, lookup->service, NS_DNS, NULL, &lookup->hints,
                                &lookup->addresses, NULL, &lookup->completion, NULL, &cancel);
    if (status == WSA_IO_PENDING) {
        if (wait_dns(lookup->completion.hEvent, deadline) != WAIT_OBJECT_0) {
            GetAddrInfoExCancel(&cancel);
            SetThreadpoolWait(lookup->cleanup, lookup->completion.hEvent, NULL);
            return NULL;
        }
        status = GetAddrInfoExOverlappedResult(&lookup->completion);
    }
    ADDRINFOEXW* addresses = status == 0 ? lookup->addresses : NULL;
    if (status == 0) lookup->addresses = NULL;
    free_lookup(lookup);
    return addresses;
}

static bool connect_socket(SOCKET socket, const ADDRINFOEXW* addr, uint64_t deadline)
{
    if (connect(socket, addr->ai_addr, (int)addr->ai_addrlen) == 0) return true;
    const int status = WSAGetLastError();
    if (status != WSAEWOULDBLOCK && status != WSAEINPROGRESS) return false;
    if (wait_socket(socket, true, true, deadline) < 0) return false;
    int error;
    int len = sizeof(error);
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, (char*)&error, &len) != 0) return false;
    if (error != 0) WSASetLastError(error);
    return error == 0;
}

bool na_win32_is_ipv6_loopback(const char* host)
{
    IN6_ADDR address;
    return InetPtonA(AF_INET6, host, &address) == 1 && IN6_IS_ADDR_LOOPBACK(&address);
}

bool na_win32_is_loopback_host(const char* host)
{
    if (_stricmp(host, "localhost") == 0) return true;
    IN_ADDR ipv4;
    if (InetPtonA(AF_INET, host, &ipv4) == 1) return (ntohl(ipv4.s_addr) >> 24) == 127;
    IN6_ADDR ipv6;
    return InetPtonA(AF_INET6, host, &ipv6) == 1 &&
        (IN6_IS_ADDR_LOOPBACK(&ipv6) || (IN6_IS_ADDR_V4MAPPED(&ipv6) && ipv6.s6_addr[12] == 127));
}

static bool set_ipv4_source(SOCKET socket, const char* ipv4, unsigned interface_index)
{
    if (interface_index != 0) {
        const DWORD index = htonl(interface_index);
        if (setsockopt(socket, IPPROTO_IP, IP_UNICAST_IF, (const char*)&index, sizeof(index)) != 0) return false;
    }
    if (ipv4 != NULL && *ipv4 != '\0') {
        struct sockaddr_in local = {.sin_family = AF_INET};
        if (InetPtonA(AF_INET, ipv4, &local.sin_addr) != 1 ||
            bind(socket, (const struct sockaddr*)&local, sizeof(local)) != 0) return false;
    }
    return true;
}

static na_pf_tcp_t* tcp_connect(const char* host, uint16_t port, const char* source_ipv4,
                                unsigned interface_index, uint32_t timeout_ms)
{
    if (host == NULL || *host == '\0' || port == 0 || timeout_ms == 0) return NULL;
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return NULL;

    const bool bound = (source_ipv4 != NULL && *source_ipv4 != '\0') || interface_index != 0;
    ADDRINFOEXW* addresses = resolve(host, port, SOCK_STREAM, bound ? AF_INET : AF_UNSPEC, deadline);
    SOCKET socket_handle = INVALID_SOCKET;
    for (const ADDRINFOEXW* a = addresses; a != NULL && remaining_ms(deadline) != 0; a = a->ai_next) {
        socket_handle = open_socket(a);
        if (socket_handle == INVALID_SOCKET) continue;
        if ((!bound || (a->ai_family == AF_INET && set_ipv4_source(socket_handle, source_ipv4, interface_index))) &&
            connect_socket(socket_handle, a, deadline)) break;
        closesocket(socket_handle);
        socket_handle = INVALID_SOCKET;
    }
    if (addresses != NULL) FreeAddrInfoExW(addresses);
    if (socket_handle != INVALID_SOCKET) {
        na_pf_tcp_t* tcp = malloc(sizeof(*tcp));
        if (tcp != NULL) {
            tcp->socket = socket_handle;
            return tcp;
        }
        closesocket(socket_handle);
    }
    WSACleanup();
    return NULL;
}

na_pf_tcp_t* na_pf_tcp_connect(const char* host, uint16_t port, uint32_t timeout_ms)
{
    return tcp_connect(host, port, NULL, 0, timeout_ms);
}

na_pf_tcp_t* na_pf_tcp_connect_from(const char* host, uint16_t port, const char* source_ipv4,
                                    unsigned interface_index, uint32_t timeout_ms)
{
    return tcp_connect(host, port, source_ipv4, interface_index, timeout_ms);
}

int na_pf_tcp_send(na_pf_tcp_t* tcp, const void* data, size_t len, uint32_t timeout_ms)
{
    if (tcp == NULL || data == NULL || len == 0) return NA_PF_TCP_ERROR;
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    for (;;) {
        const int ready = wait_socket(tcp->socket, true, false, deadline);
        if (ready < 0) return ready;
        const int count = send(tcp->socket, data, len > INT_MAX ? INT_MAX : (int)len, 0);
        if (count != SOCKET_ERROR) return count;
        const int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) return error == WSAETIMEDOUT ? NA_PF_TCP_TIMEOUT : NA_PF_TCP_ERROR;
    }
}

int na_pf_tcp_recv(na_pf_tcp_t* tcp, void* data, size_t cap, uint32_t timeout_ms)
{
    if (tcp == NULL || data == NULL || cap == 0) return NA_PF_TCP_ERROR;
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    for (;;) {
        const int ready = wait_socket(tcp->socket, false, false, deadline);
        if (ready < 0) return ready;
        const int count = recv(tcp->socket, data, cap > INT_MAX ? INT_MAX : (int)cap, 0);
        if (count != SOCKET_ERROR) return count;
        const int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) return error == WSAETIMEDOUT ? NA_PF_TCP_TIMEOUT : NA_PF_TCP_ERROR;
    }
}

void na_pf_tcp_close(na_pf_tcp_t* tcp)
{
    if (tcp == NULL) return;
    closesocket(tcp->socket);
    free(tcp);
    WSACleanup();
}

bool na_pf_udp_send(const char* host, uint16_t port, const char* source_ipv4,
                    unsigned interface_index, const void* data, size_t len, uint32_t timeout_ms)
{
    if (host == NULL || *host == '\0' || port == 0 || timeout_ms == 0 ||
        (data == NULL && len != 0) || len > INT_MAX) return false;
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;

    const int family = (source_ipv4 != NULL && *source_ipv4 != '\0') || interface_index != 0 ? AF_INET : AF_UNSPEC;
    ADDRINFOEXW* addresses = resolve(host, port, SOCK_DGRAM, family, deadline);
    bool sent = false;
    for (const ADDRINFOEXW* a = addresses; a != NULL && !sent && remaining_ms(deadline) != 0; a = a->ai_next) {
        SOCKET socket_handle = open_socket(a);
        if (socket_handle == INVALID_SOCKET) continue;
        if (set_ipv4_source(socket_handle, source_ipv4, interface_index) && wait_socket(socket_handle, true, false, deadline) > 0) {
            sent = sendto(socket_handle, data != NULL ? data : "", (int)len, 0,
                          a->ai_addr, (int)a->ai_addrlen) == (int)len;
        }
        closesocket(socket_handle);
    }
    if (addresses != NULL) FreeAddrInfoExW(addresses);
    WSACleanup();
    return sent;
}
