#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include "adapter_win32.h"
#include "win32_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy_name(char* out, size_t cap, const wchar_t* name)
{
    char* utf8 = name != NULL ? na_win32_utf8(name) : NULL;
    if (utf8 != NULL) {
        snprintf(out, cap, "%s", utf8);
        free(utf8);
    }
}

static void copy_address(char* out, size_t cap, const SOCKET_ADDRESS* socket_address, int family)
{
    const SOCKADDR* address = socket_address->lpSockaddr;
    if (address == NULL || address->sa_family != family) return;
    if (family == AF_INET && socket_address->iSockaddrLength >= (int)sizeof(SOCKADDR_IN)) {
        const SOCKADDR_IN* in = (const SOCKADDR_IN*)address;
        InetNtopA(AF_INET, (void*)&in->sin_addr, out, cap);
    } else if (family == AF_INET6 && socket_address->iSockaddrLength >= (int)sizeof(SOCKADDR_IN6)) {
        const SOCKADDR_IN6* in = (const SOCKADDR_IN6*)address;
        if (!IN6_IS_ADDR_LINKLOCAL(&in->sin6_addr) && !IN6_IS_ADDR_LOOPBACK(&in->sin6_addr)) {
            InetNtopA(AF_INET6, (void*)&in->sin6_addr, out, cap);
        }
    }
}

static void visit_adapter(const IP_ADAPTER_ADDRESSES* a, na_adapter_visitor visit, void* ctx)
{
    na_adapter_t adapter = {
        .type = a->IfType, .ipv4_metric = a->Ipv4Metric, .up = a->OperStatus == IfOperStatusUp,
        .link.interface_index = a->IfIndex
    };
    MIB_IF_ROW2 row = {.InterfaceLuid = a->Luid};
    if (GetIfEntry2(&row) == NO_ERROR) {
        adapter.hardware_interface = row.InterfaceAndOperStatusFlags.HardwareInterface;
        adapter.connector_present = row.InterfaceAndOperStatusFlags.ConnectorPresent;
    }
    copy_name(adapter.name, sizeof(adapter.name), a->FriendlyName);
    copy_name(adapter.description, sizeof(adapter.description), a->Description);
    if (a->AdapterName != NULL) snprintf(adapter.id, sizeof(adapter.id), "%s", a->AdapterName);
    if (a->PhysicalAddressLength == 6) {
        for (unsigned i = 0; i < 6; ++i) {
            snprintf(adapter.link.mac + 2 * i, 3, "%02x", (unsigned)a->PhysicalAddress[i]);
        }
    }

    for (const IP_ADAPTER_GATEWAY_ADDRESS_LH* g = a->FirstGatewayAddress;
         g != NULL && adapter.link.gateway[0] == '\0'; g = g->Next) {
        copy_address(adapter.link.gateway, sizeof(adapter.link.gateway), &g->Address, AF_INET);
    }
    for (const IP_ADAPTER_UNICAST_ADDRESS* u = a->FirstUnicastAddress;
         u != NULL && adapter.link.ipv6[0] == '\0'; u = u->Next) {
        if (u->DadState == IpDadStatePreferred) copy_address(adapter.link.ipv6, sizeof(adapter.link.ipv6), &u->Address, AF_INET6);
    }
    for (const IP_ADAPTER_UNICAST_ADDRESS* u = a->FirstUnicastAddress; u != NULL; u = u->Next) {
        adapter.link.ipv4[0] = '\0';
        copy_address(adapter.link.ipv4, sizeof(adapter.link.ipv4), &u->Address, AF_INET);
        if (adapter.link.ipv4[0] != '\0') {
            adapter.up = a->OperStatus == IfOperStatusUp && u->DadState == IpDadStatePreferred;
            visit(ctx, &adapter);
        }
    }
}

bool na_win32_visit_adapters(na_adapter_visitor visit, void* ctx)
{
    if (visit == NULL) return false;
    ULONG size = 15 * 1024;
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST |
                        GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        IP_ADAPTER_ADDRESSES* list = malloc(size);
        if (list == NULL) return false;
        const ULONG status = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &size);
        if (status == NO_ERROR) {
            for (const IP_ADAPTER_ADDRESSES* a = list; a != NULL; a = a->Next) visit_adapter(a, visit, ctx);
        }
        free(list);
        if (status != ERROR_BUFFER_OVERFLOW) return status == NO_ERROR || status == ERROR_NO_DATA;
    }
    return false;
}

static bool word_character(wchar_t ch)
{
    WORD type;
    return GetStringTypeW(CT_CTYPE1, &ch, 1, &type) && (type & (C1_ALPHA | C1_DIGIT)) != 0;
}

static bool tunnel_name(const char* name)
{
    static const wchar_t* const tokens[] = {
        L"tap", L"tun", L"wintun", L"wireguard", L"vpn", L"clash", L"mihomo"
    };
    wchar_t* wide = na_win32_wide(name);
    if (wide == NULL) return false;
    bool match = false;
    if (_wcslwr(wide) != NULL) {
        match = wcsstr(wide, L"tunnel") != NULL || wcsstr(wide, L"隧道") != NULL ||
                wcsstr(wide, L"雪莲") != NULL;
        for (size_t i = 0; !match && i < sizeof(tokens) / sizeof(*tokens); ++i) {
            const size_t len = wcslen(tokens[i]);
            for (const wchar_t* p = wcsstr(wide, tokens[i]); p != NULL; p = wcsstr(p + len, tokens[i])) {
                if ((p == wide || !word_character(p[-1])) && !word_character(p[len])) {
                    match = true;
                    break;
                }
            }
        }
    }
    free(wide);
    return match;
}

unsigned na_win32_adapter_rank(const na_adapter_t* a)
{
    IN_ADDR ipv4;
    if (a == NULL || !a->up || a->link.interface_index == 0 || a->link.mac[0] == '\0' ||
        InetPtonA(AF_INET, a->link.ipv4, &ipv4) != 1 || strcmp(a->link.ipv4, "0.0.0.0") == 0 ||
        strncmp(a->link.ipv4, "127.", 4) == 0 || strncmp(a->link.ipv4, "169.254.", 8) == 0 ||
        a->type == IF_TYPE_SOFTWARE_LOOPBACK || a->type == IF_TYPE_TUNNEL ||
        !a->hardware_interface || !a->connector_present ||
        tunnel_name(a->name) || tunnel_name(a->description)) return 0;
    unsigned rank = 1;
    if (a->type == IF_TYPE_ETHERNET_CSMACD || a->type == IF_TYPE_IEEE80211) rank += 2;
    if (a->link.gateway[0] != '\0' && strcmp(a->link.gateway, "0.0.0.0") != 0) ++rank;
    return rank;
}

struct pick {
    const char* preferred_ipv4;
    na_link_t link;
    unsigned rank;
    unsigned metric;
};

static void consider(void* ctx, const na_adapter_t* adapter)
{
    struct pick* best = ctx;
    unsigned rank = na_win32_adapter_rank(adapter);
    if (rank == 0) return;
    if (best->preferred_ipv4 != NULL && strcmp(best->preferred_ipv4, adapter->link.ipv4) == 0) rank += 4;
    if (rank > best->rank || (rank == best->rank && adapter->ipv4_metric < best->metric)) {
        best->link = adapter->link;
        best->rank = rank;
        best->metric = adapter->ipv4_metric;
    }
}

bool na_win32_select_adapter(const char* preferred_ipv4, na_link_t* link)
{
    if (link == NULL) return false;
    struct pick best = {.preferred_ipv4 = preferred_ipv4};
    if (!na_win32_visit_adapters(consider, &best) || best.rank == 0) {
        *link = (na_link_t){0};
        return false;
    }
    wchar_t host[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD chars = sizeof(host) / sizeof(*host);
    if (GetComputerNameW(host, &chars)) copy_name(best.link.host_name, sizeof(best.link.host_name), host);
    *link = best.link;
    return true;
}

struct interface_match {
    const char* mac;
    const char* ipv4;
    unsigned index;
    bool up;
    bool ambiguous;
};

static void match_interface(void* ctx, const na_adapter_t* a)
{
    struct interface_match* match = ctx;
    const unsigned index = a->link.interface_index;
    if (index == 0 || strcmp(match->mac, a->link.mac) != 0 || strcmp(match->ipv4, a->link.ipv4) != 0) return;
    if (match->index != 0 && match->index != index) match->ambiguous = true;
    match->index = index;
    match->up |= a->up;
}

unsigned na_win32_resolve_interface(void* ctx, const char* mac, const char* ipv4)
{
    (void)ctx;
    struct interface_match match = {.mac = mac, .ipv4 = ipv4};
    return na_win32_visit_adapters(match_interface, &match) && !match.ambiguous && match.up ? match.index : 0;
}
