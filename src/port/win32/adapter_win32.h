#ifndef NA_ADAPTER_WIN32_H
#define NA_ADAPTER_WIN32_H

#include "net/flow.h"

typedef struct {
    char name[1024];
    char description[1024];
    char id[256];
    na_link_t link;
    unsigned type; /* Windows IF_TYPE_*. */
    unsigned ipv4_metric;
    bool up;
    bool hardware_interface;
    bool connector_present;
} na_adapter_t;

typedef void (*na_adapter_visitor)(void* ctx, const na_adapter_t* adapter);

/* Invokes the visitor for each adapter IPv4 address, including loopback. */
bool na_win32_visit_adapters(na_adapter_visitor visit, void* ctx);
unsigned na_win32_adapter_rank(const na_adapter_t* adapter);
bool na_win32_select_adapter(const char* preferred_ipv4, na_link_t* link);

unsigned na_win32_resolve_interface(void* ctx, const char* mac, const char* ipv4);

#endif
