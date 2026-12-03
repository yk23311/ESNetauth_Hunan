#ifndef NA_NET_H
#define NA_NET_H

#include "http/http_client.h"

typedef uint64_t (*na_clock_fn)(void* ctx);

typedef struct {
    void* ctx;
    na_http_io_t (*get)(void* ctx, const na_url_t* url, uint32_t timeout_ms, na_http_get_response_t* out);
    /* Like na_http_post_ex, returns an owned response body (free with na_http_response_free). */
    na_http_io_t (*post)(void* ctx, const na_http_request_t* request, na_http_response_t* out);
    bool (*udp)(void* ctx, const char* host, uint16_t port, const char* source_ipv4,
                unsigned interface_index, const void* data, size_t len, uint32_t timeout_ms);
    /* Optional GET using the given source IPv4 and outbound interface. */
    na_http_io_t (*get_bound)(void* ctx, const na_url_t* url, const char* source_ipv4,
                             unsigned interface_index, uint32_t timeout_ms, na_http_get_response_t* out);
} na_transport_t;

extern const na_transport_t na_default_transport;

#endif
