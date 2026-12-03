#include "platform_if/net.h"
#include "platform_if/platform.h"

static na_http_io_t get(void* ctx, const na_url_t* url, uint32_t timeout_ms, na_http_get_response_t* out)
{
    (void)ctx;
    return na_http_get(url, timeout_ms, out);
}

static na_http_io_t get_bound(void* ctx, const na_url_t* url, const char* source_ipv4,
                              unsigned interface_index, uint32_t timeout_ms, na_http_get_response_t* out)
{
    (void)ctx;
    return na_http_get_bound(url, source_ipv4, interface_index, timeout_ms, out);
}

static na_http_io_t post(void* ctx, const na_http_request_t* request, na_http_response_t* out)
{
    (void)ctx;
    return na_http_post_ex(request, out);
}

static bool udp(void* ctx, const char* host, uint16_t port, const char* source_ipv4,
                unsigned interface_index, const void* data, size_t len, uint32_t timeout_ms)
{
    (void)ctx;
    return na_pf_udp_send(host, port, source_ipv4, interface_index, data, len, timeout_ms);
}

const na_transport_t na_default_transport = {.get = get, .post = post, .udp = udp, .get_bound = get_bound};
