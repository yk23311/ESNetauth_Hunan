#include "net/portal.h"

#include <string.h>

static bool copy_span(char* out, size_t cap, const char* text, size_t len)
{
    if (len >= cap) return false;
    memcpy(out, text, len);
    out[len] = '\0';
    return true;
}

static char lower_ascii(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
}

static bool same_host(const char* a, const char* b)
{
    while (*a != '\0' && lower_ascii(*a) == lower_ascii(*b)) {
        ++a;
        ++b;
    }
    return *a == *b;
}

bool na_url_has_authority(const na_url_t* url, const char* host, uint16_t port)
{
    return port != 0 && url->port == port && same_host(url->host, host);
}

bool na_url_parse(const char* text, const na_url_t* base, na_url_t* out)
{
    if (text == NULL || out == NULL) return false;
    const size_t len = strcspn(text, "#");
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = (unsigned char)text[i];
        if (c <= 32 || c >= 127 || c == '\\') return false;
    }
    na_url_t parsed = {.port = 80, .target = "/"};
    const char* path = text;
    if (*text == '/' && text[1] != '/') {
        if (base == NULL) return false;
        parsed = *base;
    } else {
        if (strncmp(text, "http://", 7) != 0) return false;
        const char* host = text + 7;
        path = host + strcspn(host, "/?#");
        const char* host_end = path;
        const char* port = path;
        if (*host == '[') {
            ++host;
            host_end = memchr(host, ']', (size_t)(path - host));
            if (host_end == NULL || memchr(host, ':', (size_t)(host_end - host)) == NULL) return false;
            port = host_end + 1;
        } else {
            const char* colon = memchr(host, ':', (size_t)(path - host));
            if (colon != NULL) port = host_end = colon;
        }
        if (port < path) {
            if (*port++ != ':') return false;
            const int number = na_error_code_parse(port, (size_t)(path - port));
            if (number <= 0 || number > UINT16_MAX) return false;
            parsed.port = (uint16_t)number;
        }
        if (!copy_span(parsed.host, sizeof(parsed.host), host, (size_t)(host_end - host)) ||
            !na_portal_host_valid(parsed.host)) return false;
    }

    const size_t path_len = (size_t)(text + len - path);
    if (path_len == 0) {
        strcpy(parsed.target, "/");
    } else {
        const size_t offset = *path == '?' ? 1 : 0;
        parsed.target[0] = '/';
        if (!copy_span(parsed.target + offset, sizeof(parsed.target) - offset, path, path_len)) return false;
    }
    *out = parsed;
    return true;
}

bool na_ipv4_valid(const char* text)
{
    if (text == NULL || strlen(text) >= 16) return false;
    for (unsigned i = 0; i < 4; ++i) {
        size_t n = strspn(text, "0123456789");
        if (n == 0 || n > 3 || (n > 1 && *text == '0') || na_error_code_parse(text, n) > 255) return false;
        text += n;
        if (*text != (i == 3 ? '\0' : '.')) return false;
        if (i < 3) ++text;
    }
    return true;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool decode_value(const char* p, const char* end, char* out, size_t cap)
{
    size_t n = 0;
    while (p < end) {
        int c = (unsigned char)*p++;
        if (c == '%') {
            if (end - p < 2) return false;
            const int high = hex_digit(p[0]), low = hex_digit(p[1]);
            if (high < 0 || low < 0) return false;
            c = 16 * high + low;
            p += 2;
        }
        if (c <= 32 || c >= 127 || n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return true;
}

static void normalize_mac(const char* text, char out[13])
{
    static const char digits[] = "0123456789abcdef";
    const size_t len = strlen(text);
    if (len != 12 && len != 17) return;
    char mac[13];
    for (size_t i = 0; i < 12; ++i) {
        size_t offset = i;
        if (len == 17) {
            offset += i / 2;
            if (i > 0 && i % 2 == 0 && text[offset - 1] != '-' && text[offset - 1] != ':') return;
        }
        const int digit = hex_digit(text[offset]);
        if (digit < 0) return;
        mac[i] = digits[digit];
    }
    mac[12] = '\0';
    memcpy(out, mac, sizeof(mac));
}

static void parse_query(const char* location, na_portal_t* out)
{
    const char* p = location + strcspn(location, "?#");
    if (*p != '?') return;
    const char* end = p + strcspn(p, "#");
    bool user_seen = false, mscg_seen = false, mac_seen = false;
    char ac_ip[16] = "";
    for (++p; p < end;) {
        const char* next = memchr(p, '&', (size_t)(end - p));
        if (next == NULL) next = end;
        const char* equals = memchr(p, '=', (size_t)(next - p));
        char value[32];
        if (equals != NULL && decode_value(equals + 1, next, value, sizeof(value))) {
            const size_t key_len = (size_t)(equals - p);
            if (key_len == 10 && memcmp(p, "wlanuserip", key_len) == 0 && !user_seen) {
                user_seen = true;
                if (na_ipv4_valid(value)) strcpy(out->wlanuserip, value);
            } else if (key_len == 6 && memcmp(p, "mscgip", key_len) == 0 && !mscg_seen) {
                mscg_seen = true;
                if (na_ipv4_valid(value)) strcpy(out->mscgip, value);
            } else if (key_len == 8 && memcmp(p, "wlanacip", key_len) == 0 && ac_ip[0] == '\0') {
                if (na_ipv4_valid(value)) strcpy(ac_ip, value);
            } else if (key_len == 11 && memcmp(p, "wlanusermac", key_len) == 0 && !mac_seen) {
                mac_seen = true;
                normalize_mac(value, out->wlanusermac);
            }
        }
        p = next == end ? end : next + 1;
    }
    if (out->mscgip[0] == '\0') strcpy(out->mscgip, ac_ip);
}

/*
 * Built-in IP-literal fallback probes tried in order when a non-loopback primary
 * probe times out or fails (e.g. fake-IP TUN returning 198.18.0.0/15 for domains).
 * IP literals bypass DNS resolution completely.
 */
static const na_url_t fallback_probes[] = {
    {.host = "223.5.5.5", .port = 80, .target = "/"},
    {.host = "1.1.1.1", .port = 80, .target = "/"},
    {.host = "119.29.29.29", .port = 80, .target = "/"}
};

static bool is_loopback_host(const char* host)
{
    if (host == NULL || *host == '\0') return false;
    if (same_host(host, "localhost")) return true;
    if (na_ipv4_valid(host)) return strncmp(host, "127.", 4) == 0;
    if (strcmp(host, "::1") == 0 || strcmp(host, "0:0:0:0:0:0:0:1") == 0) return true;
    if ((strncmp(host, "::ffff:", 7) == 0 || strncmp(host, "::FFFF:", 7) == 0) &&
        na_ipv4_valid(host + 7) && strncmp(host + 7, "127.", 4) == 0) return true;
    return false;
}

static bool same_endpoint(const na_url_t* a, const na_url_t* b)
{
    return a->port == b->port && same_host(a->host, b->host) && strcmp(a->target, b->target) == 0;
}

static na_http_io_t probe_get(const na_transport_t* transport, bool bound, const na_url_t* url,
                              const char* source_ipv4, unsigned interface_index,
                              uint32_t timeout_ms, na_http_get_response_t* response)
{
    return bound
        ? transport->get_bound(transport->ctx, url, source_ipv4, interface_index, timeout_ms, response)
        : transport->get(transport->ctx, url, timeout_ms, response);
}

static bool parse_trusted_redirect(const char* location, const struct na_config* cfg, na_portal_t* out)
{
    na_url_t base;
    if (!na_url_parse(location, NULL, &base) || !na_url_has_authority(&base, cfg->portal, cfg->portal_port)) {
        return false;
    }
    out->base = base;
    parse_query(location, out);
    out->from_redirect = true;
    out->base.target[strcspn(out->base.target, "?")] = '\0';
    strrchr(out->base.target, '/')[1] = '\0';
    if (out->mscgip[0] == '\0' && na_ipv4_valid(cfg->mscgip)) strcpy(out->mscgip, cfg->mscgip);
    return true;
}

na_portal_state_t na_portal_probe(const na_transport_t* transport, const na_url_t* url,
                                  const struct na_config* cfg, uint32_t timeout_ms, na_portal_t* out)
{
    return na_portal_probe_bound(transport, url, cfg, NULL, 0, timeout_ms, out);
}

na_portal_state_t na_portal_probe_bound(const na_transport_t* transport, const na_url_t* url,
                                        const struct na_config* cfg, const char* source_ipv4,
                                        unsigned interface_index, uint32_t timeout_ms, na_portal_t* out)
{
    if (out == NULL) return NA_PORTAL_FAILED;
    *out = (na_portal_t){0};
    if (transport == NULL || url == NULL || cfg == NULL) return NA_PORTAL_FAILED;
    const bool bound = transport->get_bound != NULL &&
        ((source_ipv4 != NULL && *source_ipv4 != '\0') || interface_index != 0);
    if (!bound && transport->get == NULL) return NA_PORTAL_FAILED;

    na_http_get_response_t response = {0};
    const na_http_io_t io = probe_get(transport, bound, url, source_ipv4, interface_index, timeout_ms, &response);
    na_portal_state_t primary_state = NA_PORTAL_FAILED;
    if (io == NA_HTTP_TIMEOUT) {
        primary_state = NA_PORTAL_TIMEOUT;
    } else if (io == NA_HTTP_RECEIVED) {
        out->status = response.status;
        if (response.status == 204) return NA_PORTAL_OPEN;
        if (response.status == 302) {
            /*
             * The redirect comes from an unauthenticated plaintext response, so it may
             * only name the configured portal. Any other authority is ignored and the
             * configured portal is used instead: credentials must never follow a
             * redirect, no matter which campus-looking query fields it carries.
             */
            if (!parse_trusted_redirect(response.location, cfg, out)) {
                out->base = (na_url_t){0};
                strcpy(out->base.host, cfg->portal);
                out->base.port = cfg->portal_port;
                strcpy(out->base.target, "/");
                if (out->mscgip[0] == '\0' && na_ipv4_valid(cfg->mscgip)) strcpy(out->mscgip, cfg->mscgip);
            }
            return NA_PORTAL_AUTH;
        }
    }

    /* Loopback targets belong to local test harnesses; never leak traffic to public fallback IPs. */
    if (is_loopback_host(url->host)) return primary_state;

    const uint32_t fallback_timeout =
        timeout_ms < NA_PROBE_FALLBACK_TIMEOUT_MS ? timeout_ms : NA_PROBE_FALLBACK_TIMEOUT_MS;
    for (size_t i = 0; i < sizeof(fallback_probes) / sizeof(*fallback_probes); ++i) {
        const na_url_t* fb = &fallback_probes[i];
        if (same_endpoint(url, fb)) continue;
        out->fallback_attempted = true;
        na_http_get_response_t fb_response = {0};
        const na_http_io_t fb_io =
            probe_get(transport, bound, fb, source_ipv4, interface_index, fallback_timeout, &fb_response);
        if (fb_io != NA_HTTP_RECEIVED) continue;

        out->status = fb_response.status;
        out->via_fallback = true;
        (void)copy_span(out->fallback_host, sizeof(out->fallback_host), fb->host, strlen(fb->host));
        if (fb_response.status == 302 && parse_trusted_redirect(fb_response.location, cfg, out)) {
            return NA_PORTAL_AUTH;
        }
        return NA_PORTAL_OPEN;
    }
    return primary_state;
}
