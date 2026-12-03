#ifndef NA_PORTAL_H
#define NA_PORTAL_H

#include "config/config.h"
#include "platform_if/net.h"

#define NA_DEFAULT_PROBE_URL "http://connect.rom.miui.com/generate_204"
#define NA_PROBE_FALLBACK_TIMEOUT_MS 3000u

typedef enum { NA_PORTAL_OPEN, NA_PORTAL_AUTH, NA_PORTAL_FAILED, NA_PORTAL_TIMEOUT } na_portal_state_t;

typedef struct {
    long status;
    bool from_redirect;
    bool via_fallback;
    bool fallback_attempted;
    char fallback_host[64];
    na_url_t base; /* HTTP host/port and the directory containing the portal page. */
    char wlanuserip[16];
    char mscgip[16];
    char wlanusermac[13]; /* Lowercase hex, no separators. */
} na_portal_t;

/* Only plain HTTP absolute URLs or, with base, root-relative paths on that origin. */
bool na_url_parse(const char* text, const na_url_t* base, na_url_t* out);
bool na_url_has_authority(const na_url_t* url, const char* host, uint16_t port);
bool na_ipv4_valid(const char* text);
na_portal_state_t na_portal_probe(const na_transport_t* transport, const na_url_t* url,
                                  const struct na_config* cfg, uint32_t timeout_ms, na_portal_t* out);
na_portal_state_t na_portal_probe_bound(const na_transport_t* transport, const na_url_t* url,
                                        const struct na_config* cfg, const char* source_ipv4,
                                        unsigned interface_index, uint32_t timeout_ms, na_portal_t* out);

#endif
