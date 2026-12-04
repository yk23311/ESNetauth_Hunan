#ifndef NA_FLOW_H
#define NA_FLOW_H

#include "net/portal.h"
#include "dynamic/dynamic.h"

#include <time.h>

#define NA_DEFAULT_RN_HOST "218.77.121.110"
#define NA_DEFAULT_RN_PORT 9000

typedef struct {
    char ipv4[16];
    char gateway[16];
    char mac[13]; /* Lowercase hex, no separators. */
    char ipv6[46];
    char host_name[256];
    unsigned interface_index;
} na_link_t;

typedef bool (*na_link_fn)(void* ctx, const char* advertised_ipv4, na_link_t* out);

typedef enum { NA_LOGIN_STAGE_TICKET, NA_LOGIN_STAGE_RN, NA_LOGIN_STAGE_AUTH } na_login_stage_t;
typedef void (*na_login_progress_fn)(void* ctx, na_login_stage_t completed);

typedef struct {
    const struct na_config* config;
    const na_link_t* link;
    na_link_fn select_link; /* Optional provider if no fixed link is supplied. */
    void* link_ctx;
    /* Resolve a saved MAC/IPv4 to one current interface, or return zero. */
    unsigned (*resolve_interface)(void* ctx, const char* mac, const char* ipv4);
    const na_transport_t* transport;
    na_clock_fn clock;
    void* clock_ctx;
    const char* rn_host; /* NULL/0 use the capture-derived RN destination. */
    uint16_t rn_port;
    uint32_t timeout_ms;
    uint32_t probe_timeout_ms; /* Zero uses timeout_ms, as in P2. */
    na_login_progress_fn login_progress;
    void* login_progress_ctx;
    const char* session_path; /* Owned cleanup store. NULL for flows without persistence. */
    const na_dynamic_ops_t* dynamic_ops; /* NULL uses the production implementation. */
    bool (*local_wall_time)(void* clock_ctx, struct tm* out); /* Android supplies its runtime's local time. */
    bool (*platform_uses_dynamic)(void); /* Optional test predicate for the build platform. */
} na_flow_t;

typedef struct {
    char ticket[33];
    na_link_t link;
    unsigned expire_seconds;
    unsigned keep_retry_seconds;
    na_url_t portal_base;
    na_url_t state;
    na_url_t keep;
    na_url_t term;
    bool provisional;
    na_dynamic_t* dynamic; /* Owned by the live session. */
    char module_digest[33]; /* Persisted with the query to recover a matching module for logout. */
    char module_query[96];
} na_session_t;

typedef struct {
    na_http_io_t io;
    long http_status;
    int code; /* NA_CODE_MISSING unless a valid Error-Code was received. */
} na_exchange_t;

typedef enum { NA_LOGIN_OK, NA_LOGIN_TRANSIENT, NA_LOGIN_FAILED } na_login_outcome_t;

typedef struct {
    na_login_outcome_t outcome;
    na_login_stage_t stage;
    na_http_io_t io;
    int code;
    bool logout_attempted;
    bool store_failed;
    bool module_fallback;
    na_exchange_t logout;
} na_login_result_t;

/* The output session is populated only after a complete login. Release it before reuse. */
na_login_result_t na_flow_login(const na_flow_t* flow, const na_portal_t* portal, na_session_t* session);
void na_flow_session_release(const na_flow_t* flow, na_session_t* session);
na_exchange_t na_flow_session_request(const na_flow_t* flow, const na_session_t* session,
                                      na_endpoint_t endpoint, uint32_t timeout_ms);
bool na_exchange_success(na_exchange_t reply);
bool na_exchange_term_confirmed(na_exchange_t reply);

#endif
