#ifndef NA_WEBSRV_H
#define NA_WEBSRV_H

#include "http/http_server.h"
#include "session/engine.h"

typedef struct {
    na_http_server_t* server;
    const char* config_path;
    char* session_path;
    void* session_owner;
    const char* portal_root;
    struct na_config saved;
    struct na_config active;
    struct na_config staged;
    na_engine_t engine;
    uint64_t started_ms;
    uint64_t cleanup_due_ms;
    unsigned cleanup_attempt;
    uint64_t online_probe_due;
    uint64_t online_probe_at;
    uint64_t online_generation;
    na_portal_state_t online_probe;
    bool online_probe_seen;
    bool config_corrupt;
    bool apply_pending;
    bool manual_offline;
    bool initial_config_reported;
    bool invalid_update_reported;
    bool cleanup_pending;
    unsigned force_logout_attempts;
    uint64_t force_logout_due_ms;
    bool force_logout_pending;
    bool force_logout_ok;
    bool force_logout_store_delete_failed;
    /* Bytes of config_path as last read; a save only applies if they still match. */
    char* saved_text;
    size_t saved_len;
} na_web_t;

/* With a NULL server, opens a listener on the configured port. The caller closes it. */
bool na_web_init(na_web_t* app, na_http_server_t* server, const char* config_path,
                 const char* portal_root, const na_flow_t* flow, const na_url_t* probe);
void na_web_tick(na_web_t* app);

bool na_web_reload_saved(na_web_t* app);
void na_web_log(void* ctx, na_log_level_t level, const char* message);
void na_web_config_get(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx);
void na_web_config_post(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx);
void na_web_static(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx);
void na_web_json(na_http_reply_t* res, unsigned status, char* json);
void na_web_error(na_http_reply_t* res, unsigned status);
/* Rejects requests that do not come from the local web UI. Returns false after replying. */
bool na_web_guard(const na_web_t* app, const na_http_request_in_t* req, na_http_reply_t* res, bool mutation);
void na_web_error_detail(na_http_reply_t* res, unsigned status, const char* message);
na_json_t* na_web_parse_body(const na_http_request_in_t* req);

#endif
