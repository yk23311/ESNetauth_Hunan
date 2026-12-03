#include "websrv.h"
#include "platform_if/platform.h"
#include "session/persist.h"
#include "win32_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_TYPE "application/json; charset=utf-8"
#define PROBE_STALE_MS (2u * NA_STATE_INTERVAL_MS)
#define LOG_READ_LIMIT (8u * 1024u * 1024u)
#define CLEANUP_ATTEMPTS 2u
#define CLEANUP_TIMEOUT_MS 5000u
#define FORCE_LOGOUT_ATTEMPTS 3u

static const char* const log_files[] = {"netauth.log", "netauth.log.1"};

static bool session_file_exists(const na_web_t* app);
static uint32_t bounded_cleanup_timeout(const na_web_t* app);
static bool discard_expired_session(na_web_t* app);
static bool clean_unvalidatable_session(na_web_t* app);

static const char* boolean(bool value)
{
    return value ? "true" : "false";
}

enum loopback_host { LOOPBACK_NAME, LOOPBACK_IPV4, LOOPBACK_IPV6 };

static bool loopback_authority(const char* text, enum loopback_host* host, unsigned* port)
{
    if (text == NULL || *text == '\0') return false;
    const char* end;
    if (*text == '[') {
        char address[46];
        end = strchr(text, ']');
        if (end == NULL || (size_t)(end - text) > sizeof(address)) return false;
        const size_t len = (size_t)(end - text - 1);
        memcpy(address, text + 1, len);
        address[len] = '\0';
        if (!na_win32_is_ipv6_loopback(address)) return false;
        *host = LOOPBACK_IPV6;
        ++end;
    } else {
        end = strchr(text, ':');
        if (end == NULL) end = text + strlen(text);
        if (end - text != 9) return false;
        if (_strnicmp(text, "localhost", 9) == 0) *host = LOOPBACK_NAME;
        else if (strncmp(text, "127.0.0.1", 9) == 0) *host = LOOPBACK_IPV4;
        else return false;
    }
    *port = 80;
    if (*end == '\0') return true;
    if (*end++ != ':' || *end == '\0') return false;
    *port = 0;
    for (; *end != '\0'; ++end) {
        if (*end < '0' || *end > '9') return false;
        *port = *port * 10 + (unsigned)(*end - '0');
        if (*port > UINT16_MAX) return false;
    }
    return *port != 0;
}

static bool same_origin(const char* origin, enum loopback_host host, unsigned host_port)
{
    if (_strnicmp(origin, "http://", 7) != 0) return false;
    enum loopback_host origin_host;
    unsigned origin_port;
    return loopback_authority(origin + 7, &origin_host, &origin_port) &&
           origin_host == host && origin_port == host_port;
}

static const char* skip_ows(const char* p)
{
    return p + strspn(p, " \t");
}

static const char* token_end(const char* p)
{
    return p + strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~");
}

static const char* parameter_value_end(const char* p)
{
    if (*p != '"') {
        const char* end = token_end(p);
        return end == p ? NULL : end;
    }
    for (++p; *p != '\0'; ++p) {
        if (*p == '"') return p + 1;
        if (*p == '\\' && *++p == '\0') break;
    }
    return NULL;
}

static bool json_content_type(const char* type)
{
    static const char json[] = "application/json";
    if (type == NULL || _strnicmp(type, json, sizeof(json) - 1) != 0) return false;
    const char* p = skip_ows(type + sizeof(json) - 1);
    while (*p == ';') {
        const char* name = skip_ows(p + 1);
        p = token_end(name);
        if (p == name || *p++ != '=') return false;
        p = parameter_value_end(p);
        if (p == NULL) return false;
        p = skip_ows(p);
    }
    return *p == '\0';
}

static bool request_allowed(const na_web_t* app, const na_http_request_in_t* req, bool mutation)
{
    if (!(app->active.web_external_acc && na_http_server_external(app->server))) {
        enum loopback_host host;
        unsigned host_port;
        if (!loopback_authority(req->host, &host, &host_port)) return false;
        if (req->origin != NULL && !same_origin(req->origin, host, host_port)) return false;
    }
    return !mutation || json_content_type(req->content_type);
}

bool na_web_guard(const na_web_t* app, const na_http_request_in_t* req, na_http_reply_t* res, bool mutation)
{
    if (request_allowed(app, req, mutation)) return true;
    na_web_log((void*)app, NA_LOG_WARN, "拒绝来源不明的网页请求");
    na_web_error(res, 403);
    return false;
}

void na_web_error(na_http_reply_t* res, unsigned status)
{
    const char* json = "{\"error\":\"internal_error\"}";
    switch (status) {
        case 400: json = "{\"error\":\"invalid_request\"}"; break;
        case 403: json = "{\"error\":\"forbidden\"}"; break;
        case 404: json = "{\"error\":\"not_found\"}"; break;
        case 409: json = "{\"error\":\"conflict\"}"; break;
        case 422: json = "{\"error\":\"invalid_configuration\"}"; break;
    }
    na_http_reply_copy(res, status, JSON_TYPE, json, strlen(json));
}

void na_web_error_detail(na_http_reply_t* res, unsigned status, const char* message)
{
    na_json_writer_t w = {0};
    na_json_write(&w, "{\"error\":\"request_refused\",\"message\":");
    na_json_write_string(&w, message);
    na_json_write(&w, "}");
    na_web_json(res, status, na_json_finish(&w));
}

void na_web_json(na_http_reply_t* res, unsigned status, char* json)
{
    if (json == NULL) na_web_error(res, 500);
    else na_http_reply_take(res, status, JSON_TYPE, json, strlen(json));
}

na_json_t* na_web_parse_body(const na_http_request_in_t* req)
{
    if (req->body == NULL || req->body_len == 0) return NULL;
    if (memchr(req->body, 0, req->body_len) != NULL) return NULL;
    return na_json_parse(req->body, NULL, 0);
}

static uint64_t clock_now(const na_web_t* app)
{
    return app->engine.flow.clock(app->engine.flow.clock_ctx);
}

struct network {
    const char* internet;
    const char* probe;
    unsigned status;
    bool stale;
};

static const char* probe_state_text(na_portal_state_t state)
{
    switch (state) {
        case NA_PORTAL_OPEN:
        case NA_PORTAL_AUTH: return "ok";
        case NA_PORTAL_TIMEOUT: return "timeout";
        case NA_PORTAL_FAILED: return "failed";
    }
    return "failed";
}

static struct network network_state(const na_web_t* app)
{
    const na_engine_t* e = &app->engine;
    const bool online = e->status == NA_ENGINE_ONLINE;
    const bool online_probe = online && app->online_probe_seen &&
                              app->online_generation == e->generation;
    const bool seen = online_probe || e->probe_seen;
    const uint64_t at = online_probe ? app->online_probe_at : e->probe_at_ms;
    const uint64_t now = clock_now(app);
    if (!seen || now < at || now - at >= PROBE_STALE_MS) {
        return (struct network){"down", "stale", 503, true};
    }

    const na_portal_state_t state = online_probe ? app->online_probe : e->last_probe;
    const char* probe = probe_state_text(state);
    if (state == NA_PORTAL_OPEN || (online && na_engine_session_live(e))) {
        return (struct network){"up", probe, 204, false};
    }
    if (state == NA_PORTAL_AUTH && !online) {
        return (struct network){"captive", probe, 302, false};
    }
    return (struct network){"down", probe, 503, false};
}

static void status_auth(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    const na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, false)) return;
    const na_engine_t* e = &app->engine;
    const struct network n = network_state(app);
    const bool reachable = e->status != NA_ENGINE_STOPPED;
    const bool logout_pending = (e->term_status == NA_TERM_UNCONFIRMED && e->session.ticket[0] != '\0') ||
        (e->status != NA_ENGINE_ONLINE && e->status != NA_ENGINE_PROBING &&
         session_file_exists(app));
    na_json_writer_t w = {0};
    na_json_write(&w,
        "{\"status\":%s,\"reachable\":%s,\"offline\":%s,\"logout_attempted\":%s,"
        "\"logout_confirmed\":%s,\"logout_pending\":%s,\"force_logout_pending\":%s,"
        "\"force_logout_ok\":%s,\"force_logout_store_delete_failed\":%s,\"probe\":\"%s\","
        "\"network\":{\"internet\":\"%s\",\"probe\":\"%s\","
        "\"stale\":%s,\"configured\":%s,\"service_reachable\":%s}}",
        boolean(e->status == NA_ENGINE_ONLINE), boolean(reachable), boolean(app->manual_offline),
        boolean(e->term_status != NA_TERM_NONE), boolean(e->term_status == NA_TERM_CONFIRMED),
        boolean(logout_pending), boolean(app->force_logout_pending), boolean(app->force_logout_ok),
        boolean(app->force_logout_store_delete_failed), n.probe, n.internet, n.probe, boolean(n.stale),
        boolean(na_config_has_credentials(&app->active)), boolean(reachable));
    na_web_json(res, 200, na_json_finish(&w));
}

static void status_online(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    if (!na_web_guard(ctx, req, res, false)) return;
    /* The status itself is the probe result. No Location header, so fetch can observe 302. */
    res->status = network_state(ctx).status;
}

static void status_sys(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    const na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, false)) return;
    const na_engine_t* e = &app->engine;
    const struct na_config* cfg = &app->active;
    const bool live_portal = e->probe_seen && e->last_portal.base.host[0] != '\0';
    const bool reauth = e->pending == NA_COMMAND_REAUTH;
    na_json_writer_t w = {0};
    na_json_write(&w, "{\"version\":\"%s\",\"uptime_ms\":%" PRIu64 ",\"log_level\":%u,\"log_dir\":",
                  NA_VERSION, clock_now(app) - app->started_ms, cfg->log_lv);
    na_json_write_string(&w, cfg->log_dir);
    na_json_write(&w, ",\"config_file\":");
    na_json_write_string(&w, app->config_path);
    na_json_write(&w, ",\"program_enabled\":%s,\"configured\":%s,\"config_corrupt\":%s,"
                  "\"restart_pending\":%s,\"account_count\":%zu,\"thread_count\":1,\"portal_live\":",
                  boolean(cfg->enabled), boolean(na_config_has_credentials(cfg)), boolean(app->config_corrupt),
                  boolean(app->apply_pending || app->saved.revision != cfg->revision), cfg->account_count);
    na_json_write_string(&w, live_portal ? e->last_portal.base.host : cfg->portal);
    na_json_write(&w,
        ",\"portal_live_port\":%u,\"portal_source\":\"%s\",\"force_auth_pending\":%s,"
        "\"force_auth_flag\":%s,\"manual_offline\":%s}",
        (unsigned)(live_portal ? e->last_portal.base.port : cfg->portal_port),
        live_portal && e->last_portal.from_redirect ? "dhcp" : "config",
        boolean(reauth), boolean(reauth), boolean(app->manual_offline));
    na_web_json(res, 200, na_json_finish(&w));
}

static int hex_digit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static const char* log_name(const char* query)
{
    if (strncmp(query, "file=", 5) != 0) return NULL;
    char name[32];
    size_t len = 0;
    for (const char* p = query + 5; *p != '\0'; ++p) {
        if (len + 1 == sizeof(name)) return NULL;
        if (*p == '%') {
            if (p[1] == '\0' || p[2] == '\0') return NULL;
            const int high = hex_digit(p[1]);
            const int low = hex_digit(p[2]);
            if (high < 0 || low < 0 || (high == 0 && low == 0)) return NULL;
            name[len++] = (char)((high << 4) | low);
            p += 2;
        } else name[len++] = *p;
    }
    name[len] = '\0';
    for (size_t i = 0; i < sizeof(log_files) / sizeof(*log_files); ++i) {
        if (strcmp(name, log_files[i]) == 0) return log_files[i];
    }
    return NULL;
}

static bool log_file_info(const char* dir, const char* name, char path[1100], uint64_t* size, uint64_t* modified)
{
    const int n = snprintf(path, 1100, "%s/%s", dir, name);
    return n > 0 && n < 1100 && na_pf_file_info(path, size, modified);
}

static void logs(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    const na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, false)) return;
    const char* dir = app->active.log_dir;
    char path[1100];
    uint64_t size, modified;
    if (req->query[0] != '\0') {
        const char* name = log_name(req->query);
        char* data;
        size_t len;
        if (name != NULL && log_file_info(dir, name, path, &size, &modified) &&
            na_pf_file_read(path, LOG_READ_LIMIT, &data, &len)) {
            na_http_reply_take(res, 200, "text/plain; charset=utf-8", data, len);
        } else na_web_error(res, 404);
        return;
    }

    na_json_writer_t w = {0};
    na_json_write(&w, "{\"dir\":");
    na_json_write_string(&w, dir);
    na_json_write(&w, ",\"current\":\"%s\",\"files\":[", log_files[0]);
    bool comma = false;
    for (size_t i = 0; i < sizeof(log_files) / sizeof(*log_files); ++i) {
        if (!log_file_info(dir, log_files[i], path, &size, &modified)) continue;
        na_json_write(&w, "%s{\"name\":\"%s\",\"size\":%" PRIu64 ",\"mtime\":%" PRIu64 ",\"current\":%s}",
                      comma ? "," : "", log_files[i], size, modified, boolean(i == 0));
        comma = true;
    }
    na_json_write(&w, "]}");
    na_web_json(res, 200, na_json_finish(&w));
}

static void apply_config(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, true)) return;
    na_json_t* body = na_web_parse_body(req);
    const bool requested = na_json_bool(na_json_get(body, "apply"), false);
    na_json_free(body);
    if (!requested) na_web_error(res, 400);
    else if (app->apply_pending || app->force_logout_pending || app->engine.pending != NA_COMMAND_NONE) na_web_error(res, 409);
    else if (!na_web_reload_saved(app)) na_web_error(res, 422);
    else if (app->saved.web_port != app->active.web_port &&
             !na_http_server_prepare_port(app->server, app->saved.web_port)) na_web_error(res, 409);
    else {
        app->staged = app->saved;
        app->apply_pending = true;
        res->status = 204;
    }
}

static void connection_command(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, true)) return;
    if (app->apply_pending || app->force_logout_pending || app->engine.pending != NA_COMMAND_NONE) {
        na_web_error(res, 409);
        return;
    }
    na_command_t cmd = NA_COMMAND_REAUTH;
    if (strcmp(req->path, "/api/connect") == 0) cmd = NA_COMMAND_CONNECT;
    else if (strcmp(req->path, "/api/disconnect") == 0) cmd = NA_COMMAND_DISCONNECT;
    if (cmd != NA_COMMAND_DISCONNECT && !app->active.enabled) {
        na_web_log(app, NA_LOG_WARN, "认证已停用，忽略认证请求；请先在设置中启用认证并应用");
        na_web_error_detail(res, 409, "认证已停用，请先在设置中启用认证并应用");
        return;
    }
    if (cmd == NA_COMMAND_CONNECT || cmd == NA_COMMAND_REAUTH) app->cleanup_pending = false;
    app->manual_offline = cmd == NA_COMMAND_DISCONNECT;
    na_engine_command(&app->engine, cmd);
    res->status = 204;
}

static void force_logout(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, true)) return;

    if (app->force_logout_pending || app->apply_pending) {
        na_web_error_detail(res, 409, "客户端正在处理校园网请求，请稍后重试");
        return;
    }
    if (app->engine.session.ticket[0] == '\0' && !session_file_exists(app)) {
        na_web_error_detail(res, 409, "没有可注销的会话");
        return;
    }
    app->cleanup_pending = false;
    if (app->engine.session.ticket[0] == '\0') {
        na_session_t restored;
        if (!na_engine_restore_session(&app->engine, false, &restored)) {
            if (clean_unvalidatable_session(app)) {
                static const char cleaned[] = "{\"logged_out\":true,\"cleaned\":true}";
                na_http_reply_copy(res, 200, JSON_TYPE, cleaned, sizeof(cleaned) - 1);
            } else {
                na_web_error_detail(res, 409, "无法删除残留会话文件 session.json");
            }
            return;
        }
    }
    app->force_logout_pending = true;
    app->force_logout_ok = false;
    app->force_logout_store_delete_failed = false;
    app->force_logout_attempts = 0;
    app->force_logout_due_ms = 0;
    static const char body[] = "{\"queued\":true}";
    na_http_reply_copy(res, 202, JSON_TYPE, body, sizeof(body) - 1);
}

/* The Win32 transport pumps local HTTP waits while the tick talks to the portal. */
static void force_logout_step(na_web_t* app)
{
    if (clock_now(app) < app->force_logout_due_ms) return;
    app->cleanup_pending = false;
    na_engine_t* e = &app->engine;
    na_session_t restored;
    const na_session_t* session = &e->session;
    if (session->ticket[0] == '\0') {
        if (!na_engine_restore_session(e, false, &restored)) {
            (void)clean_unvalidatable_session(app);
            return;
        }
        session = &restored;
    }

    ++app->force_logout_attempts;
    const na_exchange_t reply = na_flow_session_request(&e->flow, session, NA_EP_TERM, e->flow.timeout_ms);
    const bool confirmed = na_exchange_term_confirmed(reply);
    if (!confirmed && app->force_logout_attempts < FORCE_LOGOUT_ATTEMPTS) {
        app->force_logout_due_ms = clock_now(app) + app->force_logout_attempts * 1000u;
        return;
    }
    na_engine_finish_force_logout(e, session, reply);
    app->force_logout_pending = false;
    e->pending = NA_COMMAND_NONE;
    if (confirmed) {
        app->manual_offline = true;
        app->online_probe_seen = false;
        app->online_probe_due = 0;
        app->force_logout_store_delete_failed = e->logout_store_delete_failed;
        app->force_logout_ok = !e->logout_store_delete_failed;
        if (app->force_logout_ok) na_web_log(app, NA_LOG_INFO, "强制注销完成");
    } else {
        na_web_log(app, NA_LOG_WARN, "强制注销失败：门户未确认注销");
    }
}

void na_web_log(void* ctx, na_log_level_t level, const char* message)
{
    const na_web_t* app = ctx;
    if (level <= NA_LOG_INFO) na_win32_console_line(message);
    if (!na_log_write(app->active.log_dir, app->active.log_lv, level, message)) {
        fputs("Could not append to the web service log\n", stderr);
    }
}

static void report_applied_config(na_web_t* app)
{
    const struct na_config* cfg = &app->active;
    const char* message = "配置已应用";
    if (!cfg->enabled) {
        message = na_config_has_credentials(cfg) ? "配置已应用，认证已停用"
            : "配置已应用，认证已停用。请在网页「设置」中填写账号和密码并启用认证。";
    }
    na_web_log(app, NA_LOG_INFO, message);
}

static void update_timeouts(na_web_t* app)
{
    app->engine.flow.probe_timeout_ms = app->active.conn_timeout * 1000u;
    app->engine.flow.timeout_ms = app->active.op_timeout * 1000u;
}

static bool session_file_exists(const na_web_t* app)
{
    uint64_t size, modified;
    return app->session_path != NULL && na_pf_file_info(app->session_path, &size, &modified);
}

static uint32_t bounded_cleanup_timeout(const na_web_t* app)
{
    const uint32_t op = app->engine.flow.timeout_ms;
    return (op != 0 && op < CLEANUP_TIMEOUT_MS) ? op : CLEANUP_TIMEOUT_MS;
}

static bool discard_expired_session(na_web_t* app)
{
    if (app->session_path == NULL || !session_file_exists(app)) return false;
    na_session_inspect_t info;
    time_t now;
    if (!na_session_store_inspect(app->session_path, &info) || !info.has_saved_at ||
        !na_pf_wall_time(&now) || now < 0 ||
        !na_session_is_expired(info.saved_at, (uint64_t)now)) {
        return false;
    }
    (void)na_session_store_delete(app->session_path);
    na_web_log(app, NA_LOG_INFO, "残留记录已过期，已清理（服务端应已注销）");
    return true;
}

static bool clean_unvalidatable_session(na_web_t* app)
{
    app->cleanup_pending = false;
    na_session_inspect_t info;
    if (na_session_store_inspect(app->session_path, &info) && info.has_term) {
        (void)na_flow_session_request(&app->engine.flow, &info.session, NA_EP_TERM,
                                      bounded_cleanup_timeout(app));
    }
    const bool deleted = na_session_store_delete(app->session_path);
    na_engine_t* e = &app->engine;
    app->force_logout_pending = false;
    app->force_logout_store_delete_failed = !deleted;
    app->force_logout_ok = deleted;
    app->manual_offline = true;
    app->online_probe_seen = false;
    app->online_probe_due = 0;
    e->pending = NA_COMMAND_NONE;
    e->logout_store_delete_failed = !deleted;
    if (deleted) {
        e->session = (na_session_t){0};
        e->term_status = NA_TERM_CONFIRMED;
        if (e->status != NA_ENGINE_STOPPED) e->status = NA_ENGINE_IDLE;
        e->recovering = false;
        e->probe_seen = false;
        na_web_log(app, NA_LOG_INFO, "本地残留记录已清理（服务端会话应已过期）");
    } else {
        na_web_log(app, NA_LOG_WARN, "无法删除残留会话文件 session.json");
    }
    return deleted;
}

static void cleanup_step(na_web_t* app)
{
    if (!app->cleanup_pending) return;
    if (clock_now(app) < app->cleanup_due_ms) return;
    if (discard_expired_session(app)) {
        app->cleanup_pending = false;
        return;
    }
    na_session_t restored;
    if (!na_engine_restore_session(&app->engine, false, &restored)) {
        app->cleanup_pending = false;
        return;
    }

    char message[128];
    snprintf(message, sizeof(message), "发现上次未注销的会话，尝试注销（第 %u 次）", ++app->cleanup_attempt);
    na_web_log(app, NA_LOG_INFO, message);
    const na_flow_t* flow = &app->engine.flow;
    const na_exchange_t reply = na_flow_session_request(flow, &restored, NA_EP_TERM,
                                                        bounded_cleanup_timeout(app));
    if (na_exchange_term_confirmed(reply)) {
        app->cleanup_pending = false;
        app->engine.term_status = NA_TERM_CONFIRMED;
        app->engine.logout_store_delete_failed = !na_session_store_delete(app->session_path);
        na_web_log(app, app->engine.logout_store_delete_failed ? NA_LOG_WARN : NA_LOG_INFO,
                   app->engine.logout_store_delete_failed ? "门户已确认注销，但无法删除残留会话文件 session.json"
                                                          : "残留会话已注销");
    } else if (app->cleanup_attempt >= CLEANUP_ATTEMPTS) {
        app->cleanup_pending = false;
        app->engine.term_status = NA_TERM_UNCONFIRMED;
        snprintf(message, sizeof(message), "残留会话注销失败（HTTP %ld），可在网页点击“强制注销”重试",
                 reply.http_status);
        na_web_log(app, NA_LOG_WARN, message);
    } else {
        app->cleanup_due_ms = clock_now(app) + app->cleanup_attempt * 1000u;
    }
}

bool na_web_init(na_web_t* app, na_http_server_t* server, const char* config_path,
                 const char* portal_root, const na_flow_t* flow, const na_url_t* probe)
{
    app->config_path = config_path;
    app->portal_root = portal_root;
    app->server = server;
    na_config_defaults(&app->saved);
    if (!na_web_reload_saved(app) && na_pf_file_create(config_path, "{}\n", 3)) {
        (void)na_web_reload_saved(app);
    }
    app->active = app->saved;
    if (app->server == NULL) app->server = na_http_server_open(app->active.web_port);
    if (app->server == NULL) return false;

    na_engine_init(&app->engine, flow, probe, na_web_log, app);
    app->engine.flow.config = &app->active;
    wchar_t* wide_config = na_win32_wide(config_path);
    app->session_owner = na_win32_open_session_store(wide_config, &app->session_path);
    free(wide_config);
    app->engine.flow.session_path = app->session_path != NULL ? app->session_path : "";
    if (app->session_path == NULL) na_web_log(app, NA_LOG_WARN, "无法使用残留会话文件 session.json");
    app->started_ms = clock_now(app);
    update_timeouts(app);
    if (!app->config_corrupt && session_file_exists(app)) {
        app->cleanup_pending = !discard_expired_session(app);
    }
    if (app->active.enabled && na_config_has_credentials(&app->active)) {
        na_engine_command(&app->engine, NA_COMMAND_CONNECT);
    }

    static const struct { const char* method; const char* path; na_http_handler_fn fn; } routes[] = {
        {"GET",  "/api/v2/config", na_web_config_get},
        {"POST", "/api/v2/config", na_web_config_post},
        {"POST", "/api/applyConfigs", apply_config},
        {"GET",  "/api/status/auth", status_auth},
        {"GET",  "/api/status/online", status_online},
        {"GET",  "/api/status/sys", status_sys},
        {"GET",  "/api/logs", logs},
        {"POST", "/api/connect", connection_command},
        {"POST", "/api/disconnect", connection_command},
        {"POST", "/api/restartAuth", connection_command},
        {"POST", "/api/forceLogout", force_logout}
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(*routes); ++i) {
        if (!na_http_server_route(app->server, routes[i].method, routes[i].path, routes[i].fn, app)) return false;
    }
    na_http_server_fallback(app->server, na_web_static, app);
    return true;
}

static void apply_pending(na_web_t* app)
{
    const na_engine_status_t previous_status = app->engine.status;
    const uint64_t keep_due = app->engine.keep_due_ms;
    const uint64_t state_due = app->engine.state_due_ms;
    na_engine_command(&app->engine, NA_COMMAND_DISCONNECT);
    na_engine_step(&app->engine);
    app->apply_pending = false;
    na_session_record_t disk;
    if (app->engine.session.ticket[0] != '\0' ||
        na_session_store_read(app->session_path, &app->active, &disk)) {
        na_http_server_cancel_port(app->server);
        if (app->engine.session.ticket[0] != '\0') {
            /* The old session is still live on the portal: keep heartbeating it. */
            if (previous_status == NA_ENGINE_ONLINE) {
                app->engine.status = NA_ENGINE_ONLINE;
                app->engine.keep_due_ms = keep_due;
                app->engine.state_due_ms = state_due;
            }
            na_web_log(app, NA_LOG_WARN, "配置应用失败，原会话注销未确认");
        } else {
            app->engine.status = NA_ENGINE_MANUAL;
            na_web_log(app, NA_LOG_WARN,
                       app->engine.logout_store_delete_failed
                           ? "配置应用失败，无法删除残留会话文件 session.json，请稍后重试“强制注销”"
                           : "配置应用失败，残留会话清理未完成");
        }
        return;
    }
    na_http_server_commit_port(app->server);
    app->active = app->staged;
    app->engine.probe_seen = false;
    update_timeouts(app);
    report_applied_config(app);
    if (app->active.enabled && na_config_has_credentials(&app->active) && !app->manual_offline) {
        na_engine_command(&app->engine, NA_COMMAND_CONNECT);
    }
}

void na_web_tick(na_web_t* app)
{
    if (!app->initial_config_reported) {
        app->initial_config_reported = true;
        if (app->config_corrupt) na_web_log(app, NA_LOG_WARN, "配置无效，无法读取配置文件");
        else report_applied_config(app);
    }
    if (app->force_logout_pending) {
        force_logout_step(app);
        return;
    }
    if (app->apply_pending) apply_pending(app);
    if (app->cleanup_pending && (app->engine.pending == NA_COMMAND_CONNECT ||
                                 app->engine.pending == NA_COMMAND_REAUTH)) {
        app->cleanup_pending = false;
    }
    if (!app->apply_pending && !app->force_logout_pending &&
        app->engine.pending == NA_COMMAND_NONE &&
        app->engine.status != NA_ENGINE_ONLINE &&
        app->engine.status != NA_ENGINE_PROBING &&
        app->engine.status != NA_ENGINE_OPEN &&
        app->engine.status != NA_ENGINE_RETRY) {
        cleanup_step(app);
    }
    na_engine_step(&app->engine);
    const na_engine_t* e = &app->engine;
    if (e->status != NA_ENGINE_ONLINE) {
        app->online_probe_seen = false;
        app->online_probe_due = 0;
        return;
    }

    const uint64_t now = clock_now(app);
    if (app->online_probe_due == 0 || app->online_generation != e->generation) {
        app->online_probe_seen = false;
        app->online_generation = e->generation;
        app->online_probe_due = now + NA_STATE_INTERVAL_MS;
        return;
    }
    if (now >= app->online_probe_due && e->keep_due_ms > now) {
        const uint64_t before_keep = e->keep_due_ms - now;
        uint32_t timeout = e->flow.probe_timeout_ms;
        if (before_keep < timeout) timeout = (uint32_t)before_keep;
        na_portal_t portal;
        app->online_probe = na_engine_probe(e, timeout, &portal);
        app->online_probe_at = clock_now(app);
        app->online_probe_seen = true;
        na_engine_report_probe_result(&app->engine, app->online_probe, &portal, app->online_probe_at);
        app->online_probe_due = app->online_probe_at +
            na_engine_probe_retry_delay_ms(&app->engine, app->online_probe);
    }
}
