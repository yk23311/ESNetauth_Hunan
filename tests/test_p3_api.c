#include "p3_http_client.h"
#include "crypto/crypto.h"
#include "platform_if/platform.h"
#include "session/persist.h"
#include "stub_server.h"
#include "test.h"
#include "websrv.h"
#include "win32_internal.h"

#define LOCAL "127.0.0.1"
#define GET(path) "GET " path " HTTP/1.1\r\nHost: localhost\r\n\r\n"
#define FORCE_LOGOUT "/api/forceLogout"
#define TICKET "00112233445566778899AABBCCDDEEFF"
/* An enabled client with credentials; the boot connection is cleared per test. */
#define ONLINE_FIXTURE "{\"log_lv\":0,\"enabled\":true,\"username\":\"fixture-user\",\"password\":\"fixture-pass\"}"
#define TWO_ACCOUNTS \
    "{\"revision\":4,\"selected_account_id\":\"a\",\"extras\":{\"enabled\":null},\"accounts\":[" \
    "{\"id\":\"a\",\"username\":\"first\",\"password\":\"secret-a\"}," \
    "{\"id\":\"b\",\"username\":\"second\",\"password\":\"secret-b\",\"channel\":\"ios\"," \
    "\"province\":\"guangdong\",\"time_windows\":[{\"start\":\"00:00\"}]}]}"

struct fake {
    uint64_t now;
    long code;
    unsigned rn;
    unsigned probes;
    unsigned bound_probes;
    unsigned terms;
    unsigned resolved_index;
    unsigned expected_term_index;
    long term_status;
    bool probe_timeout;
    bool expect_unbound_term;
};

struct fixture {
    struct fake fake;
    na_transport_t transport;
    na_http_server_t* server;
    na_web_t* app;
    char config[128];
    uint16_t rn_port;
};

static uint64_t clock_ms(void* ctx)
{
    return ((struct fake*)ctx)->now;
}

static na_http_io_t fake_get(void* ctx, const na_url_t* url, uint32_t timeout, na_http_get_response_t* r)
{
    CHECK(strcmp(url->host, LOCAL) == 0 && timeout > 0);
    struct fake* f = ctx;
    ++f->probes;
    if (f->probe_timeout) return NA_HTTP_TIMEOUT;
    r->status = f->code;
    return r->status == 0 ? NA_HTTP_FAILED : NA_HTTP_RECEIVED;
}

static na_http_io_t fake_get_bound(void* ctx, const na_url_t* url, const char* source,
                                   unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    CHECK(source != NULL && strcmp(source, LOCAL) == 0 && index == 77);
    ++((struct fake*)ctx)->bound_probes;
    return fake_get(ctx, url, timeout, r);
}

static bool capture_rn(void* ctx, const char* host, uint16_t port, const char* source,
                       unsigned index, const void* data, size_t len, uint32_t timeout)
{
    CHECK(strcmp(host, LOCAL) == 0 && strcmp(source, LOCAL) == 0 && index == 77 && port == 9000 && timeout > 0);
    const unsigned char rn[] = {
        0x10,0,1,1,0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    CHECK(len == sizeof(rn) && memcmp(data, rn, len) == 0);
    ++((struct fake*)ctx)->rn;
    return true;
}

static unsigned resolve_interface(void* ctx, const char* mac, const char* ipv4)
{
    CHECK(strcmp(mac, "aabbccddeeff") == 0 && strcmp(ipv4, "192.0.2.42") == 0);
    return ((struct fake*)ctx)->resolved_index;
}

static void start(struct fixture* f, const char* root, const char* name, uint16_t upstream, const char* cfg)
{
    snprintf(f->config, sizeof(f->config), "p3-api-%s.json", name);
    if (cfg != NULL) CHECK(na_pf_file_replace(f->config, cfg, strlen(cfg)));
    f->server = na_http_server_open(0);
    CHECK(f->server != NULL);
    f->transport = na_default_transport;
    f->transport.ctx = &f->fake;
    if (upstream == 0) {
        f->transport.get = fake_get;
        f->transport.get_bound = fake_get_bound;
        f->transport.udp = capture_rn;
    }
    static const na_link_t links[] = {
        {.ipv4 = LOCAL, .gateway = LOCAL, .mac = "aabbccddeeff", .host_name = "p3", .interface_index = 77},
        {.ipv4 = LOCAL, .gateway = LOCAL, .mac = "aabbccddeeff", .host_name = "p3"}
    };
    const na_flow_t flow = {
        .transport = &f->transport, .clock = clock_ms, .clock_ctx = &f->fake,
        .link = &links[upstream != 0], .link_ctx = &f->fake, .resolve_interface = resolve_interface,
        .rn_host = LOCAL, .rn_port = f->rn_port ? f->rn_port : 9000
    };
    const na_url_t probe = {.host = LOCAL, .target = "/generate_204", .port = upstream ? upstream : 80};
    f->app = calloc(1, sizeof(*f->app));
    CHECK(f->app != NULL && na_web_init(f->app, f->server, f->config, root, &flow, &probe));
}

static void close_fixture(struct fixture* f)
{
    na_http_server_close(f->server);
    free(f->app->saved_text);
    if (f->app->session_owner != NULL) CloseHandle(f->app->session_owner);
    free(f->app->session_path);
    free(f->app);
}

static void finish(struct fixture* f)
{
    close_fixture(f);
    remove(f->config);
}

static na_json_t* json(struct response* r)
{
    CHECK(strstr(r->wire, "\r\nContent-Type: application/json; charset=utf-8"));
    na_json_t* root = na_json_parse(r->body, NULL, 0);
    CHECK(root != NULL && na_json_is_object(root));
    return root;
}

static const char* string(const na_json_t* object, const char* key)
{
    const char* value = na_json_str(na_json_get(object, key));
    CHECK(value != NULL);
    return value;
}

static bool flag(const na_json_t* object, const char* key)
{
    const na_json_t* v = na_json_get(object, key);
    CHECK(na_json_is_bool(v));
    return na_json_bool(v, false);
}

static long number(const na_json_t* object, const char* key)
{
    long value;
    CHECK(na_json_int(na_json_get(object, key), &value));
    return value;
}

static void projection(struct response* r, long revision, bool first_password_set, const char* selected)
{
    CHECK(r->status == 200);
    na_json_t* root = json(r);
    CHECK(number(root, "api_version") == 2 && number(root, "revision") == revision);
    CHECK(strcmp(string(root, "selected_account_id"), selected) == 0);
    const na_json_t* cfg = na_json_get(root, "config");
    CHECK(!flag(cfg, "enabled") && !flag(cfg, "web_external_acc"));
    CHECK(number(cfg, "log_lv") == 4 && number(cfg, "conn_timeout") == 7);
    CHECK(number(cfg, "op_timeout") == 10 && number(cfg, "web_port") == 8888);
    CHECK(strcmp(string(cfg, "log_dir"), "./") == 0);
    const na_json_t* list = na_json_get(cfg, "accounts");
    CHECK(na_json_is_array(list) && na_json_at(list, 2) == NULL);
    for (size_t i = 0; i < 2; ++i) {
        const na_json_t* a = na_json_at(list, i);
        CHECK(strcmp(string(a, "id"), i ? "b" : "a") == 0);
        CHECK(na_json_get(a, "channel") == NULL);
        CHECK(strcmp(string(a, "province"), i ? "guangdong" : "hunan") == 0);
        CHECK(strlen(string(a, "username")) > 0 && strlen(string(a, "portal")) > 0);
        CHECK(number(a, "portal_port") == 10001 && strcmp(string(a, "mscgip"), "") == 0);
        CHECK(na_json_get(a, "password") == NULL && flag(a, "password_set") == (i || first_password_set));
    }
    CHECK(strstr(r->body, "secret-a") == NULL && strstr(r->body, "secret-b") == NULL);
    na_json_free(root);
}

static void config_post(struct fixture* f, struct response* r)
{
    const char patch[] =
        "{\"revision\":4,\"account_id\":\"a\",\"set\":{\"enabled\":false},"
        "\"account_set\":{\"username\":\"updated\",\"channel\":\"DOS\"},"
        "\"password_action\":\"set\",\"password\":\"keep\"}";
    p3_post(f->server, "/api/v2/config", patch, r);
    projection(r, 5, true, "a");
    p3_post(f->server, "/api/v2/config", patch, r);
    CHECK(r->status == 409);
    const char invalid[] = "{\"revision\":5,\"account_id\":\"a\",\"account_set\":{\"province\":\"beijing\"},\"password_action\":\"keep\"}";
    p3_post(f->server, "/api/v2/config", invalid, r);
    CHECK(r->status == 422);

    const char complete[] =
        "{\"api_version\":2,\"revision\":5,\"selected_account_id\":\"b\",\"config\":{"
        "\"enabled\":false,\"web_external_acc\":false,\"log_dir\":\"./\",\"log_lv\":4,"
        "\"conn_timeout\":7,\"op_timeout\":10,\"web_port\":8888,\"accounts\":["
        "{\"id\":\"a\",\"username\":\"updated\",\"province\":\"hunan\",\"password\":\"keep\"},"
        "{\"id\":\"b\",\"username\":\"second\",\"channel\":{\"old\":true},\"province\":\"guangdong\",\"password_set\":false}]}}";
    p3_post(f->server, "/api/v2/config", complete, r);
    projection(r, 6, true, "b");
    struct na_config disk;
    CHECK(na_config_load(f->config, &disk, NULL, 0) && disk.revision == 6);
    CHECK(strcmp(disk.accounts[0].password, "keep") == 0 && strcmp(disk.password, "secret-b") == 0);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(f->config, 4096, &raw, &len));
    na_json_t* persisted = na_json_parse(raw, NULL, 0);
    free(raw);
    CHECK(na_json_is_object(na_json_get(persisted, "extras")));
    CHECK(na_json_get(persisted, "channel") == NULL);
    const na_json_t* b = na_json_at(na_json_get(persisted, "accounts"), 1);
    CHECK(na_json_is_array(na_json_get(b, "time_windows")) && na_json_get(b, "channel") == NULL);
    na_json_free(persisted);
    p3_post(f->server, "/api/v2/config",
        "{\"revision\":6,\"account_id\":\"a\",\"set\":{},\"account_set\":{},\"password_action\":\"clear\"}", r);
    projection(r, 7, false, "b");
    CHECK(na_config_load(f->config, &disk, NULL, 0) && disk.accounts[0].password[0] == '\0');
}

static void config_corrupt(struct fixture* f, struct response* r)
{
    p3_exchange(f->server, GET("/api/v2/config"), r);
    CHECK(r->status == 422);
    p3_post(f->server, "/api/v2/config", "{}", r);
    CHECK(r->status == 422);
    p3_exchange(f->server, GET("/api/status/sys"), r);
    na_json_t* body = json(r);
    CHECK(flag(body, "config_corrupt"));
    na_json_free(body);
    char* untouched;
    size_t len;
    CHECK(na_pf_file_read(f->config, 128, &untouched, &len));
    CHECK(len == 1 && strcmp(untouched, "{") == 0);
    free(untouched);
    CHECK(na_pf_file_replace(f->config, TWO_ACCOUNTS, strlen(TWO_ACCOUNTS)));
    p3_exchange(f->server, GET("/api/v2/config"), r);
    projection(r, 4, true, "a");
}

static void auth(struct fixture* f, struct response* r, bool online, const char* internet)
{
    p3_exchange(f->server, GET("/api/status/auth"), r);
    CHECK(r->status == 200);
    na_json_t* body = json(r);
    CHECK(flag(body, "status") == online && flag(body, "reachable") && !flag(body, "offline"));
    CHECK(!flag(body, "logout_attempted") && !flag(body, "logout_confirmed") && !flag(body, "logout_pending"));
    const na_json_t* network = na_json_get(body, "network");
    CHECK(flag(network, "configured") && flag(network, "service_reachable"));
    CHECK(flag(network, "stale") == !online && strcmp(string(network, "internet"), internet) == 0);
    na_json_free(body);
}

static void sys(struct fixture* f, struct response* r)
{
    p3_exchange(f->server, GET("/api/status/sys"), r);
    CHECK(r->status == 200);
    na_json_t* body = json(r);
    CHECK(strlen(string(body, "version")) != 0 && number(body, "uptime_ms") == 99);
    CHECK(number(body, "log_level") == 4 && strcmp(string(body, "log_dir"), "./") == 0);
    CHECK(strcmp(string(body, "config_file"), f->config) == 0);
    CHECK(!flag(body, "program_enabled") && flag(body, "configured") && !flag(body, "config_corrupt"));
    CHECK(!flag(body, "restart_pending") && number(body, "account_count") == 2 && number(body, "thread_count") == 1);
    CHECK(strcmp(string(body, "portal_live"), "175.12.104.1") == 0 && number(body, "portal_live_port") == 10001);
    CHECK(strcmp(string(body, "portal_source"), "config") == 0);
    CHECK(!flag(body, "force_auth_pending") && !flag(body, "force_auth_flag") && !flag(body, "manual_offline"));
    na_json_free(body);
}

static void logs(struct fixture* f, struct response* r)
{
    const char line[] = "p3 log fixture\n";
    CHECK(na_pf_log_append("p3-logs", "", 0, 0));
    CHECK(na_pf_file_replace("p3-logs/netauth.log", line, sizeof(line) - 1));
    CHECK(na_pf_file_replace("p3-logs/netauth.log.1", "archive", 7));
    p3_exchange(f->server, GET("/api/logs"), r);
    CHECK(r->status == 200);
    na_json_t* body = json(r);
    CHECK(strcmp(string(body, "dir"), "p3-logs") == 0 && strcmp(string(body, "current"), "netauth.log") == 0);
    const na_json_t* files = na_json_get(body, "files");
    CHECK(na_json_is_array(files) && na_json_at(files, 2) == NULL);
    for (size_t i = 0; i < 2; ++i) {
        const na_json_t* file = na_json_at(files, i);
        CHECK(strcmp(string(file, "name"), i ? "netauth.log.1" : "netauth.log") == 0);
        CHECK(number(file, "size") == (i ? 7 : (long)sizeof(line) - 1));
        CHECK(number(file, "mtime") > 0 && flag(file, "current") == (i == 0));
    }
    na_json_free(body);
    p3_exchange(f->server, GET("/api/logs?file=netauth%2elog"), r);
    CHECK(r->status == 200 && r->body_len == sizeof(line) - 1 && strcmp(r->body, line) == 0);
    p3_exchange(f->server, GET("/api/logs?file=%2e%2e%2fp3-api-logs.json"), r);
    CHECK(r->status == 404);
    remove("p3-logs/netauth.log");
    remove("p3-logs/netauth.log.1");
}

static void post_empty(struct fixture* f, const char* path, const char* body, struct response* r)
{
    p3_post(f->server, path, body, r);
    CHECK(r->status == 204 && r->body_len == 0);
}

static na_http_io_t fake_ticket_failure(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    (void)ctx;
    (void)r;
    CHECK(strncmp(q->target, "/ticket.cgi?", sizeof("/ticket.cgi?") - 1) == 0);
    CHECK(q->source_ipv4 != NULL && strcmp(q->source_ipv4, LOCAL) == 0 && q->interface_index == 77);
    return NA_HTTP_FAILED;
}

static void online(struct fixture* f, struct response* r)
{
    f->transport.post = fake_ticket_failure;
    /* Drop the connection queued at startup so the API command is the one tested. */
    f->app->engine.pending = NA_COMMAND_NONE;
    const int cases[] = {204, 302, 503};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        f->fake.code = cases[i] == 503 ? 0 : cases[i];
        post_empty(f, "/api/connect", "{}", r);
        na_web_tick(f->app);
        p3_exchange(f->server, GET("/api/status/online"), r);
        CHECK(r->status == cases[i] && r->body_len == 0);
        CHECK(strstr(r->wire, "\r\nLocation:") == NULL);
    }
    CHECK(f->fake.bound_probes == 3);

    na_engine_t* e = &f->app->engine;
    e->status = NA_ENGINE_ONLINE;
    e->keep_due_ms = 2u * NA_STATE_INTERVAL_MS;
    e->state_due_ms = UINT64_MAX;
    f->fake.code = 204;
    na_web_tick(f->app);
    f->fake.now = NA_STATE_INTERVAL_MS;
    na_web_tick(f->app);
    CHECK(f->fake.bound_probes == 4);
    p3_exchange(f->server, GET("/api/status/online"), r);
    CHECK(r->status == 204 && r->body_len == 0);
}

static void commands(struct fixture* f, struct response* r)
{
    f->app->engine.pending = NA_COMMAND_NONE;
    f->fake.code = 204;
    post_empty(f, "/api/connect", "{}", r);
    CHECK(f->app->engine.pending == NA_COMMAND_CONNECT);
    na_web_tick(f->app);
    CHECK(f->app->engine.status == NA_ENGINE_OPEN);
    post_empty(f, "/api/restartAuth", "{}", r);
    CHECK(f->app->engine.pending == NA_COMMAND_REAUTH);
    na_web_tick(f->app);
    post_empty(f, "/api/disconnect", "{}", r);
    CHECK(f->app->engine.pending == NA_COMMAND_DISCONNECT);
    na_web_tick(f->app);
    p3_exchange(f->server, GET("/api/status/auth"), r);
    na_json_t* body = json(r);
    CHECK(flag(body, "offline") && !flag(body, "status"));
    na_json_free(body);
}

static na_http_io_t fake_term(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    struct fake* f = ctx;
    CHECK(strcmp(q->host, LOCAL) == 0 && q->port == 1234 && strcmp(q->target, "/term") == 0);
    if (f->expect_unbound_term) {
        CHECK(q->source_ipv4 == NULL && q->interface_index == 0);
    } else {
        CHECK(q->source_ipv4 != NULL && strcmp(q->source_ipv4, "192.0.2.42") == 0);
        CHECK(q->interface_index == (f->expected_term_index ? f->expected_term_index : 42));
    }
    char* xml = na_hunan_decrypt_hex(q->body, NULL);
    CHECK(xml != NULL && strstr(xml, TICKET) != NULL);
    free(xml);
    ++f->terms;
    r->status = f->term_status;
    r->error_code_valid = r->status == 200;
    r->error_code = 0;
    return NA_HTTP_RECEIVED;
}

static void force_logout(const char* root)
{
    struct fixture f = {0};
    struct response r;
    const char* store = "p3-api-force_logout/assets/session.json";
    const char* cfg = "{\"revision\":4,\"log_lv\":0,\"username\":\"private-user\",\"password\":\"private-pass\","
                      "\"portal\":\"" LOCAL "\",\"portal_port\":1234}";
    CHECK(CreateDirectoryW(L"p3-api-force_logout", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(CreateDirectoryW(L"p3-api-force_logout/assets", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store));
    start(&f, root, "force_logout/assets/config", 0, cfg);
    CHECK(f.app->session_owner != NULL);
    wchar_t* wide_config = na_win32_wide(f.config);
    CHECK(wide_config != NULL);
    char* second_path;
    CHECK(na_win32_open_session_store(wide_config, &second_path) == NULL && second_path == NULL);
    free(wide_config);
    f.app->portal_root = "p3-api-force_logout";
    f.transport.post = fake_term;
    f.fake.term_status = 400;
    const na_session_t session = {
        .ticket = TICKET, .link = {.ipv4 = "192.0.2.42", .mac = "aabbccddeeff", .interface_index = 42},
        .portal_base = {.host = LOCAL, .port = 1234, .target = "/"},
        .term = {.host = LOCAL, .port = 1234, .target = "/term"},
        .state = {.host = LOCAL, .port = 1234, .target = "/state"},
        .keep = {.host = LOCAL, .port = 1234, .target = "/keep"}
    };
    f.app->engine.session = session;
    CHECK(na_session_store_write(store, &session, &f.app->active));
    post_empty(&f, "/api/disconnect", "{}", &r);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 2);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(store, 32768, &raw, &len));
    CHECK(strstr(raw, TICKET) != NULL && strstr(raw, "private-user") == NULL &&
          strstr(raw, "private-pass") == NULL);
    free(raw);
    p3_exchange(f.server, GET("/assets/Session.JSON"), &r);
    CHECK(r.status == 404);
    const char* temp = "p3-api-force_logout/assets/config.json.na-tmp-1";
    CHECK(na_pf_file_replace(temp, "fixture", 7));
    p3_exchange(f.server, GET("/assets/config.json.na-tmp-1"), &r);
    CHECK(r.status == 404 && na_pf_file_delete(temp));
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202 && f.fake.terms == 2);
    na_json_t* body = json(&r);
    CHECK(flag(body, "queued"));
    na_json_free(body);
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 409 && f.fake.terms == 2);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 3);
    ++f.fake.now;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 3);
    f.fake.now = 1000;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 4);
    f.fake.now = 3000;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 5);
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    body = json(&r);
    CHECK(!flag(body, "force_logout_pending") && !flag(body, "force_logout_ok") &&
          flag(body, "logout_pending"));
    na_json_free(body);

    close_fixture(&f);
    f.fake.now = 0;
    f.fake.resolved_index = 84;
    f.fake.expected_term_index = 84;
    start(&f, root, "force_logout/assets/config", 0, NULL);
    f.transport.post = fake_term;
    CHECK(f.fake.terms == 5);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 6);
    f.fake.now = 999;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 6);
    f.fake.term_status = 200;
    f.fake.now = 1000;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 7 && !na_pf_file_read(store, 32768, &raw, &len));

    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 409 && f.fake.terms == 7);
    body = json(&r);
    CHECK(strcmp(string(body, "error"), "request_refused") == 0);
    CHECK(strcmp(string(body, "message"), "没有可注销的会话") == 0);
    na_json_free(body);
    f.app->engine.session = session;
    f.app->engine.status = NA_ENGINE_ONLINE;
    p3_exchange(f.server, "POST " FORCE_LOGOUT " HTTP/1.1\r\nHost: localhost\r\n"
                         "Origin: http://evil.example\r\nContent-Type: application/json\r\n"
                         "Content-Length: 2\r\n\r\n{}", &r);
    CHECK(r.status == 403 && f.fake.terms == 7);
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202 && f.fake.terms == 7);
    f.fake.expected_term_index = 42;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 8);
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    body = json(&r);
    CHECK(flag(body, "force_logout_ok") && !flag(body, "force_logout_pending"));
    na_json_free(body);
    CHECK(f.app->manual_offline && f.app->engine.status == NA_ENGINE_IDLE &&
          f.app->engine.session.ticket[0] == '\0');

    /* Exhausting startup retries (at most 2 attempts) keeps the ticket available without forcing MANUAL. */
    f.app->engine.session = session;
    CHECK(na_session_store_write(store, &session, &f.app->active));
    f.fake.term_status = 400;
    post_empty(&f, "/api/disconnect", "{}", &r);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 10);
    close_fixture(&f);
    f.fake.now = 0;
    f.fake.expected_term_index = 84;
    start(&f, root, "force_logout/assets/config", 0, NULL);
    f.transport.post = fake_term;
    na_web_tick(f.app);
    f.fake.now += 1000;
    na_web_tick(f.app);
    f.fake.now += 2000;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 12 && !f.app->cleanup_pending && f.app->engine.session.ticket[0] == '\0');
    CHECK(f.app->engine.status == NA_ENGINE_IDLE);
    CHECK(na_pf_file_read(store, 32768, &raw, &len));
    free(raw);
    f.fake.term_status = 200;
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202 && f.fake.terms == 12);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 13 && !na_pf_file_read(store, 32768, &raw, &len));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-force_logout/assets"));
    CHECK(RemoveDirectoryW(L"p3-api-force_logout"));
}

static void stale_session(const char* root)
{
    struct fixture f = {0};
    struct response r;
    const char* store = "p3-api-stale_session/session.json";
    CHECK(CreateDirectoryW(L"p3-api-stale_session", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store));
    start(&f, root, "stale_session/config", 0,
          "{\"log_lv\":0,\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"username\":\"fixture\"}");
    const na_session_t session = {
        .ticket = TICKET, .link = {.ipv4 = "192.0.2.42", .mac = "aabbccddeeff", .interface_index = 42},
        .portal_base = {.host = LOCAL, .port = 1234, .target = "/"},
        .term = {.host = LOCAL, .port = 1234, .target = "/term"},
        .state = {.host = LOCAL, .port = 1234, .target = "/state"}
    };
    CHECK(na_session_store_write(f.app->session_path, &session, &f.app->active));
    f.app->cleanup_pending = true;
    f.transport.post = fake_term;
    f.fake.term_status = 200;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 0 && !f.app->cleanup_pending && f.app->engine.restore_skip_reported);
    f.fake.expect_unbound_term = true;
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 200 && f.fake.terms == 1 && !f.app->force_logout_pending && f.app->force_logout_ok);
    na_json_t* body = json(&r);
    CHECK(flag(body, "logged_out") && flag(body, "cleaned"));
    na_json_free(body);
    char* raw;
    size_t len;
    CHECK(!na_pf_file_read(f.app->session_path, 32768, &raw, &len));

    /* A record older than 24 h is discarded locally by cleanup without any portal request. */
    CHECK(na_session_store_write(f.app->session_path, &session, &f.app->active));
    CHECK(na_pf_file_read(f.app->session_path, 32768, &raw, &len));
    char* saved_at = strstr(raw, "\"saved_at\":");
    CHECK(saved_at != NULL);
    saved_at += strlen("\"saved_at\":");
    strcpy(saved_at, "1}\n");
    CHECK(na_pf_file_replace_private(f.app->session_path, raw, strlen(raw)));
    free(raw);
    f.fake.expect_unbound_term = false;
    f.fake.resolved_index = f.fake.expected_term_index = 84;
    f.app->cleanup_pending = true;
    na_web_tick(f.app);
    CHECK(f.fake.terms == 1 && !f.app->cleanup_pending &&
          !na_pf_file_read(f.app->session_path, 32768, &raw, &len));

    /* A restorable record whose file delete is blocked still reports force_logout_store_delete_failed. */
    CHECK(na_session_store_write(f.app->session_path, &session, &f.app->active));
    const wchar_t* stored_path = L"p3-api-stale_session/session.json";
    HANDLE block_delete = CreateFileW(stored_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(block_delete != INVALID_HANDLE_VALUE);
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 2);
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    body = json(&r);
    CHECK(flag(body, "logout_confirmed") && flag(body, "force_logout_store_delete_failed") &&
          !flag(body, "force_logout_pending") && !flag(body, "force_logout_ok"));
    na_json_free(body);
    CHECK(CloseHandle(block_delete));
    CHECK(na_pf_file_delete(f.app->session_path));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-stale_session"));
}

#ifdef NA_TEST_FILE_READ_WRAP
static const char* edit_during_read;
static const char edit_text[] =
    "{\"revision\":5,\"client_id\":\"fixture-client\",\"username\":\"edited-outside-web\",\"log_lv\":0}";

bool __real_na_pf_file_read(const char* path, size_t limit, char** out, size_t* out_len);

bool __wrap_na_pf_file_read(const char* path, size_t limit, char** out, size_t* out_len)
{
    const bool ok = __real_na_pf_file_read(path, limit, out, out_len);
    if (ok && edit_during_read != NULL && strcmp(path, edit_during_read) == 0) {
        edit_during_read = NULL;
        CHECK(na_pf_file_replace(path, edit_text, sizeof(edit_text) - 1));
    }
    return ok;
}
#endif

static void config_snapshot(struct fixture* f, struct response* r)
{
    /* The same load that supplies the save base must persist the missing client ID. */
    CHECK(na_pf_file_replace(f->config, TWO_ACCOUNTS, strlen(TWO_ACCOUNTS)));
    p3_post(f->server, "/api/v2/config",
            "{\"revision\":4,\"account_id\":\"a\",\"password_action\":\"keep\"}", r);
    CHECK(r->status == 200);
    projection(r, 5, true, "a");
#ifdef NA_TEST_FILE_READ_WRAP
    edit_during_read = f->config;
    p3_post(f->server, "/api/v2/config",
            "{\"revision\":5,\"account_id\":\"a\",\"password_action\":\"keep\",\"set\":{\"log_lv\":1}}", r);
    CHECK(r->status == 409 && edit_during_read == NULL);
    char* disk;
    size_t len;
    CHECK(na_pf_file_read(f->config, 32768, &disk, &len));
    CHECK(len == sizeof(edit_text) - 1 && memcmp(disk, edit_text, len) == 0);
    free(disk);
#endif
}

/* Cross-site requests must not reach the local API. */
static void origin_guard(struct fixture* f, struct response* r)
{
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: evil.example\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\n"
                           "Origin: http://evil.example\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "POST /api/connect HTTP/1.1\r\nHost: localhost\r\n"
                           "Origin: http://evil.example\r\nContent-Type: application/json\r\n"
                           "Content-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "POST /api/connect HTTP/1.1\r\nHost: localhost\r\n"
                           "Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 403);
    /* The page served from the request authority stays allowed. */
    p3_exchange(f->server, "POST /api/connect HTTP/1.1\r\nHost: localhost\r\n"
                           "Origin: http://localhost\r\nContent-Type: application/json\r\n"
                           "Content-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 204 || r->status == 409);
    /* A malformed header value is rejected by the parser. */
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\nX-Junk: a\nb\r\n\r\n", r);
    CHECK(r->status == 400);
}


static void header_policy(struct fixture* f, struct response* r)
{
    const char* const bad[] = {
        "GET /api/status/sys HTTP/1.1\r\n\r\n",
        "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\nHOST: localhost\r\n\r\n",
        "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\norigin: http://localhost\r\n\r\n",
        "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\ncontent-type: application/json\r\n\r\n"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        p3_exchange(f->server, bad[i], r);
        CHECK(r->status == 400);
    }
}

static void request_policy(struct fixture* f, struct response* r)
{
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: localhost \t \t\r\n"
                           "Origin: http://localhost \t \t\r\n\r\n", r);
    CHECK(r->status == 200);
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: localhost:8888\r\n"
                           "Origin: http://localhost:8889\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "POST /api/applyConfigs HTTP/1.1\r\nHost: localhost\r\n"
                           "Content-Type: APPLICATION/JSON; charset=\"utf-8\" \t \r\n"
                           "Content-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 400);
    p3_exchange(f->server, "POST /api/applyConfigs HTTP/1.1\r\nHost: localhost\r\n"
                           "Content-Type: application/jsonx\r\nContent-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "POST /api/applyConfigs HTTP/1.1\r\nHost: localhost\r\n"
                           "Content-Type: application/json;\r\nContent-Length: 2\r\n\r\n{}", r);
    CHECK(r->status == 403);
    p3_post(f->server, "/api/v2/config", "", r);
    CHECK(r->status == 400);
    const na_http_request_in_t empty[] = {{0}, {.body = ""}, {.body_len = 1}};
    for (size_t i = 0; i < sizeof(empty) / sizeof(*empty); ++i) CHECK(na_web_parse_body(&empty[i]) == NULL);
}

static void external_guard(struct fixture* f, struct response* r)
{
    f->app->active.web_external_acc = true;
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: external.example\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "GET /api/status/sys HTTP/1.1\r\nHost: localhost\r\n"
                           "Origin: http://external.example\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, "GET / HTTP/1.1\r\nHost: external.example\r\n\r\n", r);
    CHECK(r->status == 403);
    p3_exchange(f->server, GET("/"), r);
    CHECK(r->status == 200);
}

static void static_private(struct fixture* f, struct response* r)
{
    CHECK(CreateDirectoryW(L"p3-static-private", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(CreateDirectoryW(L"p3-static-private/assets", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    f->app->portal_root = "p3-static-private";
    const char* const files[] = {"config.json", "session.json", "netauth.log", "netauth.log.1", "config.json.na-tmp-1"};
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        char request[160], file[160];
        snprintf(file, sizeof(file), "p3-static-private/assets/%s", files[i]);
        CHECK(na_pf_file_replace(file, "fixture", 7));
        snprintf(request, sizeof(request), "GET /assets/%s HTTP/1.1\r\nHost: localhost\r\n\r\n", files[i]);
        p3_exchange(f->server, request, r);
        CHECK(r->status == 404);
        CHECK(na_pf_file_delete(file));
    }
    CHECK(CreateHardLinkW(L"p3-static-private/assets/public.json", L"p3-api-static_private.json", NULL));
    p3_exchange(f->server, GET("/assets/public.json"), r);
    CHECK(r->status == 404);
    CHECK(DeleteFileW(L"p3-static-private/assets/public.json"));
    CHECK(RemoveDirectoryW(L"p3-static-private/assets"));
    CHECK(RemoveDirectoryW(L"p3-static-private"));
}

/* A disabled client must refuse manual authentication instead of starting a session. */
static void disabled_command(struct fixture* f, struct response* r)
{
    p3_post(f->server, "/api/connect", "{}", r);
    CHECK(r->status == 409);
    CHECK(strstr(r->body, "认证已停用") != NULL && strstr(r->body, "request_refused") != NULL);
    CHECK(f->app->engine.pending == NA_COMMAND_NONE);
    p3_post(f->server, "/api/restartAuth", "{}", r);
    CHECK(r->status == 409 && f->app->engine.pending == NA_COMMAND_NONE);
    post_empty(f, "/api/disconnect", "{}", r);
}

static void apply(struct fixture* f, struct response* r)
{
    na_http_server_t* spare = na_http_server_open(0);
    CHECK(spare != NULL);
    const uint16_t port = na_http_server_port(spare);
    char patch[256];
    snprintf(patch, sizeof(patch), "{\"revision\":4,\"account_id\":\"a\",\"set\":{\"enabled\":true,\"web_port\":%u},"
             "\"account_set\":{},\"password_action\":\"keep\"}", (unsigned)port);
    p3_post(f->server, "/api/v2/config", patch, r);
    CHECK(r->status == 200 && !f->app->active.enabled);
    p3_exchange(f->server, GET("/api/status/sys"), r);
    na_json_t* pending = json(r);
    CHECK(flag(pending, "restart_pending"));
    na_json_free(pending);
    const uint16_t old_port = na_http_server_port(f->server);
    p3_post(f->server, "/api/applyConfigs", "{\"apply\":true}", r);
    CHECK(r->status == 409 && !f->app->apply_pending);
    CHECK(na_http_server_port(f->server) == old_port);
    na_http_server_close(spare);
    post_empty(f, "/api/applyConfigs", "{\"apply\":true}", r);
    f->fake.code = 204;
    na_web_tick(f->app);
    CHECK(f->app->active.enabled && f->app->engine.status == NA_ENGINE_OPEN);
    CHECK(na_http_server_port(f->server) == port);
    p3_exchange(f->server, GET("/api/status/sys"), r);
    pending = json(r);
    CHECK(!flag(pending, "restart_pending"));
    na_json_free(pending);
    p3_exchange(f->server, GET("/api/status/online"), r);
    CHECK(r->status == 204);
}

static void campus_reply(char* out, size_t cap, const char* xml)
{
    char* encoded = na_hunan_encrypt_hex(xml, strlen(xml));
    CHECK(encoded != NULL);
    const int n = snprintf(out, cap, "HTTP/1.1 200 OK\r\nError-Code: 0\r\nContent-Length: %zu\r\n\r\n%s",
                           strlen(encoded), encoded);
    free(encoded);
    CHECK(n > 0 && (size_t)n < cap);
}

static SOCKET bind_rn(uint16_t* port)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(receiver != INVALID_SOCKET);
    const int timeout = 1000;
    CHECK(setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout)) == 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int length = sizeof(address);
    CHECK(bind(receiver, (const struct sockaddr*)&address, length) == 0);
    CHECK(getsockname(receiver, (struct sockaddr*)&address, &length) == 0);
    *port = ntohs(address.sin_port);
    return receiver;
}

static void check_rn(SOCKET receiver)
{
    const unsigned char expected[] = {
        0x10,0,1,1,0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    unsigned char buffer[64];
    struct sockaddr_in source;
    int length = sizeof(source);
    const int n = recvfrom(receiver, (char*)buffer, sizeof(buffer), 0, (struct sockaddr*)&source, &length);
    CHECK(n == (int)sizeof(expected) && memcmp(buffer, expected, sizeof(expected)) == 0);
    CHECK(source.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    closesocket(receiver);
    WSACleanup();
}

static void poll_waiting_http(void* ctx)
{
    na_http_server_poll(ctx);
}

static void wait_pump(const char* root)
{
    const struct stub_reply delayed = {
        .method_target = "GET /generate_204 ", .response = "HTTP/1.1 204 No Content\r\n\r\n",
        .split_at = 1, .delay_ms = 250
    };
    uint16_t port;
    struct stub_server* upstream = stub_start(&delayed, 1, &port);
    struct fixture f = {0};
    struct response r;
    start(&f, root, "wait_pump", port, "{\"log_lv\":0,\"conn_timeout\":1}");
    na_engine_command(&f.app->engine, NA_COMMAND_CONNECT);

    SOCKET client = p3_client(f.server);
    p3_send(client, GET("/api/status/auth"));
    na_win32_set_wait_pump(poll_waiting_http, f.server, 50);
    na_web_tick(f.app);
    na_win32_set_wait_pump(NULL, NULL, 0);
    p3_read(client, &r);
    CHECK(r.status == 200);
    na_json_t* response = json(&r);
    CHECK(flag(na_json_get(response, "network"), "stale"));
    na_json_free(response);
    p3_exchange(f.server, GET("/api/status/online"), &r);
    CHECK(r.status == 204);
    stub_finish(upstream);
    finish(&f);
}

static void force_logout_wait(const char* root)
{
    const struct stub_reply delayed = {
        .method_target = "POST /term ", .response = "HTTP/1.1 200 OK\r\nError-Code: 0\r\n\r\n",
        .split_at = 1, .delay_ms = 300
    };
    uint16_t port;
    struct stub_server* upstream = stub_start(&delayed, 1, &port);
    struct fixture f = {0};
    struct response r;
    start(&f, root, "force_logout_wait", port, "{\"log_lv\":0,\"op_timeout\":1}");
    f.app->engine.session = (na_session_t){
        .ticket = TICKET, .link = {.ipv4 = LOCAL}, .term = {.host = LOCAL, .port = port, .target = "/term"}
    };
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202 && f.app->force_logout_pending);
    SOCKET client = p3_client(f.server);
    p3_send(client, GET("/api/status/auth"));
    na_win32_set_wait_pump(poll_waiting_http, f.server, 20);
    na_web_tick(f.app);
    na_win32_set_wait_pump(NULL, NULL, 0);
    p3_read(client, &r);
    CHECK(r.status == 200);
    na_json_t* body = json(&r);
    CHECK(flag(body, "force_logout_pending") && !flag(body, "force_logout_ok"));
    na_json_free(body);
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    body = json(&r);
    CHECK(!flag(body, "force_logout_pending") && flag(body, "force_logout_ok"));
    na_json_free(body);
    stub_finish(upstream);
    finish(&f);
}

static void end_to_end(const char* root)
{
    char ticket[1024], auth_reply[1024];
    campus_reply(ticket, sizeof(ticket),
        "<response><ticket>00112233445566778899aabbccddeeff</ticket><expire>3600</expire></response>");
    campus_reply(auth_reply, sizeof(auth_reply),
        "<response><keep-url>/keep.cgi</keep-url><term-url>/term.cgi</term-url></response>");
    const struct stub_reply script[] = {
        {.method_target = "GET /generate_204 ", .response = "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"},
        {.method_target = "POST /ticket.cgi?wlanuserip=" LOCAL "&mscgip=" LOCAL "&wlanusermac=aabbccddeeff ",
         .response = ticket},
        {.method_target = "POST /auth.cgi ", .response = auth_reply},
        {.method_target = "POST /state.cgi ", .response = "HTTP/1.1 200 OK\r\nError-Code: 0\r\n\r\n"},
        {.method_target = "GET /generate_204 ", .response = "HTTP/1.1 204 No Content\r\n\r\n"},
        {.method_target = "POST /term.cgi ", .response = "HTTP/1.1 200 OK\r\nError-Code: 0\r\n\r\n"}
    };
    uint16_t port;
    struct stub_server* campus = stub_start(script, sizeof(script) / sizeof(*script), &port);
    char cfg[256];
    snprintf(cfg, sizeof(cfg), "{\"username\":\"loopback\",\"password\":\"fixture\",\"portal\":\"" LOCAL "\","
             "\"portal_port\":%u,\"mscgip\":\"" LOCAL "\",\"log_lv\":0,\"conn_timeout\":1,\"op_timeout\":1}", (unsigned)port);
    struct fixture f = {0};
    struct response r;
    SOCKET receiver = bind_rn(&f.rn_port);
    start(&f, root, "e2e", port, cfg);
    na_engine_command(&f.app->engine, NA_COMMAND_CONNECT);
    na_web_tick(f.app);
    check_rn(receiver);
    auth(&f, &r, true, "up");
    f.fake.now = NA_STATE_INTERVAL_MS;
    na_web_tick(f.app);
    auth(&f, &r, true, "up");
    post_empty(&f, "/api/disconnect", "{}", &r);
    na_web_tick(f.app);
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    na_json_t* body = json(&r);
    CHECK(flag(body, "offline") && flag(body, "logout_attempted") && flag(body, "logout_confirmed"));
    CHECK(!flag(body, "status") && !flag(body, "logout_pending"));
    na_json_free(body);
    stub_finish(campus);
    finish(&f);
}

static void empty_credentials(const char* root)
{
    struct fixture f = {.fake.code = 302};
    struct response r;
    const char* log_file = "p4-empty-logs/netauth.log";
    remove(log_file);
    start(&f, root, "empty_credentials", 0,
          "{\"enabled\":true,\"username\":\"fixture-user\",\"log_dir\":\"p4-empty-logs\"}");
    na_web_tick(f.app);
    p3_exchange(f.server, GET("/api/status/sys"), &r);
    na_json_t* body = json(&r);
    CHECK(flag(body, "program_enabled") && !flag(body, "configured"));
    na_json_free(body);

    p3_exchange(f.server, "POST /api/connect HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n", &r);
    CHECK(r.status == 204);
    na_web_tick(f.app);
    const char staged[] = "{\"enabled\":true,\"password\":\"fixture-pass\",\"log_dir\":\"p4-empty-logs\"}";
    CHECK(na_pf_file_replace(f.config, staged, sizeof(staged) - 1));
    p3_exchange(f.server, "POST /api/applyConfigs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"apply\":true}", &r);
    CHECK(r.status == 204);
    na_web_tick(f.app);
    f.fake.now = 60000;
    na_web_tick(f.app);
    CHECK(f.app->engine.status == NA_ENGINE_IDLE && f.fake.probes == 0 && f.fake.rn == 0);
    p3_exchange(f.server, GET("/api/status/sys"), &r);
    body = json(&r);
    CHECK(flag(body, "program_enabled") && !flag(body, "configured"));
    na_json_free(body);

    p3_exchange(f.server, GET("/api/logs?file=netauth.log"), &r);
    CHECK(r.status == 200);
    const char* const warning = "尚未填写账号或密码";
    const char* first = strstr(r.body, warning);
    CHECK(first != NULL && strstr(first + strlen(warning), warning) == NULL);
    CHECK(strstr(r.body, "运行状态 | 认证：等待配置 | 联网：待确认") != NULL);
    CHECK(strstr(r.body, "fixture-pass") == NULL);
    finish(&f);
    remove(log_file);
}

static void apply_delete_fail(const char* root)
{
    struct fixture f = {0};
    struct response r;
    const char* store = "p3-api-apply_delete_fail/session.json";
    const char* log_file = "p3-api-apply_delete_fail/netauth.log";
    const char* cfg = "{\"revision\":4,\"log_lv\":4,\"log_dir\":\"p3-api-apply_delete_fail\","
                      "\"enabled\":true,\"username\":\"fixture\",\"password\":\"fixture-pass\","
                      "\"portal\":\"" LOCAL "\",\"portal_port\":1234}";
    CHECK(CreateDirectoryW(L"p3-api-apply_delete_fail", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store));
    remove(log_file);
    start(&f, root, "apply_delete_fail/config", 0, cfg);
    f.app->engine.pending = NA_COMMAND_NONE;
    f.transport.post = fake_term;
    f.fake.term_status = 200;
    f.fake.resolved_index = f.fake.expected_term_index = 42;
    const na_session_t session = {
        .ticket = TICKET, .link = {.ipv4 = "192.0.2.42", .mac = "aabbccddeeff", .interface_index = 42},
        .portal_base = {.host = LOCAL, .port = 1234, .target = "/"},
        .term = {.host = LOCAL, .port = 1234, .target = "/term"},
        .state = {.host = LOCAL, .port = 1234, .target = "/state"},
        .keep = {.host = LOCAL, .port = 1234, .target = "/keep"}
    };
    f.app->engine.session = session;
    f.app->engine.status = NA_ENGINE_ONLINE;
    f.app->engine.keep_due_ms = 100000;
    f.app->engine.state_due_ms = 10000;
    CHECK(na_session_store_write(f.app->session_path, &session, &f.app->active));

    /* Hold session.json without FILE_SHARE_DELETE so logout is confirmed but store deletion fails. */
    HANDLE block_delete = CreateFileW(L"p3-api-apply_delete_fail/session.json", GENERIC_READ,
                                      FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(block_delete != INVALID_HANDLE_VALUE);

    char patch[256];
    snprintf(patch, sizeof(patch),
             "{\"revision\":4,\"account_id\":\"%s\",\"set\":{\"conn_timeout\":9},"
             "\"account_set\":{},\"password_action\":\"keep\"}", f.app->saved.selected_account_id);
    p3_post(f.server, "/api/v2/config", patch, &r);
    CHECK(r.status == 200);
    post_empty(&f, "/api/applyConfigs", "{\"apply\":true}", &r);
    CHECK(f.app->apply_pending);
    na_web_tick(f.app);

    CHECK(f.fake.terms == 1 && !f.app->apply_pending);
    CHECK(f.app->engine.term_status == NA_TERM_CONFIRMED && f.app->engine.logout_store_delete_failed);
    CHECK(f.app->engine.session.ticket[0] == '\0' && f.app->engine.status == NA_ENGINE_MANUAL);
    CHECK(f.app->active.revision == 4 && f.app->active.conn_timeout != 9);
    na_session_record_t disk;
    CHECK(na_session_store_read(f.app->session_path, &f.app->active, &disk));
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    na_json_t* body = json(&r);
    CHECK(!flag(body, "status") && flag(body, "logout_confirmed") && flag(body, "logout_pending"));
    na_json_free(body);
    p3_exchange(f.server, GET("/api/logs?file=netauth.log"), &r);
    CHECK(r.status == 200 && strstr(r.body, "配置应用失败") != NULL && strstr(r.body, "session.json") != NULL);

    /* Once the lock releases, 强制注销 can retry deletion using the retained store. */
    CHECK(CloseHandle(block_delete));
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202);
    na_web_tick(f.app);
    CHECK(f.fake.terms == 2 && !na_session_store_read(f.app->session_path, &f.app->active, &disk));
    p3_exchange(f.server, GET("/api/status/auth"), &r);
    body = json(&r);
    CHECK(flag(body, "force_logout_ok") && !flag(body, "logout_pending"));
    na_json_free(body);
    finish(&f);
    remove(log_file);
    CHECK(RemoveDirectoryW(L"p3-api-apply_delete_fail"));
}

static void check_auth_probe(struct fixture* f, struct response* r, bool expected_status,
                             const char* expected_internet, const char* expected_probe,
                             bool expected_stale, int expected_online_http)
{
    p3_exchange(f->server, GET("/api/status/auth"), r);
    CHECK(r->status == 200);
    na_json_t* body = json(r);
    CHECK(flag(body, "status") == expected_status);
    CHECK(strcmp(string(body, "probe"), expected_probe) == 0);
    const na_json_t* network = na_json_get(body, "network");
    CHECK(strcmp(string(network, "internet"), expected_internet) == 0);
    CHECK(strcmp(string(network, "probe"), expected_probe) == 0);
    CHECK(flag(network, "stale") == expected_stale);
    na_json_free(body);
    p3_exchange(f->server, GET("/api/status/online"), r);
    CHECK(r->status == expected_online_http && r->body_len == 0);
}

static void probe_classification(struct fixture* f, struct response* r)
{
    na_engine_t* e = &f->app->engine;
    e->pending = NA_COMMAND_NONE;

    /* 1. Initial unseen probe stays stale/down. */
    check_auth_probe(f, r, false, "down", "stale", true, 503);

    /* 2. ONLINE + fresh keep ok + probe timeout => internet 'up', probe 'timeout'. */
    f->fake.now = 10000;
    e->status = NA_ENGINE_ONLINE;
    e->generation = 1;
    e->keep_due_ms = f->fake.now + NA_KEEP_INTERVAL_MS;
    e->state_due_ms = UINT64_MAX;
    e->last_keep_ok_ms = f->fake.now;
    e->keep_ok_seen = true;
    f->app->online_generation = 1;
    f->app->online_probe_seen = true;
    f->app->online_probe = NA_PORTAL_TIMEOUT;
    f->app->online_probe_at = f->fake.now;
    check_auth_probe(f, r, true, "up", "timeout", false, 204);

    /* 3. ONLINE + fresh keep ok + probe failed => internet 'up', probe 'failed'. */
    f->app->online_probe = NA_PORTAL_FAILED;
    check_auth_probe(f, r, true, "up", "failed", false, 204);

    /* 4. ONLINE + live session + probe AUTH => internet 'up', probe 'ok' (session wins). */
    f->app->online_probe = NA_PORTAL_AUTH;
    check_auth_probe(f, r, true, "up", "ok", false, 204);

    /* 5. ONLINE na_web_tick timeout schedules 2 s retry and keeps ONLINE + internet 'up'. */
    f->fake.probe_timeout = true;
    f->app->online_probe_due = f->fake.now;
    na_web_tick(f->app);
    CHECK(e->status == NA_ENGINE_ONLINE && f->app->online_probe == NA_PORTAL_TIMEOUT);
    CHECK(f->app->online_probe_due == f->fake.now + NA_PROBE_TIMEOUT_RETRY_MS);
    check_auth_probe(f, r, true, "up", "timeout", false, 204);
    f->fake.probe_timeout = false;

    /* 6. Stale probe while ONLINE stays stale/down (stale case unchanged). */
    f->fake.now += 2u * NA_STATE_INTERVAL_MS;
    check_auth_probe(f, r, true, "down", "stale", true, 503);

    /* 7. Offline + probe timeout => internet 'down', probe 'timeout'. */
    e->status = NA_ENGINE_PROBING;
    f->app->online_probe_seen = false;
    e->probe_seen = true;
    e->last_probe = NA_PORTAL_TIMEOUT;
    e->probe_at_ms = f->fake.now;
    check_auth_probe(f, r, false, "down", "timeout", false, 503);

    /* 8. Offline + probe AUTH => internet 'captive', probe 'ok'. */
    e->last_probe = NA_PORTAL_AUTH;
    check_auth_probe(f, r, false, "captive", "ok", false, 302);

    /* 9. Offline + expired probe => stale/down. */
    f->fake.now += 2u * NA_STATE_INTERVAL_MS;
    check_auth_probe(f, r, false, "down", "stale", true, 503);
}

struct api_fb_mock {
    na_http_io_t primary_io;
    na_http_io_t fallback_io;
    long fallback_status;
    const char* fallback_location;
    unsigned fallback_calls;
};

static na_http_io_t api_fb_get_bound(void* ctx, const na_url_t* url, const char* source,
                                     unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    CHECK(source != NULL && strcmp(source, LOCAL) == 0 && index == 77 && timeout > 0);
    struct api_fb_mock* m = ctx;
    if (strcmp(url->host, "connect.rom.miui.com") == 0) return m->primary_io;
    ++m->fallback_calls;
    if (m->fallback_io == NA_HTTP_RECEIVED) {
        r->status = m->fallback_status;
        if (m->fallback_location != NULL) strcpy(r->location, m->fallback_location);
    }
    return m->fallback_io;
}

static void probe_fallback(struct fixture* f, struct response* r)
{
    na_engine_t* e = &f->app->engine;
    e->pending = NA_COMMAND_NONE;
    CHECK(na_url_parse(NA_DEFAULT_PROBE_URL, NULL, &e->probe));

    struct api_fb_mock m = {.primary_io = NA_HTTP_TIMEOUT, .fallback_io = NA_HTTP_RECEIVED, .fallback_status = 200};
    na_transport_t fb_transport = f->transport;
    fb_transport.ctx = &m;
    fb_transport.get = NULL;
    fb_transport.get_bound = api_fb_get_bound;
    fb_transport.post = fake_ticket_failure;
    e->flow.transport = &fb_transport;

    /* 1. Offline + primary timeout + fallback 200 => probe 'ok', internet 'up'. */
    f->fake.now = 1000;
    post_empty(f, "/api/connect", "{}", r);
    na_web_tick(f->app);
    CHECK(m.fallback_calls == 1 && e->status == NA_ENGINE_OPEN && e->probe_timeout_streak == 0);
    check_auth_probe(f, r, false, "up", "ok", false, 204);

    /* 2. Offline + primary timeout + fallback 302 to configured portal => probe 'ok', internet 'captive'. */
    m.fallback_status = 302;
    m.fallback_location = "http://175.12.104.1:10001/index.cgi?wlanuserip=127.0.0.1";
    f->fake.now += NA_STATE_INTERVAL_MS;
    na_web_tick(f->app);
    CHECK(e->last_probe == NA_PORTAL_AUTH);
    check_auth_probe(f, r, false, "captive", "ok", false, 302);

    /* 3. Online + live session + primary timeout + fallback 301 => probe 'ok', internet 'up'. */
    e->status = NA_ENGINE_ONLINE;
    e->generation = 1;
    e->keep_due_ms = f->fake.now + NA_KEEP_INTERVAL_MS;
    e->state_due_ms = UINT64_MAX;
    e->last_keep_ok_ms = f->fake.now;
    e->keep_ok_seen = true;
    f->app->online_generation = 1;
    f->app->online_probe_due = f->fake.now;
    m.fallback_status = 301;
    m.fallback_location = "https://223.5.5.5/";
    na_web_tick(f->app);
    CHECK(f->app->online_probe == NA_PORTAL_OPEN && e->probe_timeout_streak == 0);
    check_auth_probe(f, r, true, "up", "ok", false, 204);

    /* 4. Online + live session + all fallbacks timeout => probe 'timeout', internet 'up'. */
    m.fallback_io = NA_HTTP_TIMEOUT;
    f->fake.now += NA_STATE_INTERVAL_MS;
    na_web_tick(f->app);
    CHECK(f->app->online_probe == NA_PORTAL_TIMEOUT && e->probe_timeout_streak == 1);
    check_auth_probe(f, r, true, "up", "timeout", false, 204);

    /* 5. Online + live session + primary FAILED + all fallbacks fail => probe 'failed', internet 'up'. */
    m.primary_io = NA_HTTP_FAILED;
    m.fallback_io = NA_HTTP_FAILED;
    f->fake.now += NA_PROBE_TIMEOUT_RETRY_MS;
    na_web_tick(f->app);
    CHECK(f->app->online_probe == NA_PORTAL_FAILED);
    check_auth_probe(f, r, true, "up", "failed", false, 204);

    /* 6. Stale after 2 * NA_STATE_INTERVAL_MS => probe 'stale'. */
    f->fake.now += 2u * NA_STATE_INTERVAL_MS;
    check_auth_probe(f, r, true, "down", "stale", true, 503);
}

struct cleanup_fake {
    na_http_io_t term_io;
    long term_status;
    int term_code;
    bool term_code_valid;
    unsigned term_calls;
    unsigned unbound_term_calls;
    uint32_t last_term_timeout;
    unsigned ticket_calls;
    unsigned auth_calls;
    unsigned rn_calls;
    unsigned probe_calls;
};

static na_http_io_t cleanup_fake_get_bound(void* ctx, const na_url_t* url, const char* source,
                                           unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    CHECK(url != NULL && source != NULL && index == 77 && timeout > 0);
    struct cleanup_fake* m = ctx;
    ++m->probe_calls;
    r->status = 302;
    strcpy(r->location, "http://" LOCAL ":1234/login");
    return NA_HTTP_RECEIVED;
}

static bool cleanup_fake_udp(void* ctx, const char* host, uint16_t port, const char* source,
                             unsigned index, const void* data, size_t len, uint32_t timeout)
{
    CHECK(host != NULL && port == 9000 && source != NULL && index == 77 && data != NULL && len == 20 && timeout > 0);
    ++((struct cleanup_fake*)ctx)->rn_calls;
    return true;
}

static na_http_io_t cleanup_fake_post(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    struct cleanup_fake* m = ctx;
    if (strncmp(q->target, "/ticket.cgi?", 12) == 0) {
        ++m->ticket_calls;
        static const char xml[] =
            "<response><ticket>00112233445566778899aabbccddeeff</ticket><expire>3600</expire></response>";
        r->body = na_hunan_encrypt_hex(xml, sizeof(xml) - 1);
        CHECK(r->body != NULL);
        r->body_len = strlen(r->body);
        r->status = 200;
        r->error_code_valid = true;
        r->error_code = 0;
        return NA_HTTP_RECEIVED;
    }
    if (strcmp(q->target, "/auth.cgi") == 0) {
        ++m->auth_calls;
        static const char xml[] =
            "<response><keep-url>/keep.cgi</keep-url><term-url>/term.cgi</term-url></response>";
        r->body = na_hunan_encrypt_hex(xml, sizeof(xml) - 1);
        CHECK(r->body != NULL);
        r->body_len = strlen(r->body);
        r->status = 200;
        r->error_code_valid = true;
        r->error_code = 0;
        return NA_HTTP_RECEIVED;
    }
    CHECK(strcmp(q->target, "/term") == 0);
    ++m->term_calls;
    if (q->source_ipv4 == NULL && q->interface_index == 0) ++m->unbound_term_calls;
    m->last_term_timeout = q->timeout_ms;
    if (m->term_io == NA_HTTP_RECEIVED) {
        r->status = m->term_status;
        r->error_code_valid = m->term_code_valid;
        r->error_code = m->term_code;
    }
    return m->term_io;
}

static na_session_t leftover_session(void)
{
    return (na_session_t){
        .ticket = "11223344556677889900aabbccddeeff",
        .link = {.ipv4 = "192.0.2.42", .mac = "aabbccddeeff", .interface_index = 42},
        .portal_base = {.host = LOCAL, .port = 1234, .target = "/"},
        .term = {.host = LOCAL, .port = 1234, .target = "/term"},
        .state = {.host = LOCAL, .port = 1234, .target = "/state"},
        .keep = {.host = LOCAL, .port = 1234, .target = "/keep"}
    };
}

static void write_leftover_record(const char* config_path, const char* cfg_json,
                                  const char* store_path, bool expired)
{
    CHECK(na_pf_file_replace(config_path, cfg_json, strlen(cfg_json)));
    struct na_config loaded = {0};
    CHECK(na_config_load(config_path, &loaded, NULL, 0));
    const na_session_t session = leftover_session();
    CHECK(na_session_store_write(store_path, &session, &loaded));
    if (expired) {
        char* raw;
        size_t len;
        CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
        char* saved_at = strstr(raw, "\"saved_at\":");
        CHECK(saved_at != NULL);
        saved_at += strlen("\"saved_at\":");
        strcpy(saved_at, "1}\n");
        CHECK(na_pf_file_replace_private(store_path, raw, strlen(raw)));
        free(raw);
    }
}

static void bind_cleanup_mock(struct fixture* f, struct cleanup_fake* m, na_transport_t* out)
{
    *out = f->transport;
    out->ctx = m;
    out->get = NULL;
    out->get_bound = cleanup_fake_get_bound;
    out->post = cleanup_fake_post;
    out->udp = cleanup_fake_udp;
    f->app->engine.flow.transport = out;
}

/* 1. Startup cleanup pending + CONNECT => engine step still runs and login flow records AUTH. */
static void cleanup_connect_unblocked(const char* root)
{
    const char* dir = "p3-api-cleanup_connect_unblocked";
    const char* cfg_path = "p3-api-cleanup_connect_unblocked/config.json";
    const char* store_path = "p3-api-cleanup_connect_unblocked/session.json";
    CHECK(CreateDirectoryW(L"p3-api-cleanup_connect_unblocked", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-connect\",\"enabled\":true,\"log_lv\":0,"
        "\"username\":\"fixture-user\",\"password\":\"fixture-pass\","
        "\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"op_timeout\":20}";
    write_leftover_record(cfg_path, cfg_json, store_path, false);

    struct fixture f = {.fake.resolved_index = 84};
    start(&f, root, "cleanup_connect_unblocked/config", 0, NULL);
    CHECK(f.app->cleanup_pending && f.app->engine.pending == NA_COMMAND_CONNECT);
    struct cleanup_fake m = {.term_io = NA_HTTP_TIMEOUT};
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);

    na_web_tick(f.app);
    CHECK(!f.app->cleanup_pending && m.term_calls == 0 && m.auth_calls == 1);
    CHECK(f.app->engine.status == NA_ENGINE_ONLINE);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
    CHECK(strstr(raw, "00112233445566778899aabbccddeeff") != NULL);
    free(raw);

    /* Also verify POST /api/connect abandons an in-backoff cleanup_pending immediately. */
    struct response r;
    f.app->engine.status = NA_ENGINE_IDLE;
    f.app->engine.session = (na_session_t){0};
    f.app->cleanup_pending = true;
    f.app->cleanup_due_ms = 5000;
    post_empty(&f, "/api/connect", "{}", &r);
    CHECK(!f.app->cleanup_pending && f.app->engine.pending == NA_COMMAND_CONNECT);
    na_web_tick(f.app);
    CHECK(m.auth_calls == 2 && m.term_calls == 0 && f.app->engine.status == NA_ENGINE_ONLINE);

    CHECK(na_pf_file_delete(store_path));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-cleanup_connect_unblocked"));
    (void)dir;
}

/* 2. Record older than 24 h => deleted at startup with no transport call and expected log. */
static void cleanup_expired_24h(const char* root)
{
    const char* cfg_path = "p3-api-cleanup_expired_24h/config.json";
    const char* store_path = "p3-api-cleanup_expired_24h/session.json";
    const char* log_path = "p3-api-cleanup_expired_24h/netauth.log";
    CHECK(CreateDirectoryW(L"p3-api-cleanup_expired_24h", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    remove(log_path);
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-expired\",\"enabled\":false,\"log_lv\":4,"
        "\"log_dir\":\"p3-api-cleanup_expired_24h\",\"username\":\"fixture-user\","
        "\"password\":\"fixture-pass\",\"portal\":\"" LOCAL "\",\"portal_port\":1234}";
    write_leftover_record(cfg_path, cfg_json, store_path, true);

    struct fixture f = {.fake.resolved_index = 84};
    start(&f, root, "cleanup_expired_24h/config", 0, NULL);
    struct cleanup_fake m = {.term_io = NA_HTTP_RECEIVED, .term_status = 200, .term_code_valid = true, .term_code = 0};
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);
    CHECK(!f.app->cleanup_pending);
    char* raw;
    size_t len;
    CHECK(!na_pf_file_read(store_path, 32768, &raw, &len));
    na_web_tick(f.app);
    CHECK(f.fake.probes == 0 && f.fake.terms == 0 && m.term_calls == 0 && m.probe_calls == 0);

    CHECK(na_pf_file_read(log_path, 32768, &raw, &len));
    CHECK(strstr(raw, "残留记录已过期，已清理（服务端应已注销）") != NULL);
    free(raw);
    finish(&f);
    remove(log_path);
    CHECK(RemoveDirectoryW(L"p3-api-cleanup_expired_24h"));
}

/* 3. Cleanup TERM returns Error-Code 14 => file deleted, engine not forced to MANUAL. */
static void cleanup_term_14(const char* root)
{
    const char* cfg_path = "p3-api-cleanup_term_14/config.json";
    const char* store_path = "p3-api-cleanup_term_14/session.json";
    CHECK(CreateDirectoryW(L"p3-api-cleanup_term_14", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-term14\",\"enabled\":false,\"log_lv\":0,"
        "\"username\":\"fixture-user\",\"password\":\"fixture-pass\","
        "\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"op_timeout\":20}";
    write_leftover_record(cfg_path, cfg_json, store_path, false);

    struct fixture f = {.fake.resolved_index = 84};
    start(&f, root, "cleanup_term_14/config", 0, NULL);
    struct cleanup_fake m = {
        .term_io = NA_HTTP_RECEIVED, .term_status = 200, .term_code_valid = true, .term_code = 14
    };
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);

    na_web_tick(f.app);
    CHECK(m.term_calls == 1 && m.last_term_timeout == 5000u && !f.app->cleanup_pending);
    CHECK(f.app->engine.term_status == NA_TERM_CONFIRMED && f.app->engine.status == NA_ENGINE_IDLE);
    char* raw;
    size_t len;
    CHECK(!na_pf_file_read(store_path, 32768, &raw, &len));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-cleanup_term_14"));
}

/* 4. Cleanup TERM fails (timeout) => at most 2 attempts, file kept, engine still accepts and executes CONNECT. */
static void cleanup_term_timeout(const char* root)
{
    const char* cfg_path = "p3-api-cleanup_term_timeout/config.json";
    const char* store_path = "p3-api-cleanup_term_timeout/session.json";
    CHECK(CreateDirectoryW(L"p3-api-cleanup_term_timeout", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-timeout\",\"enabled\":true,\"log_lv\":0,"
        "\"username\":\"fixture-user\",\"password\":\"fixture-pass\","
        "\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"op_timeout\":20}";
    write_leftover_record(cfg_path, cfg_json, store_path, false);

    struct fixture f = {.fake.resolved_index = 84};
    start(&f, root, "cleanup_term_timeout/config", 0, NULL);
    /* Clear auto-CONNECT so startup cleanup runs first. */
    f.app->engine.pending = NA_COMMAND_NONE;
    struct cleanup_fake m = {.term_io = NA_HTTP_TIMEOUT};
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);

    na_web_tick(f.app);
    CHECK(m.term_calls == 1 && m.last_term_timeout == 5000u && f.app->cleanup_pending);
    f.fake.now = 1000;
    na_web_tick(f.app);
    CHECK(m.term_calls == 2 && !f.app->cleanup_pending);
    f.fake.now = 5000;
    na_web_tick(f.app);
    CHECK(m.term_calls == 2);
    CHECK(f.app->engine.status == NA_ENGINE_IDLE && f.app->engine.term_status == NA_TERM_UNCONFIRMED);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
    free(raw);

    struct response r;
    post_empty(&f, "/api/connect", "{}", &r);
    na_web_tick(f.app);
    CHECK(m.auth_calls == 1 && f.app->engine.status == NA_ENGINE_ONLINE);
    CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
    CHECK(strstr(raw, "00112233445566778899aabbccddeeff") != NULL);
    free(raw);

    CHECK(na_pf_file_delete(store_path));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-cleanup_term_timeout"));
}

/* 5. Force logout on unvalidatable record (mismatched IP/MAC or stale >24h) => HTTP 200 cleaned:true and file gone. */
static void force_logout_unvalidatable(const char* root)
{
    const char* cfg_path = "p3-api-force_logout_unvalidatable/config.json";
    const char* store_path = "p3-api-force_logout_unvalidatable/session.json";
    const char* log_path = "p3-api-force_logout_unvalidatable/netauth.log";
    CHECK(CreateDirectoryW(L"p3-api-force_logout_unvalidatable", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    remove(log_path);
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-unval\",\"enabled\":true,\"log_lv\":4,"
        "\"log_dir\":\"p3-api-force_logout_unvalidatable\",\"username\":\"fixture-user\","
        "\"password\":\"fixture-pass\",\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"op_timeout\":20}";
    write_leftover_record(cfg_path, cfg_json, store_path, false);

    /* Case A: unresolved IP/MAC (resolved_index == 0), best-effort TERM times out => still 200 cleaned:true. */
    struct fixture f = {.fake.resolved_index = 0};
    start(&f, root, "force_logout_unvalidatable/config", 0, NULL);
    f.app->engine.pending = NA_COMMAND_NONE;
    struct cleanup_fake m = {.term_io = NA_HTTP_TIMEOUT};
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);

    struct response r;
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 200);
    na_json_t* body = json(&r);
    CHECK(flag(body, "logged_out") && flag(body, "cleaned"));
    na_json_free(body);
    CHECK(m.term_calls == 1 && m.unbound_term_calls == 1 && m.last_term_timeout == 5000u);
    CHECK(!f.app->force_logout_pending && f.app->force_logout_ok);
    CHECK(f.app->engine.pending == NA_COMMAND_NONE && f.app->engine.status == NA_ENGINE_IDLE);
    char* raw;
    size_t len;
    CHECK(!na_pf_file_read(store_path, 32768, &raw, &len));
    CHECK(na_pf_file_read(log_path, 32768, &raw, &len));
    CHECK(strstr(raw, "本地残留记录已清理（服务端会话应已过期）") != NULL);
    free(raw);

    /* Case B: stale >24h record written on disk even with resolvable interface => 200 cleaned:true and file gone. */
    f.fake.resolved_index = 84;
    write_leftover_record(cfg_path, cfg_json, store_path, true);
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 200);
    body = json(&r);
    CHECK(flag(body, "logged_out") && flag(body, "cleaned"));
    na_json_free(body);
    CHECK(m.term_calls == 2 && m.unbound_term_calls == 2);
    CHECK(!f.app->force_logout_pending && f.app->engine.pending == NA_COMMAND_NONE &&
          f.app->engine.status == NA_ENGINE_IDLE);
    CHECK(!na_pf_file_read(store_path, 32768, &raw, &len));

    /* Subsequent CONNECT is accepted and proceeds cleanly. */
    post_empty(&f, "/api/connect", "{}", &r);
    na_web_tick(f.app);
    CHECK(m.auth_calls == 1 && f.app->engine.status == NA_ENGINE_ONLINE);

    CHECK(na_pf_file_delete(store_path));
    finish(&f);
    remove(log_path);
    CHECK(RemoveDirectoryW(L"p3-api-force_logout_unvalidatable"));
}

/* 6. Force logout where TERM is refused => file kept (409 while in flight), following CONNECT still proceeds. */
static void force_logout_refused_connect(const char* root)
{
    const char* cfg_path = "p3-api-force_logout_refused_connect/config.json";
    const char* store_path = "p3-api-force_logout_refused_connect/session.json";
    CHECK(CreateDirectoryW(L"p3-api-force_logout_refused_connect", NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(na_pf_file_delete(store_path));
    const char* cfg_json =
        "{\"revision\":1,\"client_id\":\"cid-refused\",\"enabled\":true,\"log_lv\":0,"
        "\"username\":\"fixture-user\",\"password\":\"fixture-pass\","
        "\"portal\":\"" LOCAL "\",\"portal_port\":1234,\"op_timeout\":5}";
    write_leftover_record(cfg_path, cfg_json, store_path, false);

    struct fixture f = {.fake.resolved_index = 84};
    start(&f, root, "force_logout_refused_connect/config", 0, NULL);
    f.app->engine.pending = NA_COMMAND_NONE;
    f.app->cleanup_pending = false;
    struct cleanup_fake m = {
        .term_io = NA_HTTP_RECEIVED, .term_status = 400, .term_code_valid = false, .term_code = NA_CODE_MISSING
    };
    na_transport_t tr;
    bind_cleanup_mock(&f, &m, &tr);

    struct response r;
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 202 && f.app->force_logout_pending);
    p3_post(f.server, FORCE_LOGOUT, "{}", &r);
    CHECK(r.status == 409);

    na_web_tick(f.app);
    CHECK(m.term_calls == 1 && f.app->force_logout_pending);
    f.fake.now = 1000;
    na_web_tick(f.app);
    CHECK(m.term_calls == 2 && f.app->force_logout_pending);
    f.fake.now = 3000;
    na_web_tick(f.app);
    CHECK(m.term_calls == 3 && !f.app->force_logout_pending && !f.app->force_logout_ok);
    CHECK(f.app->engine.pending == NA_COMMAND_NONE);

    char* raw;
    size_t len;
    CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
    free(raw);

    /* Following CONNECT must NOT be blocked by the kept session.json or failed force logout. */
    post_empty(&f, "/api/connect", "{}", &r);
    na_web_tick(f.app);
    CHECK(m.auth_calls == 1 && f.app->engine.status == NA_ENGINE_ONLINE);
    CHECK(na_pf_file_read(store_path, 32768, &raw, &len));
    CHECK(strstr(raw, "00112233445566778899aabbccddeeff") != NULL);
    free(raw);

    CHECK(na_pf_file_delete(store_path));
    finish(&f);
    CHECK(RemoveDirectoryW(L"p3-api-force_logout_refused_connect"));
}

int main(int argc, char** argv)
{
    CHECK(argc == 3);
    const char* name = argv[1];
    if (strcmp(name, "cleanup_connect_unblocked") == 0) {
        cleanup_connect_unblocked(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "cleanup_expired_24h") == 0) {
        cleanup_expired_24h(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "cleanup_term_14") == 0) {
        cleanup_term_14(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "cleanup_term_timeout") == 0) {
        cleanup_term_timeout(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "force_logout_unvalidatable") == 0) {
        force_logout_unvalidatable(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "force_logout_refused_connect") == 0) {
        force_logout_refused_connect(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "apply_delete_fail") == 0) {
        apply_delete_fail(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "stale_session") == 0) {
        stale_session(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "force_logout_wait") == 0) {
        force_logout_wait(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "force_logout") == 0) {
        force_logout(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "empty_credentials") == 0) {
        empty_credentials(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "wait_pump") == 0) {
        wait_pump(argv[2]);
        return EXIT_SUCCESS;
    }
    if (strcmp(name, "e2e") == 0) {
        end_to_end(argv[2]);
        return EXIT_SUCCESS;
    }
    struct fixture f = {0};
    struct response r;
    const char* cfg = strcmp(name, "logs") == 0 ? "{\"log_dir\":\"p3-logs\"}" :
                      strcmp(name, "online") == 0 ? ONLINE_FIXTURE :
                      strcmp(name, "probe_classification") == 0 ? ONLINE_FIXTURE :
                      strcmp(name, "probe_fallback") == 0 ? ONLINE_FIXTURE :
                      strcmp(name, "commands") == 0 ? ONLINE_FIXTURE :
                      strcmp(name, "disabled_command") == 0 ? "{\"log_lv\":0}" :
                      strcmp(name, "origin_guard") == 0 ? ONLINE_FIXTURE :
                      strcmp(name, "config_corrupt") == 0 ? "{" : TWO_ACCOUNTS;
    start(&f, argv[2], name, 0, cfg);
    if (strcmp(name, "static_scope") == 0) {
        p3_exchange(f.server, GET("/p3-api-static_scope.json"), &r);
        CHECK(r.status == 404);
    } else if (strcmp(name, "config_get") == 0) {
        p3_exchange(f.server, GET("/api/v2/config"), &r);
        projection(&r, 4, true, "a");
    } else if (strcmp(name, "config_post") == 0) config_post(&f, &r);
    else if (strcmp(name, "config_corrupt") == 0) config_corrupt(&f, &r);
    else if (strcmp(name, "auth") == 0) auth(&f, &r, false, "down");
    else if (strcmp(name, "sys") == 0) {
        f.fake.now = 99;
        sys(&f, &r);
    } else if (strcmp(name, "logs") == 0) logs(&f, &r);
    else if (strcmp(name, "online") == 0) online(&f, &r);
    else if (strcmp(name, "probe_classification") == 0) probe_classification(&f, &r);
    else if (strcmp(name, "probe_fallback") == 0) probe_fallback(&f, &r);
    else if (strcmp(name, "commands") == 0) commands(&f, &r);
    else if (strcmp(name, "disabled_command") == 0) disabled_command(&f, &r);
    else if (strcmp(name, "origin_guard") == 0) origin_guard(&f, &r);
    else if (strcmp(name, "header_policy") == 0) header_policy(&f, &r);
    else if (strcmp(name, "request_policy") == 0) request_policy(&f, &r);
    else if (strcmp(name, "config_snapshot") == 0) config_snapshot(&f, &r);
    else if (strcmp(name, "external_guard") == 0) external_guard(&f, &r);
    else if (strcmp(name, "static_private") == 0) static_private(&f, &r);
    else if (strcmp(name, "apply") == 0) apply(&f, &r);
    else CHECK(0);
    finish(&f);
    return EXIT_SUCCESS;
}
