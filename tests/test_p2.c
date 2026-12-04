#include "crypto/crypto.h"
#include "platform_if/platform.h"
#include "session/engine.h"
#include "session/persist.h"
#include "stub_server.h"
#include "test.h"

#define LOOPBACK "127.0.0.1"
#define ROAMED_IP "127.0.0.2"
#define TICKET "00112233445566778899aabbccddeeff"
#define OLD_TICKET "11223344556677889900aabbccddeeff"
#define TICKET_XML "<response><ticket>" TICKET "</ticket><expire>3600</expire></response>"
#define AUTH_XML "<response><keep-url><![CDATA[/live/keep.cgi?x=1&y=2]]></keep-url>" \
                 "<term-url>/live/term.cgi</term-url><keep-retry>270</keep-retry></response>"
#define QUERY "?wlanuserip=127.0.0.1&mscgip=127.0.0.1&wlanusermac=aabbccddeeff"

static const struct na_config config = {
    .enabled = true, .portal = LOOPBACK, .portal_port = 18080, .mscgip = LOOPBACK,
    .client_id = "test-id", .username = "fixture-user", .password = "fixture-pass"
};
static const na_link_t link = {
    .ipv4 = LOOPBACK, .gateway = LOOPBACK, .mac = "aabbccddeeff", .host_name = "loopback-test",
    .interface_index = 77
};
static const na_url_t probe = {.host = LOOPBACK, .port = 80, .target = "/generate_204"};

struct fake {
    uint64_t now;
    unsigned elapsed_in_keep;
    int login_code;
    int state_code;
    int keep_code;
    int term_code;
    na_http_io_t keep_io;
    unsigned log_count;
    unsigned warn_count;
    unsigned max_state_timeout;
    unsigned bound_probes;
    unsigned probe_link_selections;
    char events[2048];
    size_t count;
    bool probe_failed;
    bool probe_timeout;
    bool probe_open;
    bool loopback_sockets;
    bool no_probe_link;
    bool ipv6_portal;
    bool incomplete_auth;
    const char* auth_xml;
    const char* expected_mac_xml;
    const char* cleanup_path;
    const char* leftover_path;
    bool stale_term_timeout;
    const char* current_ipv4;
    const char* ipv4_after_keep;
    bool interrupt_auth;
    bool capture_feedback;
    char feedback[4096];
};

static void event(struct fake* f, char c)
{
    CHECK(f->count + 1 < sizeof(f->events));
    f->events[f->count++] = c;
    f->events[f->count] = '\0';
}

static uint64_t clock_ms(void* ctx)
{
    return ((struct fake*)ctx)->now;
}

static void capture_log(void* ctx, na_log_level_t level, const char* message)
{
    struct fake* f = ctx;
    CHECK(level != NA_LOG_OFF && strstr(message, "fixture-pass") == NULL);
    ++f->log_count;
    if (level == NA_LOG_WARN) ++f->warn_count;
    if (f->capture_feedback) {
        CHECK(strlen(f->feedback) + strlen(message) + 2 <= sizeof(f->feedback));
        strcat(f->feedback, message);
        strcat(f->feedback, "\n");
    }
}

static bool capture_udp(void* ctx, const char* host, uint16_t port, const char* source,
                        unsigned index, const void* data, size_t len, uint32_t timeout)
{
    static const unsigned char expected[] = {
        0x10,0x00,0x01,0x01,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    CHECK(strcmp(host, LOOPBACK) == 0 && port == 9000 && strcmp(source, LOOPBACK) == 0);
    const struct fake* f = ctx;
    CHECK(index == (f->loopback_sockets ? 0u : link.interface_index) && timeout > 0);
    CHECK(len == sizeof(expected) && memcmp(data, expected, sizeof(expected)) == 0);
    event(ctx, 'R');
    return true;
}

static na_http_io_t fake_get(void* ctx, const na_url_t* url, uint32_t timeout, na_http_get_response_t* r)
{
    CHECK(strcmp(url->host, LOOPBACK) == 0 && timeout > 0);
    event(ctx, 'P');
    const struct fake* f = ctx;
    if (f->probe_timeout) return NA_HTTP_TIMEOUT;
    if (f->probe_failed) return NA_HTTP_FAILED;
    if (f->probe_open) {
        r->status = 204;
        return NA_HTTP_RECEIVED;
    }
    r->status = 302;
    strcpy(r->location, f->ipv6_portal ? "http://[::1]:18080/portal/index.cgi" QUERY
                                      : "http://127.0.0.1:18080/portal/index.cgi" QUERY);
    return NA_HTTP_RECEIVED;
}

static na_http_io_t fake_get_bound(void* ctx, const na_url_t* url, const char* source,
                                   unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    struct fake* f = ctx;
    const char* expected = f->current_ipv4 != NULL ? f->current_ipv4 : link.ipv4;
    CHECK(source != NULL && strcmp(source, expected) == 0 && index == link.interface_index);
    ++f->bound_probes;
    return fake_get(ctx, url, timeout, r);
}

static void check_xml(const char* wire, const char* field)
{
    char* plain = na_hunan_decrypt_hex(wire, NULL);
    CHECK(plain != NULL && strstr(plain, field) != NULL);
    free(plain);
}

static na_http_io_t fake_post(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    struct fake* f = ctx;
    const char* xml = NULL;
    CHECK((strcmp(q->host, LOOPBACK) == 0 || (f->ipv6_portal && strcmp(q->host, "::1") == 0)) &&
          q->port == 18080 && q->timeout_ms > 0);
    if (strcmp(q->target, "/old/term.cgi") == 0) {
        CHECK(strcmp(q->source_ipv4, ROAMED_IP) == 0 && q->interface_index == 42);
        CHECK(q->timeout_ms <= 1000);
        check_xml(q->body, "<ticket>" OLD_TICKET "</ticket>");
        event(f, 'X');
        if (f->stale_term_timeout) return NA_HTTP_TIMEOUT;
        r->status = 200;
        r->error_code = 14;
        r->error_code_valid = true;
        return NA_HTTP_RECEIVED;
    }
    CHECK(q->source_ipv4 != NULL && strcmp(q->source_ipv4, link.ipv4) == 0 &&
          q->interface_index == link.interface_index);
    if (f->expected_mac_xml != NULL) check_xml(q->body, f->expected_mac_xml);
    r->status = 200;
    r->error_code = 0;
    if (strcmp(q->target, "/portal/ticket.cgi" QUERY) == 0) {
        if (f->leftover_path != NULL) {
            uint64_t size, modified;
            CHECK(na_pf_file_info(f->leftover_path, &size, &modified) == (strchr(f->events, 'X') == NULL));
        }
        check_xml(q->body, "<gwip>" LOOPBACK "</gwip>");
        event(f, 'T');
        xml = TICKET_XML;
    } else if (strcmp(q->target, "/portal/auth.cgi") == 0) {
        check_xml(q->body, "<passwd>fixture-pass</passwd>");
        event(f, 'A');
        if (f->cleanup_path != NULL) {
            char* raw;
            size_t len;
            CHECK(na_pf_file_read(f->cleanup_path, 32768, &raw, &len));
            CHECK(strstr(raw, TICKET) != NULL && strstr(raw, "/portal/term.cgi") != NULL &&
                  strstr(raw, "\"portal_base\"") != NULL && strstr(raw, "\"provisional\":true") != NULL);
            free(raw);
        }
        if (f->interrupt_auth) return NA_HTTP_FAILED;
        r->error_code = f->login_code;
        if (!f->login_code) xml = f->auth_xml != NULL ? f->auth_xml :
            f->incomplete_auth ? "<response><term-url>/live/term.cgi</term-url></response>" : AUTH_XML;
    } else if (strcmp(q->target, "/live/keep.cgi?x=1&y=2") == 0) {
        check_xml(q->body, "<excheck-args><hello>1</hello><conn>1</conn></excheck-args>");
        event(f, 'K');
        f->now += f->elapsed_in_keep;
        if (f->ipv4_after_keep != NULL) f->current_ipv4 = f->ipv4_after_keep;
        r->error_code = f->keep_code;
        if (f->keep_io != NA_HTTP_RECEIVED) return f->keep_io;
    } else if (strcmp(q->target, "/portal/state.cgi") == 0 ||
               (f->auth_xml != NULL && strcmp(q->target, "/live/state.cgi") == 0)) {
        check_xml(q->body, "<ticket>" TICKET "</ticket>");
        event(f, 'S');
        f->max_state_timeout = q->timeout_ms;
        r->error_code = f->state_code;
    } else {
        CHECK(strcmp(q->target, "/live/term.cgi") == 0 ||
              ((f->auth_xml != NULL || f->interrupt_auth) && strcmp(q->target, "/portal/term.cgi") == 0));
        check_xml(q->body, "<reason>1</reason>");
        event(f, 'X');
        r->error_code = f->term_code;
    }
    r->error_code_valid = r->error_code != NA_CODE_MISSING;
    if (xml != NULL) {
        r->body = na_hunan_encrypt_hex(xml, strlen(xml));
        CHECK(r->body != NULL);
        r->body_len = strlen(r->body);
    }
    return NA_HTTP_RECEIVED;
}

static na_flow_t flow_for_config(const na_transport_t* transport, struct fake* f,
                                const struct na_config* cfg)
{
    return (na_flow_t){
        .config = cfg, .link = &link, .transport = transport, .clock = clock_ms,
        .clock_ctx = f, .rn_host = LOOPBACK, .rn_port = 9000, .timeout_ms = 500
    };
}

static na_flow_t flow_for(const na_transport_t* transport, struct fake* f)
{
    return flow_for_config(transport, f, &config);
}

static void step(na_engine_t* engine, struct fake* f, uint64_t now)
{
    CHECK(now >= f->now);
    f->now = now;
    for (unsigned i = 0; i < 5; ++i) {
        if (na_engine_step(engine) > f->now) return;
    }
    CHECK(0);
}

static void portal_case(const char* name)
{
    const char* response = NULL;
    uint16_t port;
    uintptr_t unused = 0;
    na_portal_state_t expected;
    if (strcmp(name, "portal_open") == 0) {
        response = "HTTP/1.1 204 No Content\r\n\r\n";
        expected = NA_PORTAL_OPEN;
    } else if (strcmp(name, "portal_redirect") == 0) {
        response = "HTTP/1.1 302 Found\r\nlOcAtIoN: http://127.0.0.1:18080/campus/index.cgi"
                   "?wlanuserip=127.0.0.1&mscgip=127%2E0.0.1&wlanusermac=AA-BB-CC-DD-EE-FF\r\n\r\n";
        expected = NA_PORTAL_AUTH;
    } else if (strcmp(name, "portal_untrusted_host") == 0) {
        response = "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.9:18080/campus/index.cgi"
                   "?wlanuserip=127.0.0.1&mscgip=127.0.0.1&wlanusermac=AA-BB-CC-DD-EE-FF\r\n\r\n";
        expected = NA_PORTAL_AUTH;
    } else if (strcmp(name, "portal_untrusted_port") == 0) {
        response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:18081/campus/index.cgi"
                   "?wlanuserip=127.0.0.1&mscgip=127.0.0.1&wlanusermac=AA-BB-CC-DD-EE-FF\r\n\r\n";
        expected = NA_PORTAL_AUTH;
    } else if (strcmp(name, "portal_fallback") == 0) {
        response = "HTTP/1.1 302 Found\r\nLocation: /portal?wlanuserip=127.0.0.1\r\n\r\n";
        expected = NA_PORTAL_AUTH;
    } else if (strcmp(name, "portal_unrelated") == 0) {
        response = "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.9:18080/welcome?wlanuserip=127.0.0.1\r\n\r\n";
        expected = NA_PORTAL_AUTH;
    } else if (strcmp(name, "portal_failure") == 0) {
        stub_refused_port(&port, &unused);
        expected = NA_PORTAL_FAILED;
    } else {
        CHECK(strcmp(name, "portal_timeout") == 0);
        expected = NA_PORTAL_TIMEOUT;
    }
    const struct stub_reply reply = {
        .method_target = "GET /generate_204 ", .response = response, .split_at = response ? 12 : 0,
        .delay_ms = 20, .hold_until_close = response == NULL
    };
    struct stub_server* server = unused ? NULL : stub_start(&reply, 1, &port);
    na_url_t url = probe;
    url.port = port;
    na_portal_t portal;
    const uint32_t timeout = expected == NA_PORTAL_TIMEOUT ? 80 : expected == NA_PORTAL_FAILED ? 4000 : 1500;
    CHECK(na_portal_probe(&na_default_transport, &url, &config, timeout, &portal) == expected);
    if (strcmp(name, "portal_redirect") == 0) {
        CHECK(portal.from_redirect && strcmp(portal.base.host, LOOPBACK) == 0 && portal.base.port == 18080);
        CHECK(strcmp(portal.base.target, "/campus/") == 0 && strcmp(portal.wlanuserip, LOOPBACK) == 0);
        CHECK(strcmp(portal.mscgip, LOOPBACK) == 0 && strcmp(portal.wlanusermac, "aabbccddeeff") == 0);
    } else if (strcmp(name, "portal_fallback") == 0 || strcmp(name, "portal_unrelated") == 0 ||
               strcmp(name, "portal_untrusted_host") == 0 || strcmp(name, "portal_untrusted_port") == 0) {
        /* An untrusted redirect must not influence the portal or its query fields. */
        CHECK(!portal.from_redirect && portal.base.port == config.portal_port);
        CHECK(strcmp(portal.base.host, config.portal) == 0 && portal.wlanuserip[0] == '\0');
        CHECK(portal.wlanusermac[0] == '\0');
        CHECK(strcmp(portal.mscgip, config.mscgip) == 0);
    }
    if (server != NULL) stub_finish(server);
    else stub_close_port(unused);
}

static void check_windows_wire(const char* request)
{
    const char* wire = strstr(request, "\r\n\r\n");
    CHECK(wire != NULL);
    CHECK(strstr(request, "\r\nUser-Agent: CCTP/WinSVR3/1052\r\n") != NULL);
    CHECK(strstr(request, "\r\nAlgo-ID: " NA_ALGO_ID "\r\n") != NULL);
    check_xml(wire + 4, "<user-agent>CCTP/WinSVR3/1052</user-agent>");
}

static void check_ticket_wire(const char* request)
{
    check_windows_wire(request);
    const char* wire = strstr(request, "\r\n\r\n");
    CHECK(wire != NULL);
    wire += 4;
    char sum[33], header[64];
    na_md5_hex(wire, strlen(wire), sum);
    snprintf(header, sizeof(header), "\r\nCDC-Checksum: %s\r\n", sum);
    CHECK(strstr(request, header) != NULL);
    check_xml(wire, "<gwip>" LOOPBACK "</gwip>\n<mac>aabbccddeeff</mac>");
}

static void check_auth_wire(const char* request)
{
    check_windows_wire(request);
    const char* wire = strstr(request, "\r\n\r\n");
    CHECK(wire != NULL);
    check_xml(wire + 4, "<ticket>" TICKET "</ticket>\n<passwd>fixture-pass</passwd>\n<userid>fixture-user</userid>");
}

static void response_http(char* out, size_t cap, const char* code_header, const char* body)
{
    int n = snprintf(out, cap, "HTTP/1.1 200 OK\r\n%sContent-Length: %zu\r\n\r\n%s",
                     code_header, strlen(body), body);
    CHECK(n > 0 && (size_t)n < cap);
}

static void flow_case(const char* name)
{
    bool ok = strcmp(name, "ticket_ok") == 0;
    bool transient = strcmp(name, "ticket_102") == 0;
    bool missing = strcmp(name, "ticket_missing") == 0;
    const bool incomplete = strcmp(name, "auth_incomplete") == 0;
    CHECK(ok || transient || missing || incomplete || strcmp(name, "ticket_garbage") == 0);
    char ticket[1024], auth[1024];
    char* ticket_wire = na_hunan_encrypt_hex(TICKET_XML, strlen(TICKET_XML));
    const char* xml = incomplete ? "<response><term-url>/live/term.cgi</term-url></response>" : AUTH_XML;
    char* auth_wire = na_hunan_encrypt_hex(xml, strlen(xml));
    CHECK(ticket_wire != NULL && auth_wire != NULL);
    response_http(ticket, sizeof(ticket), transient ? "Error-Code: 102\r\n" : missing ? "" : "Error-Code: 0\r\n",
                  ok || missing || incomplete ? ticket_wire : transient ? "" : "invalid ciphertext");
    response_http(auth, sizeof(auth), "Error-Code: 0\r\n", auth_wire);
    free(ticket_wire);
    free(auth_wire);

    const struct stub_reply script[] = {
        {"POST /ticket.cgi" QUERY " ", ticket, 30, 20, 0, check_ticket_wire},
        {"POST /auth.cgi ", auth, 31, 12, 0, check_auth_wire},
        {.method_target = "POST /live/term.cgi ", .response = "HTTP/1.1 200 OK\r\nError-Code: 0\r\n\r\n"}
    };
    na_portal_t portal = {.base = {.host = LOOPBACK, .target = "/"}};
    struct stub_server* server = stub_start(script, incomplete ? 3 : ok ? 2 : 1, &portal.base.port);
    struct fake fake = {.loopback_sockets = true};
    na_transport_t transport = na_default_transport;
    transport.ctx = &fake;
    transport.udp = capture_udp;
    na_flow_t flow = flow_for(&transport, &fake);
    na_link_t socket_link = link;
    socket_link.interface_index = 0;
    flow.link = &socket_link;
    na_session_t session;
    na_login_result_t result = na_flow_login(&flow, &portal, &session);
    stub_finish(server);
    CHECK(result.outcome == (ok ? NA_LOGIN_OK : transient ? NA_LOGIN_TRANSIENT : NA_LOGIN_FAILED));
    CHECK(result.code == (transient ? 102 : missing ? NA_CODE_MISSING : 0));
    CHECK(result.stage == (ok || incomplete ? NA_LOGIN_STAGE_AUTH : NA_LOGIN_STAGE_TICKET));
    CHECK(strcmp(fake.events, ok || incomplete ? "R" : "") == 0);
    if (ok) {
        CHECK(strcmp(session.ticket, TICKET) == 0 && session.expire_seconds == 3600);
        CHECK(session.keep_retry_seconds == 270 && session.keep.port == portal.base.port);
        CHECK(strcmp(session.keep.target, "/live/keep.cgi?x=1&y=2") == 0);
        CHECK(strcmp(session.term.target, "/live/term.cgi") == 0);
    }
}

static bool select_loopback(void* ctx, const char* advertised, na_link_t* out)
{
    (void)ctx;
    CHECK(advertised == NULL || strcmp(advertised, LOOPBACK) == 0);
    *out = link;
    out->interface_index = 0;
    return true;
}

static void check_module_wire(const char* request)
{
    CHECK(strstr(request, "\r\nUser-Agent: " NA_DYNAMIC_USER_AGENT "\r\n") != NULL);
    CHECK(strstr(request, "\r\nAlgo-ID: " NA_DYNAMIC_INIT_ID "\r\n") != NULL);
    CHECK(strstr(request, "\r\nContent-Type: application/octet-stream\r\n") != NULL);
    CHECK(strstr(request, "\r\nContent-Length: 0\r\n") != NULL);
}

static bool android_platform(void)
{
    return true;
}

static void session_loopback(const char* province, bool android, bool expect_module)
{
    char redirect[512], ticket[1024], auth[1024];
    static const char ok[] = "HTTP/1.1 200 OK\r\nError-Code: 0\r\nContent-Length: 0\r\n\r\n";
    static const char alive[] = "HTTP/1.1 200 OK\r\nError-Code: 300\r\nContent-Length: 0\r\n\r\n";
    static const char gone[] = "HTTP/1.1 200 OK\r\nError-Code: 14\r\nContent-Length: 0\r\n\r\n";
    static const char bad_module[] = "HTTP/1.1 200 OK\r\nError-Code: 200\r\nContent-Length: 3\r\n\r\n001";
    char* ticket_wire = na_hunan_encrypt_hex(TICKET_XML, strlen(TICKET_XML));
    char* auth_wire = na_hunan_encrypt_hex(AUTH_XML, strlen(AUTH_XML));
    CHECK(ticket_wire != NULL && auth_wire != NULL);
    response_http(ticket, sizeof(ticket), "Error-Code: 0\r\n", ticket_wire);
    response_http(auth, sizeof(auth), "Error-Code: 0\r\n", auth_wire);
    free(ticket_wire);
    free(auth_wire);

    const struct stub_reply script[] = {
        {.method_target = "GET /generate_204 ", .response = redirect},
        {.method_target = "POST /ticket.cgi" QUERY " ", .response = bad_module, .check_request = check_module_wire},
        {.method_target = "POST /ticket.cgi" QUERY " ", .response = ticket, .check_request = check_ticket_wire},
        {.method_target = "POST /auth.cgi ", .response = auth, .check_request = check_auth_wire},
        {.method_target = "POST /live/keep.cgi?x=1&y=2 ", .response = ok, .check_request = check_windows_wire},
        {.method_target = "POST /state.cgi ", .response = alive, .check_request = check_windows_wire},
        {.method_target = "POST /live/keep.cgi?x=1&y=2 ", .response = ok, .check_request = check_windows_wire},
        {.method_target = "POST /state.cgi ", .response = alive, .check_request = check_windows_wire},
        {.method_target = "POST /live/keep.cgi?x=1&y=2 ", .response = ok, .check_request = check_windows_wire},
        {.method_target = "POST /state.cgi ", .response = alive, .check_request = check_windows_wire},
        {.method_target = "POST /state.cgi ", .response = gone, .check_request = check_windows_wire},
        {.method_target = "POST /state.cgi ", .response = gone, .check_request = check_windows_wire},
        {.method_target = "POST /live/term.cgi ", .response = gone, .check_request = check_windows_wire},
        {.method_target = "GET /generate_204 ", .response = redirect},
        {.method_target = "POST /ticket.cgi" QUERY " ", .response = bad_module, .check_request = check_module_wire},
        {.method_target = "POST /ticket.cgi" QUERY " ", .response = ticket, .check_request = check_ticket_wire},
        {.method_target = "POST /auth.cgi ", .response = auth, .check_request = check_auth_wire},
        {.method_target = "POST /live/term.cgi ", .response = ok, .check_request = check_windows_wire}
    };
    na_url_t url = probe;
    struct stub_reply selected_script[sizeof(script) / sizeof(*script)];
    size_t count = 0;
    for (size_t i = 0; i < sizeof(script) / sizeof(*script); ++i) {
        if (expect_module || script[i].check_request != check_module_wire) selected_script[count++] = script[i];
    }
    struct stub_server* server = stub_start(selected_script, count, &url.port);
    CHECK(snprintf(redirect, sizeof(redirect), "HTTP/1.1 302 Found\r\nLocation: http://" LOOPBACK
                   ":%u/index.cgi" QUERY "\r\n\r\n", (unsigned)url.port) > 0);

    struct fake f = {.loopback_sockets = true};
    na_transport_t transport = na_default_transport;
    transport.ctx = &f;
    transport.udp = capture_udp;
    /* The stub portal is the configured portal so its redirect is trusted. */
    struct na_config cfg = config;
    cfg.portal_port = url.port;
    if (province != NULL) {
        cfg.account_count = 2;
        cfg.accounts[0] = (struct na_account){.id = "other", .province = "hunan"};
        cfg.accounts[1] = (struct na_account){
            .id = "client", .username = "fixture-user", .password = "fixture-pass",
            .portal = LOOPBACK, .portal_port = url.port, .mscgip = LOOPBACK
        };
        strcpy(cfg.accounts[1].province, province);
        strcpy(cfg.selected_account_id, "client");
        CHECK(na_config_sync_selected(&cfg));
    }
    na_flow_t flow = flow_for_config(&transport, &f, &cfg);
    if (android) flow.platform_uses_dynamic = android_platform;
    flow.link = NULL;
    flow.select_link = select_loopback;
    flow.timeout_ms = 1500;
    na_engine_t e;
    na_engine_init(&e, &flow, &url, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.generation == 1 && e.status == NA_ENGINE_ONLINE);
    for (uint64_t i = 1; i <= 3; ++i) step(&e, &f, NA_KEEP_INTERVAL_MS * i);
    step(&e, &f, 760000);
    CHECK(e.generation == 1 && e.last_state.code == 14);
    step(&e, &f, 770000);
    CHECK(e.generation == 2 && e.status == NA_ENGINE_ONLINE && strcmp(f.events, "RR") == 0);
    na_engine_command(&e, NA_COMMAND_STOP);
    step(&e, &f, 770001);
    CHECK(e.status == NA_ENGINE_STOPPED && e.term_status == NA_TERM_CONFIRMED);
    stub_finish(server);
}

#include "dynamic_flow.inc"

static void flow_platform_selection(void)
{
    session_loopback("hunan", false, false);
    session_loopback("guangdong", true, false);
    session_loopback("unknown", true, false);
    session_loopback("HuNaN", true, false);
    session_loopback("hunan", true, true);
}

static bool select_mac_test_link(void* ctx, const char* advertised, na_link_t* out)
{
    CHECK(advertised == NULL || strcmp(advertised, LOOPBACK) == 0);
    *out = *(const na_link_t*)ctx;
    return true;
}

static void session_mac(bool adapter_has_mac)
{
    na_link_t adapter = link;
    strcpy(adapter.mac, adapter_has_mac ? "123456789abc" : "");
    struct fake f = {
        .expected_mac_xml = adapter_has_mac ? "<mac>123456789abc</mac>" : "<mac>aabbccddeeff</mac>",
        .state_code = NA_STATE_ALIVE
    };
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    struct na_config cfg = config;
    strcpy(cfg.mscgip, "192.0.2.1");
    na_flow_t flow = flow_for_config(&transport, &f, &cfg);
    flow.link = NULL;
    flow.select_link = select_mac_test_link;
    flow.link_ctx = &adapter;

    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.last_portal.from_redirect && f.bound_probes == 1);
    CHECK(e.status == NA_ENGINE_ONLINE && strcmp(f.events, "PTRA") == 0);
    CHECK(strcmp(e.session.link.mac, adapter_has_mac ? adapter.mac : "aabbccddeeff") == 0);

    step(&e, &f, NA_KEEP_INTERVAL_MS);
    CHECK(strcmp(f.events, "PTRAKS") == 0);
    na_engine_command(&e, NA_COMMAND_DISCONNECT);
    step(&e, &f, NA_KEEP_INTERVAL_MS + 1);
    CHECK(strcmp(f.events, "PTRAKSX") == 0 && e.term_status == NA_TERM_CONFIRMED);
}

static void engine_case(const char* name)
{
    struct fake f = {0};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    const na_flow_t flow = flow_for(&transport, &f);
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);

    if (strcmp(name, "retry_102") == 0) {
        static const uint64_t attempts[] = {0, 5000, 20000, 50000, 110000};
        f.login_code = 102;
        for (size_t i = 0; i < sizeof(attempts) / sizeof(*attempts); ++i) {
            if (i > 0) {
                step(&e, &f, attempts[i] - 1);
                CHECK(f.count == 4 * i);
            }
            step(&e, &f, attempts[i]);
            CHECK(f.count == 4 * (i + 1));
        }
        CHECK(strcmp(f.events, "PTRAPTRAPTRAPTRAPTRA") == 0 && e.status == NA_ENGINE_MANUAL);
        step(&e, &f, 200000);
        CHECK(f.count == 20);
        f.login_code = 0;
        na_engine_command(&e, NA_COMMAND_CONNECT);
        step(&e, &f, 200000);
        CHECK(e.status == NA_ENGINE_ONLINE);
        return;
    }

    step(&e, &f, 0);
    CHECK(e.status == NA_ENGINE_ONLINE && e.generation == 1 && strcmp(f.events, "PTRA") == 0);
    CHECK(f.bound_probes == 1);
    CHECK(e.keep_due_ms == 250000 && e.state_due_ms == 10000);
    if (strncmp(name, "keep_", 5) == 0) {
        if (strcmp(name, "keep_14") == 0) f.keep_code = 14;
        else if (strcmp(name, "keep_timeout") == 0) f.keep_io = NA_HTTP_TIMEOUT;
        else CHECK(strcmp(name, "keep_ok") == 0);
        f.elapsed_in_keep = 143;
        step(&e, &f, 249900);
        CHECK(f.max_state_timeout == 100 && strcmp(f.events, "PTRAS") == 0);
        step(&e, &f, 250000);
        CHECK(strcmp(f.events, "PTRASK") == 0 && e.keep_due_ms == 500143);
        CHECK(e.status == NA_ENGINE_ONLINE && e.last_keep.io == f.keep_io);
        CHECK(e.last_keep.code == (f.keep_io == NA_HTTP_RECEIVED ? f.keep_code : NA_CODE_MISSING));
    } else if (strncmp(name, "term_", 5) == 0) {
        f.term_code = strcmp(name, "term_0") == 0 ? 0 : strcmp(name, "term_14") == 0 ? 14 : NA_CODE_MISSING;
        na_engine_command(&e, NA_COMMAND_DISCONNECT);
        step(&e, &f, 1);
        CHECK(strcmp(f.events, "PTRAX") == 0 && e.status == NA_ENGINE_IDLE);
        CHECK(e.term_status == (f.term_code == NA_CODE_MISSING ? NA_TERM_UNCONFIRMED : NA_TERM_CONFIRMED));
        na_engine_command(&e, NA_COMMAND_STOP);
        step(&e, &f, 2);
        CHECK(e.status == NA_ENGINE_STOPPED && f.count == (f.term_code == NA_CODE_MISSING ? 6u : 5u));
    } else if (strcmp(name, "session_sequence") == 0) {
        for (uint64_t i = 1; i <= 3; ++i) step(&e, &f, 250000 * i);
        CHECK(strcmp(f.events, "PTRAKSKSKS") == 0);
        f.state_code = 14;
        step(&e, &f, 760000);
        CHECK(e.generation == 1 && strcmp(f.events, "PTRAKSKSKSS") == 0);
        step(&e, &f, 770000);
        CHECK(e.generation == 2 && strcmp(f.events, "PTRAKSKSKSSSXPTRA") == 0);
        step(&e, &f, 780000);
        CHECK(e.generation == 2);
    } else if (strcmp(name, "session_two_hours") == 0) {
        unsigned keeps = 0;
        for (uint64_t t = 10000; t <= 7200000; t += 10000) {
            size_t before = f.count;
            step(&e, &f, t);
            if (t % 250000 == 0) {
                CHECK(f.events[before] == 'K' && e.keep_due_ms == t + 250000);
                ++keeps;
            }
        }
        CHECK(keeps == 28 && e.generation == 1);
    } else if (strcmp(name, "command_reauth") == 0) {
        na_engine_command(&e, NA_COMMAND_REAUTH);
        step(&e, &f, 1);
        CHECK(e.generation == 2 && strcmp(f.events, "PTRAXPTRA") == 0);
    } else {
        CHECK(strcmp(name, "state_codes") == 0);
        const int codes[] = {14, 300, 14, 0, 14, 99, 14, 14};
        for (size_t i = 0; i < sizeof(codes) / sizeof(*codes); ++i) {
            f.state_code = codes[i];
            step(&e, &f, 10000 * (i + 1));
            CHECK(e.generation == (i == 7 ? 2u : 1u));
        }
        step(&e, &f, 90000);
        step(&e, &f, 100000);
        CHECK(e.generation == 2);
        step(&e, &f, 110000);
        CHECK(e.generation == 3);
    }
    CHECK(f.log_count > 0);
}

static unsigned line_count(const char* lines, const char* text)
{
    unsigned count = 0;
    for (const char* p = lines; (p = strstr(p, text)) != NULL; p += strlen(text)) ++count;
    return count;
}

static bool select_probe_link(void* ctx, const char* advertised, na_link_t* out)
{
    struct fake* f = ctx;
    if (advertised == NULL) {
        ++f->probe_link_selections;
        if (f->no_probe_link) return false;
    } else CHECK(strcmp(advertised, LOOPBACK) == 0);
    *out = link;
    if (f->current_ipv4 != NULL) strcpy(out->ipv4, f->current_ipv4);
    return true;
}

static void probe_binding(void)
{
    static const char warning[] = "探测失败（已绑定网卡 " LOOPBACK "）；若开启了代理/VPN，请关闭或改为直连";
    struct fake f = {.probe_failed = true, .capture_feedback = true};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    na_flow_t flow = flow_for(&transport, &f);
    flow.link = NULL;
    flow.select_link = select_probe_link;
    flow.link_ctx = &f;
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    CHECK(f.probe_link_selections == 1);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    step(&e, &f, 10000);
    CHECK(f.bound_probes == 2 && strcmp(f.events, "PP") == 0 && line_count(f.feedback, warning) == 1);

    f.probe_failed = false;
    step(&e, &f, 20000);
    CHECK(e.status == NA_ENGINE_ONLINE && e.generation == 1 && f.bound_probes == 3);
    f.probe_failed = true;
    na_engine_command(&e, NA_COMMAND_REAUTH);
    step(&e, &f, 20001);
    step(&e, &f, 30001);
    CHECK(f.bound_probes == 5 && f.probe_link_selections == 1 && line_count(f.feedback, warning) == 2);

    f = (struct fake){.probe_failed = true, .no_probe_link = true};
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(f.probe_link_selections == 1 && f.bound_probes == 0 && strcmp(f.events, "P") == 0);

    const na_link_t empty_link = {0};
    flow.link = &empty_link;
    f = (struct fake){.probe_failed = true, .capture_feedback = true};
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(f.probe_link_selections == 0 && f.bound_probes == 0 && strcmp(f.events, "P") == 0);
    CHECK(strcmp(f.feedback, "探测失败\n") == 0);
}

static void probe_timeout_streak(void)
{
    static const char timeout_warn[] = "探测连续 3 次超时（已绑定网卡 " LOOPBACK "），稍后继续重试";
    static const char failed_warn[] = "探测连续 3 次失败（已绑定网卡 " LOOPBACK "）";
    struct fake f = {.capture_feedback = true};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    const na_flow_t flow = flow_for(&transport, &f);
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.status == NA_ENGINE_ONLINE && e.probe_fail_streak == 0 && e.probe_timeout_streak == 0);

    /* Single timeout while ONLINE keeps ONLINE, schedules 2 s retry, raises no alarm or proxy hint. */
    na_engine_report_probe(&e, NA_PORTAL_TIMEOUT, 10000);
    CHECK(e.status == NA_ENGINE_ONLINE && e.last_probe == NA_PORTAL_TIMEOUT);
    CHECK(e.probe_fail_streak == 1 && e.probe_timeout_streak == 1);
    CHECK(e.probe_due_ms == 10000 + NA_PROBE_TIMEOUT_RETRY_MS);
    CHECK(na_engine_probe_retry_delay_ms(&e, NA_PORTAL_TIMEOUT) == NA_PROBE_TIMEOUT_RETRY_MS);
    CHECK(line_count(f.feedback, timeout_warn) == 0 && strstr(f.feedback, "代理/VPN") == NULL);

    /* Second timeout still stays silent with 2 s retry. */
    na_engine_report_probe(&e, NA_PORTAL_TIMEOUT, 12000);
    CHECK(e.status == NA_ENGINE_ONLINE && e.probe_fail_streak == 2 && e.probe_timeout_streak == 2);
    CHECK(e.probe_due_ms == 12000 + NA_PROBE_TIMEOUT_RETRY_MS);
    CHECK(line_count(f.feedback, timeout_warn) == 0 && strstr(f.feedback, "代理/VPN") == NULL);

    /* Third consecutive timeout emits the streak WARN without any proxy/VPN hint. */
    na_engine_report_probe(&e, NA_PORTAL_TIMEOUT, 14000);
    CHECK(e.status == NA_ENGINE_ONLINE && e.probe_fail_streak == 3 && e.probe_timeout_streak == 3);
    CHECK(e.probe_due_ms == 14000 + NA_STATE_INTERVAL_MS);
    CHECK(line_count(f.feedback, timeout_warn) == 1 && strstr(f.feedback, "代理/VPN") == NULL);

    /* Fourth timeout does not spam duplicate warnings. */
    na_engine_report_probe(&e, NA_PORTAL_TIMEOUT, 24000);
    CHECK(e.probe_fail_streak == 4 && e.probe_timeout_streak == 4);
    CHECK(line_count(f.feedback, timeout_warn) == 1 && strstr(f.feedback, "代理/VPN") == NULL);

    /* OPEN resets the streak. */
    na_engine_report_probe(&e, NA_PORTAL_OPEN, 34000);
    CHECK(e.last_probe == NA_PORTAL_OPEN && e.probe_fail_streak == 0 && e.probe_timeout_streak == 0);

    /* Verify scheduler retry timing (2 s -> 2 s -> 10 s) and streak reset via na_engine_step. */
    f = (struct fake){.probe_timeout = true, .capture_feedback = true};
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(f.bound_probes == 1 && e.probe_due_ms == 2000 && e.probe_fail_streak == 1);
    CHECK(line_count(f.feedback, timeout_warn) == 0 && strstr(f.feedback, "代理/VPN") == NULL);
    step(&e, &f, 1999);
    CHECK(f.bound_probes == 1);
    step(&e, &f, 2000);
    CHECK(f.bound_probes == 2 && e.probe_due_ms == 4000 && e.probe_fail_streak == 2);
    CHECK(line_count(f.feedback, timeout_warn) == 0 && strstr(f.feedback, "代理/VPN") == NULL);
    step(&e, &f, 4000);
    CHECK(f.bound_probes == 3 && e.probe_due_ms == 14000 && e.probe_fail_streak == 3);
    CHECK(line_count(f.feedback, timeout_warn) == 1 && strstr(f.feedback, "代理/VPN") == NULL);
    f.probe_timeout = false;
    f.probe_open = true;
    step(&e, &f, 14000);
    CHECK(e.status == NA_ENGINE_OPEN && e.probe_fail_streak == 0 && e.probe_timeout_streak == 0);

    /* Verify 3 consecutive FAILED probes emit the failed streak WARN and retain proxy hint on binding failure. */
    f = (struct fake){.probe_failed = true, .capture_feedback = true};
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.probe_fail_streak == 1 && e.probe_due_ms == NA_STATE_INTERVAL_MS);
    CHECK(strstr(f.feedback, "代理/VPN") != NULL && line_count(f.feedback, failed_warn) == 0);
    step(&e, &f, 10000);
    CHECK(e.probe_fail_streak == 2 && line_count(f.feedback, failed_warn) == 0);
    step(&e, &f, 20000);
    CHECK(e.probe_fail_streak == 3 && line_count(f.feedback, failed_warn) == 1);
    f.probe_failed = false;
    f.probe_open = true;
    step(&e, &f, 30000);
    CHECK(e.probe_fail_streak == 0);
}

static void session_liveness(void)
{
    struct fake f = {0};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    const na_flow_t flow = flow_for(&transport, &f);
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    CHECK(!na_engine_session_live(&e));

    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.status == NA_ENGINE_ONLINE && na_engine_session_live(&e));

    /* Healthy STATE (Error-Code 300) updates last_state_ok_ms. */
    f.state_code = NA_STATE_ALIVE;
    step(&e, &f, NA_STATE_INTERVAL_MS);
    CHECK(e.state_ok_seen && e.last_state_ok_ms == NA_STATE_INTERVAL_MS && na_engine_session_live(&e));
    f.now = NA_STATE_INTERVAL_MS + 2u * NA_STATE_INTERVAL_MS - 1u;
    CHECK(na_engine_session_live(&e));
    f.now = NA_STATE_INTERVAL_MS + 2u * NA_STATE_INTERVAL_MS;
    CHECK(!na_engine_session_live(&e));

    /* Healthy KEEP (Error-Code 0) updates last_keep_ok_ms and stays live for 2*NA_KEEP_INTERVAL_MS. */
    f.keep_code = 0;
    f.state_code = 14;
    step(&e, &f, NA_KEEP_INTERVAL_MS);
    CHECK(e.keep_ok_seen && e.last_keep_ok_ms == NA_KEEP_INTERVAL_MS && na_engine_session_live(&e));
    f.now = NA_KEEP_INTERVAL_MS + 2u * NA_KEEP_INTERVAL_MS - 1u;
    CHECK(na_engine_session_live(&e));
    f.now = NA_KEEP_INTERVAL_MS + 2u * NA_KEEP_INTERVAL_MS;
    CHECK(!na_engine_session_live(&e));

    /* Failed KEEP must not refresh last_keep_ok_ms. */
    const uint64_t prev_keep_ok = e.last_keep_ok_ms;
    f.keep_io = NA_HTTP_TIMEOUT;
    f.state_code = 99;
    step(&e, &f, NA_KEEP_INTERVAL_MS * 3u);
    CHECK(e.status == NA_ENGINE_ONLINE && e.last_keep_ok_ms == prev_keep_ok && !na_engine_session_live(&e));
}

static void session_ip_guard(uint64_t due, bool changes_during_keep)
{
    static const char warning[] =
        "会话 IP 变化：" LOOPBACK " -> " ROAMED_IP "，判定会话失效（门户票据绑定旧 IP）";
    static const char path[] = "p2-session-ip-guard.json";
    CHECK(na_pf_file_delete(path));
    struct fake f = {.capture_feedback = true};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    na_flow_t flow = flow_for(&transport, &f);
    flow.link = NULL;
    flow.select_link = select_probe_link;
    flow.link_ctx = &f;
    flow.session_path = path;
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(e.status == NA_ENGINE_ONLINE && strcmp(e.session.link.ipv4, LOOPBACK) == 0);

    /* The same IPv4 lets both the keep and state requests succeed. */
    step(&e, &f, NA_KEEP_INTERVAL_MS);
    CHECK(strcmp(f.events, "PTRAKS") == 0 && na_engine_session_live(&e));
    char* before;
    size_t before_len;
    CHECK(na_pf_file_read(path, 32768, &before, &before_len));

    f.now += due;
    na_engine_report_probe(&e, NA_PORTAL_OPEN, f.now - 1);
    f.feedback[0] = '\0';
    if (changes_during_keep) f.ipv4_after_keep = ROAMED_IP;
    else f.current_ipv4 = ROAMED_IP;
    const uint64_t next = na_engine_step(&e);
    CHECK(strcmp(f.events, changes_during_keep ? "PTRAKSK" : "PTRAKS") == 0);
    CHECK(e.status != NA_ENGINE_ONLINE && !na_engine_session_live(&e));
    CHECK(e.session.ticket[0] == '\0');
    CHECK(!e.probe_seen && !e.probe_reported && next == f.now);
    CHECK(f.warn_count == 1 && line_count(f.feedback, warning) == 1);
    CHECK(strstr(f.feedback, "认证：未认证 | 联网：待确认") != NULL);

    /* The next tick probes the new IP, sees the portal, and does not log in. */
    CHECK(na_engine_step(&e) > f.now);
    const char* events = changes_during_keep ? "PTRAKSKP" : "PTRAKSP";
    CHECK(strcmp(f.events, events) == 0 && f.bound_probes == 2);
    CHECK(e.probe_seen && e.last_probe == NA_PORTAL_AUTH && e.generation == 1);
    CHECK(strstr(f.feedback, "认证：未认证 | 联网：需要认证") != NULL);
    step(&e, &f, f.now + NA_KEEP_INTERVAL_MS);
    CHECK(strcmp(f.events, events) == 0 && f.warn_count == 1);
    char* after;
    size_t after_len;
    CHECK(na_pf_file_read(path, 32768, &after, &after_len));
    CHECK(before_len == after_len && memcmp(before, after, before_len) == 0);
    free(after);
    free(before);
    CHECK(na_session_store_delete(path));
}

static void event_feedback(void)
{
    struct fake f = {.probe_failed = true, .capture_feedback = true, .login_code = 102};
    struct na_config cfg = config; /* mutable: the IPv6 portal is configured mid-run */
    const na_transport_t transport = {.ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp};
    const na_flow_t flow = flow_for_config(&transport, &f, &cfg);
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    step(&e, &f, 10000);
    CHECK(line_count(f.feedback, "探测失败") == 1);

    f.probe_failed = false;
    step(&e, &f, 20000);
    step(&e, &f, 25000);
    CHECK(strcmp(f.events, "PPPTRAPTRA") == 0);
    CHECK(line_count(f.feedback, "需要认证") == 1);
    CHECK(line_count(f.feedback, "取票成功") == 1);
    CHECK(line_count(f.feedback, "RN 注册已发送") == 1);
    CHECK(line_count(f.feedback, "认证失败") == 1 && strstr(f.feedback, "Error-Code 102") != NULL);

    f.login_code = 0;
    step(&e, &f, 40000);
    CHECK(e.status == NA_ENGINE_ONLINE && strstr(f.feedback, "认证成功") != NULL);
    CHECK(strstr(f.feedback, "http://127.0.0.1:18080/portal/") != NULL);
    CHECK(line_count(f.feedback, "运行状态") == 0);
    step(&e, &f, 60000);
    CHECK(strstr(f.feedback, "会话时长：20 秒 | 下次心跳：230 秒") != NULL);
    f.keep_code = 14;
    step(&e, &f, 290000);
    step(&e, &f, 540000);
    CHECK(line_count(f.feedback, "心跳失败") == 1);
    f.keep_code = 0;
    const unsigned before = f.log_count;
    step(&e, &f, 790000);
    CHECK(f.log_count == before + 1);
    CHECK(strstr(f.feedback, "会话时长：750 秒 | 下次心跳：250 秒") != NULL);
    f.keep_code = 14;
    step(&e, &f, 1040000);
    CHECK(line_count(f.feedback, "心跳失败") == 2);

    f.state_code = 14;
    strcpy(cfg.portal, "::1"); /* the configured portal is the only trusted authority */
    f.ipv6_portal = true;
    step(&e, &f, 1050000);
    step(&e, &f, 1060000);
    CHECK(line_count(f.feedback, "会话已失效") == 1 && e.generation == 2);
    CHECK(line_count(f.feedback, "自动恢复开始") == 1 && line_count(f.feedback, "自动恢复成功") == 1);
    CHECK(strstr(f.feedback, "http://[::1]:18080/portal/") != NULL);

    f.state_code = 0;
    step(&e, &f, 1070000);
    f.state_code = 14;
    f.login_code = 103;
    step(&e, &f, 1080000);
    step(&e, &f, 1090000);
    step(&e, &f, 1100000);
    CHECK(e.status == NA_ENGINE_MANUAL && line_count(f.feedback, "自动恢复放弃") == 1);

    f.login_code = 0;
    f.incomplete_auth = true;
    f.term_code = 14;
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 1100000);
    CHECK(e.status == NA_ENGINE_MANUAL && e.session.ticket[0] == '\0');
    CHECK(line_count(f.feedback, "注销成功") == 3);
}

static unsigned resolve_saved_link(void* ctx, const char* mac, const char* ipv4)
{
    (void)ctx;
    CHECK(strcmp(mac, link.mac) == 0 && strcmp(ipv4, link.ipv4) == 0);
    return link.interface_index;
}

static void gateway_rejection(void)
{
    static const char path[] = "p2-gateway-rejection.json";
    static const uint64_t verify_at = 1000, expires_at = 601000;
    CHECK(na_session_store_delete(path));
    struct fake f = {.capture_feedback = true};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    na_flow_t flow = flow_for(&transport, &f);
    flow.session_path = path;
    flow.resolve_interface = resolve_saved_link;
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(!na_engine_session_live(&e) && strcmp(f.events, "PTRA") == 0);
    step(&e, &f, verify_at - 1);
    CHECK(strcmp(f.events, "PTRA") == 0);
    f.now = verify_at;
    CHECK(na_engine_step(&e) == expires_at);
    CHECK(strcmp(f.events, "PTRAP") == 0 && f.bound_probes == 2 && !na_engine_session_live(&e));
    CHECK(line_count(f.feedback, "门户已接受认证但网关仍要求认证（通常为已有设备在线 / 140105）") == 1);
    CHECK(strstr(f.feedback, "认证：已拒绝（已有设备在线）") != NULL);
    CHECK(strstr(f.feedback, "认证成功") == NULL);
    na_session_record_t disk;
    CHECK(na_session_store_read(path, &config, &disk) && strcmp(disk.session.ticket, TICKET) == 0);
    step(&e, &f, expires_at - 1);
    CHECK(strcmp(f.events, "PTRAP") == 0);

    na_engine_command(&e, NA_COMMAND_STOP);
    step(&e, &f, expires_at - 1);
    CHECK(e.status == NA_ENGINE_STOPPED && strcmp(f.events, "PTRAP") == 0);
    f = (struct fake){.capture_feedback = true};
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_session_t restored;
    CHECK(!na_engine_restore_session(&e, false, &restored));
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(f.count == 0 && strcmp(e.session.ticket, TICKET) == 0);
    CHECK(strstr(f.feedback, "认证：已拒绝（已有设备在线）") != NULL);
    na_engine_command(&e, NA_COMMAND_REAUTH);
    step(&e, &f, 300000);
    CHECK(f.count == 0);
    const uint64_t resumed_expiry = na_engine_step(&e);
    CHECK(resumed_expiry > f.now && resumed_expiry <= 600000);
    f.login_code = 102;
    step(&e, &f, resumed_expiry);
    step(&e, &f, resumed_expiry + 60000);
    CHECK(strcmp(f.events, "PTRA") == 0);
    CHECK(na_session_store_delete(path));
}

static void stale_ip_login(bool changed, bool times_out)
{
    static const char path[] = "p2-stale-ip-login.json";
    const char log[] = "检测到旧 IP 会话（" ROAMED_IP " → " LOOPBACK "），先注销旧会话再认证";
    CHECK(na_session_store_delete(path));
    na_session_t leftover = {
        .ticket = OLD_TICKET, .link = link,
        .portal_base = {.host = LOOPBACK, .port = 18080, .target = "/portal/"},
        .term = {.host = LOOPBACK, .port = 18080, .target = "/old/term.cgi"},
        .state = {.host = LOOPBACK, .port = 18080, .target = "/portal/state.cgi"}
    };
    if (changed) {
        strcpy(leftover.link.ipv4, ROAMED_IP);
        leftover.link.interface_index = 42;
    }
    CHECK(na_session_store_write(path, &leftover, &config));
    struct fake f = {.leftover_path = path, .capture_feedback = true, .stale_term_timeout = times_out};
    const na_transport_t transport = {
        .ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp, .get_bound = fake_get_bound
    };
    na_flow_t flow = flow_for(&transport, &f);
    flow.session_path = path;
    flow.timeout_ms = 5000;
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(strcmp(f.events, changed ? "PXTRA" : "PTRA") == 0);
    CHECK(line_count(f.feedback, log) == (changed ? 1u : 0u));
    f.probe_open = true;
    step(&e, &f, 1000);
    CHECK(e.status == NA_ENGINE_ONLINE && f.bound_probes == 2);
    na_session_record_t disk;
    CHECK(na_session_store_read(path, &config, &disk) && strcmp(disk.session.ticket, TICKET) == 0);
    CHECK(na_session_store_delete(path));
}

static void auth_cleanup(const char* name)
{
    const bool interrupted = strcmp(name, "cleanup_interrupted") == 0;
    const bool rejected = strcmp(name, "cleanup_rejected") == 0;
    const bool unusable = strcmp(name, "cleanup_unusable") == 0;
    const bool unwritable = strcmp(name, "cleanup_unwritable") == 0;
    char path[80];
    snprintf(path, sizeof(path), "p2-%s-session.json", name);
    CHECK(na_pf_file_delete(path));
    struct fake f = {.cleanup_path = path, .interrupt_auth = interrupted, .login_code = rejected ? 103 : 0};
    if (unusable) {
        f.auth_xml = "<response><keep-url>http://other.example:18080/k</keep-url>"
                     "<term-url>/live/term.cgi</term-url></response>";
        f.term_code = NA_CODE_MISSING;
    }
    const na_transport_t transport = {.ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp};
    na_flow_t flow = flow_for(&transport, &f);
    flow.session_path = unwritable ? "" : path;
    flow.resolve_interface = resolve_saved_link;
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    CHECK(strcmp(f.events, unwritable ? "PTR" : unusable ? "PTRAX" : "PTRA") == 0);
    const bool online = !interrupted && !rejected && !unusable && !unwritable;
    CHECK(e.status == (online ? NA_ENGINE_ONLINE : NA_ENGINE_MANUAL));
    CHECK((e.session.ticket[0] != '\0') == online);
    char* raw;
    size_t len;
    if (!rejected && !unwritable) {
        CHECK(na_pf_file_read(path, 32768, &raw, &len));
        CHECK(strstr(raw, interrupted ? "\"provisional\":true" : "\"provisional\":false") != NULL);
        CHECK(strstr(raw, interrupted ? "/portal/term.cgi" : "/live/term.cgi") != NULL);
        free(raw);
        /* A fresh engine has only the record on disk when asked to stop. */
        if (interrupted || unusable) na_engine_init(&e, &flow, &probe, capture_log, &f);
        f.term_code = 0;
        na_engine_command(&e, NA_COMMAND_STOP);
        step(&e, &f, 0);
        CHECK(strcmp(f.events, unusable ? "PTRAXX" : "PTRAX") == 0 && e.term_status == NA_TERM_CONFIRMED);
    }
    CHECK(!na_pf_file_read(path, 32768, &raw, &len));
}

static void auth_authority(const char* name)
{
    if (strcmp(name, "auth_state_empty") == 0) {
        static const char* const variants[] = {
            "<response><keep-url>/live/keep.cgi</keep-url><term-url>/live/term.cgi</term-url>"
            "<state-url></state-url></response>",
            "<response><keep-url>/live/keep.cgi</keep-url><term-url>/live/term.cgi</term-url>"
            "<state-url/></response>"
        };
        for (size_t i = 0; i < sizeof(variants) / sizeof(*variants); ++i) {
            struct fake f = {.auth_xml = variants[i], .capture_feedback = true};
            const na_transport_t transport = {.ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp};
            const na_flow_t flow = flow_for(&transport, &f);
            na_engine_t e;
            na_engine_init(&e, &flow, &probe, capture_log, &f);
            na_engine_command(&e, NA_COMMAND_CONNECT);
            step(&e, &f, 0);
            CHECK(e.status == NA_ENGINE_ONLINE && strcmp(e.session.state.target, "/portal/state.cgi") == 0);
            step(&e, &f, NA_STATE_INTERVAL_MS);
            CHECK(strcmp(f.events, "PTRAS") == 0);
        }
        return;
    }
    const char* keep = "/live/keep.cgi";
    const char* term = "/live/term.cgi";
    const char* state = "/live/state.cgi";
    if (strcmp(name, "auth_keep_host") == 0) keep = "http://other.example:18080/keep.cgi";
    else if (strcmp(name, "auth_term_port") == 0) term = "http://127.0.0.1:18081/term.cgi";
    else if (strcmp(name, "auth_state_host") == 0) state = "http://other.example:18080/state.cgi";
    else CHECK(strcmp(name, "auth_state_same") == 0);
    char xml[512];
    snprintf(xml, sizeof(xml), "<response><keep-url>%s</keep-url><term-url>%s</term-url>"
             "<state-url>%s</state-url></response>", keep, term, state);
    struct fake f = {.auth_xml = xml, .capture_feedback = true};
    const na_transport_t transport = {.ctx = &f, .get = fake_get, .post = fake_post, .udp = capture_udp};
    const na_flow_t flow = flow_for(&transport, &f);
    na_engine_t e;
    na_engine_init(&e, &flow, &probe, capture_log, &f);
    na_engine_command(&e, NA_COMMAND_CONNECT);
    step(&e, &f, 0);
    if (strcmp(name, "auth_state_same") == 0) {
        CHECK(e.status == NA_ENGINE_ONLINE && strcmp(e.session.state.target, "/live/state.cgi") == 0);
        step(&e, &f, NA_STATE_INTERVAL_MS);
        CHECK(strcmp(f.events, "PTRAS") == 0);
    } else {
        CHECK(e.status == NA_ENGINE_MANUAL && e.session.ticket[0] == '\0');
        CHECK(strcmp(f.events, "PTRAX") == 0 && strstr(f.feedback, "会话参数无效") != NULL);
    }
}

struct fallback_call {
    char host[64];
    uint16_t port;
    char target[64];
    char source_ipv4[32];
    unsigned interface_index;
    uint32_t timeout_ms;
    bool bound;
};

struct fallback_mock {
    na_http_io_t primary_io;
    long primary_status;
    const char* primary_location;
    na_http_io_t fb_io[3];
    long fb_status[3];
    const char* fb_location[3];
    struct fallback_call calls[16];
    unsigned call_count;
};

static na_http_io_t fb_mock_record(struct fallback_mock* m, const na_url_t* url,
                                   const char* source, unsigned index, bool bound,
                                   uint32_t timeout, na_http_get_response_t* r)
{
    if (m->call_count < sizeof(m->calls) / sizeof(*m->calls)) {
        struct fallback_call* c = &m->calls[m->call_count];
        *c = (struct fallback_call){
            .port = url->port, .interface_index = index, .timeout_ms = timeout, .bound = bound
        };
        CHECK(strlen(url->host) < sizeof(c->host) && strlen(url->target) < sizeof(c->target));
        strcpy(c->host, url->host);
        strcpy(c->target, url->target);
        if (source != NULL) {
            CHECK(strlen(source) < sizeof(c->source_ipv4));
            strcpy(c->source_ipv4, source);
        }
    }
    ++m->call_count;

    na_http_io_t io = NA_HTTP_FAILED;
    long status = 0;
    const char* location = NULL;
    if (strcmp(url->host, "connect.rom.miui.com") == 0) {
        io = m->primary_io;
        status = m->primary_status;
        location = m->primary_location;
    } else if (strcmp(url->host, "223.5.5.5") == 0) {
        io = m->fb_io[0];
        status = m->fb_status[0];
        location = m->fb_location[0];
    } else if (strcmp(url->host, "1.1.1.1") == 0) {
        io = m->fb_io[1];
        status = m->fb_status[1];
        location = m->fb_location[1];
    } else if (strcmp(url->host, "119.29.29.29") == 0) {
        io = m->fb_io[2];
        status = m->fb_status[2];
        location = m->fb_location[2];
    } else {
        CHECK(0);
    }
    if (io == NA_HTTP_RECEIVED) {
        r->status = status;
        if (location != NULL) strcpy(r->location, location);
    }
    return io;
}

static na_http_io_t fb_mock_get(void* ctx, const na_url_t* url, uint32_t timeout, na_http_get_response_t* r)
{
    return fb_mock_record(ctx, url, NULL, 0, false, timeout, r);
}

static na_http_io_t fb_mock_get_bound(void* ctx, const na_url_t* url, const char* source,
                                      unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    return fb_mock_record(ctx, url, source, index, true, timeout, r);
}

static void portal_fallback_case(const char* name)
{
    na_url_t primary = {0};
    CHECK(na_url_parse(NA_DEFAULT_PROBE_URL, NULL, &primary));
    na_portal_t portal;

    if (strcmp(name, "portal_fallback_200") == 0) {
        struct fallback_mock m = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_RECEIVED, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT},
            .fb_status = {200, 0, 0}
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe(&t, &primary, &config, 7000, &portal) == NA_PORTAL_OPEN);
        CHECK(portal.via_fallback && portal.fallback_attempted && portal.status == 200);
        CHECK(strcmp(portal.fallback_host, "223.5.5.5") == 0 && portal.base.host[0] == '\0');
        CHECK(m.call_count == 2);
        CHECK(strcmp(m.calls[0].host, "connect.rom.miui.com") == 0 && m.calls[0].timeout_ms == 7000);
        CHECK(strcmp(m.calls[1].host, "223.5.5.5") == 0 && m.calls[1].port == 80 &&
              strcmp(m.calls[1].target, "/") == 0 && m.calls[1].timeout_ms == NA_PROBE_FALLBACK_TIMEOUT_MS);

        /* Configured timeout shorter than 3000 ms is preserved for fallbacks. */
        m.call_count = 0;
        CHECK(na_portal_probe(&t, &primary, &config, 1200, &portal) == NA_PORTAL_OPEN);
        CHECK(m.call_count == 2 && m.calls[1].timeout_ms == 1200);
    } else if (strcmp(name, "portal_fallback_302_portal") == 0) {
        struct fallback_mock m = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_RECEIVED, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT},
            .fb_status = {302, 0, 0},
            .fb_location = {
                "http://127.0.0.1:18080/campus/index.cgi"
                "?wlanuserip=10.2.3.4&mscgip=10.2.0.1&wlanusermac=AA:BB:CC:DD:EE:FF",
                NULL, NULL
            }
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_AUTH);
        CHECK(portal.via_fallback && portal.fallback_attempted && portal.from_redirect);
        CHECK(strcmp(portal.fallback_host, "223.5.5.5") == 0 && portal.status == 302);
        CHECK(strcmp(portal.base.host, "127.0.0.1") == 0 && portal.base.port == 18080);
        CHECK(strcmp(portal.base.target, "/campus/") == 0);
        CHECK(strcmp(portal.wlanuserip, "10.2.3.4") == 0 && strcmp(portal.mscgip, "10.2.0.1") == 0);
        CHECK(strcmp(portal.wlanusermac, "aabbccddeeff") == 0);
    } else if (strcmp(name, "portal_fallback_301") == 0) {
        struct fallback_mock m = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_TIMEOUT, NA_HTTP_RECEIVED, NA_HTTP_TIMEOUT},
            .fb_status = {0, 301, 0},
            .fb_location = {NULL, "https://1.1.1.1/", NULL}
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_OPEN);
        CHECK(portal.via_fallback && portal.fallback_attempted && portal.status == 301);
        CHECK(strcmp(portal.fallback_host, "1.1.1.1") == 0 && portal.base.host[0] == '\0');
        CHECK(m.call_count == 3 && strcmp(m.calls[1].host, "223.5.5.5") == 0 &&
              strcmp(m.calls[2].host, "1.1.1.1") == 0);

        /* A 302 to a non-portal authority from a fallback counts as internet reachable (OPEN). */
        m = (struct fallback_mock){
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_RECEIVED, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT},
            .fb_status = {302, 0, 0},
            .fb_location = {"http://192.0.2.9:80/welcome", NULL, NULL}
        };
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_OPEN);
        CHECK(portal.via_fallback && !portal.from_redirect && portal.base.host[0] == '\0');
    } else if (strcmp(name, "portal_fallback_all_timeout") == 0) {
        struct fallback_mock m = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT}
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_TIMEOUT);
        CHECK(!portal.via_fallback && portal.fallback_attempted && portal.fallback_host[0] == '\0');
        CHECK(m.call_count == 4);
        CHECK(strcmp(m.calls[0].host, "connect.rom.miui.com") == 0);
        CHECK(strcmp(m.calls[1].host, "223.5.5.5") == 0);
        CHECK(strcmp(m.calls[2].host, "1.1.1.1") == 0);
        CHECK(strcmp(m.calls[3].host, "119.29.29.29") == 0);
    } else if (strcmp(name, "portal_fallback_dns_failed") == 0) {
        struct fallback_mock m = {
            .primary_io = NA_HTTP_FAILED,
            .fb_io = {NA_HTTP_FAILED, NA_HTTP_TIMEOUT, NA_HTTP_RECEIVED},
            .fb_status = {0, 0, 204}
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_OPEN);
        CHECK(portal.via_fallback && portal.fallback_attempted && portal.status == 204);
        CHECK(strcmp(portal.fallback_host, "119.29.29.29") == 0 && m.call_count == 4);

        /* When all fallbacks fail after primary FAILED, original FAILED is preserved. */
        m = (struct fallback_mock){
            .primary_io = NA_HTTP_FAILED,
            .fb_io = {NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT}
        };
        CHECK(na_portal_probe(&t, &primary, &config, 5000, &portal) == NA_PORTAL_FAILED);
        CHECK(!portal.via_fallback && portal.fallback_attempted && m.call_count == 4);
    } else {
        CHECK(strcmp(name, "portal_fallback_binding") == 0);
        struct fallback_mock m = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_TIMEOUT, NA_HTTP_RECEIVED, NA_HTTP_TIMEOUT},
            .fb_status = {0, 200, 0}
        };
        const na_transport_t t = {.ctx = &m, .get = fb_mock_get, .get_bound = fb_mock_get_bound};
        CHECK(na_portal_probe_bound(&t, &primary, &config, "10.10.20.30", 42, 5000, &portal) == NA_PORTAL_OPEN);
        CHECK(m.call_count == 3);
        for (unsigned i = 0; i < m.call_count; ++i) {
            CHECK(m.calls[i].bound && strcmp(m.calls[i].source_ipv4, "10.10.20.30") == 0 &&
                  m.calls[i].interface_index == 42);
        }

        /* Primary OPEN or AUTH must never invoke fallback probes. */
        m = (struct fallback_mock){.primary_io = NA_HTTP_RECEIVED, .primary_status = 204};
        CHECK(na_portal_probe_bound(&t, &primary, &config, "10.10.20.30", 42, 5000, &portal) == NA_PORTAL_OPEN);
        CHECK(m.call_count == 1 && !portal.via_fallback && !portal.fallback_attempted);

        m = (struct fallback_mock){
            .primary_io = NA_HTTP_RECEIVED, .primary_status = 302,
            .primary_location = "http://127.0.0.1:18080/portal/index.cgi" QUERY
        };
        CHECK(na_portal_probe_bound(&t, &primary, &config, "10.10.20.30", 42, 5000, &portal) == NA_PORTAL_AUTH);
        CHECK(m.call_count == 1 && !portal.via_fallback && !portal.fallback_attempted);
    }
}

struct engine_fb_ctx {
    struct fake fake;
    struct fallback_mock mock;
    unsigned warn_count;
};

static void engine_fb_log(void* ctx, na_log_level_t level, const char* message)
{
    struct engine_fb_ctx* c = ctx;
    if (level == NA_LOG_WARN) ++c->warn_count;
    capture_log(&c->fake, level, message);
}

static na_http_io_t engine_fb_get(void* ctx, const na_url_t* url, uint32_t timeout, na_http_get_response_t* r)
{
    struct engine_fb_ctx* c = ctx;
    return fb_mock_get(&c->mock, url, timeout, r);
}

static na_http_io_t engine_fb_get_bound(void* ctx, const na_url_t* url, const char* source,
                                        unsigned index, uint32_t timeout, na_http_get_response_t* r)
{
    struct engine_fb_ctx* c = ctx;
    return fb_mock_get_bound(&c->mock, url, source, index, timeout, r);
}

static na_http_io_t engine_fb_post(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    struct engine_fb_ctx* c = ctx;
    return fake_post(&c->fake, q, r);
}

static bool engine_fb_udp(void* ctx, const char* host, uint16_t port, const char* source,
                          unsigned index, const void* data, size_t len, uint32_t timeout)
{
    struct engine_fb_ctx* c = ctx;
    return capture_udp(&c->fake, host, port, source, index, data, len, timeout);
}

static void engine_fallback_streak(void)
{
    static const char fb_info[] = "域名探测超时，改用 IP 直连探测（223.5.5.5）";
    static const char timeout_warn[] = "探测连续 3 次超时（已绑定网卡 " LOOPBACK "），稍后继续重试（已尝试 IP 直连）";
    na_url_t domain_probe = {0};
    CHECK(na_url_parse(NA_DEFAULT_PROBE_URL, NULL, &domain_probe));

    struct engine_fb_ctx c = {
        .fake = {.capture_feedback = true},
        .mock = {
            .primary_io = NA_HTTP_TIMEOUT,
            .fb_io = {NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT, NA_HTTP_TIMEOUT}
        }
    };
    const na_transport_t transport = {
        .ctx = &c, .get = engine_fb_get, .post = engine_fb_post,
        .udp = engine_fb_udp, .get_bound = engine_fb_get_bound
    };
    const na_flow_t flow = flow_for(&transport, &c.fake);
    na_engine_t e;
    na_engine_init(&e, &flow, &domain_probe, engine_fb_log, &c);
    na_engine_command(&e, NA_COMMAND_CONNECT);

    /* Two full timeouts build streak to 2 without emitting WARN. */
    step(&e, &c.fake, 0);
    CHECK(e.probe_timeout_streak == 1 && c.warn_count == 0);
    step(&e, &c.fake, 2000);
    CHECK(e.probe_timeout_streak == 2 && c.warn_count == 0);

    /* Fallback 200 succeeds => OPEN, resets timeout streak, no WARN, logs INFO once for generation 0. */
    c.mock.fb_io[0] = NA_HTTP_RECEIVED;
    c.mock.fb_status[0] = 200;
    step(&e, &c.fake, 4000);
    CHECK(e.status == NA_ENGINE_OPEN && e.probe_timeout_streak == 0 && e.probe_fail_streak == 0);
    CHECK(c.warn_count == 0 && line_count(c.fake.feedback, fb_info) == 1);

    /* Subsequent fallback success in the same generation does not repeat the INFO line. */
    step(&e, &c.fake, 14000);
    CHECK(e.status == NA_ENGINE_OPEN && line_count(c.fake.feedback, fb_info) == 1);

    /* Captive portal 302 via fallback authenticates into generation 1. */
    c.mock.fb_status[0] = 302;
    c.mock.fb_location[0] = "http://127.0.0.1:18080/portal/index.cgi" QUERY;
    step(&e, &c.fake, 24000);
    CHECK(e.status == NA_ENGINE_ONLINE && e.generation == 1);

    /* Online probe via fallback in generation 1 logs once, not on a second probe. */
    c.mock.fb_status[0] = 200;
    c.mock.fb_location[0] = NULL;
    na_portal_t portal;
    CHECK(na_engine_probe(&e, 5000, &portal) == NA_PORTAL_OPEN);
    na_engine_report_probe_result(&e, NA_PORTAL_OPEN, &portal, 34000);
    CHECK(line_count(c.fake.feedback, fb_info) == 2);
    CHECK(na_engine_probe(&e, 5000, &portal) == NA_PORTAL_OPEN);
    na_engine_report_probe_result(&e, NA_PORTAL_OPEN, &portal, 44000);
    CHECK(line_count(c.fake.feedback, fb_info) == 2 && c.warn_count == 0);

    /* Three consecutive all-timeout probes emit WARN with '（已尝试 IP 直连）' once; fourth stays silent. */
    c.mock.fb_io[0] = NA_HTTP_TIMEOUT;
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(na_engine_probe(&e, 5000, &portal) == NA_PORTAL_TIMEOUT);
        CHECK(portal.fallback_attempted && !portal.via_fallback);
        na_engine_report_probe_result(&e, NA_PORTAL_TIMEOUT, &portal, 54000u + i * 2000u);
    }
    CHECK(e.probe_timeout_streak == 4 && c.warn_count == 1);
    CHECK(line_count(c.fake.feedback, timeout_warn) == 1);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (strncmp(argv[1], "portal_fallback_", 16) == 0) portal_fallback_case(argv[1]);
    else if (strcmp(argv[1], "engine_fallback_streak") == 0) engine_fallback_streak();
    else if (strncmp(argv[1], "portal_", 7) == 0) portal_case(argv[1]);
    else if (strncmp(argv[1], "ticket_", 7) == 0 || strcmp(argv[1], "auth_incomplete") == 0) flow_case(argv[1]);
    else if (strcmp(argv[1], "session_loopback") == 0) session_loopback(NULL, false, false);
    else if (strcmp(argv[1], "flow_platform_selection") == 0) flow_platform_selection();
    else if (strcmp(argv[1], "flow_android_dynamic") == 0) dynamic_flow();
    else if (strcmp(argv[1], "session_portal_mac") == 0) session_mac(false);
    else if (strcmp(argv[1], "session_adapter_mac") == 0) session_mac(true);
    else if (strcmp(argv[1], "probe_binding") == 0) probe_binding();
    else if (strcmp(argv[1], "probe_timeout_streak") == 0) probe_timeout_streak();
    else if (strcmp(argv[1], "session_liveness") == 0) {
        session_liveness();
        session_ip_guard(NA_STATE_INTERVAL_MS, false);
        session_ip_guard(NA_KEEP_INTERVAL_MS, false);
        session_ip_guard(NA_KEEP_INTERVAL_MS, true);
        stale_ip_login(true, false);
        stale_ip_login(true, true);
        stale_ip_login(false, false);
    }
    else if (strcmp(argv[1], "gateway_rejection") == 0) gateway_rejection();
    else if (strcmp(argv[1], "stale_ip_login") == 0) stale_ip_login(true, false);
    else if (strncmp(argv[1], "cleanup_", 8) == 0) auth_cleanup(argv[1]);
    else if (strncmp(argv[1], "auth_", 5) == 0) auth_authority(argv[1]);
    else if (strcmp(argv[1], "event_feedback") == 0) event_feedback();
    else engine_case(argv[1]);
    return EXIT_SUCCESS;
}
