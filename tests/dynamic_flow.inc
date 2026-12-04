#define FIXTURE_ALGO "01234567-89AB-CDEF-0123-456789ABCDEF"

struct na_dynamic { unsigned encrypted, decrypted; };
static struct na_dynamic fake_module;
static unsigned load_count, release_count;
static enum { MODULE_OK, MODULE_PARSE, MODULE_OVERSIZE, MODULE_HTTP, MODULE_CODE, MODULE_TIMEOUT, MODULE_CHANGED } module_reply;
static bool malformed_xml;
static const char fixture_module[] = "001\0fixture-module";

static na_dynamic_t* load_module(const uint8_t* bytes, size_t len)
{
    CHECK(len == sizeof(fixture_module) - 1 && memcmp(bytes, fixture_module, len) == 0);
    ++load_count;
    return module_reply == MODULE_PARSE ? NULL : &fake_module;
}

static char* copy_wire(const char* text)
{
    char* out = malloc(strlen(text) + 1);
    CHECK(out != NULL);
    return strcpy(out, text);
}

static char* encrypt_module(na_dynamic_t* handle, const char* xml)
{
    CHECK(handle == &fake_module);
    CHECK(strstr(xml, "<local-time>2026-12-04 21:05:06</local-time>") != NULL);
    CHECK(strstr(xml, "<user-agent>" NA_DYNAMIC_USER_AGENT "</user-agent>") != NULL);
    switch (handle->encrypted++) {
        case 0: CHECK(strstr(xml, "<mac>AA-BB-CC-DD-EE-FF</mac>") != NULL); break;
        case 1: CHECK(strstr(xml, "<passwd>fixture-pass</passwd>") != NULL); break;
        default: CHECK(strstr(xml, "<ticket>" TICKET "</ticket>") != NULL); break;
    }
    return copy_wire("1234567890abcDEF");
}

static char* decrypt_module(na_dynamic_t* handle, const char* wire)
{
    CHECK(handle == &fake_module && strcmp(wire, "fedCBA0987654321") == 0);
    if (malformed_xml) return copy_wire("not XML");
    switch (handle->decrypted++) {
        case 0: return copy_wire(TICKET_XML);
        case 1: return copy_wire(AUTH_XML);
        default: return copy_wire("<response><result>0</result></response>");
    }
}

static const char* module_id(const na_dynamic_t* handle)
{
    CHECK(handle == &fake_module);
    return FIXTURE_ALGO;
}

static void release_module(na_dynamic_t* handle)
{
    CHECK(handle == &fake_module);
    ++release_count;
}

static na_http_io_t dynamic_post(void* ctx, const na_http_request_t* q, na_http_response_t* r)
{
    if (q->algo_id == NULL) {
        CHECK(strcmp(q->user_agent, NA_USER_AGENT) == 0);
        return fake_post(ctx, q, r);
    }
    CHECK(strcmp(q->host, LOOPBACK) == 0 && q->port == 18080 && q->timeout_ms > 0);
    CHECK(strcmp(q->source_ipv4, LOOPBACK) == 0 && q->interface_index == link.interface_index);
    CHECK(strcmp(q->user_agent, NA_DYNAMIC_USER_AGENT) == 0 && strcmp(q->client_id, config.client_id) == 0);
    r->status = 200;
    r->error_code_valid = true;
    if (strcmp(q->algo_id, NA_DYNAMIC_INIT_ID) == 0) {
        CHECK(strcmp(q->target, "/portal/ticket.cgi" QUERY) == 0 && q->body_len == 0);
        event(ctx, 'M');
        if (module_reply == MODULE_TIMEOUT) return NA_HTTP_TIMEOUT;
        r->status = module_reply == MODULE_HTTP ? 201 : 200;
        r->error_code = module_reply == MODULE_CODE ? 0 : 200;
        r->body_len = module_reply == MODULE_OVERSIZE ? 65537 : sizeof(fixture_module) - 1;
        r->body = calloc(r->body_len + 1, 1);
        CHECK(r->body != NULL);
        memcpy(r->body, fixture_module, sizeof(fixture_module));
        if (module_reply == MODULE_CHANGED) r->body[4] = 'X';
        return NA_HTTP_RECEIVED;
    }

    CHECK(strcmp(q->algo_id, FIXTURE_ALGO) == 0 && q->body_len == 16 && strcmp(q->body, "1234567890abcDEF") == 0);
    static const char* const targets[] = {
        "/portal/ticket.cgi" QUERY, "/portal/auth.cgi", "/live/keep.cgi?x=1&y=2", "/portal/state.cgi", "/live/term.cgi"
    };
    const unsigned i = fake_module.encrypted - 1;
    CHECK(i < sizeof(targets) / sizeof(*targets) && strcmp(q->target, targets[i]) == 0);
    event(ctx, "TAKSX"[i]);
    r->error_code = i == 3 ? NA_STATE_ALIVE : 0;
    r->body = copy_wire(" \r\nfedCBA0987654321\r\n");
    r->body_len = strlen(r->body);
    return NA_HTTP_RECEIVED;
}

static bool fixture_wall_time(void* ctx, struct tm* out)
{
    (void)ctx;
    *out = (struct tm){.tm_year = 126, .tm_mon = 11, .tm_mday = 4, .tm_hour = 21, .tm_min = 5, .tm_sec = 6};
    return true;
}

static void dynamic_flow(void)
{
    static const na_dynamic_ops_t ops = {
        .load = load_module, .encrypt = encrypt_module, .decrypt = decrypt_module,
        .id = module_id, .release = release_module
    };
    struct na_config cfg = config;
    strcpy(cfg.province, "hunan");
    struct fake f = {0};
    const na_transport_t transport = {.ctx = &f, .get = fake_get, .post = dynamic_post, .udp = capture_udp};
    na_flow_t flow = flow_for_config(&transport, &f, &cfg);
    flow.platform_uses_dynamic = android_platform;
    flow.dynamic_ops = &ops;
    flow.local_wall_time = fixture_wall_time;
    na_engine_t engine;
    na_engine_init(&engine, &flow, &probe, capture_log, &f);
    na_engine_command(&engine, NA_COMMAND_CONNECT);
    step(&engine, &f, 0);
    CHECK(strcmp(f.events, "PMTA") == 0 && engine.status == NA_ENGINE_ONLINE);
    CHECK(load_count == 1 && release_count == 0);
    step(&engine, &f, NA_KEEP_INTERVAL_MS);
    na_engine_command(&engine, NA_COMMAND_DISCONNECT);
    step(&engine, &f, NA_KEEP_INTERVAL_MS + 1);
    CHECK(strcmp(f.events, "PMTAKSX") == 0 && engine.term_status == NA_TERM_CONFIRMED);
    CHECK(fake_module.encrypted == 5 && fake_module.decrypted == 5 && release_count == 1);

    for (int i = MODULE_PARSE; i <= MODULE_TIMEOUT; ++i) {
        f = (struct fake){.login_code = NA_AUTH_TRANSIENT, .capture_feedback = true};
        module_reply = i;
        na_engine_init(&engine, &flow, &probe, capture_log, &f);
        na_engine_command(&engine, NA_COMMAND_CONNECT);
        step(&engine, &f, 0);
        CHECK(strcmp(f.events, "PMTRA") == 0 && engine.status == NA_ENGINE_MANUAL);
        const char* log = strstr(f.feedback, "动态算法模块");
        CHECK(log != NULL && strstr(log + strlen("动态算法模块"), "动态算法模块") == NULL);
        step(&engine, &f, 60000);
        CHECK(strcmp(f.events, "PMTRA") == 0 && engine.status == NA_ENGINE_MANUAL);
    }
    CHECK(load_count == 2 && release_count == 1);

    f = (struct fake){0};
    na_engine_init(&engine, &flow, &probe, capture_log, &f);
    na_engine_command(&engine, NA_COMMAND_CONNECT);
    step(&engine, &f, 0);
    CHECK(strcmp(f.events, "PMTRA") == 0 && engine.status == NA_ENGINE_ONLINE && engine.session.dynamic == NULL);
    na_engine_command(&engine, NA_COMMAND_DISCONNECT);
    step(&engine, &f, 1);
    CHECK(engine.term_status == NA_TERM_CONFIRMED && strcmp(f.events, "PMTRAX") == 0);

    const char* path = "dynamic-test-session.json";
    CHECK(na_pf_file_delete(path));
    flow.session_path = path;
    f = (struct fake){0};
    module_reply = MODULE_OK;
    fake_module = (struct na_dynamic){0};
    na_engine_init(&engine, &flow, &probe, capture_log, &f);
    na_engine_command(&engine, NA_COMMAND_CONNECT);
    step(&engine, &f, 0);
    CHECK(engine.status == NA_ENGINE_ONLINE && strcmp(f.events, "PMTA") == 0);
    malformed_xml = true;
    CHECK(!na_exchange_success(na_flow_session_request(&flow, &engine.session, NA_EP_KEEP, flow.timeout_ms)));
    malformed_xml = false;
    na_flow_session_release(&engine.flow, &engine.session);
    CHECK(load_count == 3 && release_count == 2);

    na_session_record_t saved;
    CHECK(na_session_store_read(path, &cfg, &saved) && saved.session.dynamic == NULL);
    CHECK(strlen(saved.session.module_digest) == 32 && strcmp(saved.session.module_query, QUERY) == 0);
    module_reply = MODULE_CHANGED;
    na_flow_t windows = flow;
    windows.platform_uses_dynamic = NULL;
    CHECK(!na_exchange_term_confirmed(na_flow_session_request(&windows, &saved.session, NA_EP_TERM, windows.timeout_ms)));
    CHECK(load_count == 3 && strcmp(f.events, "PMTAK") == 0);
    CHECK(!na_exchange_term_confirmed(na_flow_session_request(&flow, &saved.session, NA_EP_TERM, flow.timeout_ms)));
    CHECK(load_count == 3 && strcmp(f.events, "PMTAKM") == 0);
    module_reply = MODULE_OK;
    fake_module.encrypted = 4;
    CHECK(na_exchange_term_confirmed(na_engine_force_logout(&engine, &saved.session)));
    CHECK(load_count == 4 && release_count == 3 && strcmp(f.events, "PMTAKMMX") == 0);
    uint64_t size, modified;
    CHECK(!na_pf_file_info(path, &size, &modified));
}

#undef FIXTURE_ALGO
