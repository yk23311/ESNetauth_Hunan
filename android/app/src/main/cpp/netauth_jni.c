#define _POSIX_C_SOURCE 200809L

#include <jni.h>

#include "platform_android.h"
#include "platform_if/platform.h"
#include "session/engine.h"
#include "session/persist.h"
#include "text_utf8.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define LOG_CAPACITY 200u
#define PROBE_STALE_MS (2u * NA_STATE_INTERVAL_MS)

struct client {
    na_engine_t engine;
    struct na_config config;
    na_transport_t transport;
    char* config_path;
    char* session_path;
    char* log_dir;
    char* logs[LOG_CAPACITY];
    size_t log_next;
    size_t log_count;
    uint64_t tick_deadline;
    JNIEnv* request_env;
    char probe_link_name[IF_NAMESIZE];
    char login_link_name[IF_NAMESIZE];
    char injected_link_message[96];
    na_android_link_source_t last_link_source;
    bool warned_mac_missing;
    bool warned_log_error;
    bool startup_cleanup;
    bool force_logout_pending;
};

/* JNI's modified UTF-8 differs from the UTF-8 used by filenames and JSON. */
static char* get_utf8(JNIEnv* env, jstring string)
{
    if (string == NULL) return NULL;
    const jsize len = (*env)->GetStringLength(env, string);
    if ((size_t)len > (SIZE_MAX - 1) / 3u) return NULL;
    const jchar* chars = (*env)->GetStringChars(env, string, NULL);
    if (chars == NULL) return NULL;
    char* text = malloc((size_t)len * 3u + 1u);
    if (text != NULL) {
        char* out = text;
        for (jsize i = 0; i < len; ++i) {
            uint32_t scalar = chars[i];
            if (scalar >= 0xd800 && scalar <= 0xdbff && i + 1 < len &&
                chars[i + 1] >= 0xdc00 && chars[i + 1] <= 0xdfff) {
                scalar = 0x10000u + ((scalar - 0xd800u) << 10) + (chars[++i] - 0xdc00u);
            } else if (scalar == 0 || (scalar >= 0xd800 && scalar <= 0xdfff)) {
                free(text);
                text = NULL;
                break;
            }
            out += na_utf8_encode(scalar, out);
        }
        if (text != NULL) *out = '\0';
    }
    (*env)->ReleaseStringChars(env, string, chars);
    return text;
}

static jstring new_utf8(JNIEnv* env, const char* text)
{
    const size_t len = strlen(text);
    if (len > INT_MAX || len >= SIZE_MAX / sizeof(jchar)) return NULL;
    jchar* utf16 = malloc((len + 1) * sizeof(*utf16));
    if (utf16 == NULL) return NULL;
    jsize count = 0;
    const char* end = text + len;
    while (text < end) {
        const size_t bytes = na_utf8_sequence(text, end);
        if (bytes == 0) {
            utf16[count++] = 0xfffd;
            ++text;
            continue;
        }
        const unsigned char* raw = (const unsigned char*)text;
        static const unsigned masks[] = {0, 0x7f, 0x1f, 0x0f, 0x07};
        uint32_t scalar = raw[0] & masks[bytes];
        for (size_t i = 1; i < bytes; ++i) scalar = (scalar << 6) | (raw[i] & 0x3fu);
        if (scalar > 0xffff) {
            scalar -= 0x10000u;
            utf16[count++] = (jchar)(0xd800u + (scalar >> 10));
            utf16[count++] = (jchar)(0xdc00u + (scalar & 0x3ffu));
        } else {
            utf16[count++] = (jchar)scalar;
        }
        text += bytes;
    }
    jstring result = (*env)->NewString(env, utf16, count);
    free(utf16);
    return result;
}

static void client_free(struct client* client)
{
    if (client == NULL) return;
    na_flow_session_release(&client->engine.flow, &client->engine.session);
    for (size_t i = 0; i < LOG_CAPACITY; ++i) free(client->logs[i]);
    free(client->log_dir);
    free(client->session_path);
    free(client->config_path);
    free(client);
}

static void engine_log(void* ctx, na_log_level_t level, const char* message)
{
    struct client* client = ctx;
    na_android_log(level, message);
    char* line = strdup(message);
    if (line != NULL) {
        for (char* p = line; *p != '\0'; ++p) {
            if ((unsigned char)*p < 32) *p = ' ';
        }
        free(client->logs[client->log_next]);
        client->logs[client->log_next] = line;
        client->log_next = (client->log_next + 1u) % LOG_CAPACITY;
        if (client->log_count < LOG_CAPACITY) ++client->log_count;
    }
    if (!na_log_write(client->log_dir, client->config.log_lv, level, message)) {
        if (!client->warned_log_error) na_android_log(NA_LOG_WARN, "无法写入 netauth.log");
        client->warned_log_error = true;
    } else {
        client->warned_log_error = false;
    }
}

static bool load_config(struct client* client, char* err, size_t cap)
{
    struct stat info;
    if (lstat(client->config_path, &info) != 0 && errno == ENOENT) {
        na_config_defaults(&client->config);
        if (strlen(client->log_dir) >= sizeof(client->config.log_dir)) {
            snprintf(err, cap, "Log directory is too long for config.json");
            return false;
        }
        strcpy(client->config.log_dir, client->log_dir);
        if (!na_config_save(client->config_path, &client->config, err, cap)) return false;
    }
    return na_config_load(client->config_path, &client->config, err, cap);
}

static bool select_link(void* ctx, const char* advertised_ipv4, na_link_t* out)
{
    struct client* client = ctx;
    /* The shared link struct has no interface name. Keep the name beside each selection. */
    char* name = out == &client->engine.probe_link ? client->probe_link_name : client->login_link_name;
    const na_android_link_source_t source = na_android_select_link(advertised_ipv4, out, name);
    if (source == NA_ANDROID_LINK_INJECTED) {
        char message[sizeof(client->injected_link_message)];
        snprintf(message, sizeof(message), "使用注入的网卡信息: %s %s gw=%s", name, out->ipv4, out->gateway);
        if (source != client->last_link_source || strcmp(message, client->injected_link_message) != 0) {
            engine_log(client, NA_LOG_INFO, message);
            strcpy(client->injected_link_message, message);
        }
    } else if (source == NA_ANDROID_LINK_NONE && source != client->last_link_source) {
        engine_log(client, NA_LOG_WARN, "未找到可用的校园网网卡：无法确认 IPv4 地址或接口");
    }
    client->last_link_source = source;
    const bool found = source == NA_ANDROID_LINK_INJECTED || source == NA_ANDROID_LINK_NATIVE;
    if (found && out->mac[0] == '\0' && !client->warned_mac_missing) {
        client->warned_mac_missing = true;
        engine_log(client, NA_LOG_INFO, "未取得真实 MAC，等待门户发现");
    }
    return found;
}

static uint64_t now_ms(void* ctx)
{
    (void)ctx;
    return na_pf_monotonic_ms();
}

static bool local_wall_time(void* ctx, struct tm* out)
{
    JNIEnv* env = ((struct client*)ctx)->request_env;
    if (env == NULL) return false;
    if ((*env)->PushLocalFrame(env, 2) != JNI_OK) {
        (*env)->ExceptionClear(env);
        return false;
    }
    bool ok = false;
    jclass type = (*env)->FindClass(env, "java/time/LocalDateTime");
    if (type == NULL) goto done;
    jmethodID now = (*env)->GetStaticMethodID(env, type, "now", "()Ljava/time/LocalDateTime;");
    if (now == NULL) goto done;
    jobject date = (*env)->CallStaticObjectMethod(env, type, now);
    if (date == NULL || (*env)->ExceptionCheck(env)) goto done;
    static const char* const getters[] = {"getYear", "getMonthValue", "getDayOfMonth", "getHour", "getMinute", "getSecond"};
    jint fields[sizeof(getters) / sizeof(*getters)];
    for (size_t i = 0; i < sizeof(getters) / sizeof(*getters); ++i) {
        jmethodID method = (*env)->GetMethodID(env, type, getters[i], "()I");
        if (method == NULL) goto done;
        fields[i] = (*env)->CallIntMethod(env, date, method);
        if ((*env)->ExceptionCheck(env)) goto done;
    }
    *out = (struct tm){.tm_year = fields[0] - 1900, .tm_mon = fields[1] - 1, .tm_mday = fields[2],
                       .tm_hour = fields[3], .tm_min = fields[4], .tm_sec = fields[5]};
    ok = true;
done:
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    (*env)->PopLocalFrame(env, NULL);
    return ok;
}

static uint32_t request_timeout(const struct client* client, uint32_t requested_ms)
{
    if (client->tick_deadline == 0) return requested_ms;
    const uint64_t now = na_pf_monotonic_ms();
    if (now >= client->tick_deadline) return 0;
    const uint64_t remaining = client->tick_deadline - now;
    return remaining < requested_ms ? (uint32_t)remaining : requested_ms;
}

static na_http_io_t get_bound(void* ctx, const na_url_t* url, const char* ipv4, unsigned index,
                              uint32_t timeout_ms, na_http_get_response_t* out)
{
    if (index == 0 || ipv4 == NULL || *ipv4 == '\0') return NA_HTTP_FAILED;
    timeout_ms = request_timeout(ctx, timeout_ms);
    if (timeout_ms == 0) return NA_HTTP_TIMEOUT;
    return na_default_transport.get_bound(na_default_transport.ctx, url, ipv4, index, timeout_ms, out);
}

static na_http_io_t post(void* ctx, const na_http_request_t* request, na_http_response_t* out)
{
    if (request->interface_index == 0 || request->source_ipv4 == NULL || *request->source_ipv4 == '\0') {
        return NA_HTTP_FAILED;
    }
    struct client* client = ctx;
    if (client->tick_deadline != 0 && request->body_len == 0 && request->algo_id != NULL &&
        strcmp(request->algo_id, NA_DYNAMIC_INIT_ID) == 0) {
        /* Give module negotiation its own budget so a timeout still leaves time for AES. */
        const uint64_t start = now_ms(client);
        const na_http_io_t result = na_default_transport.post(na_default_transport.ctx, request, out);
        client->tick_deadline += now_ms(client) - start;
        return result;
    }
    na_http_request_t bounded = *request;
    bounded.timeout_ms = request_timeout(ctx, request->timeout_ms);
    if (bounded.timeout_ms == 0) return NA_HTTP_TIMEOUT;
    return na_default_transport.post(na_default_transport.ctx, &bounded, out);
}

static bool send_udp(void* ctx, const char* host, uint16_t port, const char* ipv4, unsigned index,
                     const void* data, size_t len, uint32_t timeout_ms)
{
    if (index == 0 || ipv4 == NULL || *ipv4 == '\0') return false;
    timeout_ms = request_timeout(ctx, timeout_ms);
    return timeout_ms != 0 && na_default_transport.udp(na_default_transport.ctx, host, port, ipv4,
                                                       index, data, len, timeout_ms);
}

static struct client* from_handle(jlong handle)
{
    return (struct client*)(intptr_t)handle;
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_setLinkInfo(
    JNIEnv* env, jclass type, jstring ipv4, jstring gateway, jstring mac, jint ifindex, jstring ifname)
{
    (void)type;
    const jstring strings[] = {ipv4, gateway, mac, ifname};
    char* fields[sizeof(strings) / sizeof(strings[0])] = {0};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        fields[i] = get_utf8(env, strings[i]);
        if ((*env)->ExceptionCheck(env)) goto cleanup;
    }
    na_android_set_link_info(fields[0], fields[1], fields[2], ifindex > 0 ? (unsigned)ifindex : 0, fields[3]);

cleanup:
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) free(fields[i]);
}

JNIEXPORT jlong JNICALL Java_com_esnetauth_hunan_NativeClient_create(
    JNIEnv* env, jclass type, jstring config_path, jstring log_dir, jstring probe_url)
{
    (void)type;
    struct client* client = calloc(1, sizeof(*client));
    if (client == NULL) return 0;
    client->config_path = get_utf8(env, config_path);
    if (client->config_path != NULL) client->log_dir = get_utf8(env, log_dir);
    char* url_text = client->log_dir != NULL && probe_url != NULL ? get_utf8(env, probe_url) : NULL;
    char error[192] = "Configuration and log paths must be absolute";
    if (client->config_path == NULL || client->config_path[0] != '/' ||
        client->log_dir == NULL || client->log_dir[0] != '/') goto failed;

    na_url_t probe;
    const char* url = probe_url == NULL || (url_text != NULL && *url_text == '\0') ? NA_DEFAULT_PROBE_URL : url_text;
    if (url == NULL || !na_url_parse(url, NULL, &probe)) {
        strcpy(error, "Invalid HTTP probe URL");
        goto failed;
    }
    client->session_path = na_android_session_path(client->config_path);
    if (client->session_path == NULL || strcmp(client->session_path, client->config_path) == 0) {
        strcpy(error, "Cannot derive a separate session.json path");
        goto failed;
    }
    if (!load_config(client, error, sizeof(error))) goto failed;

    /* Keep the unbound GET absent so a missing link cannot fall back to Android's default network. */
    client->transport = (na_transport_t){.ctx = client, .get_bound = get_bound, .post = post, .udp = send_udp};
    const na_flow_t flow = {
        .config = &client->config,
        .select_link = select_link,
        .link_ctx = client,
        .resolve_interface = na_android_resolve_interface,
        .transport = &client->transport,
        .clock = now_ms,
        .clock_ctx = client,
        .local_wall_time = local_wall_time,
        .timeout_ms = client->config.op_timeout * 1000u,
        .probe_timeout_ms = client->config.conn_timeout * 1000u,
        .session_path = client->session_path
    };
    engine_log(client, NA_LOG_INFO, client->config.enabled ? "配置已应用" : "配置已应用，自动认证已停用");
    na_engine_init(&client->engine, &flow, &probe, engine_log, client);
    if (client->config.enabled) {
        client->startup_cleanup = na_pf_file_info(client->session_path, NULL, NULL);
        if (!client->startup_cleanup) na_engine_command(&client->engine, NA_COMMAND_CONNECT);
    }
    free(url_text);
    return (jlong)(intptr_t)client;

failed:
    na_android_log(NA_LOG_ERROR, error);
    free(url_text);
    client_free(client);
    return 0;
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_destroy(JNIEnv* env, jclass type, jlong handle)
{
    (void)env;
    (void)type;
    client_free(from_handle(handle));
}

static void command(jlong handle, na_command_t value)
{
    struct client* client = from_handle(handle);
    if (client == NULL) return;
    if (value == NA_COMMAND_DISCONNECT) client->startup_cleanup = false;
    na_engine_command(&client->engine, value);
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_connect(JNIEnv* env, jclass type, jlong handle)
{
    (void)env;
    (void)type;
    command(handle, NA_COMMAND_CONNECT);
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_disconnect(JNIEnv* env, jclass type, jlong handle)
{
    (void)env;
    (void)type;
    command(handle, NA_COMMAND_DISCONNECT);
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_reauth(JNIEnv* env, jclass type, jlong handle)
{
    (void)env;
    (void)type;
    command(handle, NA_COMMAND_REAUTH);
}

static void startup_cleanup(struct client* client)
{
    na_engine_t* engine = &client->engine;
    client->startup_cleanup = false;
    na_session_t restored;
    const bool ready = !na_pf_file_info(client->session_path, NULL, NULL) ||
        (na_engine_restore_session(engine, false, &restored) &&
         na_exchange_term_confirmed(na_engine_force_logout(engine, &restored)) &&
         !engine->logout_store_delete_failed);
    if (ready) {
        na_engine_command(engine, NA_COMMAND_CONNECT);
    } else {
        engine->pending = NA_COMMAND_NONE;
        engine->status = NA_ENGINE_MANUAL;
    }
}

JNIEXPORT void JNICALL Java_com_esnetauth_hunan_NativeClient_tick(JNIEnv* env, jclass type, jlong handle)
{
    (void)type;
    struct client* client = from_handle(handle);
    if (client == NULL) return;
    na_engine_t* engine = &client->engine;
    client->tick_deadline = na_pf_monotonic_ms() + engine->flow.timeout_ms;
    const na_link_t previous = engine->probe_link;
    const bool found = select_link(client, NULL, &engine->probe_link);
    if (found != engine->probe_link_known || previous.interface_index != engine->probe_link.interface_index ||
        strcmp(previous.ipv4, engine->probe_link.ipv4) != 0 || strcmp(previous.mac, engine->probe_link.mac) != 0) {
        engine->probe_seen = false;
    }
    engine->probe_link_known = found;
    client->request_env = env;
    if (client->startup_cleanup) startup_cleanup(client);
    else (void)na_engine_step(engine);
    client->request_env = NULL;
    client->tick_deadline = 0;
}

static const char* state_text(na_engine_status_t state)
{
    switch (state) {
        case NA_ENGINE_IDLE:
        case NA_ENGINE_OPEN: return "idle";
        case NA_ENGINE_PROBING: return "probing";
        case NA_ENGINE_ONLINE: return "online";
        case NA_ENGINE_RETRY: return "retry";
        case NA_ENGINE_MANUAL: return "manual";
        case NA_ENGINE_STOPPED: return "stopped";
    }
    return "idle";
}

struct network_status {
    const char* internet;
    const char* probe;
};

static struct network_status network_status(const na_engine_t* engine, uint64_t now)
{
    const bool live = na_engine_session_live(engine);
    if (!engine->probe_seen || now < engine->probe_at_ms || now - engine->probe_at_ms >= PROBE_STALE_MS) {
        return (struct network_status){live ? "up" : "unknown", "stale"};
    }
    switch (engine->last_probe) {
        case NA_PORTAL_OPEN: return (struct network_status){"up", "ok"};
        case NA_PORTAL_AUTH: return (struct network_status){live ? "up" : "captive", "ok"};
        case NA_PORTAL_TIMEOUT: return (struct network_status){live ? "up" : "down", "timeout"};
        case NA_PORTAL_FAILED: return (struct network_status){live ? "up" : "down", "failed"};
    }
    return (struct network_status){live ? "up" : "unknown", "stale"};
}

static const char* json_bool(bool value)
{
    return value ? "true" : "false";
}

static jstring finish_json(JNIEnv* env, na_json_writer_t* writer)
{
    char* text = na_json_finish(writer);
    jstring result = text == NULL ? NULL : new_utf8(env, text);
    free(text);
    return result;
}

JNIEXPORT jstring JNICALL Java_com_esnetauth_hunan_NativeClient_statusJson(JNIEnv* env, jclass type, jlong handle)
{
    (void)type;
    const struct client* client = from_handle(handle);
    if (client == NULL) {
        return new_utf8(env, "{\"state\":\"stopped\",\"authenticated\":false,\"internet\":\"unknown\","
                             "\"probe\":\"stale\",\"linkIp\":\"\",\"linkName\":\"\",\"server\":\"\","
                             "\"sessionSeconds\":0,\"message\":\"客户端未初始化\","
                             "\"logoutPending\":false,\"forceLogoutPending\":false}");
    }
    const na_engine_t* engine = &client->engine;
    const uint64_t now = na_pf_monotonic_ms();
    const bool authenticated = engine->status == NA_ENGINE_ONLINE;
    const struct network_status network = network_status(engine, now);
    const bool logout_pending = engine->pending == NA_COMMAND_DISCONNECT || client->startup_cleanup ||
        (engine->term_status == NA_TERM_UNCONFIRMED && engine->session.ticket[0] != '\0') ||
        (!authenticated && engine->status != NA_ENGINE_PROBING && na_pf_file_info(client->session_path, NULL, NULL));
    const na_link_t* link = authenticated ? &engine->session.link : &engine->probe_link;
    const char* name = authenticated ? client->login_link_name : client->probe_link_name;
    char resolved_name[IF_NAMESIZE];
    if (name[0] == '\0' && link->interface_index != 0 &&
        if_indextoname(link->interface_index, resolved_name) != NULL) name = resolved_name;
    char server[sizeof(client->config.portal) + 8];
    const bool ipv6 = strchr(client->config.portal, ':') != NULL;
    snprintf(server, sizeof(server), "%s%s%s:%u", ipv6 ? "[" : "", client->config.portal, ipv6 ? "]" : "",
             (unsigned)client->config.portal_port);
    const uint64_t seconds = authenticated && now >= engine->session_started_ms ?
        (now - engine->session_started_ms) / 1000u : 0;
    const size_t last_log = (client->log_next + LOG_CAPACITY - 1u) % LOG_CAPACITY;
    const char* message = client->log_count != 0 ? client->logs[last_log] : "";

    na_json_writer_t writer = {0};
    na_json_write(&writer, "{\"state\":\"%s\",\"authenticated\":%s,\"internet\":\"%s\","
                           "\"probe\":\"%s\",\"linkIp\":",
                  state_text(engine->status), json_bool(authenticated), network.internet, network.probe);
    na_json_write_string(&writer, link->ipv4);
    na_json_write(&writer, ",\"linkName\":");
    na_json_write_string(&writer, name);
    na_json_write(&writer, ",\"server\":");
    na_json_write_string(&writer, server);
    na_json_write(&writer, ",\"sessionSeconds\":%" PRIu64 ",\"message\":", seconds);
    na_json_write_string(&writer, message);
    na_json_write(&writer, ",\"logoutPending\":%s,\"forceLogoutPending\":%s}",
                  json_bool(logout_pending), json_bool(client->force_logout_pending));
    return finish_json(env, &writer);
}

JNIEXPORT jstring JNICALL Java_com_esnetauth_hunan_NativeClient_logTail(
    JNIEnv* env, jclass type, jlong handle, jint lines)
{
    (void)type;
    const struct client* client = from_handle(handle);
    if (client == NULL || lines <= 0 || client->log_count == 0) return (*env)->NewStringUTF(env, "");
    const size_t count = (size_t)lines < client->log_count ? (size_t)lines : client->log_count;
    const size_t first = (client->log_next + LOG_CAPACITY - count) % LOG_CAPACITY;
    na_json_writer_t buffer = {0};
    for (size_t i = 0; i < count; ++i) {
        const char* line = client->logs[(first + i) % LOG_CAPACITY];
        na_json_write(&buffer, "%s%s", i == 0 ? "" : "\n", line);
    }
    return finish_json(env, &buffer);
}

struct logout_result {
    bool ok;
    bool cleaned;
    const char* message;
};

static struct logout_result clean_local_record(struct client* client)
{
    na_engine_t* engine = &client->engine;
    const bool deleted = na_session_store_delete(client->session_path);
    engine->logout_store_delete_failed = !deleted;
    if (!deleted) {
        return (struct logout_result){false, false, "无法删除残留会话文件 session.json"};
    }
    engine->status = NA_ENGINE_IDLE;
    engine->recovering = false;
    engine->probe_seen = false;
    return (struct logout_result){true, true, "本地残留记录已清理"};
}

static struct logout_result force_logout(struct client* client)
{
    na_engine_t* engine = &client->engine;
    /* Check for an existing path separately so an invalid store can still be removed. */
    struct stat info;
    const bool record_exists = lstat(client->session_path, &info) == 0;
    if (!record_exists && errno != ENOENT) {
        return (struct logout_result){false, false, "无法检查残留会话文件 session.json"};
    }
    const bool use_memory = engine->session.ticket[0] != '\0';
    if (!use_memory && !record_exists) return (struct logout_result){false, false, "没有可注销的会话"};

    client->startup_cleanup = false;
    engine->pending = NA_COMMAND_NONE;
    na_session_t restored;
    if (!use_memory && !na_engine_restore_session(engine, true, &restored)) {
        na_session_record_t disk;
        if (na_session_store_read(client->session_path, &client->config, &disk)) {
            /* A missing original link may be temporary. Keep the valid ticket for another attempt. */
            return (struct logout_result){false, false, "无法确认原网卡，已保留残留会话记录"};
        }
        return clean_local_record(client);
    }

    const na_session_t* session = use_memory ? &engine->session : &restored;
    if (!na_exchange_term_confirmed(na_engine_force_logout(engine, session))) {
        return (struct logout_result){false, false, "强制注销失败：门户未确认注销"};
    }
    if (lstat(client->session_path, &info) == 0) {
        na_session_record_t disk;
        if (!na_session_store_read(client->session_path, &client->config, &disk)) return clean_local_record(client);
    } else if (errno == ENOENT) {
        engine->logout_store_delete_failed = false;
        return (struct logout_result){true, record_exists, "强制注销完成"};
    }
    engine->logout_store_delete_failed = true;
    return (struct logout_result){false, false, "门户已确认注销，但无法删除残留会话文件 session.json"};
}

JNIEXPORT jstring JNICALL Java_com_esnetauth_hunan_NativeClient_forceLogout(JNIEnv* env, jclass type, jlong handle)
{
    (void)type;
    struct client* client = from_handle(handle);
    struct logout_result result = {false, false, "客户端未初始化"};
    if (client != NULL) {
        client->force_logout_pending = true;
        client->request_env = env;
        result = force_logout(client);
        client->request_env = NULL;
        client->force_logout_pending = false;
        engine_log(client, result.ok ? NA_LOG_INFO : NA_LOG_WARN, result.message);
    }
    na_json_writer_t writer = {0};
    na_json_write(&writer, "{\"ok\":%s,\"cleaned\":%s,\"message\":", json_bool(result.ok), json_bool(result.cleaned));
    na_json_write_string(&writer, result.message);
    na_json_write(&writer, "}");
    return finish_json(env, &writer);
}
