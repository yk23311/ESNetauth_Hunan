#include "session/engine.h"
#include "session/persist.h"
#include "platform_if/platform.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define STATUS_INTERVAL_MS 60000u

static uint64_t after(uint64_t now, uint32_t delay)
{
    return delay <= UINT64_MAX - now ? now + delay : UINT64_MAX;
}

static uint64_t sooner(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

static void log_line(const na_engine_t* e, na_log_level_t level, const char* text)
{
    if (e->log != NULL) e->log(e->log_ctx, level, text);
}

static void log_reply(const na_engine_t* e, na_log_level_t level, const char* operation, na_exchange_t reply)
{
    char message[120];
    const char* io = reply.io == NA_HTTP_RECEIVED ? "received" : reply.io == NA_HTTP_TIMEOUT ? "timeout" : "failed";
    snprintf(message, sizeof(message), "%s: %s, HTTP %ld, Error-Code %d",
             operation, io, reply.http_status, reply.code);
    log_line(e, level, message);
}

static void login_progress(void* ctx, na_login_stage_t stage)
{
    na_engine_t* e = ctx;
    const unsigned bit = 1u << stage;
    if ((e->login_progress & bit) == 0) {
        e->login_progress |= bit;
        log_line(e, NA_LOG_INFO, stage == NA_LOGIN_STAGE_TICKET ? "取票成功" : "RN 注册已发送");
    }
}

static void warn_credentials(na_engine_t* e)
{
    if (e->credentials_warned) return;
    e->credentials_warned = true;
    log_line(e, NA_LOG_WARN, "尚未填写账号或密码，认证不会启动。请在网页「设置」或配置文件中填写。");
}

static void finish_recovery(na_engine_t* e, na_log_level_t level, const char* message)
{
    if (!e->recovering) return;
    e->recovering = false;
    log_line(e, level, message);
}

void na_engine_init(na_engine_t* e, const na_flow_t* flow, const na_url_t* probe,
                    na_engine_log_fn log, void* log_ctx)
{
    *e = (na_engine_t){
        .flow = *flow, .probe = *probe, .log = log, .log_ctx = log_ctx, .status = NA_ENGINE_IDLE,
        .status_due_ms = after(flow->clock(flow->clock_ctx), STATUS_INTERVAL_MS)
    };
    if (flow->link != NULL) {
        e->probe_link = *flow->link;
        e->probe_link_known = true;
    } else if (flow->select_link != NULL) {
        e->probe_link_known = flow->select_link(flow->link_ctx, NULL, &e->probe_link);
    }
    e->flow.login_progress = login_progress;
    e->flow.login_progress_ctx = e;
}

void na_engine_command(na_engine_t* e, na_command_t cmd)
{
    if (cmd >= NA_COMMAND_CONNECT && cmd <= NA_COMMAND_STOP &&
        e->status != NA_ENGINE_STOPPED && e->pending != NA_COMMAND_STOP) e->pending = cmd;
}

bool na_engine_restore_session(na_engine_t* e, bool manual, na_session_t* session)
{
    na_session_record_t disk;
    time_t now;
    const char* path = e->flow.session_path;
    if (na_session_store_read(path, e->flow.config, &disk) &&
        (manual || (na_pf_wall_time(&now) && now >= 0 && (uint64_t)now >= disk.saved_at &&
                    !na_session_is_expired(disk.saved_at, (uint64_t)now))) &&
        strlen(disk.session.link.mac) == 12 &&
        strspn(disk.session.link.mac, "0123456789abcdef") == 12 &&
        e->flow.resolve_interface != NULL) {
        na_link_t* link = &disk.session.link;
        link->interface_index = e->flow.resolve_interface(e->flow.link_ctx, link->mac, link->ipv4);
        if (link->interface_index != 0) {
            *session = disk.session;
            return true;
        }
    }
    uint64_t size, modified;
    if (!e->restore_skip_reported && na_pf_file_info(path, &size, &modified)) {
        e->restore_skip_reported = true;
        log_line(e, NA_LOG_WARN, "残留会话无法自动注销：记录过期、门户或账号不匹配，或无法确认原网卡；可在网页点击“强制注销”");
    }
    return false;
}

static void clear_record(na_engine_t* e, const na_session_t* session)
{
    na_session_record_t disk;
    const char* path = e->flow.session_path;
    uint64_t size, modified;
    e->logout_store_delete_failed = na_pf_file_info(path, &size, &modified) &&
        (!na_session_store_read(path, e->flow.config, &disk) ||
         strcmp(disk.session.ticket, session->ticket) != 0 || !na_session_store_delete(path));
    if (e->logout_store_delete_failed) {
        log_line(e, NA_LOG_WARN, "门户已确认注销，但无法删除残留会话文件 session.json");
    }
}

static void report_logout(const na_engine_t* e, na_exchange_t reply, bool confirmed)
{
    log_reply(e, confirmed ? NA_LOG_INFO : NA_LOG_WARN, confirmed ? "注销成功" : "注销未确认", reply);
}

/* One immediate retry: the portal sometimes rejects a race with a 4xx. */
static na_exchange_t term_with_retry(na_engine_t* e, const na_session_t* session, bool force)
{
    na_exchange_t reply = na_flow_session_request(&e->flow, session, NA_EP_TERM, e->flow.timeout_ms);
    if (!na_exchange_term_confirmed(reply) && (force || (reply.http_status >= 400 && reply.http_status < 500))) {
        reply = na_flow_session_request(&e->flow, session, NA_EP_TERM, e->flow.timeout_ms);
    }
    return reply;
}

static bool record_logout(na_engine_t* e, const na_session_t* session, na_exchange_t reply)
{
    const bool confirmed = na_exchange_term_confirmed(reply);
    e->term_status = confirmed ? NA_TERM_CONFIRMED : NA_TERM_UNCONFIRMED;
    if (confirmed) clear_record(e, session);
    if (!confirmed || !e->logout_store_delete_failed) report_logout(e, reply, confirmed);
    return confirmed;
}

static void reset_session_liveness(na_engine_t* e)
{
    e->last_keep_ok_ms = 0;
    e->last_state_ok_ms = 0;
    e->keep_ok_seen = false;
    e->state_ok_seen = false;
    e->login_ok_seen = false;
}

void na_engine_finish_force_logout(na_engine_t* e, const na_session_t* session, na_exchange_t reply)
{
    e->logout_store_delete_failed = false;
    if (record_logout(e, session, reply)) {
        na_flow_session_release(&e->flow, &e->session);
        e->pending = NA_COMMAND_NONE;
        e->status = NA_ENGINE_IDLE;
        e->recovering = false;
        e->probe_seen = false;
        e->probe_after_ip_change = false;
        reset_session_liveness(e);
    }
}

na_exchange_t na_engine_force_logout(na_engine_t* e, const na_session_t* session)
{
    const na_exchange_t reply = term_with_retry(e, session, true);
    na_engine_finish_force_logout(e, session, reply);
    return reply;
}

static bool end_session(na_engine_t* e, bool expired, bool stopping)
{
    na_session_t restored;
    const na_session_t* session = &e->session;
    if (session->ticket[0] == '\0') {
        uint64_t size, modified;
        if (!na_pf_file_info(e->flow.session_path, &size, &modified)) {
            if (stopping) log_line(e, NA_LOG_INFO, "没有需要注销的会话");
            return true;
        }
        if (e->logout_store_delete_failed || !na_engine_restore_session(e, false, &restored)) return false;
        session = &restored;
    }
    const na_exchange_t reply = term_with_retry(e, session, false);
    const bool confirmed = record_logout(e, session, reply);
    if (!confirmed) {
        char detail[512];
        const bool ipv6 = strchr(session->term.host, ':') != NULL;
        const size_t path_len = strcspn(session->term.target, "?");
        snprintf(detail, sizeof(detail),
                 "注销请求 %s%.96s%s:%u%.*s 返回 HTTP %ld；门户可能仍保留会话，网络可能仍然可用",
                 ipv6 ? "[" : "", session->term.host, ipv6 ? "]" : "",
                 (unsigned)session->term.port, (int)(path_len < 160 ? path_len : 160), session->term.target,
                 reply.http_status);
        log_line(e, NA_LOG_WARN, detail);
        /* Two state replies already confirmed that this ticket is logged out. */
        if (expired) clear_record(e, session);
    }
    if (confirmed || expired || (stopping && e->session.dynamic != NULL)) {
        na_flow_session_release(&e->flow, &e->session);
        reset_session_liveness(e);
    }
    return confirmed || expired;
}

static void start_probe(na_engine_t* e, uint64_t now)
{
    e->status = NA_ENGINE_PROBING;
    e->probe_due_ms = now;
    e->retry_index = 0;
    e->probe_seen = false;
    e->probe_after_ip_change = false;
    e->probe_fail_streak = 0;
    e->probe_timeout_streak = 0;
    e->login_progress = 0;
    e->login_failure_reported = false;
    e->fallback_reported = false;
}

static void handle_command(na_engine_t* e, bool waiting_for_credentials)
{
    const na_command_t cmd = e->pending;
    e->pending = NA_COMMAND_NONE;
    switch (cmd) {
        case NA_COMMAND_STOP:
        case NA_COMMAND_DISCONNECT:
            e->recovering = false;
            e->probe_after_ip_change = false;
            end_session(e, false, cmd == NA_COMMAND_STOP);
            e->status = cmd == NA_COMMAND_STOP ? NA_ENGINE_STOPPED : NA_ENGINE_IDLE;
            break;
        case NA_COMMAND_CONNECT:
        case NA_COMMAND_REAUTH:
            if (waiting_for_credentials) break;
            if (cmd == NA_COMMAND_CONNECT && e->status == NA_ENGINE_ONLINE) break;
            e->recovering = false;
            if (e->session.ticket[0] != '\0') {
                if (cmd == NA_COMMAND_CONNECT && e->term_status == NA_TERM_UNCONFIRMED) {
                    na_flow_session_release(&e->flow, &e->session);
                    reset_session_liveness(e);
                } else if (!end_session(e, false, false)) {
                    if (cmd == NA_COMMAND_REAUTH) {
                        e->status = NA_ENGINE_MANUAL;
                        break;
                    }
                    na_flow_session_release(&e->flow, &e->session);
                    reset_session_liveness(e);
                }
            }
            start_probe(e, e->flow.clock(e->flow.clock_ctx));
            break;
        case NA_COMMAND_NONE:
            break;
    }
}

static const char* probe_text(na_portal_state_t state)
{
    switch (state) {
        case NA_PORTAL_OPEN: return "互联网可用";
        case NA_PORTAL_AUTH: return "需要认证";
        case NA_PORTAL_FAILED: return "探测失败";
        case NA_PORTAL_TIMEOUT: return "探测超时";
    }
    return "待确认";
}

static bool probe_is_bound(const na_engine_t* e)
{
    return e->probe_link_known &&
        e->flow.transport != NULL && e->flow.transport->get_bound != NULL &&
        (e->probe_link.ipv4[0] != '\0' || e->probe_link.interface_index != 0);
}

bool na_engine_session_live(const na_engine_t* e)
{
    if (e == NULL || e->status != NA_ENGINE_ONLINE || e->flow.clock == NULL) return false;
    const uint64_t now = e->flow.clock(e->flow.clock_ctx);
    const bool keep_recorded = e->keep_ok_seen || e->last_keep_ok_ms != 0;
    if (keep_recorded && now >= e->last_keep_ok_ms && now - e->last_keep_ok_ms < 2u * NA_KEEP_INTERVAL_MS) {
        return true;
    }
    const bool state_recorded = e->state_ok_seen || e->last_state_ok_ms != 0;
    if (state_recorded && now >= e->last_state_ok_ms && now - e->last_state_ok_ms < 2u * NA_STATE_INTERVAL_MS) {
        return true;
    }
    if (e->login_ok_seen && now >= e->session_started_ms && now - e->session_started_ms < 2u * NA_STATE_INTERVAL_MS) {
        return true;
    }
    return false;
}

uint32_t na_engine_probe_retry_delay_ms(const na_engine_t* e, na_portal_state_t state)
{
    if (state == NA_PORTAL_TIMEOUT && e != NULL && e->probe_timeout_streak < NA_PROBE_STREAK_WARN) {
        return NA_PROBE_TIMEOUT_RETRY_MS;
    }
    return NA_STATE_INTERVAL_MS;
}

void na_engine_report_probe_result(na_engine_t* e, na_portal_state_t state,
                                   const na_portal_t* portal, uint64_t now)
{
    e->last_probe = state;
    if (state == NA_PORTAL_OPEN || state == NA_PORTAL_AUTH) {
        e->probe_fail_streak = 0;
        e->probe_timeout_streak = 0;
        if (portal != NULL && portal->via_fallback && portal->fallback_host[0] != '\0' &&
            (!e->probe_fallback_reported || e->probe_fallback_generation != e->generation)) {
            char message[128];
            snprintf(message, sizeof(message), "域名探测超时，改用 IP 直连探测（%s）", portal->fallback_host);
            log_line(e, NA_LOG_INFO, message);
            e->probe_fallback_reported = true;
            e->probe_fallback_generation = e->generation;
        }
        if (!e->probe_reported || state != e->reported_probe) log_line(e, NA_LOG_INFO, probe_text(state));
        e->probe_reported = true;
        e->reported_probe = state;
        e->reported_probe_at_ms = now;
        if (state == NA_PORTAL_OPEN) e->probe_due_ms = after(now, NA_STATE_INTERVAL_MS);
        return;
    }

    const bool bound = probe_is_bound(e);
    if (state == NA_PORTAL_TIMEOUT) {
        ++e->probe_timeout_streak;
        e->probe_fail_streak = e->probe_timeout_streak;
        e->probe_due_ms = after(now, na_engine_probe_retry_delay_ms(e, state));
        if (e->probe_timeout_streak == NA_PROBE_STREAK_WARN) {
            const char* fallback_note =
                (portal != NULL && portal->fallback_attempted) ? "（已尝试 IP 直连）" : "";
            char message[192];
            if (bound && e->probe_link.ipv4[0] != '\0') {
                snprintf(message, sizeof(message), "探测连续 %u 次超时（已绑定网卡 %s），稍后继续重试%s",
                         NA_PROBE_STREAK_WARN, e->probe_link.ipv4, fallback_note);
            } else {
                snprintf(message, sizeof(message), "探测连续 %u 次超时，稍后继续重试%s",
                         NA_PROBE_STREAK_WARN, fallback_note);
            }
            log_line(e, NA_LOG_WARN, message);
            e->probe_reported = true;
            e->reported_probe = NA_PORTAL_TIMEOUT;
            e->reported_probe_at_ms = now;
        } else if (e->probe_timeout_streak > NA_PROBE_STREAK_WARN && e->reported_probe == NA_PORTAL_TIMEOUT) {
            e->reported_probe_at_ms = now;
        }
        return;
    }

    if (e->probe_timeout_streak > 0) {
        e->probe_timeout_streak = 0;
        e->probe_fail_streak = 0;
    }
    ++e->probe_fail_streak;
    e->probe_due_ms = after(now, NA_STATE_INTERVAL_MS);
    if (e->probe_fail_streak == NA_PROBE_STREAK_WARN) {
        char message[160];
        if (bound && e->probe_link.ipv4[0] != '\0') {
            snprintf(message, sizeof(message), "探测连续 %u 次失败（已绑定网卡 %s）",
                     NA_PROBE_STREAK_WARN, e->probe_link.ipv4);
        } else {
            snprintf(message, sizeof(message), "探测连续 %u 次失败", NA_PROBE_STREAK_WARN);
        }
        log_line(e, NA_LOG_WARN, message);
    } else if (bound) {
        if (!e->probe_binding_failure_reported) {
            e->probe_binding_failure_reported = true;
            char message[160];
            snprintf(message, sizeof(message), "%s（已绑定网卡 %s）；若开启了代理/VPN，请关闭或改为直连",
                     probe_text(state), e->probe_link.ipv4);
            log_line(e, NA_LOG_WARN, message);
        }
    } else if (!e->probe_reported || state != e->reported_probe) {
        log_line(e, NA_LOG_WARN, probe_text(state));
    }
    e->probe_reported = true;
    e->reported_probe = NA_PORTAL_FAILED;
    e->reported_probe_at_ms = now;
}

void na_engine_report_probe(na_engine_t* e, na_portal_state_t state, uint64_t now)
{
    na_engine_report_probe_result(e, state, NULL, now);
}

na_portal_state_t na_engine_probe(const na_engine_t* e, uint32_t timeout_ms, na_portal_t* out)
{
    if (e->probe_link_known) {
        return na_portal_probe_bound(e->flow.transport, &e->probe, e->flow.config, e->probe_link.ipv4,
                                     e->probe_link.interface_index, timeout_ms, out);
    }
    return na_portal_probe(e->flow.transport, &e->probe, e->flow.config, timeout_ms, out);
}

static na_portal_state_t run_probe(na_engine_t* e, na_portal_t* portal)
{
    const uint32_t timeout = e->flow.probe_timeout_ms ? e->flow.probe_timeout_ms : e->flow.timeout_ms;
    const na_portal_state_t state = na_engine_probe(e, timeout, portal);
    e->last_portal = *portal;
    e->probe_at_ms = e->flow.clock(e->flow.clock_ctx);
    e->probe_seen = true;
    na_engine_report_probe_result(e, state, portal, e->probe_at_ms);
    return state;
}

static void probe_and_login(na_engine_t* e)
{
    na_portal_t portal;
    const na_portal_state_t state = run_probe(e, &portal);
    if (state != NA_PORTAL_AUTH) {
        e->status = state == NA_PORTAL_OPEN ? NA_ENGINE_OPEN : NA_ENGINE_PROBING;
        if (state == NA_PORTAL_OPEN) {
            e->retry_index = 0;
            e->login_failure_reported = false;
            finish_recovery(e, NA_LOG_INFO, "自动恢复成功，互联网可用");
        }
        e->probe_due_ms = after(e->flow.clock(e->flow.clock_ctx), na_engine_probe_retry_delay_ms(e, state));
        return;
    }

    if (!na_config_has_credentials(e->flow.config)) {
        e->status = NA_ENGINE_MANUAL;
        warn_credentials(e);
        finish_recovery(e, NA_LOG_WARN, "自动恢复放弃，请检查配置");
        return;
    }
    if (!portal.from_redirect && !e->fallback_reported) {
        log_line(e, NA_LOG_WARN, "使用配置中的门户地址");
        e->fallback_reported = true;
    }
    const na_login_result_t result = na_flow_login(&e->flow, &portal, &e->session);
    if (result.module_fallback) log_line(e, NA_LOG_WARN, "动态算法模块加载失败，改用 AES 尝试一次");
    if (result.logout_attempted) {
        const bool confirmed = na_exchange_term_confirmed(result.logout);
        e->term_status = confirmed ? NA_TERM_CONFIRMED : NA_TERM_UNCONFIRMED;
        report_logout(e, result.logout, confirmed);
    }
    const uint64_t now = e->flow.clock(e->flow.clock_ctx);
    if (result.outcome == NA_LOGIN_OK) {
        e->status = NA_ENGINE_ONLINE;
        e->term_status = NA_TERM_NONE;
        e->session_started_ms = now;
        reset_session_liveness(e);
        e->login_ok_seen = true;
        e->probe_fail_streak = 0;
        e->probe_timeout_streak = 0;
        e->heartbeat_failed = false;
        e->state_was_alive = false;
        e->probe_binding_failure_reported = false;
        e->probe_fallback_reported = false;
        e->login_failure_reported = false;
        e->keep_due_ms = after(now, NA_KEEP_INTERVAL_MS);
        e->state_due_ms = after(now, NA_STATE_INTERVAL_MS);
        e->last_keep = e->last_state = (na_exchange_t){.io = NA_HTTP_FAILED, .code = NA_CODE_MISSING};
        e->facts = (struct na_facts){
            .enabled = true, .online = true, .session_generation = ++e->generation,
            .reauth_after_ms = after(now, NA_STATE_INTERVAL_MS),
            .cooldown_until_ms = after(now, NA_REAUTH_COOLDOWN_MS),
            .state_code = NA_CODE_MISSING, .previous_state_code = NA_CODE_MISSING
        };
        char message[sizeof(portal.base.host) + sizeof(portal.base.target) + 64];
        const bool ipv6 = strchr(portal.base.host, ':') != NULL;
        snprintf(message, sizeof(message), "认证成功，门户 http://%s%s%s:%u%s",
                 ipv6 ? "[" : "", portal.base.host, ipv6 ? "]" : "",
                 (unsigned)portal.base.port, portal.base.target);
        log_line(e, NA_LOG_INFO, message);
        finish_recovery(e, NA_LOG_INFO, "自动恢复成功");
        return;
    }

    static const char* const stages[] = {"取票", "RN 注册", "门户认证"};
    const uint32_t delay = result.outcome == NA_LOGIN_TRANSIENT ? na_auth_retry_delay_ms(e->retry_index) : 0;
    if (!e->login_failure_reported || result.stage != e->last_login_failure.stage ||
        result.code != e->last_login_failure.code || result.io != e->last_login_failure.io ||
        result.store_failed != e->last_login_failure.store_failed ||
        result.logout_attempted != e->last_login_failure.logout_attempted) {
        char message[128];
        const char* stage = result.store_failed ? "会话清理记录写入或删除失败" :
                            result.logout_attempted ? "会话参数无效" : stages[result.stage];
        snprintf(message, sizeof(message), "认证失败（%s，Error-Code %d），%s", stage, result.code,
                 delay != 0 ? "将自动重试" : "请检查配置或网络后重试");
        log_line(e, NA_LOG_WARN, message);
        e->last_login_failure = result;
        e->login_failure_reported = true;
    }
    if (delay != 0) {
        ++e->retry_index;
        e->status = NA_ENGINE_RETRY;
        e->probe_due_ms = after(now, delay);
    } else {
        e->status = NA_ENGINE_MANUAL;
        if (!e->recovering && result.outcome == NA_LOGIN_TRANSIENT) {
            log_line(e, NA_LOG_WARN, "认证重试已用尽，请检查配置或网络后重试");
        }
        finish_recovery(e, NA_LOG_WARN, "自动恢复放弃，请检查配置或网络后重试");
    }
}

static na_action_t online_action(na_engine_t* e, uint64_t now)
{
    e->facts.now_ms = now;
    e->facts.heartbeat_due = now >= e->keep_due_ms;
    return na_policy_decide(&e->facts);
}

static bool invalidate_if_ip_changed(na_engine_t* e, uint64_t now)
{
    const char* session_ip = e->session.link.ipv4;
    na_link_t current = {0};
    if (e->flow.link != NULL) {
        current = *e->flow.link;
    } else {
        /* Prefer the session's adapter while it still owns this address. */
        if (e->flow.select_link == NULL || !e->flow.select_link(e->flow.link_ctx, session_ip, &current)) return false;
    }
    if (!na_ipv4_valid(current.ipv4) || strcmp(current.ipv4, "0.0.0.0") == 0 ||
        strcmp(session_ip, current.ipv4) == 0) return false;

    char warning[160];
    snprintf(warning, sizeof(warning), "会话 IP 变化：%s -> %s，判定会话失效（门户票据绑定旧 IP）",
             session_ip, current.ipv4);
    /* Release the live ticket without changing its cleanup record on disk. */
    na_flow_session_release(&e->flow, &e->session);
    reset_session_liveness(e);
    e->facts.online = false;
    e->status = NA_ENGINE_IDLE;
    e->probe_seen = false;
    e->probe_reported = false;
    e->probe_link = current;
    e->probe_link_known = true;
    e->probe_fail_streak = 0;
    e->probe_timeout_streak = 0;
    e->probe_after_ip_change = true;
    e->status_due_ms = now;
    log_line(e, NA_LOG_WARN, warning);
    return true;
}

static void poll_state(na_engine_t* e, uint64_t now)
{
    /* The state request shares the scheduler thread. Give it only the time before keep is due. */
    uint32_t timeout = (uint32_t)sooner(e->flow.timeout_ms, e->keep_due_ms - now);
    const na_exchange_t reply = na_flow_session_request(&e->flow, &e->session, NA_EP_STATE, timeout);
    e->last_state = reply;
    e->state_due_ms = after(now, NA_STATE_INTERVAL_MS);

    e->facts.previous_state_code = e->facts.state_code;
    e->facts.previous_state_observation = e->facts.state_observation;
    e->facts.previous_state_generation = e->facts.state_generation;
    ++e->facts.state_observation;
    e->facts.state_generation = e->generation;
    e->facts.state_code = na_exchange_success(reply) ? reply.code : NA_CODE_MISSING;
    if (e->facts.state_code == 0 || e->facts.state_code == NA_STATE_ALIVE) {
        e->state_was_alive = true;
        e->last_state_ok_ms = e->flow.clock(e->flow.clock_ctx);
        e->state_ok_seen = true;
    } else if (e->facts.state_code == NA_TERM_ALREADY_LOGGED_OUT) {
        if (e->state_was_alive) log_reply(e, NA_LOG_WARN, "会话已失效", reply);
        e->state_was_alive = false;
    }
}

static uint64_t online_step(na_engine_t* e, uint64_t now)
{
    if (online_action(e, now) == NA_ACTION_HEARTBEAT) {
        if (invalidate_if_ip_changed(e, now)) return now;
        const na_exchange_t reply = na_flow_session_request(&e->flow, &e->session, NA_EP_KEEP, e->flow.timeout_ms);
        e->last_keep = reply;
        now = e->flow.clock(e->flow.clock_ctx);
        e->keep_due_ms = after(now, NA_KEEP_INTERVAL_MS);
        const bool failed = !na_exchange_success(reply) || reply.code != 0;
        if (!failed) {
            e->last_keep_ok_ms = now;
            e->keep_ok_seen = true;
        }
        if (failed && !e->heartbeat_failed) log_reply(e, NA_LOG_WARN, "心跳失败", reply);
        e->heartbeat_failed = failed;
    }
    if (now >= e->state_due_ms && now < e->keep_due_ms) {
        if (invalidate_if_ip_changed(e, now)) return now;
        poll_state(e, now);
        now = e->flow.clock(e->flow.clock_ctx);
    }
    if (online_action(e, now) == NA_ACTION_REAUTH) {
        e->recovering = true;
        log_line(e, NA_LOG_WARN, "自动恢复开始，连续两次确认会话已退出");
        end_session(e, true, false);
        now = e->flow.clock(e->flow.clock_ctx);
        start_probe(e, now);
        return now;
    }
    uint64_t next = sooner(e->keep_due_ms, e->state_due_ms);
    if (e->facts.state_code == NA_TERM_ALREADY_LOGGED_OUT &&
        e->facts.previous_state_code == NA_TERM_ALREADY_LOGGED_OUT && now < e->facts.cooldown_until_ms) {
        next = sooner(next, e->facts.cooldown_until_ms);
    }
    return next;
}

static uint64_t step(na_engine_t* e, uint64_t now, bool waiting_for_credentials)
{
    switch (e->status) {
        case NA_ENGINE_PROBING:
        case NA_ENGINE_OPEN:
        case NA_ENGINE_RETRY:
            if (waiting_for_credentials) {
                e->status = NA_ENGINE_IDLE;
                finish_recovery(e, NA_LOG_WARN, "自动恢复放弃，请检查配置");
                return UINT64_MAX;
            }
            if (now >= e->probe_due_ms) probe_and_login(e);
            if (e->status == NA_ENGINE_ONLINE) return sooner(e->keep_due_ms, e->state_due_ms);
            return e->status == NA_ENGINE_MANUAL ? UINT64_MAX : e->probe_due_ms;
        case NA_ENGINE_ONLINE:
            return online_step(e, now);
        case NA_ENGINE_IDLE:
            if (e->probe_after_ip_change) {
                na_portal_t portal;
                e->probe_after_ip_change = false;
                run_probe(e, &portal);
                e->status_due_ms = e->probe_at_ms;
            }
            return UINT64_MAX;
        case NA_ENGINE_MANUAL:
        case NA_ENGINE_STOPPED:
            return UINT64_MAX;
    }
    return UINT64_MAX;
}

void na_engine_report_status(na_engine_t* e)
{
    const uint64_t now = e->flow.clock(e->flow.clock_ctx);
    if (e->status == NA_ENGINE_STOPPED || now < e->status_due_ms) return;
    e->status_due_ms = after(now, STATUS_INTERVAL_MS);
    static const char* const auth[] = {"未认证", "正在探测", "未认证", "等待重试",
                                      "已认证", "等待手动处理", "已停止"};
    const char* authentication = auth[e->status];
    if (!e->probe_after_ip_change) {
        if (!na_config_has_credentials(e->flow.config)) authentication = "等待配置";
        else if (e->status == NA_ENGINE_IDLE && !e->flow.config->enabled) authentication = "未启用";
    }
    const bool fresh_probe = e->probe_reported && now >= e->reported_probe_at_ms &&
        now - e->reported_probe_at_ms < 2u * NA_STATE_INTERVAL_MS;
    const char* internet = "待确认";
    if (fresh_probe) {
        if (na_engine_session_live(e) && e->reported_probe == NA_PORTAL_TIMEOUT) internet = "在线（探测超时）";
        else if (na_engine_session_live(e) && e->reported_probe == NA_PORTAL_FAILED) internet = "在线（探测失败）";
        else internet = probe_text(e->reported_probe);
    } else if (na_engine_session_live(e)) {
        internet = "互联网可用";
    }
    char session[32] = "—";
    char heartbeat[32] = "—";
    if (e->status == NA_ENGINE_ONLINE) {
        const uint64_t remaining = e->keep_due_ms > now ? e->keep_due_ms - now : 0;
        snprintf(session, sizeof(session), "%" PRIu64 " 秒", (now - e->session_started_ms) / 1000u);
        snprintf(heartbeat, sizeof(heartbeat), "%" PRIu64 " 秒", (remaining + 999u) / 1000u);
    }
    char message[192];
    snprintf(message, sizeof(message), "运行状态 | 认证：%s | 联网：%s | 会话时长：%s | 下次心跳：%s",
             authentication, internet, session, heartbeat);
    log_line(e, NA_LOG_INFO, message);
}

uint64_t na_engine_step(na_engine_t* e)
{
    const bool configured = na_config_has_credentials(e->flow.config);
    const bool waiting_for_credentials = e->flow.config->enabled && !configured;
    if (configured) e->credentials_warned = false;
    else if (waiting_for_credentials && e->pending != NA_COMMAND_STOP) warn_credentials(e);
    if (e->pending != NA_COMMAND_NONE) handle_command(e, waiting_for_credentials);
    const uint64_t next = step(e, e->flow.clock(e->flow.clock_ctx), waiting_for_credentials);
    na_engine_report_status(e);
    return next;
}
