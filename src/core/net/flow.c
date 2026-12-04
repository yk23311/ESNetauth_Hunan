#include "net/flow.h"

#include "crypto/crypto.h"
#include "platform_if/platform.h"
#include "protocol/xml_internal.h"
#include "session/persist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool mac_valid(const char mac[13])
{
    return mac[12] == '\0' && strspn(mac, "0123456789abcdef") == 12;
}

static char* build_request_xml(na_endpoint_t endpoint, const na_values_t* values)
{
    char* xml = na_build_xml(endpoint, values);
    /* The base templates already include the MAC for ticket and keep. */
    if (xml == NULL || endpoint == NA_EP_TICKET || endpoint == NA_EP_KEEP || !mac_valid(values->mac)) return xml;

    static const char close[] = "</request>";
    const size_t offset = strlen(xml) - (sizeof(close) - 1);
    const size_t suffix_size = sizeof("<mac></mac>\n</request>") + 12;
    char* request = realloc(xml, offset + suffix_size);
    if (request == NULL) {
        free(xml);
        return NULL;
    }
    snprintf(request + offset, suffix_size, "<mac>%s</mac>\n%s", values->mac, close);
    return request;
}

static const na_dynamic_ops_t* dynamic_ops(const na_flow_t* f)
{
    return f->dynamic_ops != NULL ? f->dynamic_ops : &na_dynamic_ops;
}

static bool platform_uses_dynamic(const na_flow_t* f)
{
    return f->platform_uses_dynamic != NULL ? f->platform_uses_dynamic() : na_platform_uses_dynamic();
}

void na_flow_session_release(const na_flow_t* f, na_session_t* session)
{
    if (session->dynamic != NULL) dynamic_ops(f)->release(session->dynamic);
    *session = (na_session_t){0};
}

static bool local_wall_time(const na_flow_t* f, struct tm* out)
{
    if (f->local_wall_time != NULL) return f->local_wall_time(f->clock_ctx, out);
#if defined(NA_PLATFORM_ANDROID) && NA_PLATFORM_ANDROID
    /* Android obtains local time from the runtime's current system time zone. */
    return false;
#else
    time_t now;
    if (!na_pf_wall_time(&now)) return false;
    const struct tm* local = localtime(&now);
    if (local == NULL) return false;
    *out = *local;
    return true;
#endif
}

static na_exchange_t exchange(const na_flow_t* f, na_endpoint_t endpoint, const na_url_t* url,
                              na_values_t values, const na_link_t* link, uint32_t timeout_ms,
                              na_dynamic_t* dynamic, na_http_response_t* r)
{
    na_exchange_t result = {.io = NA_HTTP_FAILED, .code = NA_CODE_MISSING};
    char local_time[20];
    values.local_time = local_time;
    values.client_id = f->config->client_id;
    values.mac = link->mac;
    const na_dynamic_ops_t* ops = dynamic_ops(f);
    char* xml;
    if (dynamic != NULL) {
        struct tm local;
        if (!local_wall_time(f, &local) || local.tm_year < -1900 || local.tm_year > 8099 ||
            snprintf(local_time, sizeof(local_time), "%04d-%02d-%02d %02d:%02d:%02d",
                     local.tm_year + 1900, local.tm_mon + 1, local.tm_mday,
                     local.tm_hour, local.tm_min, local.tm_sec) != 19) return result;
        xml = na_build_dynamic_xml(endpoint, &values);
    } else {
        na_local_time_from_ms(f->clock(f->clock_ctx), local_time);
        xml = build_request_xml(endpoint, &values);
    }
    if (xml == NULL) return result;
    char* wire = dynamic != NULL ? ops->encrypt(dynamic, xml) : na_hunan_encrypt_hex(xml, strlen(xml));
    free(xml);
    if (wire == NULL) return result;

    const na_http_request_t request = {
        .host = url->host, .port = url->port, .target = url->target, .client_id = values.client_id,
        .body = wire, .body_len = strlen(wire), .timeout_ms = timeout_ms,
        .source_ipv4 = link->ipv4[0] != '\0' ? link->ipv4 : NULL, .interface_index = link->interface_index,
        .user_agent = dynamic != NULL ? NA_DYNAMIC_USER_AGENT : NA_USER_AGENT,
        .algo_id = dynamic != NULL ? ops->id(dynamic) : NULL
    };
    result.io = f->transport->post(f->transport->ctx, &request, r);
    free(wire);
    if (result.io == NA_HTTP_RECEIVED) {
        result.http_status = r->status;
        if (r->error_code_valid) result.code = r->error_code;
        if (dynamic != NULL && r->status != 200) result.io = NA_HTTP_FAILED;
    }
    return result;
}

bool na_exchange_success(na_exchange_t reply)
{
    return reply.io == NA_HTTP_RECEIVED && reply.http_status >= 200 && reply.http_status < 300;
}

bool na_exchange_term_confirmed(na_exchange_t reply)
{
    return na_exchange_success(reply) && na_term_confirmed(reply.code);
}

static bool endpoint_url(const na_portal_t* portal, na_endpoint_t ep, const char* query, na_url_t* out)
{
    *out = portal->base;
    const int n = snprintf(out->target, sizeof(out->target), "%s%s%s", portal->base.target,
                           na_endpoint_path(ep) + 1, query);
    return n > 0 && (size_t)n < sizeof(out->target);
}

static na_dynamic_t* fetch_module(const na_flow_t* f, const na_url_t* url, const na_link_t* link,
                                  uint32_t timeout_ms, char digest[33])
{
    const na_http_request_t request = {
        .host = url->host, .port = url->port, .target = url->target, .client_id = f->config->client_id,
        .timeout_ms = timeout_ms, .source_ipv4 = link->ipv4, .interface_index = link->interface_index,
        .user_agent = NA_DYNAMIC_USER_AGENT, .algo_id = NA_DYNAMIC_INIT_ID
    };
    na_http_response_t response = {0};
    na_dynamic_t* module = NULL;
    const na_dynamic_ops_t* ops = dynamic_ops(f);
    if (f->transport->post(f->transport->ctx, &request, &response) == NA_HTTP_RECEIVED &&
        response.status == 200 && response.error_code_valid && response.error_code == 200 &&
        response.body != NULL && response.body_len >= 3 && response.body_len <= NA_DYNAMIC_MODULE_LIMIT &&
        memcmp(response.body, "001", 3) == 0) {
        char received[33];
        na_md5_hex(response.body, response.body_len, received);
        if (digest[0] == '\0' || strcmp(digest, received) == 0) {
            module = ops->load((const uint8_t*)response.body, response.body_len);
            if (module != NULL && !na_client_id_valid(ops->id(module))) {
                ops->release(module);
                module = NULL;
            }
            if (module != NULL) memcpy(digest, received, sizeof(received));
        }
    }
    na_http_response_free(&response);
    return module;
}

static na_values_t link_values(const na_link_t* link)
{
    return (na_values_t){
        .gwip = link->gateway, .ipv4 = link->ipv4, .ipv6 = link->ipv6,
        .host_name = link->host_name
    };
}

static int hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool ticket_bytes(const char* ticket, uint8_t out[16])
{
    if (ticket == NULL || strlen(ticket) != 32) return false;
    for (size_t i = 0; i < 16; ++i) {
        const int high = hex(ticket[2 * i]), low = hex(ticket[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = (uint8_t)(16 * high + low);
    }
    return true;
}

static char* response_xml(const na_flow_t* f, na_dynamic_t* dynamic, const na_http_response_t* r)
{
    if (r->body == NULL || strlen(r->body) != r->body_len) return NULL;
    if (dynamic == NULL) return na_hunan_decrypt_hex(r->body, NULL);
    char* wire = r->body + strspn(r->body, " \t\r\n");
    char* end = r->body + r->body_len;
    while (end > wire && strchr(" \t\r\n", end[-1]) != NULL) --end;
    *end = '\0';
    return dynamic_ops(f)->decrypt(dynamic, wire);
}

static int numeric_tag(const char* xml, const char* tag)
{
    char* text = na_xml_tag(xml, tag);
    int n = text != NULL ? na_error_code_parse(text, strlen(text)) : NA_CODE_MISSING;
    free(text);
    return n;
}

static bool auth_endpoint(const char* value, const na_url_t* auth, na_url_t* out)
{
    na_url_t url;
    if (!na_url_parse(value, auth, &url) || !na_url_has_authority(&url, auth->host, auth->port)) return false;
    *out = url;
    return true;
}

static bool auth_fields(const na_flow_t* f, const na_http_response_t* response, const na_url_t* auth,
                        na_session_t* session)
{
    char* xml = response_xml(f, session->dynamic, response);
    char* keep = na_xml_tag(xml, "keep-url");
    char* term = na_xml_tag(xml, "term-url");
    char* state;
    const int retry = numeric_tag(xml, "keep-retry");
    /* Preserve the safe default term endpoint if the reply cannot supply a trusted one. */
    const bool term_ok = auth_endpoint(term, auth, &session->term);
    const bool state_ok = na_xml_read_tag(xml, "state-url", &state) &&
                         (state == NULL || state[0] == '\0' || auth_endpoint(state, auth, &session->state));
    const bool keep_ok = auth_endpoint(keep, auth, &session->keep);
    session->provisional = !term_ok;
    if (retry >= 0) session->keep_retry_seconds = (unsigned)retry;
    free(keep);
    free(term);
    free(state);
    free(xml);
    return term_ok && keep_ok && state_ok;
}

static void record(na_login_result_t* result, na_exchange_t reply)
{
    result->io = reply.io;
    result->code = reply.code;
    if (na_exchange_success(reply) && reply.code == NA_AUTH_TRANSIENT) result->outcome = NA_LOGIN_TRANSIENT;
}

na_login_result_t na_flow_login(const na_flow_t* f, const na_portal_t* portal, na_session_t* session)
{
    na_login_result_t result = {
        .outcome = NA_LOGIN_FAILED, .stage = NA_LOGIN_STAGE_TICKET, .io = NA_HTTP_FAILED, .code = NA_CODE_MISSING
    };
    if (session == NULL) return result;
    *session = (na_session_t){0};
    if (f == NULL || f->config == NULL || f->clock == NULL || f->transport == NULL ||
        f->transport->post == NULL || f->transport->udp == NULL || portal == NULL) return result;
    na_session_t staged = {.portal_base = portal->base, .provisional = true};
    na_link_t* link = &staged.link;
    if (f->link != NULL) *link = *f->link;
    else if (f->select_link == NULL || !f->select_link(f->link_ctx, portal->wlanuserip, link)) return result;
    if (link->mac[0] == '\0' && mac_valid(portal->wlanusermac)) {
        memcpy(link->mac, portal->wlanusermac, sizeof(link->mac));
    }
    if (!na_ipv4_valid(link->ipv4) || strcmp(link->ipv4, "0.0.0.0") == 0 ||
        !mac_valid(link->mac)) return result;

    char query[sizeof(staged.module_query)];
    const char* user_ip = portal->wlanuserip[0] ? portal->wlanuserip : link->ipv4;
    const char* mscg = portal->mscgip[0] ? portal->mscgip : f->config->mscgip;
    if (!na_ipv4_valid(mscg)) mscg = "";
    const char* mac = portal->wlanusermac[0] ? portal->wlanusermac : link->mac;
    const int qlen = snprintf(query, sizeof(query), "?wlanuserip=%s&mscgip=%s&wlanusermac=%s", user_ip, mscg, mac);
    na_url_t ticket_url, auth_url;
    if (qlen < 0 || (size_t)qlen >= sizeof(query) ||
        !endpoint_url(portal, NA_EP_TICKET, query, &ticket_url) ||
        !endpoint_url(portal, NA_EP_AUTH, "", &auth_url) ||
        !endpoint_url(portal, NA_EP_STATE, "", &staged.state) ||
        !endpoint_url(portal, NA_EP_TERM, "", &staged.term)) return result;

    if (platform_uses_dynamic(f) && strcmp(f->config->province, "hunan") == 0) {
        staged.dynamic = fetch_module(f, &ticket_url, link, f->timeout_ms, staged.module_digest);
        result.module_fallback = staged.dynamic == NULL;
        if (staged.dynamic != NULL) strcpy(staged.module_query, query);
    }
    na_http_response_t response = {0};
    na_exchange_t reply = exchange(f, NA_EP_TICKET, &ticket_url, link_values(link), link,
                                   f->timeout_ms, staged.dynamic, &response);
    record(&result, reply);
    char* xml = na_exchange_success(reply) && reply.code == 0 ? response_xml(f, staged.dynamic, &response) : NULL;
    char* ticket = na_xml_tag(xml, "ticket");
    const int expire = numeric_tag(xml, "expire");
    uint8_t rn[20] = {0x10, 0x00, 0x01, 0x01};
    const bool valid = expire > 0 && ticket_bytes(ticket, rn + 4);
    if (valid) {
        strcpy(staged.ticket, ticket);
        staged.expire_seconds = (unsigned)expire;
    }
    free(ticket);
    free(xml);
    na_http_response_free(&response);
    if (!valid) goto done;
    if (f->login_progress != NULL) f->login_progress(f->login_progress_ctx, NA_LOGIN_STAGE_TICKET);

    /* The dynamic protocol skips RN registration before auth: the
     * official Android app and the proven compatibility client both skip it, and
     * skipping shortens the window in which a roaming IP change can invalidate
     * the just-fetched ticket. */
    if (staged.dynamic == NULL) {
        result.stage = NA_LOGIN_STAGE_RN;
        result.code = NA_CODE_MISSING;
        result.io = NA_HTTP_FAILED;
        const char* rn_host = f->rn_host != NULL ? f->rn_host : NA_DEFAULT_RN_HOST;
        const uint16_t rn_port = f->rn_port != 0 ? f->rn_port : NA_DEFAULT_RN_PORT;
        if (!f->transport->udp(f->transport->ctx, rn_host, rn_port, link->ipv4, link->interface_index,
                               rn, sizeof(rn), f->timeout_ms)) goto done;
        if (f->login_progress != NULL) f->login_progress(f->login_progress_ctx, NA_LOGIN_STAGE_RN);
    }

    result.stage = NA_LOGIN_STAGE_AUTH;
    if (f->session_path != NULL && !na_session_store_write(f->session_path, &staged, f->config)) {
        result.store_failed = true;
        goto done;
    }
    const na_values_t auth = {.ticket = staged.ticket, .passwd = f->config->password, .userid = f->config->username};
    reply = exchange(f, NA_EP_AUTH, &auth_url, auth, link, f->timeout_ms, staged.dynamic, &response);
    record(&result, reply);
    const bool accepted = na_exchange_success(reply) && reply.code == 0;
    const bool usable = accepted && auth_fields(f, &response, &auth_url, &staged);
    na_http_response_free(&response);
    if (accepted && !usable) staged.keep = (na_url_t){0};
    if (accepted && !staged.provisional && f->session_path != NULL &&
        !na_session_store_write(f->session_path, &staged, f->config)) result.store_failed = true;
    /* AUTH uses zero for acceptance. A complete negative reply clears this ticket,
       including a transient rejection that will be retried with a new ticket. */
    bool clear = na_exchange_success(reply) && reply.code > 0 && reply.code != NA_STATE_ALIVE;
    if (usable && !result.store_failed) {
        result.outcome = NA_LOGIN_OK;
        *session = staged;
        return result;
    } else if (accepted) {
        result.logout_attempted = true;
        result.logout = na_flow_session_request(f, &staged, NA_EP_TERM, f->timeout_ms);
        clear = na_exchange_term_confirmed(result.logout);
    }
    if (clear && f->session_path != NULL && !na_session_store_delete(f->session_path)) result.store_failed = true;
    if (result.store_failed) result.outcome = NA_LOGIN_FAILED;
done:
    na_flow_session_release(f, &staged);
    if (result.module_fallback) result.outcome = NA_LOGIN_FAILED;
    return result;
}

na_exchange_t na_flow_session_request(const na_flow_t* f, const na_session_t* session,
                                      na_endpoint_t ep, uint32_t timeout_ms)
{
    if (f == NULL || f->config == NULL || f->clock == NULL || f->transport == NULL || f->transport->post == NULL ||
        session == NULL || session->ticket[0] == '\0' || timeout_ms == 0 ||
        (ep != NA_EP_KEEP && ep != NA_EP_STATE && ep != NA_EP_TERM)) {
        return (na_exchange_t){.io = NA_HTTP_FAILED, .code = NA_CODE_MISSING};
    }
    const na_url_t* url = ep == NA_EP_KEEP ? &session->keep : ep == NA_EP_STATE ? &session->state : &session->term;
    na_values_t values = link_values(&session->link);
    values.ticket = session->ticket;
    values.excheck_args = "<hello>1</hello><conn>1</conn>";
    values.reason = "1";
    na_dynamic_t* dynamic = session->dynamic;
    na_dynamic_t* restored = NULL;
    if (dynamic == NULL && session->module_digest[0] != '\0') {
        const na_portal_t portal = {.base = session->portal_base};
        na_url_t module_url;
        char digest[sizeof(session->module_digest)];
        memcpy(digest, session->module_digest, sizeof(digest));
        if (!platform_uses_dynamic(f) || ep != NA_EP_TERM || session->module_query[0] != '?' ||
            !endpoint_url(&portal, NA_EP_TICKET, session->module_query, &module_url) ||
            (restored = fetch_module(f, &module_url, &session->link, timeout_ms, digest)) == NULL) {
            return (na_exchange_t){.io = NA_HTTP_FAILED, .code = NA_CODE_MISSING};
        }
        dynamic = restored;
    }
    na_http_response_t response = {0};
    na_exchange_t result = exchange(f, ep, url, values, &session->link, timeout_ms, dynamic, &response);
    if (dynamic != NULL && na_exchange_success(result) &&
        (result.code == 0 || result.code == NA_STATE_ALIVE) &&
        (response.body_len != 0 || (ep != NA_EP_TERM && result.code == 0))) {
        char* xml = response_xml(f, dynamic, &response);
        if (xml == NULL || !na_xml_document_valid(xml)) result.io = NA_HTTP_FAILED;
        free(xml);
    }
    na_http_response_free(&response);
    if (restored != NULL) dynamic_ops(f)->release(restored);
    return result;
}
