#include "net/flow.h"

#include "crypto/crypto.h"
#include "platform_if/platform.h"
#include "session/persist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static na_exchange_t exchange(const na_flow_t* f, na_endpoint_t endpoint, const na_url_t* url,
                              na_values_t values, const na_link_t* link, uint32_t timeout_ms,
                              na_http_response_t* r)
{
    na_exchange_t result = {.io = NA_HTTP_FAILED, .code = NA_CODE_MISSING};
    char local_time[10];
    na_local_time_from_ms(f->clock(f->clock_ctx), local_time);
    values.local_time = local_time;
    values.client_id = f->config->client_id;
    char* xml = na_build_xml(endpoint, &values);
    if (xml == NULL) return result;
    char* wire = na_hunan_encrypt_hex(xml, strlen(xml));
    free(xml);
    if (wire == NULL) return result;

    const na_http_request_t request = {
        .host = url->host, .port = url->port, .target = url->target, .client_id = values.client_id,
        .body = wire, .body_len = strlen(wire), .timeout_ms = timeout_ms,
        .source_ipv4 = link->ipv4[0] != '\0' ? link->ipv4 : NULL, .interface_index = link->interface_index
    };
    result.io = f->transport->post(f->transport->ctx, &request, r);
    free(wire);
    if (result.io == NA_HTTP_RECEIVED) {
        result.http_status = r->status;
        if (r->error_code_valid) result.code = r->error_code;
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

static na_values_t link_values(const na_link_t* link)
{
    return (na_values_t){
        .gwip = link->gateway, .mac = link->mac, .ipv4 = link->ipv4, .ipv6 = link->ipv6,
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

static char* response_xml(const na_http_response_t* r)
{
    if (r->body == NULL || strlen(r->body) != r->body_len) return NULL;
    return na_hunan_decrypt_hex(r->body, NULL);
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

static bool auth_fields(const na_http_response_t* response, const na_url_t* auth, na_session_t* session)
{
    char* xml = response_xml(response);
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
    if (!na_ipv4_valid(link->ipv4) || strcmp(link->ipv4, "0.0.0.0") == 0 ||
        strlen(link->mac) != 12 || strspn(link->mac, "0123456789abcdef") != 12) return result;

    char query[96];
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

    na_http_response_t response = {0};
    na_exchange_t reply = exchange(f, NA_EP_TICKET, &ticket_url, link_values(link), link,
                                   f->timeout_ms, &response);
    record(&result, reply);
    char* xml = na_exchange_success(reply) && reply.code == 0 ? response_xml(&response) : NULL;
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
    if (!valid) return result;
    if (f->login_progress != NULL) f->login_progress(f->login_progress_ctx, NA_LOGIN_STAGE_TICKET);

    result.stage = NA_LOGIN_STAGE_RN;
    result.code = NA_CODE_MISSING;
    result.io = NA_HTTP_FAILED;
    const char* rn_host = f->rn_host != NULL ? f->rn_host : NA_DEFAULT_RN_HOST;
    const uint16_t rn_port = f->rn_port != 0 ? f->rn_port : NA_DEFAULT_RN_PORT;
    if (!f->transport->udp(f->transport->ctx, rn_host, rn_port, link->ipv4, link->interface_index,
                           rn, sizeof(rn), f->timeout_ms)) return result;
    if (f->login_progress != NULL) f->login_progress(f->login_progress_ctx, NA_LOGIN_STAGE_RN);

    result.stage = NA_LOGIN_STAGE_AUTH;
    if (f->session_path != NULL && !na_session_store_write(f->session_path, &staged, f->config)) {
        result.store_failed = true;
        return result;
    }
    const na_values_t auth = {.ticket = staged.ticket, .passwd = f->config->password, .userid = f->config->username};
    reply = exchange(f, NA_EP_AUTH, &auth_url, auth, link, f->timeout_ms, &response);
    record(&result, reply);
    const bool accepted = na_exchange_success(reply) && reply.code == 0;
    const bool usable = accepted && auth_fields(&response, &auth_url, &staged);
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
    } else if (accepted) {
        result.logout_attempted = true;
        result.logout = na_flow_session_request(f, &staged, NA_EP_TERM, f->timeout_ms);
        clear = na_exchange_term_confirmed(result.logout);
    }
    if (clear && f->session_path != NULL && !na_session_store_delete(f->session_path)) result.store_failed = true;
    if (result.store_failed) result.outcome = NA_LOGIN_FAILED;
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
    na_http_response_t response = {0};
    const na_exchange_t result = exchange(f, ep, url, values, &session->link, timeout_ms, &response);
    na_http_response_free(&response);
    return result;
}
