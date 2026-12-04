#include "session/persist.h"

#include "config/json.h"
#include "crypto/crypto.h"
#include "platform_if/platform.h"

#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define SESSION_FILE_LIMIT 32768u

static bool valid_session(const na_session_t* session)
{
    return strlen(session->ticket) == 32 &&
           strspn(session->ticket, "0123456789abcdefABCDEF") == 32 &&
           na_ipv4_valid(session->link.ipv4) && strcmp(session->link.ipv4, "0.0.0.0") != 0;
}

static bool trusted_urls(const na_session_t* session, const struct na_config* config)
{
    return na_url_has_authority(&session->portal_base, config->portal, config->portal_port) &&
           na_url_has_authority(&session->term, config->portal, config->portal_port) &&
           na_url_has_authority(&session->state, config->portal, config->portal_port) &&
           (session->keep.port == 0 || na_url_has_authority(&session->keep, config->portal, config->portal_port));
}

/* Match the account and installation across settings edits without storing credentials. */
static void account_binding(const struct na_config* config, char out[33])
{
    char fields[sizeof(config->client_id) + sizeof(config->selected_account_id) + sizeof(config->username)];
    const size_t client_len = strlen(config->client_id) + 1;
    const size_t account_len = strlen(config->selected_account_id) + 1;
    const size_t user_len = strlen(config->username) + 1;
    memcpy(fields, config->client_id, client_len);
    memcpy(fields + client_len, config->selected_account_id, account_len);
    memcpy(fields + client_len + account_len, config->username, user_len);
    na_md5_hex(fields, client_len + account_len + user_len, out);
}

static void write_string(na_json_writer_t* w, const char* key, const char* value)
{
    na_json_write(w, "\"%s\":", key);
    na_json_write_string(w, value);
}

static void write_url(na_json_writer_t* w, const char* key, const na_url_t* url)
{
    na_json_write(w, ",\"%s\":{", key);
    write_string(w, "host", url->host);
    na_json_write(w, ",\"port\":%u,", (unsigned)url->port);
    write_string(w, "target", url->target);
    na_json_write(w, "}");
}

bool na_session_store_write(const char* path, const na_session_t* session, const struct na_config* config)
{
    time_t now;
    if (path == NULL || session == NULL || config == NULL || config->revision < 0 ||
        !valid_session(session) || !trusted_urls(session, config) ||
        !na_pf_wall_time(&now) || now < 0) return false;

    char binding[33];
    account_binding(config, binding);
    const na_link_t* link = &session->link;
    na_json_writer_t w = {0};
    na_json_write(&w, "{");
    write_string(&w, "ticket", session->ticket);
    na_json_write(&w, ",");
    write_string(&w, "account_binding", binding);
    na_json_write(&w, ",\"provisional\":%s", session->provisional ? "true" : "false");
    if (session->module_digest[0] != '\0') {
        na_json_write(&w, ",");
        write_string(&w, "module_digest", session->module_digest);
        na_json_write(&w, ",");
        write_string(&w, "module_query", session->module_query);
    }
    write_url(&w, "portal_base", &session->portal_base);
    na_json_write(&w, ",\"link\":{");
    write_string(&w, "ipv4", link->ipv4);
    na_json_write(&w, ",");
    write_string(&w, "mac", link->mac);
    na_json_write(&w, ",");
    write_string(&w, "gateway", link->gateway);
    na_json_write(&w, ",");
    write_string(&w, "host_name", link->host_name);
    na_json_write(&w, ",\"interface_index\":%u,", link->interface_index);
    write_string(&w, "ipv6", link->ipv6);
    na_json_write(&w, "}");
    write_url(&w, "term", &session->term);
    write_url(&w, "keep", &session->keep);
    write_url(&w, "state", &session->state);
    na_json_write(&w, ",\"revision\":%" PRId32 ",\"saved_at\":%" PRIu64 "}\n", config->revision, (uint64_t)now);
    char* json = na_json_finish(&w);
    const bool ok = json != NULL && na_pf_file_replace_private(path, json, strlen(json));
    free(json);
    return ok;
}

static bool read_string(const na_json_t* obj, const char* key, char* out, size_t cap)
{
    const char* value = na_json_str(na_json_get(obj, key));
    if (value == NULL || strlen(value) >= cap) return false;
    strcpy(out, value);
    return true;
}

static bool read_link(const na_json_t* obj, na_link_t* link)
{
    uint64_t index;
    if (!read_string(obj, "ipv4", link->ipv4, sizeof(link->ipv4)) ||
        !read_string(obj, "mac", link->mac, sizeof(link->mac)) ||
        !read_string(obj, "gateway", link->gateway, sizeof(link->gateway)) ||
        !read_string(obj, "host_name", link->host_name, sizeof(link->host_name)) ||
        !read_string(obj, "ipv6", link->ipv6, sizeof(link->ipv6)) ||
        !na_json_uint64(na_json_get(obj, "interface_index"), &index) || index > UINT_MAX) return false;
    link->interface_index = (unsigned)index;
    return true;
}

static bool read_module(const na_json_t* obj, na_session_t* session)
{
    if (na_json_get(obj, "module_digest") == NULL && na_json_get(obj, "module_query") == NULL) return true;
    return read_string(obj, "module_digest", session->module_digest, sizeof(session->module_digest)) &&
           strspn(session->module_digest, "0123456789abcdef") == 32 &&
           read_string(obj, "module_query", session->module_query, sizeof(session->module_query)) &&
           strncmp(session->module_query, "?wlanuserip=", sizeof("?wlanuserip=") - 1) == 0;
}

static bool read_url(const na_json_t* obj, na_url_t* url, bool allow_empty)
{
    long port;
    if (!read_string(obj, "host", url->host, sizeof(url->host)) ||
        !read_string(obj, "target", url->target, sizeof(url->target)) ||
        !na_json_int(na_json_get(obj, "port"), &port)) return false;
    if (allow_empty && port == 0 && url->host[0] == '\0' && url->target[0] == '\0') return true;
    if (port <= 0 || port > UINT16_MAX || !na_portal_host_valid(url->host) || url->target[0] != '/') return false;
    for (const unsigned char* p = (const unsigned char*)url->target; *p; ++p) {
        if (*p <= 32 || *p >= 127 || *p == '#' || *p == '\\') return false;
    }
    url->port = (uint16_t)port;
    return true;
}

bool na_session_store_read(const char* path, const struct na_config* config, na_session_record_t* out)
{
    uint64_t size, modified;
    char* json;
    size_t len;
    if (path == NULL || config == NULL || out == NULL || !na_pf_file_info(path, &size, &modified) ||
        !na_pf_file_read(path, SESSION_FILE_LIMIT, &json, &len)) return false;
    na_json_t* root = memchr(json, '\0', len) == NULL ? na_json_parse(json, NULL, 0) : NULL;
    na_session_record_t record = {0};
    long revision;
    char binding[33], expected[33];
    account_binding(config, expected);
    const na_json_t* provisional = na_json_get(root, "provisional");
    const bool ok = read_string(root, "account_binding", binding, sizeof(binding)) &&
        strcmp(binding, expected) == 0 && na_json_is_bool(provisional) &&
        read_string(root, "ticket", record.session.ticket, sizeof(record.session.ticket)) &&
        read_link(na_json_get(root, "link"), &record.session.link) && valid_session(&record.session) &&
        read_module(root, &record.session) &&
        read_url(na_json_get(root, "portal_base"), &record.session.portal_base, false) &&
        read_url(na_json_get(root, "term"), &record.session.term, false) &&
        /* A partial login can leave a valid term URL before the keep URL is known. */
        read_url(na_json_get(root, "keep"), &record.session.keep, true) &&
        read_url(na_json_get(root, "state"), &record.session.state, false) &&
        trusted_urls(&record.session, config) &&
        na_json_int(na_json_get(root, "revision"), &revision) && revision >= 0 && revision <= INT32_MAX &&
        na_json_uint64(na_json_get(root, "saved_at"), &record.saved_at);
    if (ok) {
        record.session.provisional = na_json_bool(provisional, false);
        record.revision = (int32_t)revision;
        *out = record;
    }
    na_json_free(root);
    free(json);
    return ok;
}

bool na_session_is_expired(uint64_t saved_at, uint64_t now_seconds)
{
    return now_seconds >= saved_at && now_seconds - saved_at > NA_SESSION_MAX_AGE_SECONDS;
}

bool na_session_store_inspect(const char* path, na_session_inspect_t* out)
{
    uint64_t size, modified;
    char* json;
    size_t len;
    if (path == NULL || out == NULL) return false;
    *out = (na_session_inspect_t){0};
    if (!na_pf_file_info(path, &size, &modified) ||
        !na_pf_file_read(path, SESSION_FILE_LIMIT, &json, &len)) return false;
    na_json_t* root = memchr(json, '\0', len) == NULL ? na_json_parse(json, NULL, 0) : NULL;
    if (root != NULL) {
        out->has_saved_at = na_json_uint64(na_json_get(root, "saved_at"), &out->saved_at);
        char ticket[33];
        na_url_t term = {0};
        if (na_json_get(root, "module_digest") == NULL && na_json_get(root, "module_query") == NULL &&
            read_string(root, "ticket", ticket, sizeof(ticket)) &&
            strlen(ticket) == 32 && strspn(ticket, "0123456789abcdefABCDEF") == 32 &&
            read_url(na_json_get(root, "term"), &term, false)) {
            out->has_term = true;
            strcpy(out->session.ticket, ticket);
            out->session.term = term;
        }
    }
    const bool ok = root != NULL;
    na_json_free(root);
    free(json);
    return ok;
}

bool na_session_store_delete(const char* path)
{
    return na_pf_file_delete(path);
}
