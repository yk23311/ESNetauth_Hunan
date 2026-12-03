#include "protocol/protocol.h"

#include <limits.h>
#include <string.h>

const char* na_endpoint_path(na_endpoint_t ep)
{
    static const char* const paths[] = {
        "/ticket.cgi", "/auth.cgi", "/state.cgi", "/keep.cgi", "/term.cgi"
    };
    return (unsigned)ep < sizeof(paths) / sizeof(*paths) ? paths[ep] : NULL;
}

static bool ows(char c)
{
    return c == ' ' || c == '\t';
}

int na_error_code_parse(const char* text, size_t len)
{
    if (text == NULL) return NA_CODE_MISSING;
    while (len != 0 && ows(*text)) {
        ++text;
        --len;
    }
    while (len != 0 && ows(text[len - 1])) --len;
    if (len == 0 || len > 15) return NA_CODE_MISSING;

    int value = 0;
    for (size_t i = 0; i < len; ++i) {
        const char digit = text[i];
        if (digit < '0' || digit > '9' || value > (INT_MAX - (digit - '0')) / 10) {
            return NA_CODE_MISSING;
        }
        value = 10 * value + (digit - '0');
    }
    return value;
}

na_result_t na_classify(int curl_ok, long http_code, int error_code, bool header_valid)
{
    if (!curl_ok || http_code < 200 || http_code >= 300) return NA_RETRYABLE;
    if (!header_valid) return NA_UNKNOWN;
    switch (error_code) {
        case 0:
        case NA_STATE_ALIVE: return NA_OK;
        case NA_TERM_ALREADY_LOGGED_OUT: return NA_SESSION_INVALID;
        case NA_AUTH_TRANSIENT: return NA_RETRYABLE;
        default: return NA_UNKNOWN;
    }
}

bool na_term_confirmed(int error_code)
{
    return error_code == 0 || error_code == NA_TERM_ALREADY_LOGGED_OUT;
}

bool na_portal_host_valid(const char* host)
{
    if (host == NULL || *host == '\0' || strlen(host) > 255) return false;
    size_t colons = 0;
    for (const char* p = host; *p; ++p) {
        if (*p == ':') ++colons;
        if (!((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= 'a' && *p <= 'z') || strchr(".-_:%", *p) != NULL)) return false;
    }
    return colons >= 2 || (colons == 0 && strchr(host, '%') == NULL);
}

bool na_client_id_valid(const char* client_id)
{
    if (client_id == NULL || *client_id == '\0' || strlen(client_id) > 255) return false;
    for (const unsigned char* p = (const unsigned char*)client_id; *p; ++p) {
        if (*p <= 32 || *p >= 127) return false;
    }
    return true;
}
