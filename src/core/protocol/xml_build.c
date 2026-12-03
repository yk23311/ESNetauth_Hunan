#include "protocol/xml_internal.h"

#include <stdlib.h>
#include <string.h>

static const char* escaped(unsigned char c)
{
    switch (c) {
        case '&': return "&amp;";
        case '<': return "&lt;";
        case '>': return "&gt;";
        case '"': return "&quot;";
        case '\'': return "&apos;";
        case '\r': return "&#13;";
        default: return NULL;
    }
}

static bool add_length(size_t* total, size_t len)
{
    if (len > SIZE_MAX - *total) return false;
    *total += len;
    return true;
}

static char* append(char* out, const char* text)
{
    size_t len = strlen(text);
    memcpy(out, text, len);
    return out + len;
}

char* na_build_xml(na_endpoint_t ep, const na_values_t* v)
{
    static const char open[] = "<?xml version=\"1.0\" encoding=\"utf-8\"?><request>\n";
    static const char close[] = "</request>";
    enum { OS, TIME, GW, MAC, V6, V4, ID, UA, HOST, TICKET, PASS, USER, EXTRA, REASON, END };
    static const unsigned fields[][10] = {
        {OS, TIME, GW, MAC, V6, V4, ID, UA, HOST, END},
        {TIME, TICKET, PASS, USER, ID, UA, END},
        {TIME, TICKET, ID, UA, END},
        {TIME, EXTRA, MAC, V6, V4, TICKET, ID, UA, END},
        {REASON, TIME, TICKET, ID, UA, END}
    };
    if (v == NULL || na_endpoint_path(ep) == NULL) return NULL;
    const struct { const char* tag; const char* text; } values[] = {
        {"ostag", v->ostag ? v->ostag : NA_OSTAG}, {"local-time", v->local_time},
        {"gwip", v->gwip}, {"mac", v->mac}, {"ipv6", v->ipv6}, {"ipv4", v->ipv4},
        {"client-id", v->client_id}, {"user-agent", v->user_agent ? v->user_agent : NA_USER_AGENT},
        {"host-name", v->host_name}, {"ticket", v->ticket}, {"passwd", v->passwd},
        {"userid", v->userid}, {"excheck-args", v->excheck_args}, {"reason", v->reason}
    };
    size_t length = sizeof(open) - 1 + sizeof(close);
    for (const unsigned* field = fields[ep]; *field != END; ++field) {
        const char* value = values[*field].text;
        if (!add_length(&length, 2 * strlen(values[*field].tag) + 6)) return NULL;
        if (value == NULL) continue;
        if (*field == EXTRA) {
            if (!na_xml_fragment_valid(value) || !add_length(&length, strlen(value))) return NULL;
            continue;
        }
        if (!na_xml_chars_valid(value, strlen(value))) return NULL;
        for (; *value; ++value) {
            unsigned char c = (unsigned char)*value;
            const char* entity = escaped(c);
            if (!add_length(&length, entity ? strlen(entity) : 1)) return NULL;
        }
    }

    char* xml = malloc(length);
    if (xml == NULL) return NULL;
    char* out = append(xml, open);
    for (const unsigned* field = fields[ep]; *field != END; ++field) {
        const char* value = values[*field].text;
        *out++ = '<';
        out = append(out, values[*field].tag);
        *out++ = '>';
        if (value != NULL) {
            if (*field == EXTRA) {
                out = append(out, value);
            } else {
                for (; *value; ++value) {
                    const char* entity = escaped((unsigned char)*value);
                    if (entity != NULL) out = append(out, entity);
                    else *out++ = *value;
                }
            }
        }
        out = append(out, "</");
        out = append(out, values[*field].tag);
        out = append(out, ">\n");
    }
    memcpy(out, close, sizeof(close));
    return xml;
}
