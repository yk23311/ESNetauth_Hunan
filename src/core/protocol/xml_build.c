#include "protocol/xml_internal.h"
#include "dynamic/dynamic.h"

#include <stdlib.h>
#include <string.h>

static const char* escaped(unsigned char c, bool dynamic)
{
    switch (c) {
        case '&': return "&amp;";
        case '<': return "&lt;";
        case '>': return "&gt;";
        case '"': return "&quot;";
        case '\'': return "&apos;";
        case '\r': return dynamic ? NULL : "&#13;";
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

static char* build_xml(na_endpoint_t ep, const na_values_t* v, bool dynamic)
{
    const char* open = dynamic ? "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<request>\n" :
                                 "<?xml version=\"1.0\" encoding=\"utf-8\"?><request>\n";
    const char* close = dynamic ? "</request>\n" : "</request>";
    enum { OS, TIME, GW, MAC, V6, V4, ID, UA, HOST, TICKET, PASS, USER, EXTRA, REASON, END };
    static const unsigned aes_fields[][10] = {
        {OS, TIME, GW, MAC, V6, V4, ID, UA, HOST, END},
        {TIME, TICKET, PASS, USER, ID, UA, END},
        {TIME, TICKET, ID, UA, END},
        {TIME, EXTRA, MAC, V6, V4, TICKET, ID, UA, END},
        {REASON, TIME, TICKET, ID, UA, END}
    };
    static const unsigned dynamic_fields[][10] = {
        {UA, ID, TIME, HOST, V4, V6, MAC, OS, GW, END},
        {UA, ID, TICKET, TIME, USER, PASS, END},
        {UA, ID, TICKET, TIME, END},
        {UA, ID, TIME, HOST, V4, TICKET, V6, MAC, OS, END},
        {UA, ID, TIME, HOST, V4, TICKET, V6, MAC, OS, END}
    };
    if (v == NULL || na_endpoint_path(ep) == NULL) return NULL;
    const unsigned* fields = dynamic ? dynamic_fields[ep] : aes_fields[ep];
    const char* indent = dynamic ? "    " : "";
    char mac[18] = {0};
    if (dynamic && (ep == NA_EP_TICKET || ep == NA_EP_KEEP || ep == NA_EP_TERM)) {
        if (v->mac == NULL || strlen(v->mac) != 12 || strspn(v->mac, "0123456789abcdef") != 12) return NULL;
        for (size_t i = 0; i < 12; ++i) {
            const char c = v->mac[i];
            mac[i + i / 2] = c >= 'a' ? (char)(c - 'a' + 'A') : c;
            if (i % 2 == 1 && i < 11) mac[i + i / 2 + 1] = '-';
        }
        mac[17] = '\0';
    }
    const struct { const char* tag; const char* text; } values[] = {
        {"ostag", dynamic ? "iPhone iOS 17.0" : (v->ostag ? v->ostag : NA_OSTAG)}, {"local-time", v->local_time},
        {"gwip", v->gwip}, {"mac", dynamic ? mac : v->mac}, {"ipv6", dynamic ? "" : v->ipv6}, {"ipv4", v->ipv4},
        {"client-id", v->client_id}, {"user-agent", dynamic ? NA_DYNAMIC_USER_AGENT : NA_USER_AGENT},
        {"host-name", v->host_name}, {"ticket", v->ticket}, {"passwd", v->passwd},
        {"userid", v->userid}, {"excheck-args", v->excheck_args}, {"reason", v->reason}
    };
    size_t length = strlen(open) + strlen(close) + 1;
    for (const unsigned* field = fields; *field != END; ++field) {
        const char* value = values[*field].text;
        if (!add_length(&length, strlen(indent) + 2 * strlen(values[*field].tag) + 6)) return NULL;
        if (value == NULL) continue;
        if (*field == EXTRA) {
            if (!na_xml_fragment_valid(value) || !add_length(&length, strlen(value))) return NULL;
            continue;
        }
        if (!na_xml_chars_valid(value, strlen(value))) return NULL;
        for (; *value; ++value) {
            unsigned char c = (unsigned char)*value;
            const char* entity = escaped(c, dynamic);
            if (!add_length(&length, entity ? strlen(entity) : 1)) return NULL;
        }
    }

    char* xml = malloc(length);
    if (xml == NULL) return NULL;
    char* out = append(xml, open);
    for (const unsigned* field = fields; *field != END; ++field) {
        const char* value = values[*field].text;
        out = append(out, indent);
        *out++ = '<';
        out = append(out, values[*field].tag);
        *out++ = '>';
        if (value != NULL) {
            if (*field == EXTRA) {
                out = append(out, value);
            } else {
                for (; *value; ++value) {
                    const char* entity = escaped((unsigned char)*value, dynamic);
                    if (entity != NULL) out = append(out, entity);
                    else *out++ = *value;
                }
            }
        }
        out = append(out, "</");
        out = append(out, values[*field].tag);
        out = append(out, ">\n");
    }
    memcpy(out, close, strlen(close) + 1);
    return xml;
}

char* na_build_xml(na_endpoint_t ep, const na_values_t* v)
{
    return build_xml(ep, v, false);
}

char* na_build_dynamic_xml(na_endpoint_t ep, const na_values_t* v)
{
    return build_xml(ep, v, true);
}
