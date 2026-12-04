#include "protocol/xml_internal.h"
#include "text_utf8.h"

#include <stdlib.h>
#include <string.h>

typedef enum { XML_START, XML_EMPTY, XML_END, XML_COMMENT, XML_CDATA, XML_PI, XML_DECL } token_kind;

struct span {
    const char* start;
    size_t len;
};

struct token {
    token_kind kind;
    struct span name;
    const char* after;
};

static bool xml_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool xml_scalar(uint32_t value)
{
    return value == 9 || value == 10 || value == 13 ||
           (value >= 0x20 && value <= 0xd7ff) ||
           (value >= 0xe000 && value <= 0xfffd) ||
           (value >= 0x10000 && value <= 0x10ffff);
}

static uint32_t utf8_scalar(const char* p, size_t len)
{
    const unsigned char* bytes = (const unsigned char*)p;
    if (len == 1) return bytes[0];
    uint32_t value = bytes[0] & (0x7fu >> len);
    for (size_t i = 1; i < len; ++i) value = (value << 6) | (bytes[i] & 0x3fu);
    return value;
}

bool na_xml_chars_valid(const char* text, size_t len)
{
    const char* end = text + len;
    while (text < end) {
        const size_t n = na_utf8_sequence(text, end);
        if (n == 0 || !xml_scalar(utf8_scalar(text, n))) return false;
        text += n;
    }
    return true;
}

static bool name_start(uint32_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':' ||
           (c >= 0xc0 && c <= 0xd6) || (c >= 0xd8 && c <= 0xf6) || (c >= 0xf8 && c <= 0x2ff) ||
           (c >= 0x370 && c <= 0x37d) || (c >= 0x37f && c <= 0x1fff) ||
           (c >= 0x200c && c <= 0x200d) || (c >= 0x2070 && c <= 0x218f) ||
           (c >= 0x2c00 && c <= 0x2fef) || (c >= 0x3001 && c <= 0xd7ff) ||
           (c >= 0xf900 && c <= 0xfdcf) || (c >= 0xfdf0 && c <= 0xfffd) ||
           (c >= 0x10000 && c <= 0xeffff);
}

/* The scanner has already validated UTF-8 throughout the input. */
static struct span read_name(const char* p, const char* end)
{
    const char* start = p;
    for (; p < end;) {
        const size_t len = na_utf8_sequence(p, end);
        const uint32_t c = utf8_scalar(p, len);
        if (!name_start(c) && (p == start ||
            !((c >= '0' && c <= '9') || c == '-' || c == '.' || c == 0xb7 ||
              (c >= 0x300 && c <= 0x36f) || (c >= 0x203f && c <= 0x2040)))) break;
        p += len;
    }
    return (struct span){start, (size_t)(p - start)};
}

static bool same_span(struct span a, struct span b)
{
    return a.len == b.len && memcmp(a.start, b.start, a.len) == 0;
}

static uint32_t entity(const char* text, size_t len)
{
    static const struct { const char* name; char value; } named[] = {
        {"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"quot", '"'}, {"apos", '\''}
    };
    if (len < 2 || text[0] != '#') {
        for (size_t i = 0; i < sizeof(named) / sizeof(*named); ++i) {
            if (len == strlen(named[i].name) && memcmp(text, named[i].name, len) == 0) {
                return (unsigned char)named[i].value;
            }
        }
        return 0;
    }
    unsigned radix = 10;
    size_t i = 1;
    if (text[i] == 'x') {
        radix = 16;
        ++i;
    }
    if (i == len) return 0;
    uint32_t value = 0;
    for (; i < len; ++i) {
        const char c = text[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
        else return 0;
        if (digit >= radix || value > (0x10ffff - digit) / radix) return 0;
        value = value * radix + digit;
    }
    return xml_scalar(value) ? value : 0;
}

/* Validate character data, optionally decoding references into out. */
static bool text_span(const char* p, const char* end, bool attribute, char** out)
{
    while (p < end) {
        if (*p == '&') {
            const char* semi = memchr(p + 1, ';', (size_t)(end - p - 1));
            if (semi == NULL) return false;
            const uint32_t value = entity(p + 1, (size_t)(semi - p - 1));
            if (value == 0) return false;
            if (out != NULL) *out += na_utf8_encode(value, *out);
            p = semi + 1;
        } else {
            if (*p == '<' || (!attribute && end - p >= 3 && memcmp(p, "]]>", 3) == 0)) return false;
            if (out != NULL) *(*out)++ = *p;
            ++p;
        }
    }
    return true;
}

static const char* read_attribute(const char* p, const char* end, struct span* name, struct span* value)
{
    *name = read_name(p, end);
    if (name->len == 0) return NULL;
    p += name->len;
    while (xml_space(*p)) ++p;
    if (*p++ != '=') return NULL;
    while (xml_space(*p)) ++p;
    const char quote = *p++;
    if (quote != '\'' && quote != '"') return NULL;
    const char* close = strchr(p, quote);
    if (close == NULL) return NULL;
    *value = (struct span){p, (size_t)(close - p)};
    return close + 1;
}

static bool matches(struct span span, const char* literal)
{
    return same_span(span, (struct span){literal, strlen(literal)});
}

static bool xml_target(struct span name)
{
    return name.len == 3 && (name.start[0] == 'x' || name.start[0] == 'X') &&
           (name.start[1] == 'm' || name.start[1] == 'M') &&
           (name.start[2] == 'l' || name.start[2] == 'L');
}

static bool utf8_encoding(struct span value)
{
    return value.len == 5 && (value.start[0] == 'u' || value.start[0] == 'U') &&
           (value.start[1] == 't' || value.start[1] == 'T') &&
           (value.start[2] == 'f' || value.start[2] == 'F') && memcmp(value.start + 3, "-8", 2) == 0;
}

static bool encoding_name_valid(struct span value)
{
    if (value.len == 0) return false;
    const char first = value.start[0];
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) return false;
    for (size_t i = 1; i < value.len; ++i) {
        const char c = value.start[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

static bool encoding_valid(struct span value, const char* doc_start, const char* end)
{
    if (utf8_encoding(value)) return true;
    if (!encoding_name_valid(value) || doc_start == NULL) return false;
    for (const char* s = doc_start; s < end; ++s) {
        if ((unsigned char)*s >= 0x80) return false;
    }
    return true;
}

static bool declaration_valid(const char* p, const char* close, const char* doc_start, const char* end)
{
    unsigned stage = 0;
    while (p < close && xml_space(*p)) {
        do { ++p; } while (xml_space(*p));
        if (p == close) break;
        struct span name, value;
        p = read_attribute(p, end, &name, &value);
        if (p == NULL || p > close) return false;
        if (stage == 0 && matches(name, "version") && matches(value, "1.0")) stage = 1;
        else if (stage == 1 && matches(name, "encoding") && encoding_valid(value, doc_start, end)) stage = 2;
        else if ((stage == 1 || stage == 2) && matches(name, "standalone") &&
                 (matches(value, "yes") || matches(value, "no"))) stage = 3;
        else return false;
    }
    return stage != 0 && p == close;
}

static bool read_token(const char* start, const char* doc_start, const char* end, struct token* token)
{
    const char* close;
    if (strncmp(start, "<!--", 4) == 0) {
        close = strstr(start + 4, "--");
        if (close == NULL || close[2] != '>') return false;
        *token = (struct token){.kind = XML_COMMENT, .after = close + 3};
        return true;
    }
    if (strncmp(start, "<![CDATA[", 9) == 0) {
        close = strstr(start + 9, "]]>");
        if (close == NULL) return false;
        *token = (struct token){.kind = XML_CDATA, .after = close + 3};
        return true;
    }
    if (strncmp(start, "<?", 2) == 0) {
        const struct span name = read_name(start + 2, end);
        const char* p = name.start + name.len;
        close = strstr(p, "?>");
        if (name.len == 0 || close == NULL || (p != close && !xml_space(*p))) return false;
        const bool declaration = xml_target(name);
        if (declaration && (!matches(name, "xml") || !declaration_valid(p, close, doc_start, end))) return false;
        *token = (struct token){.kind = declaration ? XML_DECL : XML_PI, .after = close + 2};
        return true;
    }

    const bool closing = start[1] == '/';
    const struct span name = read_name(start + (closing ? 2 : 1), end);
    if (name.len == 0) return false;
    const char* p = name.start + name.len;
    token_kind kind = closing ? XML_END : XML_START;
    struct span attributes[64];
    size_t count = 0;
    while (xml_space(*p)) {
        do { ++p; } while (xml_space(*p));
        if (*p == '>' || (!closing && *p == '/')) break;
        if (closing || count == sizeof(attributes) / sizeof(*attributes)) return false;
        struct span value;
        p = read_attribute(p, end, &attributes[count], &value);
        if (p == NULL || !text_span(value.start, value.start + value.len, true, NULL)) return false;
        for (size_t i = 0; i < count; ++i) {
            if (same_span(attributes[i], attributes[count])) return false;
        }
        ++count;
    }
    if (!closing && *p == '/') {
        kind = XML_EMPTY;
        ++p;
    }
    if (*p != '>') return false;
    *token = (struct token){.kind = kind, .name = name, .after = p + 1};
    return true;
}

static char* extract(const char* start, const char* end, const char* doc_end, bool raw)
{
    char* text = malloc((size_t)(end - start) + 1);
    if (text == NULL) return NULL;
    if (raw) {
        memcpy(text, start, (size_t)(end - start));
        text[end - start] = '\0';
        return text;
    }

    char* out = text;
    for (const char* p = start; p < end;) {
        if (*p == '<') {
            struct token token;
            if (!read_token(p, NULL, doc_end, &token) || token.after > end) goto invalid;
            if (token.kind == XML_CDATA) {
                const size_t len = (size_t)(token.after - p - 12);
                memcpy(out, p + 9, len);
                out += len;
            }
            p = token.after;
        } else {
            const char* next = memchr(p, '<', (size_t)(end - p));
            if (next == NULL) next = end;
            if (!text_span(p, next, false, &out)) goto invalid;
            p = next;
        }
    }
    *out = '\0';
    return text;

invalid:
    free(text);
    return NULL;
}

static bool scan(const char* xml, const char* tag, bool fragment, char** value)
{
    const size_t length = strlen(xml);
    if (!na_xml_chars_valid(xml, length)) return false;
    const char* end = xml + length;
    const char* start = xml;
    if (!fragment && length >= 3 && memcmp(start, "\xef\xbb\xbf", 3) == 0) start += 3;
    const struct span sought = {tag, tag != NULL ? strlen(tag) : 0};
    const bool raw = tag != NULL && strcmp(tag, "excheck-args") == 0;
    const char* field_start = NULL;
    const char* field_end = NULL;
    size_t field_depth = 0;

    struct span open[64];
    /* The builder inserts a fragment under request and excheck-args. */
    const size_t max_depth = sizeof(open) / sizeof(*open) - (fragment ? 2 : 0);
    size_t depth = 0;
    bool root_seen = false;
    for (const char* p = start; p < end;) {
        if (*p != '<') {
            const char* next = strchr(p, '<');
            if (next == NULL) next = end;
            if (depth != 0 || fragment) {
                if (!text_span(p, next, false, NULL)) return false;
            } else {
                for (const char* t = p; t < next; ++t) if (!xml_space(*t)) return false;
            }
            p = next;
            continue;
        }
        struct token token;
        if (!read_token(p, xml, end, &token)) return false;
        if (token.kind == XML_START || token.kind == XML_EMPTY) {
            if (depth == 0 && !fragment) {
                if (root_seen) return false;
                root_seen = true;
            }
            if (field_depth != 0 && !raw) return false;
            if (tag != NULL && same_span(token.name, sought)) {
                if (field_start != NULL) return false;
                field_start = token.after;
                if (token.kind == XML_EMPTY) field_end = field_start;
                else field_depth = depth + 1;
            }
            if (token.kind == XML_START) {
                if (depth == max_depth) return false;
                open[depth++] = token.name;
            }
        } else if (token.kind == XML_END) {
            if (depth == 0 || !same_span(open[depth - 1], token.name)) return false;
            if (depth-- == field_depth) {
                field_end = p;
                field_depth = 0;
            }
        } else if (token.kind == XML_CDATA) {
            if (depth == 0 && !fragment) return false;
        } else if (token.kind == XML_DECL && (fragment || p != start)) {
            return false;
        }
        p = token.after;
    }
    if (depth != 0 || (!fragment && !root_seen)) return false;
    if (field_start == NULL) return true;
    *value = extract(field_start, field_end, end, raw);
    return *value != NULL;
}

bool na_xml_fragment_valid(const char* xml)
{
    return scan(xml, NULL, true, NULL);
}

bool na_xml_document_valid(const char* xml)
{
    return xml != NULL && scan(xml, NULL, false, NULL);
}

bool na_xml_read_tag(const char* xml, const char* tag, char** value)
{
    *value = NULL;
    return xml != NULL && tag != NULL && *tag != '\0' && scan(xml, tag, false, value);
}

char* na_xml_tag(const char* xml, const char* tag)
{
    char* value;
    return na_xml_read_tag(xml, tag, &value) ? value : NULL;
}
