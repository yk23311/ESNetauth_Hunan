#include "config/json.h"
#include "text_utf8.h"

#include <errno.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { JSON_NULL, JSON_BOOL, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT } json_kind;

struct na_json {
    json_kind kind;
    size_t begin;
    size_t end;
    size_t key_begin;
    char* key;
    size_t key_len;
    char* text;
    size_t text_len;
    bool boolean;
    struct na_json* child;
    struct na_json* next;
};

/* Bounds that keep a hostile document from monopolizing the session thread. */
enum { JSON_MAX_NODES = 4096, JSON_MAX_MEMBERS = 512 };

struct parser {
    const char* text;
    const char* cursor;
    size_t nodes;
};

static bool digit(char c)
{
    return c >= '0' && c <= '9';
}

static void skip_space(struct parser* p)
{
    while (*p->cursor && strchr(" \r\n\t", *p->cursor) != NULL) ++p->cursor;
}

static bool hex4(const char** at, const char* end, uint32_t* out)
{
    if (end - *at < 4) return false;
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const char c = (*at)[i];
        unsigned n;
        if (digit(c)) n = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') n = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') n = (unsigned)(c - 'A' + 10);
        else return false;
        value = 16 * value + n;
    }
    *at += 4;
    *out = value;
    return true;
}

static bool unicode_escape(const char** at, const char* end, uint32_t* out)
{
    if (!hex4(at, end, out)) return false;
    if (*out < 0xd800 || *out > 0xdfff) return true;
    if (*out >= 0xdc00 || end - *at < 2 || (*at)[0] != '\\' || (*at)[1] != 'u') return false;
    *at += 2;
    uint32_t low;
    if (!hex4(at, end, &low) || low < 0xdc00 || low > 0xdfff) return false;
    *out = 0x10000 + ((*out - 0xd800) << 10) + (low - 0xdc00);
    return true;
}

static char* parse_string(struct parser* p, size_t* length)
{
    const char* start = ++p->cursor;
    const char* end = start;
    while (*end != '"' && *end != '\0') {
        if (*end == '\\' && end[1] != '\0') ++end;
        ++end;
    }
    if (*end != '"') {
        p->cursor = end;
        return NULL;
    }

    char* text = malloc((size_t)(end - start) + 1);
    if (text == NULL) return NULL;
    char* out = text;
    while (p->cursor < end) {
        const unsigned char c = (unsigned char)*p->cursor;
        if (c < 0x20) goto invalid;
        if (c != '\\') {
            const size_t n = na_utf8_sequence(p->cursor, end);
            if (n == 0) goto invalid;
            memcpy(out, p->cursor, n);
            out += n;
            p->cursor += n;
            continue;
        }

        ++p->cursor;
        const char esc = *p->cursor++;
        static const char names[] = "\"\\/bfnrt";
        static const char decoded[] = "\"\\/\b\f\n\r\t";
        const char* name = strchr(names, esc);
        if (name != NULL) {
            *out++ = decoded[name - names];
        } else if (esc == 'u') {
            uint32_t scalar;
            if (!unicode_escape(&p->cursor, end, &scalar)) goto invalid;
            out += na_utf8_encode(scalar, out);
        } else {
            goto invalid;
        }
    }
    p->cursor = end + 1;
    *out = '\0';
    *length = (size_t)(out - text);
    return text;

invalid:
    free(text);
    return NULL;
}

static char* parse_number(struct parser* p)
{
    const char* start = p->cursor;
    if (*p->cursor == '-') ++p->cursor;
    if (*p->cursor == '0') {
        ++p->cursor;
    } else {
        if (!digit(*p->cursor)) return NULL;
        do { ++p->cursor; } while (digit(*p->cursor));
    }
    if (*p->cursor == '.') {
        ++p->cursor;
        if (!digit(*p->cursor)) return NULL;
        do { ++p->cursor; } while (digit(*p->cursor));
    }
    if (*p->cursor == 'e' || *p->cursor == 'E') {
        ++p->cursor;
        if (*p->cursor == '-' || *p->cursor == '+') ++p->cursor;
        if (!digit(*p->cursor)) return NULL;
        do { ++p->cursor; } while (digit(*p->cursor));
    }
    const size_t len = (size_t)(p->cursor - start);
    char* text = malloc(len + 1);
    if (text != NULL) {
        memcpy(text, start, len);
        text[len] = '\0';
    }
    return text;
}

void na_json_free(na_json_t* node)
{
    while (node != NULL) {
        na_json_t* next = node->next;
        na_json_free(node->child);
        free(node->key);
        free(node->text);
        free(node);
        node = next;
    }
}

static na_json_t* parse_value(struct parser* p, unsigned depth);

static bool parse_children(struct parser* p, na_json_t* parent, unsigned depth)
{
    const bool object = parent->kind == JSON_OBJECT;
    const char close = object ? '}' : ']';
    ++p->cursor;
    skip_space(p);
    if (*p->cursor == close) {
        ++p->cursor;
        return true;
    }

    na_json_t** tail = &parent->child;
    for (size_t members = 1;; ++members) {
        if (members > JSON_MAX_MEMBERS) return false;
        char* key = NULL;
        const size_t key_begin = (size_t)(p->cursor - p->text);
        size_t key_len = 0;
        if (object) {
            if (*p->cursor != '"') return false;
            key = parse_string(p, &key_len);
            if (key == NULL) return false;
            skip_space(p);
            if (*p->cursor != ':') {
                free(key);
                return false;
            }
            for (const na_json_t* v = parent->child; v != NULL; v = v->next) {
                if (v->key_len == key_len && memcmp(v->key, key, key_len) == 0) {
                    free(key);
                    return false;
                }
            }
            ++p->cursor;
        }
        na_json_t* node = parse_value(p, depth + 1);
        if (node == NULL) {
            free(key);
            return false;
        }
        node->key = key;
        node->key_begin = key_begin;
        node->key_len = key_len;
        *tail = node;
        tail = &node->next;
        skip_space(p);
        if (*p->cursor == close) {
            ++p->cursor;
            return true;
        }
        if (*p->cursor != ',') return false;
        ++p->cursor;
        skip_space(p);
    }
}

static na_json_t* parse_value(struct parser* p, unsigned depth)
{
    if (depth > 64 || ++p->nodes > JSON_MAX_NODES) return NULL;
    skip_space(p);
    na_json_t* node = calloc(1, sizeof(*node));
    if (node == NULL) return NULL;
    node->begin = (size_t)(p->cursor - p->text);
    const char first = *p->cursor;
    bool valid = true;
    if (first == '{' || first == '[') {
        node->kind = first == '{' ? JSON_OBJECT : JSON_ARRAY;
        valid = parse_children(p, node, depth);
    } else if (first == '"') {
        node->kind = JSON_STRING;
        node->text = parse_string(p, &node->text_len);
        valid = node->text != NULL;
    } else if (first == '-' || digit(first)) {
        node->kind = JSON_NUMBER;
        node->text = parse_number(p);
        valid = node->text != NULL;
    } else if (strncmp(p->cursor, "true", 4) == 0 || strncmp(p->cursor, "false", 5) == 0) {
        node->kind = JSON_BOOL;
        node->boolean = first == 't';
        p->cursor += node->boolean ? 4 : 5;
    } else if (strncmp(p->cursor, "null", 4) == 0) {
        node->kind = JSON_NULL;
        p->cursor += 4;
    } else {
        valid = false;
    }
    if (!valid) {
        na_json_free(node);
        return NULL;
    }
    node->end = (size_t)(p->cursor - p->text);
    return node;
}

na_json_t* na_json_parse(const char* text, char* err, size_t cap)
{
    if (err != NULL && cap != 0) err[0] = '\0';
    struct parser p = {.text = text, .cursor = text};
    if (text != NULL) {
        if (strncmp(text, "\xef\xbb\xbf", 3) == 0) p.cursor += 3;
        na_json_t* node = parse_value(&p, 0);
        skip_space(&p);
        if (node != NULL && *p.cursor == '\0') return node;
        na_json_free(node);
    }
    if (err != NULL && cap != 0) {
        snprintf(err, cap, "Invalid JSON or allocation failure at byte %zu",
                 text != NULL ? (size_t)(p.cursor - text) : 0);
    }
    return NULL;
}

const na_json_t* na_json_get(const na_json_t* obj, const char* key)
{
    if (!na_json_is_object(obj) || key == NULL) return NULL;
    size_t len = strlen(key);
    for (const na_json_t* node = obj->child; node != NULL; node = node->next) {
        if (node->key_len == len && memcmp(node->key, key, len) == 0) return node;
    }
    return NULL;
}

const char* na_json_str(const na_json_t* v)
{
    return v != NULL && v->kind == JSON_STRING && memchr(v->text, 0, v->text_len) == NULL ? v->text : NULL;
}

bool na_json_bool(const na_json_t* v, bool fallback)
{
    return na_json_is_bool(v) ? v->boolean : fallback;
}

bool na_json_is_object(const na_json_t* v) { return v != NULL && v->kind == JSON_OBJECT; }
bool na_json_is_array(const na_json_t* v) { return v != NULL && v->kind == JSON_ARRAY; }
bool na_json_is_bool(const na_json_t* v) { return v != NULL && v->kind == JSON_BOOL; }

const na_json_t* na_json_at(const na_json_t* arr, size_t index)
{
    if (!na_json_is_array(arr)) return NULL;
    const na_json_t* node = arr->child;
    while (node != NULL && index > 0) {
        node = node->next;
        --index;
    }
    return node;
}

bool na_json_int(const na_json_t* v, long* out)
{
    if (v == NULL || v->kind != JSON_NUMBER || out == NULL) return false;
    char* end;
    errno = 0;
    const long val = strtol(v->text, &end, 10);
    if (errno == ERANGE || *end != '\0') return false;
    *out = val;
    return true;
}

bool na_json_uint64(const na_json_t* v, uint64_t* out)
{
    if (v == NULL || v->kind != JSON_NUMBER || out == NULL || v->text[0] == '-') return false;
    char* end;
    errno = 0;
    const unsigned long long value = strtoull(v->text, &end, 10);
    if (errno == ERANGE || *end != '\0' || value > UINT64_MAX) return false;
    *out = (uint64_t)value;
    return true;
}

char* na_json_quote(const char* text)
{
    if (text == NULL) return NULL;
    const size_t len = strlen(text);
    if (len > (SIZE_MAX - 3) / 6) return NULL;
    char* quoted = malloc(6 * len + 3);
    if (quoted == NULL) return NULL;
    char* out = quoted;
    *out++ = '"';
    const char* end = text + len;
    while (text < end) {
        static const char controls[] = "\"\\\b\f\n\r\t";
        static const char escapes[] = "\"\\bfnrt";
        const unsigned char c = (unsigned char)*text;
        const char* escape = strchr(controls, c);
        if (escape != NULL) {
            *out++ = '\\';
            *out++ = escapes[escape - controls];
            ++text;
        } else if (c < 0x20) {
            static const char hex[] = "0123456789abcdef";
            memcpy(out, "\\u00", 4);
            out[4] = hex[c >> 4];
            out[5] = hex[c & 15];
            out += 6;
            ++text;
        } else {
            const size_t n = na_utf8_sequence(text, end);
            if (n == 0) {
                free(quoted);
                return NULL;
            }
            memcpy(out, text, n);
            out += n;
            text += n;
        }
    }
    *out++ = '"';
    *out = '\0';
    return quoted;
}

char* na_json_patch_string(const na_json_t* obj, const char* source, const char* key, const char* value)
{
    if (!na_json_is_object(obj) || source == NULL || key == NULL || value == NULL) return NULL;
    const na_json_t* current = na_json_get(obj, key);
    char* encoded = na_json_quote(value);
    char* name = current == NULL ? na_json_quote(key) : NULL;
    char* updated = NULL;
    if (encoded != NULL && (current != NULL || name != NULL)) {
        const size_t len = strlen(source);
        const size_t extra = strlen(encoded) + (name ? strlen(name) + 6 : 0);
        if (extra < SIZE_MAX - len) {
            updated = malloc(len + extra + 1);
            if (updated != NULL) {
                const size_t begin = current ? current->begin : obj->begin + 1;
                const size_t end = current ? current->end : begin;
                memcpy(updated, source, begin);
                if (current != NULL) {
                    strcpy(updated + begin, encoded);
                } else {
                    snprintf(updated + begin, extra + 1, "\n  %s: %s%s", name, encoded, obj->child ? "," : "");
                }
                strcpy(updated + begin + strlen(updated + begin), source + end);
            }
        }
    }
    free(name);
    free(encoded);
    return updated;
}

void na_json_clear_member(const na_json_t* obj, char* source, const char* key)
{
    const na_json_t* member = na_json_get(obj, key);
    if (member == NULL) return;

    size_t begin = member->key_begin;
    size_t end = member->end;
    if (member == obj->child) {
        if (member->next != NULL) end = member->next->key_begin;
    } else {
        const na_json_t* prev = obj->child;
        while (prev->next != member) prev = prev->next;
        begin = prev->end;
    }
    memset(source + begin, ' ', end - begin);
}

void na_json_write(na_json_writer_t* w, const char* format, ...)
{
    if (w->failed) return;
    va_list args, measure;
    va_start(args, format);
    va_copy(measure, args);
    const int len = vsnprintf(NULL, 0, format, measure);
    va_end(measure);

    if (len < 0 || (size_t)len >= SIZE_MAX - w->len) w->failed = true;
    if (!w->failed) {
        const size_t needed = w->len + (size_t)len + 1;
        if (needed > w->capacity) {
            size_t capacity = w->capacity > SIZE_MAX / 2 ? needed : w->capacity * 2;
            if (capacity < needed) capacity = needed;
            char* data = realloc(w->data, capacity);
            if (data == NULL) w->failed = true;
            else {
                w->data = data;
                w->capacity = capacity;
            }
        }
    }
    if (!w->failed) {
        if (vsnprintf(w->data + w->len, w->capacity - w->len, format, args) != len) w->failed = true;
        else w->len += (size_t)len;
    }
    va_end(args);
}

void na_json_write_string(na_json_writer_t* w, const char* text)
{
    if (w->failed) return;
    char* quoted = na_json_quote(text);
    if (quoted == NULL) w->failed = true;
    else na_json_write(w, "%s", quoted);
    free(quoted);
}

void na_json_write_extra(na_json_writer_t* w, const na_json_t* obj, const char* source,
                         const char* const* known, size_t count)
{
    if (!na_json_is_object(obj)) return;
    for (const na_json_t* node = obj->child; node != NULL; node = node->next) {
        bool found = false;
        for (size_t i = 0; i < count && !found; ++i) {
            found = strlen(known[i]) == node->key_len && memcmp(known[i], node->key, node->key_len) == 0;
        }
        if (!found) na_json_write(w, ",%.*s", (int)(node->end - node->key_begin), source + node->key_begin);
    }
}

char* na_json_finish(na_json_writer_t* w)
{
    char* data = w->data;
    if (w->failed) {
        free(data);
        data = NULL;
    }
    *w = (na_json_writer_t){0};
    return data;
}
