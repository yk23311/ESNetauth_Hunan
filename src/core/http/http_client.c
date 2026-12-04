#include "http/http_client.h"
#include "crypto/crypto.h"
#include "platform_if/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_LINE_LIMIT 8192u
#define HTTP_HEADERS_LIMIT (64u * 1024u)
#define HTTP_BODY_LIMIT (4u * 1024u * 1024u)
#define HTTP_BINARY_LIMIT (64u * 1024u)

struct stream {
    na_pf_tcp_t* tcp;
    uint64_t deadline;
    bool timed_out;
    size_t pos;
    size_t end;
    char bytes[4096];
};

struct headers {
    long status;
    bool chunked;
    bool has_length;
    size_t length;
    bool saw_error;
    bool valid_error;
    int error;
    bool saw_checksum;
    bool valid_checksum;
    char checksum[33];
};

struct body_buffer {
    char* data;
    size_t len;
    size_t cap;
    size_t limit;
};

static uint32_t remaining_ms(uint64_t deadline)
{
    const uint64_t now = na_pf_monotonic_ms();
    return now < deadline ? (uint32_t)(deadline - now) : 0;
}

static bool send_all(struct stream* s, const char* data, size_t len)
{
    while (len != 0) {
        const uint32_t remaining = remaining_ms(s->deadline);
        if (remaining == 0) return false;
        const int sent = na_pf_tcp_send(s->tcp, data, len, remaining);
        if (sent == NA_PF_TCP_TIMEOUT) s->timed_out = true;
        if (sent <= 0 || (size_t)sent > len) return false;
        data += sent;
        len -= (size_t)sent;
    }
    return true;
}

static int fill(struct stream* s)
{
    if (s->pos < s->end) return (int)(s->end - s->pos);
    const uint32_t remaining = remaining_ms(s->deadline);
    if (remaining == 0) return -1;
    const int n = na_pf_tcp_recv(s->tcp, s->bytes, sizeof(s->bytes), remaining);
    if (n == NA_PF_TCP_TIMEOUT) s->timed_out = true;
    if (n <= 0) return n;
    if ((size_t)n > sizeof(s->bytes)) return -1;
    s->pos = 0;
    s->end = (size_t)n;
    return n;
}

static bool read_line(struct stream* s, char line[HTTP_LINE_LIMIT], size_t* len)
{
    size_t n = 0;
    for (;;) {
        if (fill(s) <= 0) return false;
        const unsigned char c = (unsigned char)s->bytes[s->pos++];
        if (c == '\n') {
            if (n == 0 || line[n - 1] != '\r') return false;
            line[n - 1] = '\0';
            *len = n - 1;
            return true;
        }
        if (n == HTTP_LINE_LIMIT - 1 || (n != 0 && line[n - 1] == '\r') ||
            (c < 32 && c != '\t' && c != '\r') || c == 127) return false;
        line[n++] = (char)c;
    }
}

static char lower_ascii(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
}

static bool same_word(const char* a, const char* b)
{
    while (*a && lower_ascii(*a) == lower_ascii(*b)) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static bool alpha_num(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static char* header_value(char* line)
{
    char* end = line;
    while (*end && (alpha_num((unsigned char)*end) || strchr("!#$%&'*+-.^_`|~", *end) != NULL)) ++end;
    if (end == line || *end != ':') return NULL;
    *end++ = '\0';
    while (*end == ' ' || *end == '\t') ++end;
    char* tail = end + strlen(end);
    while (tail > end && (tail[-1] == ' ' || tail[-1] == '\t')) --tail;
    *tail = '\0';
    return end;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = lower_ascii(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool parse_size(const char* text, size_t len, unsigned radix, size_t* out)
{
    if (len == 0) return false;
    size_t value = 0;
    for (size_t i = 0; i < len; ++i) {
        const int n = hex_digit(text[i]);
        if (n < 0 || (unsigned)n >= radix || value > (HTTP_BODY_LIMIT - (unsigned)n) / radix) return false;
        value = value * radix + (unsigned)n;
    }
    *out = value;
    return true;
}

static void parse_checksum(struct headers* h, const char* text)
{
    char current[33];
    bool valid = strlen(text) == 32;
    if (valid) {
        for (size_t i = 0; i < 32; ++i) {
            if (hex_digit(text[i]) < 0) {
                valid = false;
                break;
            }
            current[i] = lower_ascii(text[i]);
        }
    }
    current[32] = '\0';
    if (h->saw_checksum) {
        h->valid_checksum = h->valid_checksum && valid && strcmp(current, h->checksum) == 0;
    } else {
        h->saw_checksum = true;
        h->valid_checksum = valid;
        if (valid) memcpy(h->checksum, current, sizeof(current));
    }
}

static bool parse_header(struct headers* h, char* name, na_http_get_response_t* get)
{
    const char* value = header_value(name);
    if (value == NULL) return false;
    if (same_word(name, "Content-Length")) {
        size_t size;
        if (!parse_size(value, strlen(value), 10, &size) || (h->has_length && size != h->length)) return false;
        h->has_length = true;
        h->length = size;
    } else if (same_word(name, "Transfer-Encoding")) {
        if (h->chunked || !same_word(value, "chunked")) return false;
        h->chunked = true;
    } else if (same_word(name, "Error-Code")) {
        const int code = na_error_code_parse(value, strlen(value));
        if (h->saw_error) {
            h->valid_error = h->valid_error && h->error == code;
        } else {
            h->saw_error = true;
            h->valid_error = code != NA_CODE_MISSING;
            h->error = code;
        }
    } else if (same_word(name, "CDC-Checksum")) {
        parse_checksum(h, value);
    } else if (get != NULL && same_word(name, "Location")) {
        if (get->location[0] || strlen(value) >= sizeof(get->location)) return false;
        strcpy(get->location, value);
    }
    return true;
}

static bool read_headers(struct stream* s, struct headers* h, na_http_get_response_t* get)
{
    char line[HTTP_LINE_LIMIT];
    size_t len;
    if (!read_line(s, line, &len) || len < 12 ||
        (memcmp(line, "HTTP/1.0 ", 9) != 0 && memcmp(line, "HTTP/1.1 ", 9) != 0) ||
        (len > 12 && line[12] != ' ')) return false;
    const int code = na_error_code_parse(line + 9, 3);
    if (code < 100 || code > 599) return false;
    h->status = code;

    size_t total = len + 2;
    do {
        if (!read_line(s, line, &len)) return false;
        total += len + 2;
        if (total > HTTP_HEADERS_LIMIT || (len != 0 && !parse_header(h, line, get))) return false;
    } while (len != 0);
    return !(h->has_length && h->chunked);
}

static bool reserve(struct body_buffer* b, size_t extra)
{
    if (extra > b->limit - b->len) return false;
    const size_t needed = b->len + extra + 1;
    if (needed <= b->cap) return true;
    size_t capacity = b->cap == 0 ? 256 : b->cap;
    while (capacity < needed) capacity *= 2;
    if (capacity > b->limit + 1) capacity = b->limit + 1;
    char* larger = realloc(b->data, capacity);
    if (larger == NULL) return false;
    b->data = larger;
    b->cap = capacity;
    return true;
}

static bool read_exact(struct stream* s, char* out, size_t len)
{
    while (len != 0) {
        const int available = fill(s);
        if (available <= 0) return false;
        const size_t n = len < (size_t)available ? len : (size_t)available;
        memcpy(out, s->bytes + s->pos, n);
        s->pos += n;
        out += n;
        len -= n;
    }
    return true;
}

static bool append_exact(struct stream* s, struct body_buffer* b, size_t len)
{
    if (!reserve(b, len) || !read_exact(s, b->data + b->len, len)) return false;
    b->len += len;
    return true;
}

static bool read_trailers(struct stream* s)
{
    char line[HTTP_LINE_LIMIT];
    size_t len;
    size_t total = 0;
    do {
        if (!read_line(s, line, &len)) return false;
        total += len + 2;
        if (total > HTTP_HEADERS_LIMIT || (len != 0 && header_value(line) == NULL)) return false;
    } while (len != 0);
    return true;
}

static bool read_chunked(struct stream* s, struct body_buffer* b)
{
    char line[HTTP_LINE_LIMIT];
    for (;;) {
        size_t len, chunk;
        if (!read_line(s, line, &len)) return false;
        const char* extension = strchr(line, ';');
        if (extension != NULL) len = (size_t)(extension - line);
        if (!parse_size(line, len, 16, &chunk)) return false;
        if (chunk == 0) return read_trailers(s);

        char crlf[2];
        if (!append_exact(s, b, chunk) || !read_exact(s, crlf, sizeof(crlf)) ||
            memcmp(crlf, "\r\n", sizeof(crlf)) != 0) return false;
    }
}

static bool read_to_close(struct stream* s, struct body_buffer* b)
{
    for (;;) {
        const int available = fill(s);
        if (available <= 0) return available == 0;
        if (!append_exact(s, b, (size_t)available)) return false;
    }
}

static bool read_final_headers(struct stream* s, struct headers* h, na_http_get_response_t* get)
{
    for (unsigned interim = 0;; ++interim) {
        memset(h, 0, sizeof(*h));
        if (get != NULL) get->location[0] = '\0';
        if (!read_headers(s, h, get)) return false;
        if (h->status >= 200) return true;
        if (h->status == 101 || interim == 7) return false;
    }
}

static bool read_response(struct stream* s, na_http_response_t* out, size_t limit)
{
    struct headers h;
    if (!read_final_headers(s, &h, NULL)) return false;

    struct body_buffer b = {.limit = limit};
    bool ok = h.status == 204 || h.status == 304;
    if (!ok) {
        if (h.chunked) ok = read_chunked(s, &b);
        else if (h.has_length) ok = append_exact(s, &b, h.length);
        else ok = read_to_close(s, &b);
    }
    if (!ok || !reserve(&b, 0)) {
        free(b.data);
        return false;
    }
    b.data[b.len] = '\0';
    out->body = b.data;
    out->body_len = b.len;
    out->status = h.status;
    out->error_code_valid = h.valid_error;
    out->error_code = h.valid_error ? h.error : NA_CODE_MISSING;
    if (h.valid_checksum) {
        char checksum[33];
        na_md5_hex(b.data, b.len, checksum);
        out->checksum_valid = strcmp(h.checksum, checksum) == 0;
    }
    return true;
}

static bool address_valid(const char* host, uint16_t port, const char* target, uint32_t timeout_ms)
{
    if (!na_portal_host_valid(host) || port == 0 || timeout_ms == 0 ||
        target == NULL || target[0] != '/' || strlen(target) > 4096) return false;
    for (const unsigned char* p = (const unsigned char*)target; *p; ++p) {
        if (*p <= 32 || *p >= 127 || *p == '#') return false;
    }
    return true;
}

static na_http_io_t exchange_result(bool ok, const struct stream* s)
{
    if (ok) return NA_HTTP_RECEIVED;
    return s->timed_out || remaining_ms(s->deadline) == 0 ? NA_HTTP_TIMEOUT : NA_HTTP_FAILED;
}

static na_pf_tcp_t* connect_request(const char* host, uint16_t port, const char* source_ipv4,
                                   unsigned interface_index, uint32_t timeout_ms)
{
    if (interface_index != 0 || (source_ipv4 != NULL && *source_ipv4 != '\0')) {
        return na_pf_tcp_connect_from(host, port, source_ipv4, interface_index, timeout_ms);
    }
    return na_pf_tcp_connect(host, port, timeout_ms);
}

na_http_io_t na_http_post_ex(const na_http_request_t* q, na_http_response_t* response)
{
    if (response == NULL) return NA_HTTP_FAILED;
    *response = (na_http_response_t){.error_code = NA_CODE_MISSING};
    if (q == NULL || !address_valid(q->host, q->port, q->target, q->timeout_ms) ||
        !na_client_id_valid(q->client_id) || (q->body == NULL && q->body_len != 0) ||
        q->body_len > HTTP_BODY_LIMIT) return NA_HTTP_FAILED;

    const bool binary = q->algo_id != NULL;
    if (binary && !na_client_id_valid(q->algo_id)) return NA_HTTP_FAILED;

    const char* user_agent = q->user_agent;
    if (user_agent == NULL || *user_agent == '\0') user_agent = NA_USER_AGENT;
    if (strpbrk(user_agent, "\r\n") != NULL) return NA_HTTP_FAILED;

    char header[HTTP_LINE_LIMIT], checksum[33];
    na_md5_hex(q->body, q->body_len, checksum);
    const bool ipv6 = strchr(q->host, ':') != NULL;
    const int header_len = snprintf(header, sizeof(header),
        "POST %s HTTP/1.1\r\nConnection: close\r\nUser-Agent: %s\r\n"
        "Content-Type: %s\r\nAlgo-ID: %s\r\nClient-ID: %s\r\nCDC-Checksum: %s\r\nContent-Length: %zu\r\n"
        "Host: %s%s%s:%u\r\n\r\n", q->target, user_agent,
        binary ? "application/octet-stream" : "text/plain; charset=utf-8",
        binary ? q->algo_id : NA_ALGO_ID, q->client_id, checksum, q->body_len,
        ipv6 ? "[" : "", q->host, ipv6 ? "]" : "", (unsigned)q->port);
    if (header_len < 0 || (size_t)header_len >= sizeof(header)) return NA_HTTP_FAILED;

    struct stream s = {.deadline = na_pf_monotonic_ms() + q->timeout_ms};
    s.tcp = connect_request(q->host, q->port, q->source_ipv4, q->interface_index, q->timeout_ms);
    if (s.tcp == NULL) return exchange_result(false, &s);
    const bool ok = send_all(&s, header, (size_t)header_len) && send_all(&s, q->body, q->body_len) &&
                    read_response(&s, response, binary ? HTTP_BINARY_LIMIT : HTTP_BODY_LIMIT);
    const na_http_io_t result = exchange_result(ok, &s);
    na_pf_tcp_close(s.tcp);
    return result;
}

bool na_http_post(const na_http_request_t* q, na_http_response_t* response)
{
    return na_http_post_ex(q, response) == NA_HTTP_RECEIVED;
}

na_http_io_t na_http_get(const na_url_t* url, uint32_t timeout_ms, na_http_get_response_t* response)
{
    return na_http_get_bound(url, NULL, 0, timeout_ms, response);
}

na_http_io_t na_http_get_bound(const na_url_t* url, const char* source_ipv4, unsigned interface_index,
                              uint32_t timeout_ms, na_http_get_response_t* response)
{
    if (response == NULL) return NA_HTTP_FAILED;
    *response = (na_http_get_response_t){0};
    if (url == NULL || !address_valid(url->host, url->port, url->target, timeout_ms)) return NA_HTTP_FAILED;

    char request[HTTP_LINE_LIMIT];
    const bool ipv6 = strchr(url->host, ':') != NULL;
    const int length = snprintf(request, sizeof(request),
        "GET %s HTTP/1.1\r\nHost: %s%s%s:%u\r\nConnection: close\r\n\r\n",
        url->target, ipv6 ? "[" : "", url->host, ipv6 ? "]" : "", (unsigned)url->port);
    if (length < 0 || (size_t)length >= sizeof(request)) return NA_HTTP_FAILED;

    struct stream s = {.deadline = na_pf_monotonic_ms() + timeout_ms};
    s.tcp = connect_request(url->host, url->port, source_ipv4, interface_index, timeout_ms);
    if (s.tcp == NULL) return exchange_result(false, &s);
    struct headers h;
    const bool ok = send_all(&s, request, (size_t)length) && read_final_headers(&s, &h, response);
    if (ok) response->status = h.status;
    const na_http_io_t result = exchange_result(ok, &s);
    na_pf_tcp_close(s.tcp);
    return result;
}

void na_http_response_free(na_http_response_t* response)
{
    if (response == NULL) return;
    free(response->body);
    *response = (na_http_response_t){.error_code = NA_CODE_MISSING};
}
