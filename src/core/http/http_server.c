#include "http/http_server.h"
#include "http/embedded_portal.h"
#include "platform_if/http_socket.h"
#include "platform_if/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_CLIENTS 32
#define HTTP_ROUTES  24
#define HEADER_LIMIT (16u * 1024u)
#define BODY_LIMIT   (1024u * 1024u)
#define FILE_LIMIT   (8u * 1024u * 1024u)
#define IO_CHUNK     (64u * 1024u)
#define IO_TIMEOUT_MS 10000u

struct connection {
    na_socket_t socket;
    uint64_t deadline;
    char header[HEADER_LIMIT + 1];
    size_t header_len;
    na_http_request_in_t request;
    char* body;
    size_t body_received;
    char out_header[256];
    size_t out_len;
    size_t sent;
    na_http_reply_t reply;
};

struct route {
    const char* method;
    const char* path;
    na_http_handler_fn handler;
    void* ctx;
};

struct listeners {
    na_socket_t ipv4;
    na_socket_t ipv6;
    uint16_t port;
    bool external;
};

static const struct listeners no_listeners = {.ipv4 = NA_INVALID_SOCKET, .ipv6 = NA_INVALID_SOCKET};

struct na_http_server {
    struct listeners current;
    struct listeners pending;
    bool prefer_ipv6;
    struct connection clients[HTTP_CLIENTS];
    struct route routes[HTTP_ROUTES];
    size_t route_count;
    na_http_handler_fn fallback;
    void* fallback_ctx;
};

void na_http_reply_take(na_http_reply_t* r, unsigned status, const char* type, char* data, size_t length)
{
    free(r->body);
    *r = (na_http_reply_t){status, type, data, length};
}

void na_http_reply_copy(na_http_reply_t* r, unsigned status, const char* type, const void* data, size_t length)
{
    char* copy = length == 0 ? NULL : malloc(length);
    if (length != 0 && copy == NULL) na_http_reply_take(r, 500, NULL, NULL, 0);
    else {
        if (length != 0) memcpy(copy, data, length);
        na_http_reply_take(r, status, type, copy, length);
    }
}

static void close_client(struct connection* c)
{
    na_socket_close(c->socket);
    free(c->body);
    free(c->reply.body);
    *c = (struct connection){.socket = NA_INVALID_SOCKET};
}

static struct listeners listen_on(uint16_t port)
{
    struct listeners listeners = no_listeners;
    listeners.ipv4 = na_socket_listen_loopback(&port, false);
    if (listeners.ipv4 != NA_INVALID_SOCKET) {
        listeners.port = port;
        listeners.ipv6 = na_socket_listen_loopback(&port, true);
        listeners.external = na_socket_bound_external(listeners.ipv4) ||
                             na_socket_bound_external(listeners.ipv6);
    }
    return listeners;
}

static void close_listeners(struct listeners* listeners)
{
    na_socket_close(listeners->ipv4);
    na_socket_close(listeners->ipv6);
    *listeners = no_listeners;
}

na_http_server_t* na_http_server_open(uint16_t port)
{
    na_http_server_t* s = calloc(1, sizeof(*s));
    if (s == NULL) return NULL;
    if (!na_socket_start()) {
        free(s);
        return NULL;
    }
    s->pending = no_listeners;
    for (size_t i = 0; i < HTTP_CLIENTS; ++i) s->clients[i].socket = NA_INVALID_SOCKET;
    s->current = listen_on(port);
    if (s->current.ipv4 != NA_INVALID_SOCKET) return s;
    na_http_server_close(s);
    return NULL;
}

bool na_http_server_external(const na_http_server_t* s)
{
    return s != NULL && s->current.external;
}

uint16_t na_http_server_port(const na_http_server_t* s)
{
    return s->current.port;
}

bool na_http_server_prepare_port(na_http_server_t* s, uint16_t port)
{
    if (s->pending.ipv4 != NA_INVALID_SOCKET) return false;
    if (port == s->current.port) return true;
    s->pending = listen_on(port);
    return s->pending.ipv4 != NA_INVALID_SOCKET;
}

void na_http_server_commit_port(na_http_server_t* s)
{
    if (s->pending.ipv4 == NA_INVALID_SOCKET) return;
    close_listeners(&s->current);
    s->current = s->pending;
    s->pending = no_listeners;
}

void na_http_server_cancel_port(na_http_server_t* s)
{
    close_listeners(&s->pending);
}

void na_http_server_close(na_http_server_t* s)
{
    if (s == NULL) return;
    na_http_server_cancel_port(s);
    for (size_t i = 0; i < HTTP_CLIENTS; ++i) close_client(&s->clients[i]);
    close_listeners(&s->current);
    na_socket_stop();
    free(s);
}

bool na_http_server_route(na_http_server_t* s, const char* method, const char* path,
                          na_http_handler_fn handler, void* ctx)
{
    if (method == NULL || path == NULL || handler == NULL || s->route_count == HTTP_ROUTES) return false;
    for (size_t i = 0; i < s->route_count; ++i) {
        const struct route* route = &s->routes[i];
        if (strcmp(route->method, method) == 0 && strcmp(route->path, path) == 0) return false;
    }
    s->routes[s->route_count++] = (struct route){method, path, handler, ctx};
    return true;
}

void na_http_server_fallback(na_http_server_t* s, na_http_handler_fn handler, void* ctx)
{
    s->fallback = handler;
    s->fallback_ctx = ctx;
}

static const char* phrase(unsigned status)
{
    switch (status) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Content Too Large";
        case 422: return "Unprocessable Content";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        default: return "Response";
    }
}

static void prepare_reply(struct connection* c, uint64_t now)
{
    na_http_reply_t* r = &c->reply;
    if (r->status == 0) r->status = 500;
    if (r->status == 204) {
        r->body_len = 0;
        c->out_len = (size_t)snprintf(c->out_header, sizeof(c->out_header),
            "HTTP/1.1 204 No Content\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n");
    } else {
        const char* type = r->content_type;
        if (type != NULL && strpbrk(type, "\r\n") != NULL) type = NULL;
        const int n = snprintf(c->out_header, sizeof(c->out_header),
            "HTTP/1.1 %u %s\r\nConnection: close\r\nCache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\nContent-Length: %zu\r\n%s%s%s\r\n",
            r->status, phrase(r->status), r->body_len, type != NULL ? "Content-Type: " : "",
            type != NULL ? type : "", type != NULL ? "\r\n" : "");
        if (n < 0 || (size_t)n >= sizeof(c->out_header)) {
            close_client(c);
            return;
        }
        c->out_len = (size_t)n;
    }
    c->deadline = now + IO_TIMEOUT_MS;
}

static void dispatch(na_http_server_t* s, struct connection* c, uint64_t now)
{
    bool known_path = false;
    for (size_t i = 0; i < s->route_count; ++i) {
        const struct route* route = &s->routes[i];
        if (strcmp(route->path, c->request.path) != 0) continue;
        known_path = true;
        if (strcmp(route->method, c->request.method) != 0) continue;
        route->handler(&c->request, &c->reply, route->ctx);
        prepare_reply(c, now);
        return;
    }
    if (known_path) c->reply.status = 405;
    else if (s->fallback != NULL) s->fallback(&c->request, &c->reply, s->fallback_ctx);
    else c->reply.status = 404;
    prepare_reply(c, now);
}

static bool token(const char* text)
{
    if (*text == '\0') return false;
    for (const unsigned char* p = (const unsigned char*)text; *p; ++p) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9')) continue;
        if (strchr("!#$%&'*+-.^_\x60|~", *p) == NULL) return false;
    }
    return true;
}

static bool same_header(const char* a, const char* lower)
{
    while (*a != '\0' && *lower != '\0') {
        char ch = *a++;
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 'a' - 'A');
        if (ch != *lower++) return false;
    }
    return *a == *lower;
}

static unsigned parse_length(const char* p, size_t* out)
{
    p += strspn(p, " \t");
    if (*p < '0' || *p > '9') return 400;
    size_t n = 0;
    while (*p >= '0' && *p <= '9') {
        const unsigned digit = (unsigned)(*p++ - '0');
        if (n > (BODY_LIMIT - digit) / 10) return 413;
        n = n * 10 + digit;
    }
    if (p[strspn(p, " \t")] != '\0') return 400;
    *out = n;
    return 0;
}

static unsigned parse_head(struct connection* c, size_t end)
{
    if (memchr(c->header, 0, end) != NULL) return 400;
    c->header[end - 2] = '\0';
    char* line_end = strstr(c->header, "\r\n");
    if (line_end == NULL) return 400;
    *line_end = '\0';
    char* path = strchr(c->header, ' ');
    if (path == NULL) return 400;
    *path++ = '\0';
    char* version = strchr(path, ' ');
    if (version == NULL) return 400;
    *version++ = '\0';
    if (!token(c->header) || *path != '/' ||
        (strcmp(version, "HTTP/1.1") != 0 && strcmp(version, "HTTP/1.0") != 0)) return 400;
    for (const unsigned char* p = (const unsigned char*)path; *p; ++p) {
        if (*p <= 0x20 || *p >= 0x7f || *p == '#') return 400;
    }
    char* query = strchr(path, '?');
    if (query != NULL) *query++ = '\0';
    c->request = (na_http_request_in_t){
        .method = c->header, .path = path, .query = query != NULL ? query : ""
    };

    bool length_seen = false;
    for (char* line = line_end + 2; *line != '\0'; line = line_end + 2) {
        line_end = strstr(line, "\r\n");
        if (line_end == NULL) return 400;
        *line_end = '\0';
        char* value = strchr(line, ':');
        if (value == NULL) return 400;
        *value++ = '\0';
        if (!token(line) || same_header(line, "transfer-encoding")) return 400;
        char* text = value + strspn(value, " \t");
        /* A field value may not carry control bytes other than HTAB. */
        for (const unsigned char* p = (const unsigned char*)text; *p != '\0'; ++p) {
            if ((*p < 0x20 && *p != '\t') || *p == 0x7f) return 400;
        }
        size_t length = strlen(text);
        while (length > 0 && (text[length - 1] == ' ' || text[length - 1] == '\t')) text[--length] = '\0';
        const char** singleton = NULL;
        if (same_header(line, "host")) singleton = &c->request.host;
        else if (same_header(line, "origin")) singleton = &c->request.origin;
        else if (same_header(line, "content-type")) singleton = &c->request.content_type;
        if (singleton != NULL) {
            if (*singleton != NULL) return 400;
            *singleton = text;
        }
        if (!same_header(line, "content-length")) continue;
        if (length_seen) return 400;
        length_seen = true;
        const unsigned status = parse_length(value, &c->request.body_len);
        if (status != 0) return status;
    }
    if (strcmp(version, "HTTP/1.1") == 0 && (c->request.host == NULL || *c->request.host == '\0')) return 400;
    return 0;
}

static void receive_head(na_http_server_t* s, struct connection* c, uint64_t now)
{
    const size_t previous = c->header_len;
    const int n = na_socket_read(c->socket, c->header + previous, HEADER_LIMIT - previous);
    if (n == NA_SOCKET_AGAIN) return;
    if (n <= 0) {
        close_client(c);
        return;
    }
    c->header_len += (size_t)n;
    for (size_t i = previous > 3 ? previous - 3 : 0; i + 4 <= c->header_len; ++i) {
        if (memcmp(c->header + i, "\r\n\r\n", 4) != 0) continue;
        const size_t end = i + 4;
        const size_t length = c->header_len - end;
        unsigned status = parse_head(c, end);
        if (status == 0 && c->request.body_len != 0) {
            c->body = malloc(c->request.body_len + 1);
            if (c->body == NULL) status = 500;
            else {
                c->body_received = length < c->request.body_len ? length : c->request.body_len;
                memcpy(c->body, c->header + end, c->body_received);
                c->body[c->request.body_len] = '\0';
                c->request.body = c->body;
            }
        }
        if (status != 0) {
            c->reply.status = status;
            prepare_reply(c, now);
        } else if (c->body_received == c->request.body_len) dispatch(s, c, now);
        return;
    }
    if (c->header_len == HEADER_LIMIT) {
        c->reply.status = 431;
        prepare_reply(c, now);
    }
}

static void receive_body(na_http_server_t* s, struct connection* c, uint64_t now)
{
    const size_t left = c->request.body_len - c->body_received;
    const int n = na_socket_read(c->socket, c->body + c->body_received, left < IO_CHUNK ? left : IO_CHUNK);
    if (n == NA_SOCKET_AGAIN) return;
    if (n <= 0) {
        close_client(c);
        return;
    }
    c->body_received += (size_t)n;
    if (c->body_received == c->request.body_len) dispatch(s, c, now);
}

static void send_reply(struct connection* c)
{
    if (c->sent < c->out_len) {
        const int n = na_socket_write(c->socket, c->out_header + c->sent, c->out_len - c->sent);
        if (n == NA_SOCKET_AGAIN) return;
        if (n <= 0) {
            close_client(c);
            return;
        }
        c->sent += (size_t)n;
        if (c->sent < c->out_len) return;
    }
    const size_t offset = c->sent - c->out_len;
    const size_t left = c->reply.body_len - offset;
    if (left != 0) {
        const int n = na_socket_write(c->socket, c->reply.body + offset, left < IO_CHUNK ? left : IO_CHUNK);
        if (n == NA_SOCKET_AGAIN) return;
        if (n > 0 && (size_t)n < left) {
            c->sent += (size_t)n;
            return;
        }
    }
    close_client(c);
}

static na_socket_t accept_loopback(na_http_server_t* s)
{
    const na_socket_t first = s->prefer_ipv6 ? s->current.ipv6 : s->current.ipv4;
    const na_socket_t second = s->prefer_ipv6 ? s->current.ipv4 : s->current.ipv6;
    na_socket_t client = na_socket_accept(first);
    if (client == NA_INVALID_SOCKET) client = na_socket_accept(second);
    else s->prefer_ipv6 = !s->prefer_ipv6;
    return client;
}

void na_http_server_poll(na_http_server_t* s)
{
    const uint64_t now = na_pf_monotonic_ms();
    for (size_t i = 0; i < HTTP_CLIENTS; ++i) {
        struct connection* c = &s->clients[i];
        if (c->socket != NA_INVALID_SOCKET && now >= c->deadline) close_client(c);
        if (c->socket == NA_INVALID_SOCKET) {
            c->socket = accept_loopback(s);
            if (c->socket == NA_INVALID_SOCKET) continue;
            c->deadline = now + IO_TIMEOUT_MS;
        }
        if (c->out_len == 0) {
            if (c->body == NULL) receive_head(s, c, now);
            else receive_body(s, c, now);
        }
        if (c->out_len != 0) send_reply(c);
    }
}

static bool safe_asset(const char* path)
{
    for (const char* p = path; *p != '\0';) {
        const char* end = strchr(p, '/');
        if (end == NULL) end = p + strlen(p);
        if (p == end || *p == '.' || end[-1] == '.') return false;
        for (const char* ch = p; ch < end; ++ch) {
            if ((*ch >= 'a' && *ch <= 'z') || (*ch >= 'A' && *ch <= 'Z') ||
                (*ch >= '0' && *ch <= '9') || strchr("._-", *ch) != NULL) continue;
            return false;
        }
        if (*end == '\0') return true;
        p = end + 1;
    }
    return false;
}

static const char* media_type(const char* path)
{
    static const struct { const char* extension; const char* type; } types[] = {
        {".html", "text/html; charset=utf-8"}, {".css", "text/css; charset=utf-8"},
        {".js", "application/javascript; charset=utf-8"}, {".svg", "image/svg+xml"},
        {".png", "image/png"}, {".json", "application/json; charset=utf-8"}
    };
    const char* extension = strrchr(path, '.');
    if (extension != NULL) {
        for (size_t i = 0; i < sizeof(types) / sizeof(*types); ++i) {
            if (same_header(extension, types[i].extension)) return types[i].type;
        }
    }
    return "application/octet-stream";
}

/*
 * A disk copy wins (so --portal keeps working while editing the UI), otherwise
 * the assets compiled into the executable are served. That is what makes a
 * double-clicked binary independent of its working directory.
 */
void na_http_serve_static(const na_http_request_in_t* q, na_http_reply_t* r, const char* root, const char* config_path)
{
    const char* path = q->path + 1;
    if (*path == '\0') path = "index.html";
    if (strcmp(q->method, "GET") != 0 || !safe_asset(path)) {
        r->status = 404;
        return;
    }
    if (root != NULL && root[0] != '\0') {
        char* data;
        size_t len;
        if (na_pf_portal_read(root, path, config_path, FILE_LIMIT, &data, &len)) {
            na_http_reply_take(r, 200, media_type(path), data, len);
            return;
        }
    }
    const na_portal_asset_t* asset = na_portal_lookup(q->path);
    if (asset != NULL) na_http_reply_copy(r, 200, media_type(path), asset->data, asset->size);
    else r->status = 404;
}
