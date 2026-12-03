#ifndef NA_HTTP_SERVER_H
#define NA_HTTP_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct na_http_server na_http_server_t;

typedef struct {
    const char* method;
    const char* path;
    const char* query;
    const char* body;
    size_t body_len;
    /* Selected request headers, NULL when absent. Valid during the handler. */
    const char* host;
    const char* origin;
    const char* content_type;
} na_http_request_in_t;

typedef struct {
    unsigned status;
    const char* content_type;
    char* body;
    size_t body_len;
} na_http_reply_t;

typedef void (*na_http_handler_fn)(const na_http_request_in_t* request, na_http_reply_t* reply, void* ctx);

/* Port 0 requests an ephemeral loopback port. IPv6 is optional. */
na_http_server_t* na_http_server_open(uint16_t port);
bool na_http_server_external(const na_http_server_t* server);
uint16_t na_http_server_port(const na_http_server_t* server);
/* Reserve a new port before acknowledging a change. Commit keeps existing clients. */
bool na_http_server_prepare_port(na_http_server_t* server, uint16_t port);
void na_http_server_commit_port(na_http_server_t* server);
void na_http_server_cancel_port(na_http_server_t* server);
void na_http_server_close(na_http_server_t* server);
/* Method, path, handler and context must stay valid while registered. */
bool na_http_server_route(na_http_server_t* server, const char* method, const char* path,
                          na_http_handler_fn handler, void* ctx);
void na_http_server_fallback(na_http_server_t* server, na_http_handler_fn handler, void* ctx);
/* Advances pending I/O once without waiting for clients. */
void na_http_server_poll(na_http_server_t* server);

/* Callbacks receive a zeroed reply. The server takes ownership of a taken body. */
void na_http_reply_take(na_http_reply_t* reply, unsigned status, const char* content_type,
                        char* data, size_t length);
void na_http_reply_copy(na_http_reply_t* reply, unsigned status, const char* content_type,
                        const void* data, size_t length);
void na_http_serve_static(const na_http_request_in_t* req, na_http_reply_t* reply, const char* root, const char* config_path);

#endif
