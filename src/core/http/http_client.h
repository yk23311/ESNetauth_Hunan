#ifndef NA_HTTP_CLIENT_H
#define NA_HTTP_CLIENT_H

#include "protocol/protocol.h"

typedef enum { NA_HTTP_RECEIVED, NA_HTTP_FAILED, NA_HTTP_TIMEOUT } na_http_io_t;

typedef struct {
    char host[256];
    uint16_t port;
    char target[4097];
} na_url_t;

typedef struct {
    long status;
    char location[4097];
} na_http_get_response_t;

typedef struct {
    /* A host name or unbracketed IP literal. target starts with / and may have a query. */
    const char* host;
    uint16_t port;
    const char* target;
    const char* client_id;
    const char* body;
    size_t body_len;
    uint32_t timeout_ms;
    /* Optional source IPv4 and outbound interface. NULL and zero use the default route. */
    const char* source_ipv4;
    unsigned interface_index;
    const char* user_agent; /* NULL or empty uses NA_USER_AGENT. */
    /* Set for a binary POST. body_len is authoritative, and the response is limited to 64 KiB. */
    const char* algo_id;
} na_http_request_t;

typedef struct {
    long status;
    int error_code;
    bool error_code_valid;
    bool checksum_valid;
    char* body;
    size_t body_len;
} na_http_response_t;

/* Initialize the response to zero or free it before reuse. The caller frees its body. */
bool na_http_post(const na_http_request_t* request, na_http_response_t* response);
na_http_io_t na_http_post_ex(const na_http_request_t* request, na_http_response_t* response);
/* Reads the final header block and closes the connection. Redirects are never followed. */
na_http_io_t na_http_get(const na_url_t* url, uint32_t timeout_ms, na_http_get_response_t* response);
na_http_io_t na_http_get_bound(const na_url_t* url, const char* source_ipv4, unsigned interface_index,
                              uint32_t timeout_ms, na_http_get_response_t* response);
void na_http_response_free(na_http_response_t* response);

#endif
