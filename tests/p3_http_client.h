#ifndef P3_HTTP_CLIENT_H
#define P3_HTTP_CLIENT_H

#include <winsock2.h>
#include "http/http_server.h"

struct response {
    char wire[65536];
    char* body;
    size_t body_len;
    int status;
};

SOCKET p3_client(na_http_server_t* server);
void p3_send(SOCKET client, const char* message);
void p3_read(SOCKET client, struct response* response);
void p3_exchange(na_http_server_t* server, const char* request, struct response* response);
void p3_post(na_http_server_t* server, const char* path, const char* body, struct response* response);

#endif
