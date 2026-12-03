#ifndef NA_STUB_SERVER_H
#define NA_STUB_SERVER_H

#include <stddef.h>
#include <stdint.h>

struct stub_reply {
    const char* method_target; /* Request line prefix, including the space before HTTP/1.1. */
    const char* response;
    size_t split_at;
    uint32_t delay_ms;
    int hold_until_close;
    void (*check_request)(const char* request);
};

struct stub_server;
struct stub_server* stub_start(const struct stub_reply* script, size_t count, uint16_t* port);
void stub_finish(struct stub_server* server);
void stub_refused_port(uint16_t* port, uintptr_t* bound_socket);
void stub_close_port(uintptr_t bound_socket);

#endif
