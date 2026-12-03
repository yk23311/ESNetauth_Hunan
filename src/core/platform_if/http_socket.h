#ifndef NA_HTTP_SOCKET_H
#define NA_HTTP_SOCKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uintptr_t na_socket_t;
#define NA_INVALID_SOCKET UINTPTR_MAX
#define NA_SOCKET_AGAIN (-2)

bool na_socket_start(void);
void na_socket_stop(void);
na_socket_t na_socket_listen_loopback(uint16_t* port, bool ipv6);
/* True only if getsockname confirms a non-loopback IPv4 or IPv6 bind. */
bool na_socket_bound_external(na_socket_t listener);
na_socket_t na_socket_accept(na_socket_t listener);
/* Positive counts report progress. Zero is EOF, -1 is an error, -2 means retry. */
int na_socket_read(na_socket_t socket, void* data, size_t bytes);
int na_socket_write(na_socket_t socket, const void* data, size_t bytes);
void na_socket_close(na_socket_t socket);

#endif
