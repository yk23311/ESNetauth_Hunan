#ifndef NA_PLATFORM_H
#define NA_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

static inline bool na_platform_uses_dynamic(void)
{
#if defined(NA_PLATFORM_ANDROID) && NA_PLATFORM_ANDROID
    return true;
#else
    return false;
#endif
}

uint64_t na_pf_monotonic_ms(void);
bool na_pf_wall_time(time_t* out);
void na_pf_sleep_ms(uint32_t ms);
bool na_pf_random(void* data, size_t len);

typedef struct na_pf_tcp na_pf_tcp_t;
na_pf_tcp_t* na_pf_tcp_connect(const char* host, uint16_t port, uint32_t timeout_ms);
/* An interface index or source IPv4 requires an IPv4 socket. Binding errors fail the connection. */
na_pf_tcp_t* na_pf_tcp_connect_from(const char* host, uint16_t port, const char* source_ipv4,
                                    unsigned interface_index, uint32_t timeout_ms);
enum { NA_PF_TCP_ERROR = -1, NA_PF_TCP_TIMEOUT = -2 };
/* Positive values report progress, zero means peer EOF (receive). */
int na_pf_tcp_send(na_pf_tcp_t* tcp, const void* data, size_t len, uint32_t timeout_ms);
int na_pf_tcp_recv(na_pf_tcp_t* tcp, void* data, size_t cap, uint32_t timeout_ms);
void na_pf_tcp_close(na_pf_tcp_t* tcp);
/* NULL or empty source_ipv4 chooses the default route. Interface 0 means automatic. */
bool na_pf_udp_send(const char* host, uint16_t port, const char* source_ipv4,
                    unsigned interface_index, const void* data, size_t len, uint32_t timeout_ms);

/* Paths are UTF-8. The caller frees the read buffer, which has a trailing NUL. */
bool na_pf_file_read(const char* path, size_t limit, char** out, size_t* out_len);
/* Read a public asset from an opened file resolved beneath root. */
bool na_pf_portal_read(const char* root, const char* asset, const char* config_path,
                       size_t limit, char** out, size_t* out_len);
/* Creates a file only if its name is unused. */
bool na_pf_file_create(const char* path, const void* data, size_t len);
/* Metadata for a regular file, excluding reparse points. mtime is Unix time in seconds. */
bool na_pf_file_info(const char* path, uint64_t* size, uint64_t* mtime);
bool na_pf_file_replace(const char* path, const void* data, size_t len);
/* Restricts staging and final permissions to the current user where supported. */
bool na_pf_file_replace_private(const char* path, const void* data, size_t len);
/* Succeeds if the file was deleted or is already absent. */
bool na_pf_file_delete(const char* path);
typedef enum { NA_PF_REPLACED, NA_PF_CHANGED, NA_PF_FILE_ERROR } na_pf_replace_t;
na_pf_replace_t na_pf_file_replace_if(const char* path, const void* data, size_t len,
                                      const void* before, size_t before_len);
bool na_pf_log_append(const char* directory, const char* data, size_t len, size_t rotate_at);

#endif
