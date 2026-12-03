#ifndef NA_WIN32_INTERNAL_H
#define NA_WIN32_INTERNAL_H

#include <stdbool.h>
#include <wchar.h>

/* Both conversions allocate their result. */
wchar_t* na_win32_wide(const char* text);
char* na_win32_utf8(const wchar_t* text);
wchar_t* na_win32_absolute_path(const wchar_t* path);
/* Own session.json until the returned Win32 handle is closed. The caller frees *path. */
void* na_win32_open_session_store(const wchar_t* config_path, char** path);

bool na_win32_is_ipv6_loopback(const char* host);
bool na_win32_is_loopback_host(const char* host);

/* Writes directly to a Windows console or as UTF-8 to redirected stdout. */
void na_win32_console_line(const char* message);
void na_win32_console_path(const char* label, const wchar_t* path);

/* The owner may service unrelated nonblocking I/O during outbound waits on this thread. */
void na_win32_set_wait_pump(void (*pump)(void*), void* ctx, unsigned interval_ms);

#endif
