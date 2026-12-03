#include "log/log.h"
#include "platform_if/platform.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool na_log_write(const char* directory, unsigned threshold, na_log_level_t level, const char* message)
{
    static const char* const names[] = {"OFF", "FATAL", "ERROR", "WARN", "INFO", "DEBUG", "VERBOSE"};
    if (threshold > NA_LOG_VERBOSE || (unsigned)level >= sizeof(names) / sizeof(*names)) return false;
    if (level == NA_LOG_OFF || (unsigned)level > threshold) return true;
    if (directory == NULL || message == NULL) return false;

    time_t timestamp;
    if (!na_pf_wall_time(&timestamp)) return false;
    char prefix[64];
    const int n = snprintf(prefix, sizeof(prefix), "%" PRIdMAX " [%s] ", (intmax_t)timestamp, names[level]);
    if (n < 0 || (size_t)n >= sizeof(prefix)) return false;

    const size_t len = strlen(message);
    if (len > SIZE_MAX - (size_t)n - 1) return false;
    const size_t bytes = (size_t)n + len + 1;
    char* line = malloc(bytes);
    if (line == NULL) return false;
    memcpy(line, prefix, (size_t)n);
    for (size_t i = 0; i < len; ++i) {
        line[n + i] = (unsigned char)message[i] < 32 ? ' ' : message[i];
    }
    line[bytes - 1] = '\n';
    const bool ok = na_pf_log_append(directory, line, bytes, 1024u * 1024u);
    free(line);
    return ok;
}
