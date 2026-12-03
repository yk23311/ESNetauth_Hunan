#ifndef NA_LOG_H
#define NA_LOG_H

#include <stdbool.h>

typedef enum {
    NA_LOG_OFF, NA_LOG_FATAL, NA_LOG_ERROR, NA_LOG_WARN, NA_LOG_INFO, NA_LOG_DEBUG, NA_LOG_VERBOSE
} na_log_level_t;

bool na_log_write(const char* directory, unsigned threshold, na_log_level_t level,
                  const char* message);

#endif
