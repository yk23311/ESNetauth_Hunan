#ifndef NA_PERSIST_H
#define NA_PERSIST_H

#include "net/flow.h"

#define NA_SESSION_MAX_AGE_SECONDS (24u * 60u * 60u)

typedef struct {
    na_session_t session;
    int32_t revision;
    uint64_t saved_at; /* Unix time in seconds. */
} na_session_record_t;

typedef struct {
    bool has_saved_at;
    uint64_t saved_at;
    bool has_term;
    na_session_t session; /* Ticket and term URL when has_term is true; link is zeroed (unbound). */
} na_session_inspect_t;

/* The caller owns the path exclusively. The store contains a bearer ticket. */
bool na_session_store_write(const char* path, const na_session_t* session, const struct na_config* config);
bool na_session_store_read(const char* path, const struct na_config* config, na_session_record_t* out);
bool na_session_store_inspect(const char* path, na_session_inspect_t* out);
bool na_session_is_expired(uint64_t saved_at, uint64_t now_seconds);
bool na_session_store_delete(const char* path);

#endif
