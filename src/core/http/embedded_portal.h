#ifndef NA_EMBEDDED_PORTAL_H
#define NA_EMBEDDED_PORTAL_H

#include <stddef.h>

/*
 * Portal assets compiled into the executable so that a double-clicked binary
 * serves the web UI from any working directory. Paths are request paths
 * ("/" and "/assets/..."); the matching disk file wins when it exists.
 */

typedef struct {
    const char* path;
    const unsigned char* data;
    size_t size;
} na_portal_asset_t;

const na_portal_asset_t* na_portal_lookup(const char* path);
size_t na_portal_asset_count(void);

#endif
