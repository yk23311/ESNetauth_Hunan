#ifndef NA_PLATFORM_ANDROID_H
#define NA_PLATFORM_ANDROID_H

#include <net/if.h>

#include "log/log.h"
#include "net/flow.h"

typedef enum {
    NA_ANDROID_LINK_UNCHECKED,
    NA_ANDROID_LINK_NONE,
    NA_ANDROID_LINK_NATIVE,
    NA_ANDROID_LINK_INJECTED
} na_android_link_source_t;

void na_android_log(na_log_level_t level, const char* message);
char* na_android_session_path(const char* config_path);
void na_android_set_link_info(const char* ipv4, const char* gateway, const char* mac,
                              unsigned ifindex, const char* ifname);
na_android_link_source_t na_android_select_link(const char* advertised_ipv4, na_link_t* out,
                                                char ifname[IF_NAMESIZE]);
unsigned na_android_resolve_interface(void* ctx, const char* mac, const char* ipv4);

#endif
