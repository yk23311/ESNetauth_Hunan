#define _GNU_SOURCE

#include "platform_android.h"
#include "platform_if/platform.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if_arp.h>
#include <net/route.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

void na_android_log(na_log_level_t level, const char* message)
{
    static const int priorities[] = {
        ANDROID_LOG_UNKNOWN, ANDROID_LOG_FATAL, ANDROID_LOG_ERROR, ANDROID_LOG_WARN,
        ANDROID_LOG_INFO, ANDROID_LOG_DEBUG, ANDROID_LOG_VERBOSE
    };
    __android_log_print(priorities[level], "ESNetauth", "%s", message);
}

uint64_t na_pf_monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

bool na_pf_wall_time(time_t* out)
{
    struct timeval now;
    if (gettimeofday(&now, NULL) != 0) return false;
    *out = now.tv_sec;
    return true;
}

void na_pf_sleep_ms(uint32_t ms)
{
    struct timespec left = {.tv_sec = ms / 1000u, .tv_nsec = (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&left, &left) < 0 && errno == EINTR) {}
}

static bool read_all(int fd, void* data, size_t len)
{
    char* bytes = data;
    while (len > 0) {
        const ssize_t n = read(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n;
        len -= (size_t)n;
    }
    return true;
}

static bool write_all(int fd, const void* data, size_t len)
{
    const char* bytes = data;
    while (len > 0) {
        const ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n;
        len -= (size_t)n;
    }
    return true;
}

bool na_pf_random(void* data, size_t len)
{
    const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = read_all(fd, data, len);
    close(fd);
    return ok;
}

bool na_pf_file_info(const char* path, uint64_t* size, uint64_t* mtime)
{
    struct stat info;
    if (path == NULL || lstat(path, &info) != 0 || !S_ISREG(info.st_mode)) return false;
    if (size != NULL) *size = (uint64_t)info.st_size;
    if (mtime != NULL) *mtime = (uint64_t)info.st_mtime;
    return true;
}

bool na_pf_file_read(const char* path, size_t limit, char** out, size_t* out_len)
{
    *out = NULL;
    *out_len = 0;
    if (path == NULL) return false;
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;

    struct stat info;
    char* bytes = NULL;
    bool ok = false;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size >= 0 &&
        (uint64_t)info.st_size <= limit && (uint64_t)info.st_size < SIZE_MAX) {
        const size_t len = (size_t)info.st_size;
        bytes = malloc(len + 1);
        if (bytes != NULL && read_all(fd, bytes, len)) {
            ssize_t extra;
            do {
                extra = read(fd, bytes + len, 1);
            } while (extra < 0 && errno == EINTR);
            if (extra == 0) {
                bytes[len] = '\0';
                *out = bytes;
                *out_len = len;
                ok = true;
            }
        }
    }
    close(fd);
    if (!ok) free(bytes);
    return ok;
}

static char* append_path(const char* path, size_t len, const char* suffix)
{
    const size_t suffix_size = strlen(suffix) + 1;
    if (len > SIZE_MAX - suffix_size) return NULL;
    char* result = malloc(len + suffix_size);
    if (result != NULL) {
        memcpy(result, path, len);
        memcpy(result + len, suffix, suffix_size);
    }
    return result;
}

char* na_android_session_path(const char* config_path)
{
    const char* slash = strrchr(config_path, '/');
    return slash == NULL ? NULL : append_path(config_path, (size_t)(slash - config_path + 1), "session.json");
}

/* The app's private files directory supplies the session-store access control. */
static char* stage_file(const char* path, const void* data, size_t len)
{
    if (path == NULL || *path == '\0') return NULL;
    char* temp = append_path(path, strlen(path), ".tmp.XXXXXX");
    if (temp == NULL) return NULL;
    const int fd = mkostemp(temp, O_CLOEXEC);
    if (fd >= 0) {
        const bool written = write_all(fd, data, len) && fsync(fd) == 0;
        const bool closed = close(fd) == 0;
        if (written && closed) return temp;
        unlink(temp);
    }
    free(temp);
    return NULL;
}

bool na_pf_file_create(const char* path, const void* data, size_t len)
{
    if (path == NULL || *path == '\0') return false;
    const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    const bool written = write_all(fd, data, len) && fsync(fd) == 0;
    const bool ok = close(fd) == 0 && written;
    if (!ok) unlink(path);
    return ok;
}

/* Serialize native compare-and-replace calls with native replacements. */
static pthread_mutex_t replace_lock = PTHREAD_MUTEX_INITIALIZER;

static na_pf_replace_t replace_file(const char* path, const void* data, size_t len,
                                    const void* before, size_t before_len)
{
    char* temp = stage_file(path, data, len);
    if (temp == NULL) return NA_PF_FILE_ERROR;
    na_pf_replace_t result = NA_PF_REPLACED;
    pthread_mutex_lock(&replace_lock);
    if (before != NULL) {
        char* current;
        size_t current_len;
        if (na_pf_file_read(path, before_len, &current, &current_len)) {
            if (current_len != before_len || memcmp(current, before, before_len) != 0) result = NA_PF_CHANGED;
            free(current);
        } else {
            uint64_t size;
            result = na_pf_file_info(path, &size, NULL) && size > before_len ? NA_PF_CHANGED : NA_PF_FILE_ERROR;
        }
    }
    if (result == NA_PF_REPLACED && rename(temp, path) != 0) result = NA_PF_FILE_ERROR;
    pthread_mutex_unlock(&replace_lock);
    if (result != NA_PF_REPLACED) unlink(temp);
    free(temp);
    return result;
}

bool na_pf_file_replace(const char* path, const void* data, size_t len)
{
    return replace_file(path, data, len, NULL, 0) == NA_PF_REPLACED;
}

bool na_pf_file_replace_private(const char* path, const void* data, size_t len)
{
    /* mkostemp creates both the staging inode and the final replacement with mode 0600. */
    return na_pf_file_replace(path, data, len);
}

na_pf_replace_t na_pf_file_replace_if(const char* path, const void* data, size_t len,
                                      const void* before, size_t before_len)
{
    if (before == NULL) return NA_PF_FILE_ERROR;
    return replace_file(path, data, len, before, before_len);
}

bool na_pf_file_delete(const char* path)
{
    return path != NULL && *path != '\0' && (unlink(path) == 0 || errno == ENOENT);
}

bool na_pf_log_append(const char* directory, const char* data, size_t len, size_t rotate_at)
{
    const size_t dir_len = strlen(directory);
    if (dir_len == 0 || (mkdir(directory, 0700) != 0 && errno != EEXIST)) return false;
    const char* name = directory[dir_len - 1] == '/' ? "netauth.log" : "/netauth.log";
    char* path = append_path(directory, dir_len, name);
    if (path == NULL) return false;

    static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&log_lock);
    uint64_t size;
    bool ready = true;
    if (rotate_at != 0 && na_pf_file_info(path, &size, NULL) && size >= rotate_at) {
        char* previous = append_path(path, strlen(path), ".1");
        ready = previous != NULL && rename(path, previous) == 0;
        free(previous);
    }
    const int fd = ready ? open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600) : -1;
    bool ok = false;
    if (fd >= 0) {
        const bool written = write_all(fd, data, len);
        ok = close(fd) == 0 && written;
    }
    pthread_mutex_unlock(&log_lock);
    free(path);
    return ok;
}

struct default_route {
    unsigned long metric;
    struct in_addr gateway;
    bool found;
};

static struct default_route read_default_route(const char* interface)
{
    struct default_route route = {0};
    FILE* file = fopen("/proc/net/route", "r");
    if (file == NULL) return route;
    char line[256];
    while (fgets(line, sizeof(line), file) != NULL) {
        char name[IF_NAMESIZE];
        unsigned long dest, gateway, flags, metric, mask;
        /* The route table prints the raw IPv4 words as hexadecimal in host byte order. */
        if (sscanf(line, "%15s %lx %lx %lx %*u %*u %lu %lx",
                   name, &dest, &gateway, &flags, &metric, &mask) != 6 ||
            dest != 0 || mask != 0 || (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 ||
            strcmp(interface, name) != 0 || (route.found && metric >= route.metric)) continue;
        route = (struct default_route){.metric = metric, .gateway.s_addr = (in_addr_t)gateway, .found = true};
    }
    fclose(file);
    return route;
}

static void read_mac(int fd, const char* ifname, char out[13])
{
    struct ifreq request = {0};
    strcpy(request.ifr_name, ifname);
    if (ioctl(fd, SIOCGIFHWADDR, &request) < 0 || request.ifr_hwaddr.sa_family != ARPHRD_ETHER) return;
    const unsigned char* mac = (const unsigned char*)request.ifr_hwaddr.sa_data;
    static const unsigned char empty_mac[6] = {0};
    static const unsigned char redacted_mac[6] = {2, 0, 0, 0, 0, 0};
    if ((mac[0] & 1u) != 0 || memcmp(mac, empty_mac, sizeof(empty_mac)) == 0 ||
        memcmp(mac, redacted_mac, sizeof(redacted_mac)) == 0) return;
    snprintf(out, 13, "%02x%02x%02x%02x%02x%02x",
             (unsigned)mac[0], (unsigned)mac[1], (unsigned)mac[2],
             (unsigned)mac[3], (unsigned)mac[4], (unsigned)mac[5]);
}

static bool read_link(int fd, const struct ifaddrs* addr, na_link_t* link)
{
    if (addr->ifa_addr == NULL || addr->ifa_addr->sa_family != AF_INET ||
        (addr->ifa_flags & IFF_UP) == 0 || (addr->ifa_flags & IFF_LOOPBACK) != 0) return false;
    const struct sockaddr_in* ipv4 = (const struct sockaddr_in*)addr->ifa_addr;
    const uint32_t ip = ntohl(ipv4->sin_addr.s_addr);
    if ((ip >> 24) == 0 || (ip >> 24) == 127 || (ip >> 16) == 0xa9fe || ip >= 0xe0000000u) return false;

    if (addr->ifa_name[0] == '\0' || strlen(addr->ifa_name) >= IF_NAMESIZE ||
        inet_ntop(AF_INET, &ipv4->sin_addr, link->ipv4, sizeof(link->ipv4)) == NULL) return false;
    link->interface_index = if_nametoindex(addr->ifa_name);
    read_mac(fd, addr->ifa_name, link->mac);
    return true;
}

struct link_hint {
    na_link_t link;
    char ifname[IF_NAMESIZE];
};

static pthread_mutex_t link_hint_lock = PTHREAD_MUTEX_INITIALIZER;
static struct link_hint link_hint;

static void normalize_hint_mac(const char* text, char out[13])
{
    if (text == NULL) return;
    const size_t len = strlen(text);
    if (len != 12 && len != 17) return;

    char normalized[13] = {0};
    for (size_t i = 0; i < 12; ++i) {
        const size_t offset = len == 17 ? i + i / 2 : i;
        if (len == 17 && i > 0 && i % 2 == 0 && text[offset - 1] != ':') return;
        const unsigned char digit = (unsigned char)text[offset];
        if (!isxdigit(digit)) return;
        normalized[i] = (char)tolower(digit);
    }
    memcpy(out, normalized, sizeof(normalized));
}

void na_android_set_link_info(const char* ipv4, const char* gateway, const char* mac,
                              unsigned ifindex, const char* ifname)
{
    struct link_hint hint = {0};
    if (na_ipv4_valid(ipv4) && strcmp(ipv4, "0.0.0.0") != 0) strcpy(hint.link.ipv4, ipv4);
    if (na_ipv4_valid(gateway)) strcpy(hint.link.gateway, gateway);
    if (ifname != NULL && strlen(ifname) < sizeof(hint.ifname)) strcpy(hint.ifname, ifname);
    hint.link.interface_index = ifindex;
    normalize_hint_mac(mac, hint.link.mac);
    if (strcmp(hint.link.mac, "020000000000") == 0 || strcmp(hint.link.mac, "000000000000") == 0) {
        hint.link.mac[0] = '\0';
    }

    pthread_mutex_lock(&link_hint_lock);
    link_hint = hint;
    pthread_mutex_unlock(&link_hint_lock);
}

static struct link_hint get_link_hint(void)
{
    pthread_mutex_lock(&link_hint_lock);
    const struct link_hint hint = link_hint;
    pthread_mutex_unlock(&link_hint_lock);
    return hint;
}

static unsigned hint_index(const struct link_hint* hint)
{
    const unsigned index = hint->link.interface_index;
    if (index != 0 || hint->ifname[0] == '\0') return index;
    return if_nametoindex(hint->ifname);
}

na_android_link_source_t na_android_select_link(const char* advertised_ipv4, na_link_t* out,
                                                char ifname[IF_NAMESIZE])
{
    *out = (na_link_t){0};
    ifname[0] = '\0';
    const struct link_hint hint = get_link_hint();
    if (hint.link.ipv4[0] != '\0' && (hint.link.interface_index != 0 || hint.ifname[0] != '\0')) {
        *out = hint.link;
        out->interface_index = hint_index(&hint);
        strcpy(ifname, hint.ifname);
        if (ifname[0] == '\0') (void)if_indextoname(out->interface_index, ifname);
        if (out->mac[0] == '\0' && ifname[0] != '\0') {
            const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                read_mac(fd, ifname, out->mac);
                close(fd);
            }
        }
        return NA_ANDROID_LINK_INJECTED;
    }

    struct ifaddrs* addresses;
    if (getifaddrs(&addresses) != 0) return NA_ANDROID_LINK_NONE;
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    const char* name = NULL;
    unsigned best_rank = 0;
    unsigned long best_metric = ULONG_MAX;
    bool best_matches = false;
    if (fd >= 0) {
        for (const struct ifaddrs* addr = addresses; addr != NULL; addr = addr->ifa_next) {
            na_link_t link = {0};
            if (!read_link(fd, addr, &link)) continue;
            const struct default_route route = read_default_route(addr->ifa_name);
            unsigned rank = route.found ? 1u : 0u;
            if (strcmp(addr->ifa_name, "wlan0") == 0) rank = 3;
            if (strcmp(addr->ifa_name, "wlan1") == 0) rank = 2;
            if (rank == 0 || rank < best_rank) continue;

            const bool matches = advertised_ipv4 != NULL && strcmp(advertised_ipv4, link.ipv4) == 0;
            const unsigned long metric = route.found ? route.metric : ULONG_MAX;
            if (rank == best_rank &&
                (metric > best_metric || (metric == best_metric && (!matches || best_matches)))) continue;
            best_rank = rank;
            best_metric = metric;
            best_matches = matches;
            name = addr->ifa_name;
            if (route.gateway.s_addr != 0) {
                (void)inet_ntop(AF_INET, &route.gateway, link.gateway, sizeof(link.gateway));
            }
            *out = link;
        }
        close(fd);
    }
    const bool found = name != NULL;
    if (found) {
        strcpy(ifname, name);
        for (const struct ifaddrs* addr = addresses; addr != NULL; addr = addr->ifa_next) {
            if (addr->ifa_addr == NULL || addr->ifa_addr->sa_family != AF_INET6 ||
                strcmp(name, addr->ifa_name) != 0) continue;
            const struct sockaddr_in6* ipv6 = (const struct sockaddr_in6*)addr->ifa_addr;
            if (!IN6_IS_ADDR_LINKLOCAL(&ipv6->sin6_addr) && !IN6_IS_ADDR_UNSPECIFIED(&ipv6->sin6_addr) &&
                inet_ntop(AF_INET6, &ipv6->sin6_addr, out->ipv6, sizeof(out->ipv6)) != NULL) break;
        }
        (void)gethostname(out->host_name, sizeof(out->host_name) - 1);
    }
    freeifaddrs(addresses);
    return found ? NA_ANDROID_LINK_NATIVE : NA_ANDROID_LINK_NONE;
}

unsigned na_android_resolve_interface(void* ctx, const char* mac, const char* ipv4)
{
    (void)ctx;
    const struct link_hint hint = get_link_hint();
    if (hint.link.mac[0] != '\0' && hint.link.ipv4[0] != '\0' &&
        strcmp(hint.link.mac, mac) == 0 && strcmp(hint.link.ipv4, ipv4) == 0) {
        const unsigned index = hint_index(&hint);
        if (index != 0) return index;
    }

    /* The portal-visible MAC can differ from the adapter's hardware MAC (Android
     * MAC randomization, or a MAC discovered from the portal redirect). Match by
     * MAC+IPv4 first, then fall back to a unique IPv4 match on the same adapter so
     * a persisted session can still be restored and logged out. */
    struct ifaddrs* addresses;
    if (getifaddrs(&addresses) != 0) return 0;
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    unsigned index = 0;
    unsigned ip_index = 0;
    bool ip_unique = true;
    if (fd >= 0) {
        for (const struct ifaddrs* addr = addresses; addr != NULL; addr = addr->ifa_next) {
            na_link_t link = {0};
            if (!read_link(fd, addr, &link) || link.interface_index == 0) continue;
            if (strcmp(link.ipv4, ipv4) == 0) {
                if (ip_index != 0 && ip_index != link.interface_index) ip_unique = false;
                else ip_index = link.interface_index;
            }
            if (strcmp(link.mac, mac) != 0 || strcmp(link.ipv4, ipv4) != 0) continue;
            if (index != 0 && index != link.interface_index) {
                index = 0;
                break;
            }
            index = link.interface_index;
        }
        close(fd);
    }
    freeifaddrs(addresses);
    if (index == 0 && ip_unique) index = ip_index;
    return index;
}

struct dns_query {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    struct addrinfo hints;
    struct addrinfo* result;
    char service[6];
    bool done;
    bool abandoned;
    char host[];
};

/* getaddrinfo cannot be cancelled portably. Bound both the wait and outstanding work. */
static atomic_flag dns_busy = ATOMIC_FLAG_INIT;

static void free_query(struct dns_query* query)
{
    if (query->result != NULL) freeaddrinfo(query->result);
    pthread_cond_destroy(&query->ready);
    pthread_mutex_destroy(&query->lock);
    free(query);
}

static void* resolve_worker(void* arg)
{
    struct dns_query* query = arg;
    struct addrinfo* result = NULL;
    (void)getaddrinfo(query->host, query->service, &query->hints, &result);
    pthread_mutex_lock(&query->lock);
    query->result = result;
    query->done = true;
    const bool abandoned = query->abandoned;
    atomic_flag_clear(&dns_busy);
    pthread_cond_signal(&query->ready);
    pthread_mutex_unlock(&query->lock);
    if (abandoned) free_query(query);
    return NULL;
}

static struct dns_query* start_query(const char* host, const char* service, struct addrinfo hints)
{
    struct dns_query* query = calloc(1, sizeof(*query) + strlen(host) + 1);
    if (query == NULL) return NULL;
    strcpy(query->host, host);
    strcpy(query->service, service);
    query->hints = hints;
    if (pthread_mutex_init(&query->lock, NULL) != 0) {
        free(query);
        return NULL;
    }
    pthread_condattr_t cond_attr;
    int rc = pthread_condattr_init(&cond_attr);
    if (rc == 0) {
        rc = pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC);
        if (rc == 0) rc = pthread_cond_init(&query->ready, &cond_attr);
        pthread_condattr_destroy(&cond_attr);
    }
    if (rc != 0) {
        pthread_mutex_destroy(&query->lock);
        free(query);
        return NULL;
    }

    pthread_attr_t thread_attr;
    rc = pthread_attr_init(&thread_attr);
    if (rc == 0) {
        rc = pthread_attr_setdetachstate(&thread_attr, PTHREAD_CREATE_DETACHED);
        pthread_t thread;
        if (rc == 0) rc = pthread_create(&thread, &thread_attr, resolve_worker, query);
        pthread_attr_destroy(&thread_attr);
    }
    if (rc == 0) return query;
    free_query(query);
    return NULL;
}

static struct addrinfo* resolve(const char* host, uint16_t port, int family, int type, uint64_t deadline)
{
    char service[6];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    struct addrinfo hints = {.ai_family = family, .ai_socktype = type, .ai_flags = AI_NUMERICSERV | AI_NUMERICHOST};
    struct addrinfo* result = NULL;
    if (getaddrinfo(host, service, &hints, &result) == 0) return result;

    if (na_pf_monotonic_ms() >= deadline || atomic_flag_test_and_set(&dns_busy)) return NULL;
    hints.ai_flags = AI_NUMERICSERV;
    struct dns_query* query = start_query(host, service, hints);
    if (query == NULL) {
        atomic_flag_clear(&dns_busy);
        return NULL;
    }
    const struct timespec until = {
        .tv_sec = (time_t)(deadline / 1000u), .tv_nsec = (long)(deadline % 1000u) * 1000000L
    };
    pthread_mutex_lock(&query->lock);
    while (!query->done && pthread_cond_timedwait(&query->ready, &query->lock, &until) == 0) {}
    if (!query->done) {
        query->abandoned = true;
        pthread_mutex_unlock(&query->lock);
        return NULL;
    }
    result = query->result;
    query->result = NULL;
    pthread_mutex_unlock(&query->lock);
    free_query(query);
    return result;
}

struct na_pf_tcp {
    int fd;
};

static int wait_for(int fd, short events, uint64_t deadline)
{
    struct pollfd watch = {.fd = fd, .events = events};
    for (;;) {
        const uint64_t now = na_pf_monotonic_ms();
        if (now >= deadline) return NA_PF_TCP_TIMEOUT;
        const uint64_t left = deadline - now;
        const int rc = poll(&watch, 1, left > INT_MAX ? INT_MAX : (int)left);
        if (rc > 0) return (watch.revents & POLLNVAL) != 0 ? NA_PF_TCP_ERROR : 0;
        if (rc < 0 && errno != EINTR) return NA_PF_TCP_ERROR;
    }
}

static bool bind_source(int fd, const char* source_ipv4, unsigned index, bool* logged_bind_failure)
{
    if (index != 0) {
#ifdef IP_UNICAST_IF
        const uint32_t value = htonl(index);
        if (setsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, &value, sizeof(value)) != 0) return false;
#else
        return false;
#endif
    }
    if (source_ipv4 == NULL || *source_ipv4 == '\0') return true;
    struct sockaddr_in source = {.sin_family = AF_INET};
    if (inet_pton(AF_INET, source_ipv4, &source.sin_addr) != 1) return false;
    if (bind(fd, (const struct sockaddr*)&source, sizeof(source)) == 0) return true;

    /* Let the kernel choose the current source address, keeping any interface pin. */
    if (!*logged_bind_failure) {
        if (index != 0) {
            char message[sizeof("源地址已失效，仅使用接口绑定 ") + INET_ADDRSTRLEN - 1];
            snprintf(message, sizeof(message), "源地址已失效，仅使用接口绑定 %s", source_ipv4);
            na_android_log(NA_LOG_INFO, message);
        } else {
            na_android_log(NA_LOG_INFO, "未绑定源地址，直接连接");
        }
        *logged_bind_failure = true;
    }
    return true;
}

static int open_bound(const struct addrinfo* addr, const char* source_ipv4, unsigned index,
                      bool* logged_bind_failure)
{
    const int fd = socket(addr->ai_family, addr->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, addr->ai_protocol);
    if (fd < 0 || bind_source(fd, source_ipv4, index, logged_bind_failure)) return fd;
    close(fd);
    return -1;
}

static bool connect_by(int fd, const struct addrinfo* addr, uint64_t deadline)
{
    if (connect(fd, addr->ai_addr, addr->ai_addrlen) == 0) return true;
    if ((errno != EINPROGRESS && errno != EINTR) || wait_for(fd, POLLOUT, deadline) != 0) return false;
    int error;
    socklen_t size = sizeof(error);
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0;
}

static int address_family(const char* source_ipv4, unsigned index)
{
    return index != 0 || (source_ipv4 != NULL && *source_ipv4 != '\0') ? AF_INET : AF_UNSPEC;
}

na_pf_tcp_t* na_pf_tcp_connect_from(const char* host, uint16_t port, const char* source_ipv4,
                                    unsigned interface_index, uint32_t timeout_ms)
{
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    struct addrinfo* results = resolve(host, port, address_family(source_ipv4, interface_index), SOCK_STREAM, deadline);
    if (results == NULL) return NULL;
    na_pf_tcp_t* tcp = NULL;
    bool logged_bind_failure = false;
    for (const struct addrinfo* addr = results; addr != NULL && na_pf_monotonic_ms() < deadline; addr = addr->ai_next) {
        const int fd = open_bound(addr, source_ipv4, interface_index, &logged_bind_failure);
        if (fd < 0) continue;
        if (connect_by(fd, addr, deadline)) {
            tcp = malloc(sizeof(*tcp));
            if (tcp != NULL) {
                tcp->fd = fd;
                break;
            }
        }
        close(fd);
    }
    freeaddrinfo(results);
    return tcp;
}

na_pf_tcp_t* na_pf_tcp_connect(const char* host, uint16_t port, uint32_t timeout_ms)
{
    return na_pf_tcp_connect_from(host, port, NULL, 0, timeout_ms);
}

int na_pf_tcp_send(na_pf_tcp_t* tcp, const void* data, size_t len, uint32_t timeout_ms)
{
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    for (;;) {
        const int rc = wait_for(tcp->fd, POLLOUT, deadline);
        if (rc != 0) return rc;
        const ssize_t sent = send(tcp->fd, data, len > INT_MAX ? INT_MAX : len, MSG_NOSIGNAL);
        if (sent >= 0) return (int)sent;
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return NA_PF_TCP_ERROR;
    }
}

int na_pf_tcp_recv(na_pf_tcp_t* tcp, void* data, size_t cap, uint32_t timeout_ms)
{
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    for (;;) {
        const int rc = wait_for(tcp->fd, POLLIN, deadline);
        if (rc != 0) return rc;
        const ssize_t got = recv(tcp->fd, data, cap > INT_MAX ? INT_MAX : cap, 0);
        if (got >= 0) return (int)got;
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return NA_PF_TCP_ERROR;
    }
}

void na_pf_tcp_close(na_pf_tcp_t* tcp)
{
    if (tcp == NULL) return;
    close(tcp->fd);
    free(tcp);
}

bool na_pf_udp_send(const char* host, uint16_t port, const char* source_ipv4,
                    unsigned interface_index, const void* data, size_t len, uint32_t timeout_ms)
{
    const uint64_t deadline = na_pf_monotonic_ms() + timeout_ms;
    struct addrinfo* results = resolve(host, port, address_family(source_ipv4, interface_index), SOCK_DGRAM, deadline);
    if (results == NULL) return false;
    bool sent = false;
    bool logged_bind_failure = false;
    for (const struct addrinfo* addr = results; addr != NULL && !sent; addr = addr->ai_next) {
        if (na_pf_monotonic_ms() >= deadline) break;
        const int fd = open_bound(addr, source_ipv4, interface_index, &logged_bind_failure);
        if (fd < 0) continue;
        while (wait_for(fd, POLLOUT, deadline) == 0) {
            const ssize_t n = sendto(fd, data, len, MSG_NOSIGNAL, addr->ai_addr, addr->ai_addrlen);
            if (n >= 0) {
                sent = (size_t)n == len;
                break;
            }
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
        }
        close(fd);
    }
    freeaddrinfo(results);
    return sent;
}
