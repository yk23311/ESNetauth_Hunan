#ifndef NA_CONFIG_H
#define NA_CONFIG_H

#include "config/json.h"

#include <stdint.h>

#define NA_MAX_ACCOUNTS 64
#define NA_DEFAULT_WEB_PORT 8888
#define NA_CONFIG_REVISION_MAX INT32_MAX

struct na_account {
    char id[64];
    char username[256];
    char password[256];
    char channel[8];
    char province[32];
    char portal[256];
    uint16_t portal_port;
    char mscgip[64];
    bool password_set;
};

struct na_config {
    bool enabled;
    /* The selected account, exposed through the existing P1/P2 interface. */
    char username[256];
    char password[256];
    char province[32];
    char portal[256];
    uint16_t portal_port;
    char mscgip[64];

    char client_id[37];
    unsigned log_lv;
    char log_dir[1024];
    bool web_external_acc;
    uint16_t web_port;
    unsigned conn_timeout;
    unsigned op_timeout;
    int32_t revision;
    char selected_account_id[64];
    size_t account_count;
    struct na_account accounts[NA_MAX_ACCOUNTS];
};

typedef enum { NA_CONFIG_SAVED, NA_CONFIG_CONFLICT, NA_CONFIG_WRITE_ERROR } na_config_save_result_t;

void na_config_defaults(struct na_config* config);
bool na_config_has_credentials(const struct na_config* config);
void na_account_defaults(struct na_account* account);
const struct na_account* na_config_find_account(const struct na_config* cfg, const char* id);
bool na_config_sync_selected(struct na_config* cfg);
/* Applies the public fields that are present. */
bool na_config_read_settings(struct na_config* cfg, const na_json_t* fields, char* err, size_t cap);
bool na_account_read_fields(struct na_account* account, const na_json_t* fields, char* err, size_t cap);

/* On success, returns the parsed configuration and its owned disk bytes. */
bool na_config_load_snapshot(const char* path, struct na_config* out, char** text, size_t* len);
bool na_config_load(const char* path, struct na_config* out, char* err, size_t cap);
bool na_config_save(const char* path, const struct na_config* config, char* err, size_t cap);
/* Saves a new revision if the persisted revision still matches the given value. */
/* Same as above, but the caller supplies the bytes its update was based on. */
na_config_save_result_t na_config_save_revision_from(const char* path, const struct na_config* cfg,
                                                     int32_t expected, const char* base, size_t base_len);
na_config_save_result_t na_config_save_revision(const char* path, const struct na_config* cfg,
                                                 int32_t expected);
char* na_config_projection(const struct na_config* cfg);

#endif
