#include "config/config.h"
#include "config/json.h"
#include "log/log.h"
#include "platform_if/platform.h"
#include "protocol/protocol.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONFIG_FILE_LIMIT (1024u * 1024u)

static bool error(char* err, size_t cap, const char* message)
{
    if (err != NULL && cap != 0) snprintf(err, cap, "%s", message);
    return false;
}

static bool field_error(char* err, size_t cap, const char* field)
{
    if (err != NULL && cap != 0) snprintf(err, cap, "Invalid configuration field: %s", field);
    return false;
}

static bool copy_field(const na_json_t* node, char* out, size_t capacity)
{
    if (node == NULL) return true;
    const char* value = na_json_str(node);
    if (value == NULL || strlen(value) >= capacity) return false;
    strcpy(out, value);
    return true;
}

static bool integer_field(const na_json_t* v, long minimum, long maximum, long* out)
{
    return v == NULL || (na_json_int(v, out) && *out >= minimum && *out <= maximum);
}

void na_account_defaults(struct na_account* account)
{
    *account = (struct na_account){
        .channel = "windows", .province = "hunan", .portal = NA_DEFAULT_PORTAL, .portal_port = NA_DEFAULT_PORT
    };
}

void na_config_defaults(struct na_config* cfg)
{
    *cfg = (struct na_config){
        .log_lv = NA_LOG_INFO, .log_dir = "./", .web_port = NA_DEFAULT_WEB_PORT,
        .conn_timeout = 7, .op_timeout = 10, .selected_account_id = "acc-1", .account_count = 1
    };
    na_account_defaults(&cfg->accounts[0]);
    strcpy(cfg->accounts[0].id, cfg->selected_account_id);
    (void)na_config_sync_selected(cfg);
}

bool na_config_has_credentials(const struct na_config* cfg)
{
    return cfg->username[0] != '\0' && cfg->password[0] != '\0';
}

const struct na_account* na_config_find_account(const struct na_config* cfg, const char* id)
{
    if (id == NULL || *id == '\0' || cfg->account_count > NA_MAX_ACCOUNTS) return NULL;
    for (size_t i = 0; i < cfg->account_count; ++i) {
        if (strcmp(cfg->accounts[i].id, id) == 0) return &cfg->accounts[i];
    }
    return NULL;
}

bool na_config_sync_selected(struct na_config* cfg)
{
    const struct na_account* account = na_config_find_account(cfg, cfg->selected_account_id);
    if (account == NULL) return false;
    strcpy(cfg->username, account->username);
    strcpy(cfg->password, account->password);
    strcpy(cfg->province, account->province);
    strcpy(cfg->portal, account->portal);
    strcpy(cfg->mscgip, account->mscgip);
    cfg->portal_port = account->portal_port;
    return true;
}

bool na_config_read_settings(struct na_config* cfg, const na_json_t* fields, char* err, size_t cap)
{
    const struct { const char* name; bool* dest; } flags[] = {
        {"enabled", &cfg->enabled}, {"web_external_acc", &cfg->web_external_acc}
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(*flags); ++i) {
        const na_json_t* v = na_json_get(fields, flags[i].name);
        if (v == NULL) continue;
        if (!na_json_is_bool(v)) return field_error(err, cap, flags[i].name);
        *flags[i].dest = na_json_bool(v, false);
    }
    unsigned web_port = cfg->web_port;
    const struct { const char* name; unsigned* dest; long min, max; } ints[] = {
        {"log_lv", &cfg->log_lv, NA_LOG_OFF, NA_LOG_VERBOSE},
        {"web_port", &web_port, 1, 65535},
        {"conn_timeout", &cfg->conn_timeout, 1, 120},
        {"op_timeout", &cfg->op_timeout, 1, 300}
    };
    for (size_t i = 0; i < sizeof(ints) / sizeof(*ints); ++i) {
        long value = *ints[i].dest;
        if (!integer_field(na_json_get(fields, ints[i].name), ints[i].min, ints[i].max, &value)) {
            return field_error(err, cap, ints[i].name);
        }
        *ints[i].dest = (unsigned)value;
    }
    cfg->web_port = (uint16_t)web_port;
    if (!copy_field(na_json_get(fields, "log_dir"), cfg->log_dir, sizeof(cfg->log_dir))) {
        return field_error(err, cap, "log_dir");
    }
    if (cfg->log_dir[0] == '\0') strcpy(cfg->log_dir, "./");
    return true;
}

static const char* const channels[] = {"windows", "linux", "android", "ios", "macos"};

static bool valid_channel(const char* value)
{
    for (size_t i = 0; i < sizeof(channels) / sizeof(*channels); ++i) {
        if (strcmp(channels[i], value) == 0) return true;
    }
    return false;
}

static bool read_account(struct na_account* a, const na_json_t* fields, bool legacy, char* err, size_t cap)
{
    const struct { const char* name; char* dest; size_t size; } strings[] = {
        {"username", a->username, sizeof(a->username)}, {"province", a->province, sizeof(a->province)},
        {"portal", a->portal, sizeof(a->portal)}, {"mscgip", a->mscgip, sizeof(a->mscgip)}
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(*strings); ++i) {
        const na_json_t* v = na_json_get(fields, strings[i].name);
        if (!copy_field(v, strings[i].dest, strings[i].size)) return field_error(err, cap, strings[i].name);
    }
    const na_json_t* channel = na_json_get(fields, "channel");
    const char* old_name = legacy ? na_json_str(channel) : NULL;
    long old_channel = 0;
    if (legacy && na_json_int(channel, &old_channel)) {
        if (old_channel < 1 || old_channel > (long)(sizeof(channels) / sizeof(*channels))) {
            return field_error(err, cap, "channel");
        }
    } else if (old_name != NULL && old_name[0] >= '1' && old_name[0] <= '5' && old_name[1] == '\0') {
        old_channel = old_name[0] - '0';
    }
    if (old_channel != 0) strcpy(a->channel, channels[old_channel - 1]);
    else if (!copy_field(channel, a->channel, sizeof(a->channel)) || !valid_channel(a->channel)) {
        return field_error(err, cap, "channel");
    }
    if (legacy && a->province[0] == '\0') strcpy(a->province, "hunan");
    if (a->portal[0] == '\0') strcpy(a->portal, NA_DEFAULT_PORTAL);
    /* Only Hunan is offered in the UI; guangdong stays readable for old files. */
    if (strcmp(a->province, "hunan") != 0 && strcmp(a->province, "guangdong") != 0) {
        return field_error(err, cap, "province");
    }
    if (!na_portal_host_valid(a->portal)) return field_error(err, cap, "portal");

    long port = a->portal_port;
    if (!integer_field(na_json_get(fields, "portal_port"), 1, 65535, &port)) {
        return field_error(err, cap, "portal_port");
    }
    a->portal_port = (uint16_t)port;
    return true;
}

bool na_account_read_fields(struct na_account* a, const na_json_t* fields, char* err, size_t cap)
{
    return read_account(a, fields, false, err, cap);
}

static bool read_disk_account(struct na_account* a, const na_json_t* fields, bool legacy, char* err, size_t cap)
{
    if (!read_account(a, fields, legacy, err, cap)) return false;
    if (!copy_field(na_json_get(fields, "password"), a->password, sizeof(a->password))) {
        return field_error(err, cap, "password");
    }
    const na_json_t* password_set = na_json_get(fields, "password_set");
    if (password_set != NULL && !na_json_is_bool(password_set)) return field_error(err, cap, "password_set");
    a->password_set = a->password[0] != '\0';
    return true;
}

static bool read_accounts(const na_json_t* root, struct na_config* cfg, char* err, size_t cap)
{
    const na_json_t* accounts = na_json_get(root, "accounts");
    if (accounts != NULL && !na_json_is_array(accounts)) return field_error(err, cap, "accounts");
    const na_json_t* selected = na_json_get(root, "selected_account_id");
    const bool legacy = selected == NULL || na_json_get(root, "_revision") != NULL;
    cfg->account_count = 0;
    for (size_t i = 0;; ++i) {
        const na_json_t* item = na_json_at(accounts, i);
        if (item == NULL) break;
        if (i >= NA_MAX_ACCOUNTS || !na_json_is_object(item)) return field_error(err, cap, "accounts");
        struct na_account* a = &cfg->accounts[i];
        na_account_defaults(a);
        const na_json_t* id = na_json_get(item, "id");
        const na_json_t* old_id = na_json_get(item, "_id");
        if (id == NULL) id = old_id;
        if (!copy_field(id, a->id, sizeof(a->id)) ||
            (id != NULL && (a->id[0] == '\0' || na_config_find_account(cfg, a->id) != NULL))) {
            return field_error(err, cap, "accounts.id");
        }
        if (!read_disk_account(a, item, legacy || old_id != NULL, err, cap)) return false;
        ++cfg->account_count;
    }
    const bool flat = cfg->account_count == 0;
    if (flat) {
        cfg->account_count = 1;
        if (!copy_field(selected, cfg->accounts[0].id, sizeof(cfg->accounts[0].id))) {
            return field_error(err, cap, "selected_account_id");
        }
    }
    unsigned next_id = 1;
    for (size_t i = 0; i < cfg->account_count; ++i) {
        struct na_account* a = &cfg->accounts[i];
        if (a->id[0] != '\0') continue;
        char id[sizeof(a->id)];
        do {
            snprintf(id, sizeof(id), "acc-%u", next_id++);
        } while (na_config_find_account(cfg, id) != NULL);
        strcpy(a->id, id);
    }
    strcpy(cfg->selected_account_id, cfg->accounts[0].id);
    if (!copy_field(selected, cfg->selected_account_id, sizeof(cfg->selected_account_id))) {
        return field_error(err, cap, "selected_account_id");
    }
    /* Flat fields were authoritative before a selection existed. */
    if ((selected == NULL || flat) && !read_disk_account(&cfg->accounts[0], root, true, err, cap)) return false;
    return na_config_sync_selected(cfg) || field_error(err, cap, "selected_account_id");
}

static bool read_revision(const na_json_t* root, long* revision)
{
    *revision = 0;
    if (!na_json_is_object(root)) return false;
    const na_json_t* rev = na_json_get(root, "revision");
    if (rev == NULL) rev = na_json_get(root, "_revision");
    return integer_field(rev, 0, NA_CONFIG_REVISION_MAX, revision);
}

static bool from_json(const na_json_t* root, struct na_config* cfg, char* err, size_t cap)
{
    if (!na_json_is_object(root)) return error(err, cap, "Expected a configuration object");
    if (!na_config_read_settings(cfg, root, err, cap) || !read_accounts(root, cfg, err, cap)) return false;
    const na_json_t* first = na_json_at(na_json_get(root, "accounts"), 0);
    if (na_json_get(root, "enabled") == NULL) {
        const na_json_t* enabled = na_json_get(first, "enabled");
        if (enabled != NULL && !na_json_is_bool(enabled)) return field_error(err, cap, "enabled");
        cfg->enabled = na_json_bool(enabled, false);
    }
    const na_json_t* client_id = na_json_get(root, "client_id");
    if (client_id == NULL) client_id = na_json_get(first, "client_id");
    if (!copy_field(client_id, cfg->client_id, sizeof(cfg->client_id)) ||
        (cfg->client_id[0] != '\0' && !na_client_id_valid(cfg->client_id))) {
        return field_error(err, cap, "client_id");
    }
    long revision;
    if (!read_revision(root, &revision)) return field_error(err, cap, "revision");
    cfg->revision = (int32_t)revision;
    return true;
}

static bool make_client_id(char out[37])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t bytes[16];
    if (!na_pf_random(bytes, sizeof(bytes))) return false;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    for (unsigned i = 0; i < sizeof(bytes); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) *out++ = '-';
        *out++ = hex[bytes[i] >> 4];
        *out++ = hex[bytes[i] & 15];
    }
    *out = '\0';
    return true;
}

static bool load(const char* path, struct na_config* out, char** snapshot, size_t* snapshot_len,
                 char* err, size_t cap)
{
    if (err != NULL && cap != 0) err[0] = '\0';
    if (path == NULL || out == NULL) return error(err, cap, "Missing configuration path or output");

    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        char* text;
        size_t len;
        if (!na_pf_file_read(path, CONFIG_FILE_LIMIT, &text, &len)) {
            return error(err, cap, "Cannot read configuration file or file is larger than 1 MiB");
        }
        if (memchr(text, 0, len) != NULL) {
            free(text);
            return error(err, cap, "Configuration contains a NUL byte");
        }
        na_json_t* tree = na_json_parse(text, err, cap);
        struct na_config cfg;
        na_config_defaults(&cfg);
        const bool valid = tree != NULL && from_json(tree, &cfg, err, cap);
        na_pf_replace_t saved = NA_PF_REPLACED;
        if (valid && cfg.client_id[0] == '\0') {
            char id[37];
            char* updated = make_client_id(id) ? na_json_patch_string(tree, text, "client_id", id) : NULL;
            saved = NA_PF_FILE_ERROR;
            if (updated != NULL) {
                const size_t updated_len = strlen(updated);
                na_json_t* parsed = updated_len <= CONFIG_FILE_LIMIT ? na_json_parse(updated, err, cap) : NULL;
                na_config_defaults(&cfg);
                if (parsed != NULL && from_json(parsed, &cfg, err, cap)) {
                    saved = na_pf_file_replace_if(path, updated, updated_len, text, len);
                }
                na_json_free(parsed);
                if (saved == NA_PF_REPLACED) {
                    free(text);
                    text = updated;
                    len = updated_len;
                } else free(updated);
            }
        }
        na_json_free(tree);
        if (valid && saved == NA_PF_REPLACED) {
            *out = cfg;
            if (snapshot != NULL) {
                *snapshot = text;
                *snapshot_len = len;
            } else free(text);
            return true;
        }
        free(text);
        if (!valid) return false;
        if (saved != NA_PF_CHANGED) return error(err, cap, "Cannot generate or persist client_id");
    }
    return error(err, cap, "Configuration changed repeatedly while persisting client_id");
}

bool na_config_load(const char* path, struct na_config* out, char* err, size_t cap)
{
    return load(path, out, NULL, NULL, err, cap);
}

bool na_config_load_snapshot(const char* path, struct na_config* out, char** text, size_t* len)
{
    *text = NULL;
    *len = 0;
    return load(path, out, text, len, NULL, 0);
}

static void indent(na_json_writer_t* w, int level)
{
    na_json_write(w, "\n");
    for (int i = 0; i < level; ++i) na_json_write(w, "  ");
}

/* Emits the comma and indentation that precede a member. */
static void member(na_json_writer_t* w, int level, bool* first)
{
    if (!*first) na_json_write(w, ",");
    *first = false;
    indent(w, level);
}

static void write_field(na_json_writer_t* w, int level, bool* first, const char* name,
                        const char* value, size_t bytes)
{
    if (memchr(value, 0, bytes) == NULL) w->failed = true;
    member(w, level, first);
    na_json_write(w, "\"%s\": ", name);
    na_json_write_string(w, value);
}

static const char* json_bool(bool b)
{
    return b ? "true" : "false";
}

struct previous_config {
    const na_json_t* root;
    const char* source;
    const struct na_config* cfg;
};

static const na_json_t* previous_account(const struct previous_config* previous, const char* id)
{
    const struct na_account* account = na_config_find_account(previous->cfg, id);
    return account == NULL ? NULL : na_json_at(na_json_get(previous->root, "accounts"),
                                               (size_t)(account - previous->cfg->accounts));
}

static void write_account(na_json_writer_t* w, const struct na_account* a, bool redact,
                          const struct previous_config* previous, int level)
{
    bool first = true;
    na_json_write(w, "{");
    write_field(w, level + 1, &first, "id", a->id, sizeof(a->id));
    write_field(w, level + 1, &first, "username", a->username, sizeof(a->username));
    write_field(w, level + 1, &first, "channel", a->channel, sizeof(a->channel));
    write_field(w, level + 1, &first, "province", a->province, sizeof(a->province));
    write_field(w, level + 1, &first, "portal", a->portal, sizeof(a->portal));
    member(w, level + 1, &first);
    na_json_write(w, "\"portal_port\": %u", (unsigned)a->portal_port);
    write_field(w, level + 1, &first, "mscgip", a->mscgip, sizeof(a->mscgip));
    if (!redact) write_field(w, level + 1, &first, "password", a->password, sizeof(a->password));
    member(w, level + 1, &first);
    na_json_write(w, "\"password_set\": %s", json_bool(a->password[0] != '\0'));
    if (previous != NULL) {
        static const char* const known[] = {
            "id", "_id", "username", "channel", "province", "portal", "portal_port", "mscgip", "password", "password_set"
        };
        na_json_write_extra(w, previous_account(previous, a->id), previous->source,
                            known, sizeof(known) / sizeof(*known));
    }
    indent(w, level);
    na_json_write(w, "}");
}

/* Emits the members shared by the file form and the API projection at level. */
static void config_body(na_json_writer_t* w, const struct na_config* cfg, bool redact,
                        const struct previous_config* previous, int level, bool* first)
{
    member(w, level, first);
    na_json_write(w, "\"enabled\": %s", json_bool(cfg->enabled));
    member(w, level, first);
    na_json_write(w, "\"web_external_acc\": %s", json_bool(cfg->web_external_acc));
    member(w, level, first);
    na_json_write(w, "\"log_lv\": %u", cfg->log_lv);
    write_field(w, level, first, "log_dir", cfg->log_dir, sizeof(cfg->log_dir));
    member(w, level, first);
    na_json_write(w, "\"conn_timeout\": %u", cfg->conn_timeout);
    member(w, level, first);
    na_json_write(w, "\"op_timeout\": %u", cfg->op_timeout);
    member(w, level, first);
    na_json_write(w, "\"web_port\": %u", (unsigned)cfg->web_port);
    member(w, level, first);
    na_json_write(w, "\"accounts\": [");
    for (size_t i = 0; i < cfg->account_count; ++i) {
        if (i != 0) na_json_write(w, ",");
        indent(w, level + 1);
        write_account(w, &cfg->accounts[i], redact, previous, level + 1);
    }
    indent(w, level);
    na_json_write(w, "]");
}

static char* serialize(const struct na_config* cfg, bool redact, const struct previous_config* previous)
{
    if (cfg->account_count == 0 || cfg->account_count > NA_MAX_ACCOUNTS) return NULL;
    na_json_writer_t w = {0};
    bool first = true;
    na_json_write(&w, "{");
    if (redact) {
        member(&w, 1, &first);
        na_json_write(&w, "\"api_version\": 2");
    }
    member(&w, 1, &first);
    na_json_write(&w, "\"revision\": %" PRId32, cfg->revision);
    member(&w, 1, &first);
    na_json_write(&w, "\"selected_account_id\": ");
    na_json_write_string(&w, cfg->selected_account_id);
    if (redact) {
        member(&w, 1, &first);
        na_json_write(&w, "\"config\": {");
        bool inner = true;
        config_body(&w, cfg, redact, previous, 2, &inner);
        indent(&w, 1);
        na_json_write(&w, "}");
    } else {
        member(&w, 1, &first);
        na_json_write(&w, "\"client_id\": ");
        na_json_write_string(&w, cfg->client_id);
        config_body(&w, cfg, redact, previous, 1, &first);
    }
    if (previous != NULL) {
        static const char* const known[] = {
            "api_version", "revision", "_revision", "selected_account_id", "client_id", "enabled",
            "web_external_acc", "log_lv", "log_dir", "conn_timeout", "op_timeout", "web_port", "accounts",
            "username", "channel", "province", "portal", "portal_port", "mscgip", "password", "password_set"
        };
        na_json_write_extra(&w, previous->root, previous->source, known, sizeof(known) / sizeof(*known));
    }
    indent(&w, 0);
    na_json_write(&w, "}");
    if (!redact) na_json_write(&w, "\n");
    return na_json_finish(&w);
}

char* na_config_projection(const struct na_config* cfg)
{
    return serialize(cfg, true, NULL);
}

static char* serialize_disk(const struct na_config* in, const struct previous_config* previous)
{
    if (in->account_count != 0) return serialize(in, false, previous);
    /* Preserve saving a flat configuration constructed by a P1/P2 caller. */
    struct na_config cfg = *in;
    struct na_account* a = &cfg.accounts[0];
    na_account_defaults(a);
    strcpy(a->id, "acc-1");
    strcpy(cfg.selected_account_id, a->id);
    cfg.account_count = 1;
    if (cfg.web_port == 0) cfg.web_port = NA_DEFAULT_WEB_PORT;
    if (cfg.conn_timeout == 0) cfg.conn_timeout = 7;
    if (cfg.op_timeout == 0) cfg.op_timeout = 10;
    if (cfg.portal_port == 0) return NULL;
    a->portal_port = cfg.portal_port;
    if (memchr(in->username, 0, sizeof(in->username)) == NULL ||
        memchr(in->password, 0, sizeof(in->password)) == NULL ||
        memchr(in->province, 0, sizeof(in->province)) == NULL ||
        memchr(in->portal, 0, sizeof(in->portal)) == NULL ||
        memchr(in->mscgip, 0, sizeof(in->mscgip)) == NULL) return NULL;
    strcpy(a->username, in->username);
    strcpy(a->password, in->password);
    strcpy(a->mscgip, in->mscgip);
    if (in->province[0]) strcpy(a->province, in->province);
    if (in->portal[0]) strcpy(a->portal, in->portal);
    return serialize(&cfg, false, previous);
}

static char* validated_disk(const struct na_config* cfg, const struct previous_config* previous)
{
    char* text = serialize_disk(cfg, previous);
    if (text == NULL) return NULL;
    na_json_t* root = strlen(text) <= CONFIG_FILE_LIMIT ? na_json_parse(text, NULL, 0) : NULL;
    struct na_config checked;
    na_config_defaults(&checked);
    const bool valid = root != NULL && from_json(root, &checked, NULL, 0);
    na_json_free(root);
    if (valid) return text;
    free(text);
    return NULL;
}

bool na_config_save(const char* path, const struct na_config* cfg, char* err, size_t cap)
{
    if (err != NULL && cap != 0) err[0] = '\0';
    if (path == NULL || cfg == NULL) return error(err, cap, "Missing configuration path or input");
    char* text = validated_disk(cfg, NULL);
    const bool ok = text != NULL && na_pf_file_replace(path, text, strlen(text));
    free(text);
    return ok || error(err, cap, "Cannot serialize or write configuration file");
}

na_config_save_result_t na_config_save_revision_from(const char* path, const struct na_config* cfg,
                                                     int32_t expected, const char* base, size_t base_len)
{
    if (expected < 0 || expected >= NA_CONFIG_REVISION_MAX || cfg->revision != expected + 1 ||
        base == NULL || memchr(base, 0, base_len) != NULL) {
        return NA_CONFIG_CONFLICT;
    }
    na_config_save_result_t result = NA_CONFIG_WRITE_ERROR;
    na_json_t* root = na_json_parse(base, NULL, 0);
    struct na_config disk;
    na_config_defaults(&disk);
    if (from_json(root, &disk, NULL, 0)) {
        if (disk.revision != expected) result = NA_CONFIG_CONFLICT;
        else {
            const struct previous_config previous = {root, base, &disk};
            char* text = validated_disk(cfg, &previous);
            if (text != NULL) {
                const na_pf_replace_t saved = na_pf_file_replace_if(path, text, strlen(text), base, base_len);
                if (saved == NA_PF_REPLACED) result = NA_CONFIG_SAVED;
                else if (saved == NA_PF_CHANGED) result = NA_CONFIG_CONFLICT;
            }
            free(text);
        }
    }
    na_json_free(root);
    return result;
}

na_config_save_result_t na_config_save_revision(const char* path, const struct na_config* cfg,
                                                 int32_t expected)
{
    if (expected < 0 || expected >= NA_CONFIG_REVISION_MAX || cfg->revision != expected + 1) {
        return NA_CONFIG_CONFLICT;
    }
    char* before;
    size_t len;
    if (!na_pf_file_read(path, CONFIG_FILE_LIMIT, &before, &len)) return NA_CONFIG_WRITE_ERROR;
    const na_config_save_result_t result = na_config_save_revision_from(path, cfg, expected, before, len);
    free(before);
    return result;
}
