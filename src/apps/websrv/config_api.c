#include "websrv.h"
#include "platform_if/platform.h"

#include <stdlib.h>
#include <string.h>

bool na_web_reload_saved(na_web_t* app)
{
    const bool was_corrupt = app->config_corrupt;
    free(app->saved_text);
    app->config_corrupt = !na_config_load_snapshot(app->config_path, &app->saved,
                                                   &app->saved_text, &app->saved_len);
    if (app->config_corrupt && !was_corrupt && app->initial_config_reported) {
        na_web_log(app, NA_LOG_WARN, "配置无效，无法读取配置文件");
    }
    return !app->config_corrupt;
}

static bool matches_revision(const na_json_t* root, int32_t current)
{
    long revision;
    return na_json_int(na_json_get(root, "revision"), &revision) && revision == current &&
           revision < NA_CONFIG_REVISION_MAX;
}

static bool set_password(struct na_account* account, const char* value)
{
    if (value == NULL || strlen(value) >= sizeof(account->password)) return false;
    strcpy(account->password, value);
    account->password_set = *value != '\0';
    return true;
}

static bool patch_password(struct na_account* account, const na_json_t* root)
{
    const char* action = na_json_str(na_json_get(root, "password_action"));
    if (action == NULL) return false;
    if (strcmp(action, "keep") == 0) return true;
    if (strcmp(action, "clear") == 0) return set_password(account, "");
    if (strcmp(action, "set") != 0) return false;
    const char* value = na_json_str(na_json_get(root, "password"));
    return value != NULL && *value != '\0' && set_password(account, value);
}

static bool read_patch(struct na_config* next, const na_json_t* root)
{
    const struct na_account* selected = na_config_find_account(next, na_json_str(na_json_get(root, "account_id")));
    if (selected == NULL) return false;
    struct na_account* account = &next->accounts[selected - next->accounts];
    const na_json_t* set = na_json_get(root, "set");
    const na_json_t* account_set = na_json_get(root, "account_set");
    return (set == NULL || na_json_is_object(set)) && (account_set == NULL || na_json_is_object(account_set)) &&
           na_config_read_settings(next, set, NULL, 0) && na_account_read_fields(account, account_set, NULL, 0) &&
           patch_password(account, root);
}

static bool read_full(struct na_config* next, const struct na_config* old, const na_json_t* root)
{
    long version;
    const char* selected = na_json_str(na_json_get(root, "selected_account_id"));
    const na_json_t* cfg = na_json_get(root, "config");
    const na_json_t* accounts = na_json_get(cfg, "accounts");
    if (!na_json_int(na_json_get(root, "api_version"), &version) || version != 2 ||
        selected == NULL || *selected == '\0' || strlen(selected) >= sizeof(next->selected_account_id) ||
        !na_json_is_array(accounts) || !na_config_read_settings(next, cfg, NULL, 0)) return false;

    next->account_count = 0;
    for (size_t i = 0;; ++i) {
        const na_json_t* item = na_json_at(accounts, i);
        if (item == NULL) break;
        if (i == NA_MAX_ACCOUNTS || !na_json_is_object(item)) return false;
        const char* id = na_json_str(na_json_get(item, "id"));
        struct na_account* account = &next->accounts[i];
        if (id == NULL || *id == '\0' || strlen(id) >= sizeof(account->id) ||
            na_config_find_account(next, id) != NULL) return false;
        const struct na_account* existing = na_config_find_account(old, id);
        if (existing != NULL) *account = *existing;
        else na_account_defaults(account);
        strcpy(account->id, id);
        if (!na_account_read_fields(account, item, NULL, 0)) return false;
        const na_json_t* password = na_json_get(item, "password");
        if (password != NULL) {
            const char* value = na_json_str(password);
            if (value == NULL || (strcmp(value, "keep") != 0 && !set_password(account, value))) return false;
        }
        ++next->account_count;
    }
    strcpy(next->selected_account_id, selected);
    return true;
}

void na_web_config_get(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, false)) return;
    if (!na_web_reload_saved(app)) na_web_error(res, 422);
    else na_web_json(res, 200, na_config_projection(&app->saved));
}

void na_web_config_post(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, true)) return;
    if (!na_web_reload_saved(app)) {
        na_web_error(res, 422);
        return;
    }
    na_json_t* root = na_web_parse_body(req);
    if (!na_json_is_object(root)) {
        na_json_free(root);
        na_web_error(res, 400);
        return;
    }

    const int32_t revision = app->saved.revision;
    if (!matches_revision(root, revision)) {
        na_json_free(root);
        na_web_error(res, 409);
        return;
    }
    struct na_config next = app->saved;
    const bool valid = na_json_get(root, "config") != NULL
        ? read_full(&next, &app->saved, root) : read_patch(&next, root);
    na_json_free(root);
    if (!valid || !na_config_sync_selected(&next)) {
        if (!app->invalid_update_reported) {
            app->invalid_update_reported = true;
            na_web_log(app, NA_LOG_WARN, "配置无效，请检查提交的设置");
        }
        na_web_error(res, 422);
        return;
    }
    app->invalid_update_reported = false;
    ++next.revision;
    char* projected = na_config_projection(&next);
    if (projected == NULL) {
        na_web_error(res, 500);
        return;
    }
    const na_config_save_result_t result = app->saved_text != NULL
        ? na_config_save_revision_from(app->config_path, &next, revision, app->saved_text, app->saved_len)
        : NA_CONFIG_CONFLICT;
    if (result == NA_CONFIG_SAVED) {
        app->saved = next;
        free(app->saved_text);
        app->saved_text = NULL;
        app->saved_len = 0;
        na_web_json(res, 200, projected);
    } else {
        free(projected);
        na_web_error(res, result == NA_CONFIG_CONFLICT ? 409 : 500);
    }
}
