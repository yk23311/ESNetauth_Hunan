#include <windows.h>
#include <aclapi.h>

#include "config/config.h"
#include "config/json.h"
#include "log/log.h"
#include "platform_if/platform.h"
#include "session/persist.h"
#include "test.h"

static void json(void)
{
    char err[128];
    na_json_t* root = na_json_parse(
        "\xef\xbb\xbf {\"s\":\"\\u6c34\\ud83d\\ude00\\n\\t\\\\\\\"\", \"b\":true,"
        "\"arr\":[false,null,12,-4.25e+2,{\"a\":\"b\"}]}", err, sizeof(err));
    CHECK(root != NULL && err[0] == '\0' && na_json_is_object(root));
    CHECK(strcmp(na_json_str(na_json_get(root, "s")), "\xe6\xb0\xb4\xf0\x9f\x98\x80\n\t\\\"") == 0);
    CHECK(na_json_bool(na_json_get(root, "b"), false));
    CHECK(na_json_bool(na_json_get(root, "s"), true));
    const na_json_t* arr = na_json_get(root, "arr");
    CHECK(na_json_is_array(arr) && !na_json_bool(na_json_at(arr, 0), true));
    CHECK(na_json_at(arr, 1) != NULL && na_json_str(na_json_at(arr, 1)) == NULL);
    long n;
    CHECK(na_json_int(na_json_at(arr, 2), &n) && n == 12);
    CHECK(!na_json_int(na_json_at(arr, 3), &n));
    CHECK(strcmp(na_json_str(na_json_get(na_json_at(arr, 4), "a")), "b") == 0);
    CHECK(na_json_at(arr, 5) == NULL);
    na_json_free(root);
    na_json_free(NULL);

    static const char* const bad[] = {
        "", "true false", "{\"k\":1,}", "[1,]", "01", "1e", "-", "\"\\q\"", "\"a\nb\"",
        "\"\\udc00\"", "\"\\ud800\\u0030\"", "{\"a\":1,\"\\u0061\":2}", "[\"", "\"\xc0\xaf\""
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        CHECK(na_json_parse(bad[i], err, sizeof(err)) == NULL && err[0] != '\0');
    }
    char* quoted = na_json_quote("a\n\t\b\f\x01\"\\");
    CHECK(quoted != NULL && !strcmp(quoted, "\"a\\n\\t\\b\\f\\u0001\\\"\\\\\""));
    free(quoted);
}

static void check_uuid(const char* id)
{
    CHECK(strlen(id) == 36 && id[14] == '4' && strchr("89ab", id[19]) != NULL);
    for (size_t i = 0; i < 36; ++i) {
        const char* alphabet = i == 8 || i == 13 || i == 18 || i == 23 ? "-" : "0123456789abcdef";
        CHECK(strchr(alphabet, id[i]) != NULL);
    }
}

static void config(void)
{
    const char defaults[] = " \n { } \n";
    const char path[] = "p1-config-\xe6\xb5\x8b\xe8\xaf\x95.json";
    CHECK(na_pf_file_replace(path, defaults, sizeof(defaults) - 1));
    struct na_config cfg;
    char err[128];
    CHECK(na_config_load(path, &cfg, err, sizeof(err)) && err[0] == '\0');
    CHECK(!cfg.enabled && cfg.username[0] == '\0' && cfg.password[0] == '\0' && cfg.mscgip[0] == '\0');
    CHECK(!strcmp(cfg.portal, "175.12.104.1") && cfg.portal_port == 10001);
    CHECK(!strcmp(cfg.province, "hunan") && cfg.log_lv == 4 && !strcmp(cfg.log_dir, "./"));
    check_uuid(cfg.client_id);
    struct na_config reloaded;
    CHECK(na_config_load(path, &reloaded, err, sizeof(err)) && !strcmp(reloaded.client_id, cfg.client_id));
    const char old[] =
        "{\"enabled\":false, \"accounts\":[{\"username\":\"first\",\"password\":\"p\\\"w\","
        "\"province\":\"hunan\",\"portal\":\"portal.invalid\",\"portal_port\":65535,\"mscgip\":\"192.0.2.1\","
        "\"channel\":3}, {\"username\":\"second\"}],\"log_lv\":0,\"log_dir\":\"custom\",\"channel\":false,\"extra\":[3]}";
    CHECK(na_pf_file_replace(path, old, sizeof(old) - 1));
    CHECK(na_config_load(path, &cfg, err, sizeof(err)));
    CHECK(!cfg.enabled && !strcmp(cfg.username, "first") && !strcmp(cfg.password, "p\"w"));
    CHECK(!strcmp(cfg.portal, "portal.invalid") && cfg.portal_port == 65535 && !strcmp(cfg.mscgip, "192.0.2.1"));
    CHECK(cfg.log_lv == 0 && !strcmp(cfg.log_dir, "custom"));
    check_uuid(cfg.client_id);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(path, 4096, &raw, &len));
    CHECK(strstr(raw, "\"accounts\"") && strstr(raw, "\"channel\"") == NULL &&
          strstr(raw, "\"extra\":[3]") && strstr(raw, cfg.client_id));
    char backup[37];
    memcpy(backup, cfg.client_id, sizeof(backup));
    free(raw);
    CHECK(na_config_load(path, &cfg, err, sizeof(err)) && !strcmp(cfg.client_id, backup));
    CHECK(na_config_save("p1-saved.json", &cfg, err, sizeof(err)));
    CHECK(na_config_load("p1-saved.json", &reloaded, err, sizeof(err)));
    CHECK(!strcmp(reloaded.password, cfg.password) && !strcmp(reloaded.client_id, cfg.client_id) &&
          !strcmp(reloaded.portal, cfg.portal) && reloaded.portal_port == cfg.portal_port && !reloaded.enabled);
    const char empty_id[] = "{\"client_id\" : \"\", \"other\":true}";
    CHECK(na_pf_file_replace(path, empty_id, sizeof(empty_id) - 1));
    CHECK(na_config_load(path, &cfg, err, sizeof(err)));
    check_uuid(cfg.client_id);
    CHECK(na_pf_file_read(path, 4096, &raw, &len));
    CHECK(strstr(raw, "\"other\":true") && strstr(strstr(raw, "client_id") + 9, "client_id") == NULL);
    free(raw);
    const char invalid[] = "{\"portal_port\":0}";
    CHECK(na_pf_file_replace(path, invalid, sizeof(invalid) - 1));
    CHECK(!na_config_load(path, &cfg, err, sizeof(err)) && strstr(err, "portal_port") != NULL);
    CHECK(na_pf_file_read(path, 4096, &raw, &len) && len == sizeof(invalid) - 1);
    CHECK(memcmp(raw, invalid, len) == 0);
    free(raw);
    static const struct { const char* text; const char* field; } invalid_values[] = {
        {"{\"portal\":\"http://example.invalid\"}", "portal"},
        {"{\"client_id\":\"bad\\nvalue\"}", "client_id"}
    };
    for (size_t i = 0; i < sizeof(invalid_values) / sizeof(*invalid_values); ++i) {
        const char* text = invalid_values[i].text;
        CHECK(na_pf_file_replace(path, text, strlen(text)));
        CHECK(!na_config_load(path, &cfg, err, sizeof(err)) && strstr(err, invalid_values[i].field) != NULL);
    }
}

static void platform_log(void)
{
    const uint64_t start = na_pf_monotonic_ms();
    na_pf_sleep_ms(2);
    CHECK(na_pf_monotonic_ms() >= start);
    time_t now;
    CHECK(na_pf_wall_time(&now) && now > 0);
    CHECK(na_pf_file_replace("p1-cas.json", "old", 3));
    CHECK(na_pf_file_replace_if("p1-cas.json", "wrong", 5, "older", 5) == NA_PF_CHANGED);
    CHECK(na_pf_file_replace_if("p1-cas.json", "new", 3, "old", 3) == NA_PF_REPLACED);

    CHECK(na_pf_log_append("p1-logs", "", 0, 0));
    CHECK(na_pf_file_replace("p1-logs/netauth.log", "", 0));
    CHECK(na_log_write("p1-logs", NA_LOG_INFO, NA_LOG_DEBUG, "ignore me"));
    CHECK(na_log_write("p1-logs", 2, NA_LOG_WARN, "ignore warning"));
    CHECK(na_log_write("p1-logs", 2, NA_LOG_ERROR, "retained error"));
    CHECK(na_log_write("p1-logs", NA_LOG_INFO, NA_LOG_INFO, "marker\nsecond line"));
    char* raw;
    size_t len;
    CHECK(na_pf_file_read("p1-logs/netauth.log", 4096, &raw, &len));
    CHECK(strstr(raw, "[INFO] marker second line\n") != NULL && strstr(raw, "ignore me") == NULL);
    CHECK(strstr(raw, "ignore warning") == NULL && strstr(raw, "[ERROR] retained error\n") != NULL);
    free(raw);
    CHECK(na_pf_log_append("p1-rotate", "AAAA", 4, 4));
    CHECK(na_pf_log_append("p1-rotate", "BB", 2, 4));
    CHECK(na_pf_file_read("p1-rotate/netauth.log.1", 100, &raw, &len));
    CHECK(len == 4 && memcmp(raw, "AAAA", 4) == 0);
    free(raw);
    CHECK(na_pf_file_read("p1-rotate/netauth.log", 100, &raw, &len));
    CHECK(len == 2 && memcmp(raw, "BB", 2) == 0);
    free(raw);
}

static void check_url(const na_url_t* got, const na_url_t* expected)
{
    CHECK(strcmp(got->host, expected->host) == 0 && got->port == expected->port &&
          strcmp(got->target, expected->target) == 0);
}

static void session_persist(void)
{
    const char* path = "session-roundtrip-\xe6\xb5\x8b\xe8\xaf\x95.json";
    struct na_config config = {.portal = "Portal.Example", .portal_port = 10001, .revision = 18,
                               .selected_account_id = "first", .username = "fixture-user", .client_id = "client"};
    const na_session_t session = {
        .ticket = "aabbccddeeff00112233445566778899",
        .link = {.ipv4 = "192.0.2.20", .mac = "aabbccddeeff", .gateway = "192.0.2.1",
                 .host_name = "host \"测试\"", .interface_index = UINT32_MAX, .ipv6 = "2001:db8::42"},
        .portal_base = {.host = "portal.example", .port = 10001, .target = "/"},
        .term = {.host = "portal.example", .port = 10001, .target = "/term?a=1&b=2"},
        .keep = {.host = "portal.example", .port = 10001, .target = "/keep"},
        .state = {.host = "portal.example", .port = 10001, .target = "/state"}
    };
    CHECK(na_session_store_delete(path));
    na_session_record_t record;
    CHECK(!na_session_store_read(path, &config, &record));
    CHECK(na_session_store_write(path, &session, &config));
    ++config.revision;
    CHECK(na_session_store_write(path, &session, &config));
    CHECK(na_session_store_read(path, &config, &record));
    CHECK(record.revision == 19 && record.saved_at > 0);
    CHECK(strcmp(record.session.ticket, session.ticket) == 0);
    const na_link_t* link = &record.session.link;
    CHECK(strcmp(link->ipv4, session.link.ipv4) == 0 && strcmp(link->mac, session.link.mac) == 0 &&
          strcmp(link->gateway, session.link.gateway) == 0 &&
          strcmp(link->host_name, session.link.host_name) == 0 &&
          link->interface_index == session.link.interface_index &&
          strcmp(link->ipv6, session.link.ipv6) == 0);
    check_url(&record.session.term, &session.term);
    check_url(&record.session.keep, &session.keep);
    check_url(&record.session.state, &session.state);
    check_url(&record.session.portal_base, &session.portal_base);
    CHECK(na_session_store_delete(path));
    CHECK(!na_session_store_read(path, &config, &record));
    CHECK(na_session_store_delete(path));
}

static void session_trust(void)
{
    const char* path = "session-trust.json";
    struct na_config config = {.portal = "Portal.Example", .portal_port = 10001, .revision = 19,
                               .selected_account_id = "first", .username = "fixture-user", .client_id = "client"};
    const na_session_t session = {
        .ticket = "aabbccddeeff00112233445566778899",
        .link = {.ipv4 = "192.0.2.20"},
        .portal_base = {.host = "portal.example", .port = 10001, .target = "/root/"},
        .term = {.host = "portal.example", .port = 10001, .target = "/root/term.cgi"},
        .keep = {.host = "portal.example", .port = 10001, .target = "/root/keep.cgi"},
        .state = {.host = "portal.example", .port = 10001, .target = "/root/state.cgi"}
    };
    na_session_record_t record;
    CHECK(na_session_store_write(path, &session, &config));
    CHECK(na_session_store_read(path, &config, &record));
    ++config.portal_port;
    CHECK(!na_session_store_read(path, &config, &record));
    --config.portal_port;
    strcpy(config.portal, "other.example");
    CHECK(!na_session_store_read(path, &config, &record));
    strcpy(config.portal, "portal.example");
    strcpy(config.username, "different-user");
    CHECK(!na_session_store_read(path, &config, &record));
    strcpy(config.username, "fixture-user");
    ++config.revision;
    CHECK(na_session_store_read(path, &config, &record));

    char* raw;
    size_t len;
    CHECK(na_pf_file_read(path, 32768, &raw, &len));
    char* state = strstr(raw, "\"state\":{\"host\":\"portal.example\",\"port\":10001");
    CHECK(state != NULL);
    char* port = strstr(state, "10001");
    CHECK(port != NULL);
    port[4] = '2';
    CHECK(na_pf_file_replace(path, raw, len));
    free(raw);
    CHECK(!na_session_store_read(path, &config, &record));
    CHECK(na_session_store_delete(path));
}

static void check_user_acl(void)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL acl = NULL;
    CHECK(GetNamedSecurityInfoW(L"session-acl.json", SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, &acl, NULL, &descriptor) == ERROR_SUCCESS);
    SECURITY_DESCRIPTOR_CONTROL flags;
    DWORD revision;
    CHECK(GetSecurityDescriptorControl(descriptor, &flags, &revision));
    CHECK((flags & SE_DACL_PROTECTED) != 0 && acl != NULL && acl->AceCount == 1);
    ACCESS_ALLOWED_ACE* ace;
    CHECK(GetAce(acl, 0, (void**)&ace) && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE);
    HANDLE token;
    DWORD size = 0;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(!GetTokenInformation(token, TokenUser, NULL, 0, &size) && size > 0);
    TOKEN_USER* user = malloc(size);
    CHECK(user != NULL && GetTokenInformation(token, TokenUser, user, size, &size));
    CHECK(EqualSid(&ace->SidStart, user->User.Sid));
    free(user);
    CHECK(CloseHandle(token));
    LocalFree(descriptor);
}

static void session_acl(void)
{
    const char* path = "session-acl.json";
    CHECK(na_pf_file_delete(path));
    CHECK(na_pf_file_replace_private(path, "private", 7));
    check_user_acl();
    CHECK(na_pf_file_delete(path));
    CHECK(na_pf_file_create(path, "old", 3));
    CHECK(na_pf_file_replace_private(path, "private", 7));
    check_user_acl();
    CHECK(na_pf_file_delete(path));
}

#ifdef NA_TEST_REPLACE_WRAP
static DWORD replace_fault;
static bool edit_on_replace;
static bool lock_backup_on_fault;
static DWORD release_backup_ms;
static HANDLE locked_backup;
static HANDLE unlock_backup_thread;
static const wchar_t* edit_source_path;
static const wchar_t* edit_displaced_path;
static unsigned replace_calls;

extern BOOL (WINAPI* __real___imp_ReplaceFileW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPVOID, LPVOID);

static DWORD WINAPI release_target_delayed(void* ctx)
{
    Sleep(release_backup_ms);
    return CloseHandle(ctx) ? 0 : 1;
}

static BOOL WINAPI inject_replace(LPCWSTR path, LPCWSTR stage, LPCWSTR backup, DWORD flags, LPVOID a, LPVOID b)
{
    ++replace_calls;
    if (edit_on_replace) {
        edit_on_replace = false;
        const wchar_t* displaced = edit_displaced_path != NULL ? edit_displaced_path : L"p3-atomic-displaced.json";
        const wchar_t* source = edit_source_path != NULL ? edit_source_path : L"p3-atomic-edit.json";
        CHECK(MoveFileExW(path, displaced, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH));
        CHECK(MoveFileExW(source, path, MOVEFILE_WRITE_THROUGH));
    }
    if (replace_fault == ERROR_SUCCESS) return __real___imp_ReplaceFileW(path, stage, backup, flags, a, b);
    CHECK(backup != NULL && wcsstr(backup, L".na-tmp-") != NULL);
    const DWORD error = replace_fault;
    replace_fault = ERROR_SUCCESS;
    if (error == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2) {
        CHECK(MoveFileExW(path, backup, MOVEFILE_WRITE_THROUGH));
        if (lock_backup_on_fault) {
            lock_backup_on_fault = false;
            locked_backup = CreateFileW(backup, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(locked_backup != INVALID_HANDLE_VALUE);
            if (release_backup_ms != 0) {
                unlock_backup_thread = CreateThread(NULL, 0, release_target_delayed, locked_backup, 0, NULL);
                CHECK(unlock_backup_thread != NULL);
            }
        }
    }
    if (error == ERROR_SHARING_VIOLATION) {
        /* Reproduce a sharing failure on the already-staged file. */
        HANDLE antivirus = CreateFileW(stage, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(antivirus != INVALID_HANDLE_VALUE);
        CHECK(!__real___imp_ReplaceFileW(path, stage, backup, flags, a, b));
        CHECK(CloseHandle(antivirus));
    }
    if (error == ERROR_ACCESS_DENIED) {
        const BOOL ok = __real___imp_ReplaceFileW(path, stage, backup, flags, a, b);
        CHECK(ok);
        locked_backup = CreateFileW(backup, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(locked_backup != INVALID_HANDLE_VALUE);
        return ok;
    }
    SetLastError(error);
    return FALSE;
}

BOOL (WINAPI* __wrap___imp_ReplaceFileW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPVOID, LPVOID) = inject_replace;

static void check_file_text(const char* path, const char* expected)
{
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(path, 100, &raw, &len));
    CHECK(len == strlen(expected) && memcmp(raw, expected, len) == 0);
    free(raw);
}

static void check_atomic_text(const char* expected)
{
    check_file_text("p3-atomic-recovery.json", expected);
}

static DWORD WINAPI release_target(void* ctx)
{
    Sleep(25);
    return CloseHandle(ctx) ? 0 : 1;
}

static void replace_recovery(void)
{
    const char* path = "p3-atomic-recovery.json";
    CHECK(na_pf_file_replace(path, "old", 3));
    replace_fault = ERROR_UNABLE_TO_MOVE_REPLACEMENT_2;
    CHECK(na_pf_file_replace_if(path, "new", 3, "old", 3) == NA_PF_FILE_ERROR);
    check_atomic_text("old");
    replace_fault = ERROR_UNABLE_TO_MOVE_REPLACEMENT;
    CHECK(na_pf_file_replace_if(path, "new", 3, "old", 3) == NA_PF_REPLACED);
    check_atomic_text("new");
    HANDLE locked_target = CreateFileW(L"p3-atomic-recovery.json", GENERIC_READ, 0, NULL,
                                       OPEN_EXISTING, 0, NULL);
    CHECK(locked_target != INVALID_HANDLE_VALUE);
    HANDLE unlock = CreateThread(NULL, 0, release_target, locked_target, 0, NULL);
    CHECK(unlock != NULL);
    CHECK(na_pf_file_replace_if(path, "next", 4, "new", 3) == NA_PF_REPLACED);
    CHECK(WaitForSingleObject(unlock, 1000) == WAIT_OBJECT_0 && CloseHandle(unlock));
    check_atomic_text("next");
    replace_calls = 0;
    replace_fault = ERROR_SHARING_VIOLATION;
    CHECK(na_pf_file_replace_if(path, "old", 3, "next", 4) == NA_PF_REPLACED && replace_calls == 2);
    check_atomic_text("old");
    CHECK(na_pf_file_replace("p3-atomic-edit.json", "external", 8));
    edit_on_replace = true;
    CHECK(na_pf_file_replace_if(path, "new", 3, "old", 3) == NA_PF_CHANGED);
    check_atomic_text("external");
    CHECK(na_pf_file_replace("p3-atomic-edit.json", "external", 8));
    edit_on_replace = true;
    CHECK(na_pf_file_replace_if(path, "new", 3, "external", 8) == NA_PF_REPLACED);
    check_atomic_text("new");
    replace_fault = ERROR_ACCESS_DENIED;
    CHECK(!na_pf_file_replace(path, "old", 3));
    check_atomic_text("old");
    CHECK(CloseHandle(locked_backup));
    WIN32_FIND_DATAW data;
    HANDLE finder = FindFirstFileW(L"p3-atomic-recovery.json.na-tmp-*.bak", &data);
    CHECK(finder != INVALID_HANDLE_VALUE);
    CHECK(DeleteFileW(data.cFileName));
    CHECK(!FindNextFileW(finder, &data) && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(finder));
    CHECK(na_pf_file_delete("p3-atomic-displaced.json"));
    CHECK(na_pf_file_delete(path));
}

static void expect_single_backup(const wchar_t* pattern, const char* expected_text)
{
    WIN32_FIND_DATAW data;
    HANDLE finder = FindFirstFileW(pattern, &data);
    CHECK(finder != INVALID_HANDLE_VALUE);
    char backup_name[260];
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, data.cFileName, -1,
                                      backup_name, (int)sizeof(backup_name), NULL, NULL);
    CHECK(n > 0);
    check_file_text(backup_name, expected_text);
    CHECK(DeleteFileW(data.cFileName));
    CHECK(!FindNextFileW(finder, &data) && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(finder));
}

static void replace_recovery_cas(void)
{
    const char* path = "p3-cas-recovery.json";
    /* Persistent backup lock in CAS mode must not install staged temp; rescue restores old bytes and keeps backup. */
    CHECK(na_pf_file_replace(path, "old", 3));
    replace_fault = ERROR_UNABLE_TO_MOVE_REPLACEMENT_2;
    lock_backup_on_fault = true;
    release_backup_ms = 0;
    CHECK(na_pf_file_replace_if(path, "new", 3, "old", 3) == NA_PF_FILE_ERROR);
    check_file_text(path, "old");
    CHECK(CloseHandle(locked_backup));
    locked_backup = INVALID_HANDLE_VALUE;
    expect_single_backup(L"p3-cas-recovery.json.na-tmp-*.bak", "old");
    WIN32_FIND_DATAW leftover;
    CHECK(FindFirstFileW(L"p3-cas-recovery.json.na-tmp-*", &leftover) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_FILE_NOT_FOUND);

    /* Transient backup lock with a concurrent edit must retry backup move and preserve the concurrent edit. */
    CHECK(na_pf_file_replace("p3-cas-edit.json", "external", 8));
    edit_source_path = L"p3-cas-edit.json";
    edit_displaced_path = L"p3-cas-displaced.json";
    edit_on_replace = true;
    replace_fault = ERROR_UNABLE_TO_MOVE_REPLACEMENT_2;
    lock_backup_on_fault = true;
    release_backup_ms = 15;
    CHECK(na_pf_file_replace_if(path, "new", 3, "old", 3) == NA_PF_FILE_ERROR);
    CHECK(WaitForSingleObject(unlock_backup_thread, 1000) == WAIT_OBJECT_0 && CloseHandle(unlock_backup_thread));
    unlock_backup_thread = NULL;
    locked_backup = INVALID_HANDLE_VALUE;
    edit_source_path = edit_displaced_path = NULL;
    check_file_text(path, "external");
    CHECK(FindFirstFileW(L"p3-cas-recovery.json.na-tmp-*", &leftover) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_FILE_NOT_FOUND);

    /* Non-CAS write may install temp after backup retries fail, and must preserve backup. */
    CHECK(na_pf_file_replace(path, "old", 3));
    replace_fault = ERROR_UNABLE_TO_MOVE_REPLACEMENT_2;
    lock_backup_on_fault = true;
    release_backup_ms = 0;
    CHECK(!na_pf_file_replace(path, "new", 3));
    check_file_text(path, "new");
    CHECK(CloseHandle(locked_backup));
    locked_backup = INVALID_HANDLE_VALUE;
    expect_single_backup(L"p3-cas-recovery.json.na-tmp-*.bak", "old");
    CHECK(na_pf_file_delete("p3-cas-displaced.json"));
    CHECK(na_pf_file_delete(path));
}
#endif

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (!strcmp(argv[1], "json")) json();
    else if (!strcmp(argv[1], "config")) config();
    else if (!strcmp(argv[1], "platform_log")) platform_log();
    else if (!strcmp(argv[1], "session_persist")) session_persist();
    else if (!strcmp(argv[1], "session_trust")) session_trust();
    else if (!strcmp(argv[1], "session_acl")) session_acl();
#ifdef NA_TEST_REPLACE_WRAP
    else if (!strcmp(argv[1], "replace_recovery")) replace_recovery();
    else if (!strcmp(argv[1], "replace_recovery_cas")) replace_recovery_cas();
#endif
    else CHECK(0);
    return EXIT_SUCCESS;
}
