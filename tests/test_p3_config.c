#include "config/config.h"
#include "platform_if/platform.h"
#include "test.h"

static const char path[] = "p3-config-accounts.json";

static void put(const char* text)
{
    CHECK(na_pf_file_replace(path, text, strlen(text)));
}

int main(void)
{
    char error[256];
    struct na_config cfg;
    put("{\"username\":\"old\",\"password\":\"legacy\",\"province\":\"hunan\",\"web_port\":12345}");
    CHECK(na_config_load(path, &cfg, error, sizeof(error)));
    CHECK(cfg.account_count == 1 && strcmp(cfg.selected_account_id, cfg.accounts[0].id) == 0);
    CHECK(strcmp(cfg.accounts[0].username, "old") == 0 && cfg.accounts[0].password_set);
    CHECK(strcmp(cfg.province, "hunan") == 0 && cfg.web_port == 12345);
    put("{\"revision\":7,\"client_id\":\"existing-id\",\"selected_account_id\":\"b\",\"channel\":null,\"accounts\":["
        "{\"id\":\"a\",\"username\":\"first\",\"password\":\"one\",\"channel\":\"ios\"},"
        "{\"id\":\"b\",\"username\":\"second\",\"password\":\"two\",\"channel\":{\"obsolete\":true},\"province\":\"guangdong\"}]}");
    CHECK(na_config_load(path, &cfg, error, sizeof(error)));
    CHECK(cfg.account_count == 2 && cfg.revision == 7 && cfg.web_port == 8888);
    CHECK(strcmp(cfg.username, "second") == 0 && strcmp(cfg.password, "two") == 0);
    ++cfg.revision;
    CHECK(na_config_save_revision(path, &cfg, 7) == NA_CONFIG_SAVED);
    CHECK(na_config_load(path, &cfg, error, sizeof(error)));
    CHECK(strcmp(cfg.accounts[0].password, "one") == 0 && cfg.accounts[1].password_set);
    CHECK(cfg.revision == 8 && strcmp(cfg.client_id, "existing-id") == 0);
    CHECK(strcmp(cfg.selected_account_id, "b") == 0 && strcmp(cfg.province, "guangdong") == 0);
    char* raw;
    size_t len;
    CHECK(na_pf_file_read(path, 4096, &raw, &len));
    CHECK(strstr(raw, "\"channel\"") == NULL);
    free(raw);

    put("{\"_revision\":10,\"accounts\":[{\"_id\":\"legacy-a\",\"channel\":3},"
        "{\"_id\":\"legacy-b\",\"channel\":5}]}");
    CHECK(na_config_load(path, &cfg, error, sizeof(error)));
    CHECK(cfg.revision == 10 && strcmp(cfg.selected_account_id, "legacy-a") == 0);
    CHECK(cfg.account_count == 2 && strcmp(cfg.accounts[1].id, "legacy-b") == 0);
    CHECK(na_pf_file_read(path, 4096, &raw, &len));
    CHECK(strstr(raw, "\"channel\"") == NULL);
    free(raw);

    put("{\"accounts\":[{\"id\":\"a\"},{\"id\":\"a\"}]}");
    CHECK(!na_config_load(path, &cfg, error, sizeof(error)));
    put("{\"channel\":null,\"accounts\":[{\"channel\":\"dos\",\"username\":\"only\"},{\"channel\":[]}] }");
    CHECK(na_config_load(path, &cfg, error, sizeof(error)) && error[0] == '\0');
    CHECK(cfg.account_count == 2 && strcmp(cfg.username, "only") == 0);
    CHECK(na_config_load(path, &cfg, error, sizeof(error)));
    CHECK(na_pf_file_read(path, 4096, &raw, &len));
    CHECK(strstr(raw, "\"channel\"") == NULL);
    free(raw);
    put("{\"accounts\":[{\"province\":\"beijing\"}]}");
    CHECK(!na_config_load(path, &cfg, error, sizeof(error)));
    remove(path);
    return EXIT_SUCCESS;
}
