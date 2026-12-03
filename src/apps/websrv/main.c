#include <windows.h>

#include "adapter_win32.h"
#include "platform_if/platform.h"
#include "websrv.h"
#include "win32_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define TICK_MS 50u

static volatile LONG stopping;

static BOOL WINAPI stop_on_signal(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
    InterlockedExchange(&stopping, 1);
    return TRUE;
}

static void poll_waiting_http(void* ctx)
{
    na_web_t* app = ctx;
    na_http_server_poll(app->server);
    na_engine_report_status(&app->engine);
}

static uint64_t monotonic(void* ctx)
{
    (void)ctx;
    return na_pf_monotonic_ms();
}

static bool select_link(void* ctx, const char* advertised_ipv4, na_link_t* out)
{
    (void)ctx;
    return na_win32_select_adapter(advertised_ipv4, out);
}

static void usage(FILE* out)
{
    fputs("Usage: ESNetauth_Hunan_web [<config>] [--portal <directory>] [--probe-url <http-url>]\n"
          "Defaults: ./config.json, embedded portal, http://localhost:8888. Ctrl+C stops the service.\n", out);
}

static void print_web_address(uint16_t port)
{
    char line[180];
    snprintf(line, sizeof(line), "网页控制台： http://127.0.0.1:%u/  http://localhost:%u/  （Ctrl+C 退出）",
             (unsigned)port, (unsigned)port);
    na_win32_console_line(line);
}

static void print_portal_source(const wchar_t* root)
{
    if (root != NULL) {
        const DWORD attrs = GetFileAttributesW(root);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            na_win32_console_path("磁盘目录：", root);
            return;
        }
        na_win32_console_path("警告：前端目录不存在或不可用，正在使用内嵌资源。指定目录：", root);
    }
    na_win32_console_line("前端资源：内嵌");
}

static void poll_self_check(void* ctx)
{
    na_http_server_poll(ctx);
}

static void self_check(na_http_server_t* server)
{
    const na_url_t url = {.host = "127.0.0.1", .port = na_http_server_port(server), .target = "/"};
    na_http_get_response_t response;
    const uint64_t started = na_pf_monotonic_ms();
    /* The TCP waits let this same thread accept and answer the self-check. */
    na_win32_set_wait_pump(poll_self_check, server, 1u);
    const na_http_io_t result = na_http_get(&url, 1000u, &response);
    na_win32_set_wait_pump(NULL, NULL, 0);

    char line[200];
    const unsigned long long elapsed = (unsigned long long)(na_pf_monotonic_ms() - started);
    if (result == NA_HTTP_RECEIVED && response.status == 200) {
        snprintf(line, sizeof(line), "自检通过：GET / 返回 200（%llu ms）", elapsed);
    } else {
        char reason[80];
        if (result == NA_HTTP_RECEIVED) snprintf(reason, sizeof(reason), "GET / 返回 %ld", response.status);
        else snprintf(reason, sizeof(reason), "%s", result == NA_HTTP_TIMEOUT ? "GET / 请求超时" : "本机 HTTP 连接或响应失败");
        snprintf(line, sizeof(line), "自检失败：%s；请检查防火墙/代理/端口占用", reason);
    }
    na_win32_console_line(line);
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && wcscmp(argv[1], L"--help") == 0) {
        usage(stdout);
        return 0;
    }
    const wchar_t* config = NULL;
    const wchar_t* root = NULL;
    const wchar_t* probe = NULL;
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--portal") == 0 && root == NULL && i + 1 < argc) root = argv[++i];
        else if (wcscmp(argv[i], L"--probe-url") == 0 && probe == NULL && i + 1 < argc) probe = argv[++i];
        else if (config == NULL && argv[i][0] != L'-') config = argv[i];
        else {
            usage(stderr);
            return 2;
        }
    }

    if (config == NULL) config = L"config.json";
    char* config_path = na_win32_utf8(config);
    char* portal_root = root != NULL ? na_win32_utf8(root) : NULL;
    char* probe_url = probe != NULL ? na_win32_utf8(probe) : NULL;
    na_url_t url;
    const bool valid = config_path != NULL && (root == NULL || portal_root != NULL) &&
        (probe == NULL || probe_url != NULL) && na_url_parse(probe != NULL ? probe_url : NA_DEFAULT_PROBE_URL, NULL, &url);
    free(probe_url);
    int result = 1;
    na_web_t* app = NULL;
    if (!valid) {
        fputs("Invalid paths or probe URL\n", stderr);
        result = 2;
    } else {
        app = calloc(1, sizeof(*app));
        const na_flow_t flow = {
            .transport = &na_default_transport, .clock = monotonic, .select_link = select_link,
            .resolve_interface = na_win32_resolve_interface
        };
        if (app == NULL || !na_web_init(app, NULL, config_path, portal_root, &flow, &url)) {
            na_win32_console_path("无法启动本机 Web 服务。配置文件：", config);
            na_win32_console_line("若端口绑定失败，请修改配置文件（默认 config.json）中的 web_port 后重试。");
        } else if (!SetConsoleCtrlHandler(stop_on_signal, TRUE)) {
            fputs("Could not install the console stop handler\n", stderr);
        } else {
            uint16_t port = na_http_server_port(app->server);
            na_win32_console_line("ESNetauth_Hunan v" NA_VERSION);
            na_win32_console_path("配置文件: ", config);
            print_portal_source(root);
            self_check(app->server);
            print_web_address(port);
            na_win32_set_wait_pump(poll_waiting_http, app, TICK_MS);
            while (InterlockedCompareExchange(&stopping, 0, 0) == 0) {
                const uint64_t tick = na_pf_monotonic_ms();
                na_http_server_poll(app->server);
                na_web_tick(app);
                if (port != na_http_server_port(app->server)) {
                    port = na_http_server_port(app->server);
                    print_web_address(port);
                }
                const uint64_t now = na_pf_monotonic_ms();
                if (now - tick < TICK_MS) na_pf_sleep_ms((uint32_t)(TICK_MS - (now - tick)));
            }
            na_win32_set_wait_pump(NULL, NULL, 0);
            na_win32_console_line("正在注销...");
            na_engine_command(&app->engine, NA_COMMAND_STOP);
            na_engine_step(&app->engine);
            result = app->engine.term_status == NA_TERM_UNCONFIRMED ? 1 : 0;
            SetConsoleCtrlHandler(stop_on_signal, FALSE);
        }
    }

    if (app != NULL) na_http_server_close(app->server);
    free(app != NULL ? app->saved_text : NULL);
    if (app != NULL && app->session_owner != NULL) CloseHandle(app->session_owner);
    free(app != NULL ? app->session_path : NULL);
    free(app);
    free(portal_root);
    free(config_path);
    return result;
}
