#include <winsock2.h>
#include <windows.h>
#include <ipifcons.h>
#include <wchar.h>

#include "adapter_win32.h"
#include "stub_server.h"
#include "test.h"
#include "win32_internal.h"

static void adapter_rank(void)
{
    na_adapter_t adapter = {
        .name = "Ethernet", .description = "USB network", .type = IF_TYPE_ETHERNET_CSMACD, .up = true,
        .hardware_interface = true, .connector_present = true,
        .link = {.ipv4 = "192.0.2.10", .gateway = "192.0.2.1", .mac = "001122334455", .interface_index = 1}
    };
    const unsigned wired = na_win32_adapter_rank(&adapter);
    CHECK(wired > 0);
    adapter.type = IF_TYPE_IEEE80211;
    const unsigned wifi = na_win32_adapter_rank(&adapter);
    CHECK(wifi > 0);
    adapter.link.gateway[0] = '\0';
    CHECK(wifi > na_win32_adapter_rank(&adapter) && na_win32_adapter_rank(&adapter) > 0);

    static const char* const rejected[] = {
        "Meta Tunnel", "VPN", "WinTun", "tap-Windows", "校园隧道",
        "Proxy TUN Adapter", "WireGuard adapter", "雪莲", "雪莲虚拟网卡", "我的雪莲网卡", "Clash", "mihomo-tun"
    };
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
        strcpy(adapter.description, rejected[i]);
        CHECK(na_win32_adapter_rank(&adapter) == 0);
        strcpy(adapter.name, rejected[i]);
        strcpy(adapter.description, "USB network");
        CHECK(na_win32_adapter_rank(&adapter) == 0);
        strcpy(adapter.name, "Ethernet");
    }
    strcpy(adapter.name, "Tapo span");
    strcpy(adapter.description, "VPNless");
    CHECK(na_win32_adapter_rank(&adapter) > 0);
    adapter.hardware_interface = false;
    CHECK(na_win32_adapter_rank(&adapter) == 0);
    adapter.hardware_interface = true;
    adapter.connector_present = false;
    CHECK(na_win32_adapter_rank(&adapter) == 0);
    adapter.connector_present = true;
    adapter.type = IF_TYPE_SOFTWARE_LOOPBACK;
    CHECK(na_win32_adapter_rank(&adapter) == 0);
    adapter.type = IF_TYPE_ETHERNET_CSMACD;
    strcpy(adapter.link.ipv4, "127.0.0.1");
    CHECK(na_win32_adapter_rank(&adapter) == 0);
}

static void console_once(const wchar_t* host)
{
    const struct stub_reply reply = {
        .method_target = "GET /generate_204 ",
        .response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/index.cgi\r\n\r\n"
    };
    uint16_t port;
    struct stub_server* server = stub_start(&reply, 1, &port);

    SECURITY_ATTRIBUTES inherit = {.nLength = sizeof(inherit), .bInheritHandle = TRUE};
    HANDLE read_output, write_output;
    CHECK(CreatePipe(&read_output, &write_output, &inherit, 0));
    CHECK(SetHandleInformation(read_output, HANDLE_FLAG_INHERIT, 0));
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ, &inherit, OPEN_EXISTING, 0, NULL);
    CHECK(input != INVALID_HANDLE_VALUE);
    STARTUPINFOW si = {
        .cb = sizeof(si), .dwFlags = STARTF_USESTDHANDLES,
        .hStdOutput = write_output, .hStdError = write_output, .hStdInput = input
    };
    PROCESS_INFORMATION pi;
    wchar_t command[192];
    CHECK(swprintf(command, sizeof(command) / sizeof(*command),
                   L".\\ESNetauth_Hunan.exe once --probe-url http://%ls:%u/generate_204",
                   host, (unsigned)port) > 0);
    CHECK(CreateProcessW(NULL, command, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
    CloseHandle(write_output);
    CloseHandle(input);
    CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
    DWORD exit_code;
    CHECK(GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    char output[512];
    DWORD n = 0;
    CHECK(ReadFile(read_output, output, sizeof(output) - 1, &n, NULL));
    output[n] = '\0';
    CHECK(strstr(output, "Authentication required") != NULL);
    CloseHandle(read_output);
    stub_finish(server);
}

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    if (strcmp(argv[1], "adapter_rank") == 0) adapter_rank();
    else if (strcmp(argv[1], "console_once") == 0) {
        CHECK(na_win32_is_loopback_host("0:0:0:0:0:0:0:1"));
        CHECK(!na_win32_is_loopback_host("192.0.2.1"));
        console_once(L"127.0.0.1");
        console_once(L"localhost");
    }
    else CHECK(0);
    return EXIT_SUCCESS;
}
