#include <windows.h>

#include "win32_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void na_win32_console_line(const char* message)
{
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (GetConsoleMode(output, &mode)) {
        wchar_t* wide = na_win32_wide(message);
        DWORD written;
        const BOOL ok = wide != NULL && WriteConsoleW(output, wide, (DWORD)wcslen(wide), &written, NULL);
        free(wide);
        if (ok) {
            WriteConsoleW(output, L"\r\n", 2, &written, NULL);
            return;
        }
    }
    puts(message);
    fflush(stdout);
}

void na_win32_console_path(const char* label, const wchar_t* path)
{
    wchar_t* full = na_win32_absolute_path(path);
    char* utf8 = na_win32_utf8(full != NULL ? full : path);
    free(full);
    const char* value = utf8 != NULL ? utf8 : "无法读取路径";
    const size_t size = strlen(label) + strlen(value) + 1;
    char* message = malloc(size);
    if (message != NULL) {
        snprintf(message, size, "%s%s", label, value);
        na_win32_console_line(message);
        free(message);
    }
    free(utf8);
}
