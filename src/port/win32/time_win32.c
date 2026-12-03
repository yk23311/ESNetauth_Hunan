#include <windows.h>
#include <bcrypt.h>

#include "platform_if/platform.h"

#include <limits.h>

uint64_t na_pf_monotonic_ms(void)
{
    return GetTickCount64();
}

bool na_pf_wall_time(time_t* out)
{
    if (out == NULL) return false;
    *out = time(NULL);
    return *out != (time_t)-1;
}

void na_pf_sleep_ms(uint32_t ms)
{
    if (ms == INFINITE) {
        Sleep(INFINITE - 1);
        ms = 1;
    }
    Sleep(ms);
}

bool na_pf_random(void* data, size_t len)
{
    if (len == 0) return true;
    return data != NULL && len <= ULONG_MAX &&
           BCryptGenRandom(NULL, data, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
