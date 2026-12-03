#include "protocol/protocol.h"

void na_local_time_from_ms(uint64_t uptime_ms, char out[10])
{
    uint64_t value = (uptime_ms / 64000) * 9 + (uptime_ms % 64000) * 9 / 64000;
    for (unsigned i = 9; i > 0; --i) {
        out[i - 1] = (char)(0x30 + (value & 0x3f));
        value >>= 6;
    }
    out[9] = '\0';
}
