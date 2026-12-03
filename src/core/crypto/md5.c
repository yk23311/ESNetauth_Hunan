#include "crypto/crypto.h"

#include <string.h>

static uint32_t rotate_left(uint32_t x, unsigned bits)
{
    return (x << bits) | (x >> (32 - bits));
}

static void transform(uint32_t state[4], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };
    static const unsigned shift[4][4] = {{7, 12, 17, 22}, {5, 9, 14, 20},
                                         {4, 11, 16, 23}, {6, 10, 15, 21}};
    uint32_t word[16];
    for (unsigned i = 0; i < 16; ++i) {
        const uint8_t* p = block + 4 * i;
        word[i] = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t f;
        unsigned j;
        if (i < 16) {
            f = (b & c) | (~b & d);
            j = i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            j = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            j = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | ~d);
            j = (7 * i) % 16;
        }
        const uint32_t next = b + rotate_left(a + f + k[i] + word[j], shift[i / 16][i % 4]);
        a = d;
        d = c;
        c = b;
        b = next;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

void na_md5_hex(const void* data, size_t len, char out_lower_hex[33])
{
    static const char hex[] = "0123456789abcdef";
    uint32_t state[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    const uint8_t* cursor = data;
    const uint64_t bits = (uint64_t)len * 8;
    while (len >= 64) {
        transform(state, cursor);
        cursor += 64;
        len -= 64;
    }
    uint8_t tail[128] = {0};
    if (len != 0) memcpy(tail, cursor, len);
    tail[len] = 0x80;
    const size_t final_size = len < 56 ? 64 : 128;
    for (unsigned i = 0; i < 8; ++i) tail[final_size - 8 + i] = (uint8_t)(bits >> (8 * i));
    transform(state, tail);
    if (final_size == 128) transform(state, tail + 64);
    for (unsigned i = 0; i < 16; ++i) {
        const uint8_t byte = (uint8_t)(state[i / 4] >> (8 * (i % 4)));
        out_lower_hex[2 * i] = hex[byte >> 4];
        out_lower_hex[2 * i + 1] = hex[byte & 15];
    }
    out_lower_hex[32] = '\0';
}
