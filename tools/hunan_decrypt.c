#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <hex-file>\n", argv[0]); return 2; }
    FILE* f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 1; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char* raw = malloc((size_t)n + 1);
    if (fread(raw, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(raw); return 1; }
    fclose(f); raw[n] = 0;
    char* hex = malloc((size_t)n + 1); size_t k = 0;
    for (long i = 0; i < n; ++i) {
        char c = raw[i];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) hex[k++] = c;
    }
    hex[k] = 0; free(raw);
    size_t out_len = 0;
    char* plain = na_hunan_decrypt_hex(hex, &out_len);
    free(hex);
    if (!plain) { fprintf(stderr, "decrypt failed\n"); return 1; }
    fwrite(plain, 1, out_len, stdout);
    if (out_len == 0 || plain[out_len - 1] != '\n') putchar('\n');
    free(plain);
    return 0;
}