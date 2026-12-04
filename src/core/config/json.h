#ifndef NA_JSON_H
#define NA_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct na_json na_json_t;
na_json_t* na_json_parse(const char* text, char* err, size_t cap);
void na_json_free(na_json_t*);
const na_json_t* na_json_get(const na_json_t* obj, const char* key);
/* A C string cannot represent embedded NULs, so those strings return NULL. */
const char* na_json_str(const na_json_t* v);
bool na_json_bool(const na_json_t* v, bool fallback);

bool na_json_is_object(const na_json_t* v);
bool na_json_is_array(const na_json_t* v);
bool na_json_is_bool(const na_json_t* v);
const na_json_t* na_json_at(const na_json_t* arr, size_t index);
bool na_json_int(const na_json_t* v, long* out);
bool na_json_uint64(const na_json_t* v, uint64_t* out);
/* Returns a malloc-owned JSON string token, including the quotation marks. */
char* na_json_quote(const char* text);
/* Uses the original input to preserve the other fields and formatting. */
char* na_json_patch_string(const na_json_t* obj, const char* source, const char* key, const char* value);
/* Replaces a member and its delimiter with spaces to preserve parsed offsets. */
void na_json_clear_member(const na_json_t* obj, char* source, const char* key);

typedef struct {
    char* data;
    size_t len;
    size_t capacity;
    bool failed;
} na_json_writer_t;

/* Initialize to zero. An allocation or formatting failure is sticky. */
void na_json_write(na_json_writer_t* writer, const char* format, ...);
void na_json_write_string(na_json_writer_t* writer, const char* text);
/* Appends existing object members except for fields excluded by the caller. */
void na_json_write_extra(na_json_writer_t* writer, const na_json_t* object, const char* source,
                         const char* const* known, size_t count);
/* Returns the heap buffer, or NULL on failure, and resets writer. */
char* na_json_finish(na_json_writer_t* writer);

#endif
