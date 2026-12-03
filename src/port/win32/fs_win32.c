#include <windows.h>
#include <shlobj.h>

#include "platform_if/platform.h"
#include "win32_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

wchar_t* na_win32_wide(const char* text)
{
    if (text == NULL) return NULL;
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    wchar_t* wide = n > 0 && (size_t)n <= SIZE_MAX / sizeof(*wide) ? malloc((size_t)n * sizeof(*wide)) : NULL;
    if (wide != NULL && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, wide, n) == 0) {
        free(wide);
        wide = NULL;
    }
    return wide;
}

char* na_win32_utf8(const wchar_t* text)
{
    if (text == NULL) return NULL;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, NULL, 0, NULL, NULL);
    char* utf8 = n > 0 ? malloc((size_t)n) : NULL;
    if (utf8 != NULL && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, utf8, n, NULL, NULL) == 0) {
        free(utf8);
        utf8 = NULL;
    }
    return utf8;
}

static wchar_t* with_suffix(const wchar_t* path, const wchar_t* suffix)
{
    const size_t base_len = wcslen(path);
    const size_t suffix_len = wcslen(suffix);
    if (base_len >= SIZE_MAX / sizeof(wchar_t) - suffix_len) return NULL;
    wchar_t* result = malloc((base_len + suffix_len + 1) * sizeof(*result));
    if (result != NULL) {
        wmemcpy(result, path, base_len);
        wmemcpy(result + base_len, suffix, suffix_len + 1);
    }
    return result;
}

wchar_t* na_win32_absolute_path(const wchar_t* path)
{
    DWORD size = GetFullPathNameW(path, 0, NULL, NULL);
    wchar_t* full = size > 0 && size <= 32768 ? malloc((size_t)size * sizeof(*full)) : NULL;
    if (full != NULL) {
        const DWORD count = GetFullPathNameW(path, size, full, NULL);
        if (count == 0 || count >= size) {
            free(full);
            full = NULL;
        }
    }
    return full;
}

static HANDLE open_file_lock(const wchar_t* path)
{
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES | DELETE, 0, NULL, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return file;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_DISPOSITION_INFO dispose = {.DeleteFile = TRUE};
    if (GetFileInformationByHandle(file, &info) && info.nFileSizeHigh == 0 &&
        info.nFileSizeLow == 0 && info.nNumberOfLinks == 1 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        SetFileInformationByHandle(file, FileDispositionInfo, &dispose, sizeof(dispose))) return file;
    CloseHandle(file);
    SetLastError(ERROR_INVALID_DATA);
    return INVALID_HANDLE_VALUE;
}

void* na_win32_open_session_store(const wchar_t* config_path, char** path)
{
    *path = NULL;
    if (config_path == NULL) return NULL;
    wchar_t* full = na_win32_absolute_path(config_path);
    if (full == NULL) return NULL;

    wchar_t* slash = wcsrchr(full, L'\\');
    wchar_t* name = slash != NULL ? slash + 1 : full;
    size_t name_len = wcslen(name);
    while (name_len > 0 && (name[name_len - 1] == L'.' || name[name_len - 1] == L' ')) --name_len;
    static const wchar_t basename[] = L"session.json";
    HANDLE owner = INVALID_HANDLE_VALUE;
    name[name_len] = L'\0';
    if (_wcsicmp(name, basename) != 0 && _wcsicmp(name, L"session.json.na-owner") != 0 &&
        _wcsicmp(name, L"session.json.na-lock") != 0) {
        *name = L'\0';
        wchar_t* store = with_suffix(full, basename);
        wchar_t* lock = store != NULL ? with_suffix(store, L".na-owner") : NULL;
        char* utf8 = na_win32_utf8(store);
        if (lock != NULL && utf8 != NULL) owner = open_file_lock(lock);
        if (owner != INVALID_HANDLE_VALUE) *path = utf8;
        else free(utf8);
        free(lock);
        free(store);
    }
    free(full);
    return owner == INVALID_HANDLE_VALUE ? NULL : owner;
}

static HANDLE lock_path(const wchar_t* path)
{
    wchar_t* lock = with_suffix(path, L".na-lock");
    if (lock == NULL) return INVALID_HANDLE_VALUE;
    HANDLE handle = INVALID_HANDLE_VALUE;
    for (unsigned attempt = 0; attempt < 25; ++attempt) {
        handle = open_file_lock(lock);
        if (handle != INVALID_HANDLE_VALUE) break;
        const DWORD error = GetLastError();
        if (error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED && error != ERROR_DELETE_PENDING) {
            break;
        }
        Sleep(10);
    }
    free(lock);
    return handle;
}

static bool read_all(HANDLE file, void* out, size_t len)
{
    char* cursor = out;
    while (len != 0) {
        DWORD count;
        const DWORD request = len > 65536 ? 65536 : (DWORD)len;
        if (!ReadFile(file, cursor, request, &count, NULL) || count == 0) return false;
        cursor += count;
        len -= count;
    }
    return true;
}

static bool write_all(HANDLE file, const void* data, size_t len)
{
    const char* cursor = data;
    while (len != 0) {
        DWORD count;
        const DWORD request = len > 65536 ? 65536 : (DWORD)len;
        if (!WriteFile(file, cursor, request, &count, NULL) || count == 0) return false;
        cursor += count;
        len -= count;
    }
    return true;
}

static HANDLE open_read(const wchar_t* path)
{
    return CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
}

static bool read_file(HANDLE file, size_t limit, char** out, size_t* out_len)
{
    LARGE_INTEGER size;
    char* data = NULL;
    if (GetFileSizeEx(file, &size) && size.QuadPart >= 0 &&
        (uint64_t)size.QuadPart <= limit && (uint64_t)size.QuadPart < SIZE_MAX) {
        const size_t bytes = (size_t)size.QuadPart;
        data = malloc(bytes + 1);
        if (data != NULL && read_all(file, data, bytes)) {
            data[bytes] = '\0';
            *out = data;
            *out_len = bytes;
        } else {
            free(data);
        }
    }
    return *out != NULL;
}

bool na_pf_file_read(const char* path, size_t limit, char** out, size_t* out_len)
{
    if (out == NULL || out_len == NULL) return false;
    *out = NULL;
    *out_len = 0;
    wchar_t* wide = na_win32_wide(path);
    if (wide == NULL) return false;
    HANDLE file = open_read(wide);
    free(wide);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = read_file(file, limit, out, out_len);
    CloseHandle(file);
    return ok;
}

static wchar_t* resolved_path(HANDLE file)
{
    const DWORD size = GetFinalPathNameByHandleW(file, NULL, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    wchar_t* path = size > 0 && size <= 32768 ? malloc((size_t)size * sizeof(*path)) : NULL;
    if (path != NULL) {
        const DWORD len = GetFinalPathNameByHandleW(file, path, size, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (len == 0 || len >= size) {
            free(path);
            return NULL;
        }
    }
    return path;
}

static bool private_name(const wchar_t* name)
{
    if (_wcsnicmp(name, L"session.json", 12) == 0 &&
        (name[12] == L'\0' || name[12] == L'.')) return true;
    if (_wcsnicmp(name, L"config.json", 11) == 0 &&
        (name[11] == L'\0' || name[11] == L'.')) return true;
    if (_wcsnicmp(name, L"netauth.log", 11) == 0) return true;
    for (const wchar_t* dot = wcschr(name, L'.'); dot != NULL; dot = wcschr(dot + 1, L'.')) {
        if (_wcsnicmp(dot, L".na-tmp-", 8) == 0) return true;
    }
    return false;
}

static bool same_file(const BY_HANDLE_FILE_INFORMATION* a, const BY_HANDLE_FILE_INFORMATION* b)
{
    return a->dwVolumeSerialNumber == b->dwVolumeSerialNumber &&
           a->nFileIndexHigh == b->nFileIndexHigh && a->nFileIndexLow == b->nFileIndexLow;
}

static bool is_config_file(const char* config_path, const BY_HANDLE_FILE_INFORMATION* info)
{
    wchar_t* path = na_win32_wide(config_path);
    if (path == NULL) return false;
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(path);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION config;
    const bool match = GetFileInformationByHandle(file, &config) && same_file(info, &config);
    CloseHandle(file);
    return match;
}

static bool public_asset(HANDLE file, const wchar_t* root, const char* config_path)
{
    BY_HANDLE_FILE_INFORMATION info;
    /* A hard link can give a private file a second, public-looking name. */
    if (!GetFileInformationByHandle(file, &info) || info.nNumberOfLinks != 1 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || is_config_file(config_path, &info)) {
        return false;
    }
    wchar_t* path = resolved_path(file);
    if (path == NULL) return false;
    size_t len = wcslen(root);
    if (len != 0 && root[len - 1] == L'\\') --len;
    const wchar_t* name = wcsrchr(path, L'\\');
    const bool allowed = name != NULL && wcsncmp(path, root, len) == 0 &&
                         path[len] == L'\\' && !private_name(name + 1);
    free(path);
    return allowed;
}

bool na_pf_portal_read(const char* root, const char* asset, const char* config_path,
                       size_t limit, char** out, size_t* out_len)
{
    *out = NULL;
    *out_len = 0;
    wchar_t* wide = na_win32_wide(root);
    if (wide == NULL) return false;
    HANDLE dir = CreateFileW(wide, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wide);
    if (dir == INVALID_HANDLE_VALUE) return false;

    wchar_t* base = resolved_path(dir);
    wchar_t* relative = na_win32_wide(asset);
    for (wchar_t* p = relative; p != NULL && *p != L'\0'; ++p) if (*p == L'/') *p = L'\\';
    wchar_t* prefix = base != NULL ? with_suffix(base, L"\\") : NULL;
    wchar_t* path = prefix != NULL && relative != NULL ? with_suffix(prefix, relative) : NULL;
    bool ok = false;
    if (path != NULL) {
        HANDLE file = open_read(path);
        if (file != INVALID_HANDLE_VALUE) {
            ok = public_asset(file, base, config_path) && read_file(file, limit, out, out_len);
            CloseHandle(file);
        }
    }
    free(path);
    free(prefix);
    free(relative);
    free(base);
    CloseHandle(dir);
    return ok;
}


bool na_pf_file_create(const char* path, const void* data, size_t len)
{
    wchar_t* wide = na_win32_wide(path);
    if (wide == NULL) return false;
    HANDLE file = CreateFileW(wide, GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    free(wide);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, data, len) && FlushFileBuffers(file);
    if (!ok) {
        FILE_DISPOSITION_INFO remove_on_close = {.DeleteFile = TRUE};
        SetFileInformationByHandle(file, FileDispositionInfo, &remove_on_close, sizeof(remove_on_close));
    }
    return CloseHandle(file) && ok;
}

bool na_pf_file_info(const char* path, uint64_t* size, uint64_t* mtime)
{
    wchar_t* wide = na_win32_wide(path);
    if (wide == NULL) return false;
    WIN32_FILE_ATTRIBUTE_DATA attrs;
    const bool ok = GetFileAttributesExW(wide, GetFileExInfoStandard, &attrs) != 0;
    free(wide);
    if (!ok || (attrs.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        return false;
    }
    const uint64_t ticks = (uint64_t)attrs.ftLastWriteTime.dwHighDateTime << 32 |
                           attrs.ftLastWriteTime.dwLowDateTime;
    const uint64_t unix_offset = UINT64_C(116444736000000000);
    *size = (uint64_t)attrs.nFileSizeHigh << 32 | attrs.nFileSizeLow;
    *mtime = ticks >= unix_offset ? (ticks - unix_offset) / 10000000 : 0;
    return true;
}

static na_pf_replace_t compare_file(HANDLE file, const void* before, size_t len)
{
    if (file == INVALID_HANDLE_VALUE) return NA_PF_FILE_ERROR;
    LARGE_INTEGER size;
    na_pf_replace_t result = NA_PF_FILE_ERROR;
    if (GetFileSizeEx(file, &size)) {
        result = (uint64_t)size.QuadPart == len ? NA_PF_REPLACED : NA_PF_CHANGED;
        const char* cursor = before;
        char buffer[4096];
        while (result == NA_PF_REPLACED && len != 0) {
            const size_t chunk = len < sizeof(buffer) ? len : sizeof(buffer);
            if (!read_all(file, buffer, chunk)) result = NA_PF_FILE_ERROR;
            else if (memcmp(buffer, cursor, chunk) != 0) result = NA_PF_CHANGED;
            cursor += chunk;
            len -= chunk;
        }
    }
    return result;
}

#define REPLACE_ATTEMPTS 5u
#define REPLACE_DELAY_MS 15u

static bool sharing_error(DWORD error)
{
    return error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION ||
           error == ERROR_DELETE_PENDING;
}

static bool delete_temporary(const wchar_t* path)
{
    for (unsigned i = 0; i < REPLACE_ATTEMPTS; ++i) {
        if (DeleteFileW(path)) return true;
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) return true;
        if (!sharing_error(error)) break;
        if (i + 1 < REPLACE_ATTEMPTS) Sleep(REPLACE_DELAY_MS);
    }
    return false;
}

static bool user_security(SECURITY_DESCRIPTOR* sd, ACL* acl, DWORD acl_size)
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &len);
    TOKEN_USER* user = len != 0 ? malloc(len) : NULL;
    const bool ok = user != NULL && GetTokenInformation(token, TokenUser, user, len, &len) &&
        InitializeAcl(acl, acl_size, ACL_REVISION) &&
        AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, user->User.Sid) &&
        InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE) &&
        SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    free(user);
    CloseHandle(token);
    return ok;
}

static HANDLE create_stage(const wchar_t* temp, bool private)
{
    SECURITY_DESCRIPTOR sd;
    union {
        ACL acl;
        BYTE bytes[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    } dacl;
    SECURITY_ATTRIBUTES security = {.nLength = sizeof(security), .lpSecurityDescriptor = &sd};
    const bool secure = private && user_security(&sd, &dacl.acl, sizeof(dacl));
    HANDLE file = CreateFileW(temp, GENERIC_WRITE, 0, secure ? &security : NULL,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    const DWORD error = file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    if (secure && (error == ERROR_INVALID_SECURITY_DESCR || error == ERROR_INVALID_PARAMETER ||
                   error == ERROR_NOT_SUPPORTED || error == ERROR_ACCESS_DENIED)) {
        file = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    } else if (secure && file != INVALID_HANDLE_VALUE) {
        DWORD features;
        if (GetVolumeInformationByHandleW(file, NULL, 0, NULL, NULL, &features, NULL, 0) &&
            (features & FILE_PERSISTENT_ACLS) != 0) return file;
    }
    if (private && file != INVALID_HANDLE_VALUE) {
        static LONG reported;
        if (InterlockedExchange(&reported, 1) == 0) {
            fputs("Could not restrict session.json permissions to the current user; using inherited permissions.\n", stderr);
        }
    }
    return file;
}

/* ReplaceFileW may have moved the original to backup before it failed. */
static bool restore_missing(const wchar_t* path, const wchar_t* backup, const wchar_t* temp,
                            const void* data, size_t len, bool allow_temp, bool* keep_backup)
{
    for (unsigned i = 0; i < REPLACE_ATTEMPTS; ++i) {
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES ||
            MoveFileExW(backup, path, MOVEFILE_WRITE_THROUGH)) return true;
        if (i + 1 < REPLACE_ATTEMPTS) Sleep(REPLACE_DELAY_MS);
    }

    *keep_backup = true;
    if (allow_temp && MoveFileExW(temp, path, MOVEFILE_WRITE_THROUGH)) return true;

    /* Both filenames may still be locked. Restore from memory through a fresh sibling. */
    wchar_t* rescue = with_suffix(temp, L".restore");
    if (rescue == NULL) return false;
    HANDLE file = create_stage(rescue, false);
    bool restored = false;
    if (file != INVALID_HANDLE_VALUE) {
        const bool written = write_all(file, data, len) && FlushFileBuffers(file);
        if (CloseHandle(file) && written) {
            restored = MoveFileExW(rescue, path, MOVEFILE_WRITE_THROUGH) ||
                       GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
        }
        /* The replacement already reports failure. Keep the original/stage if recovery failed. */
        delete_temporary(rescue);
    }
    free(rescue);
    return restored;
}

static na_pf_replace_t verify_replacement(HANDLE current, const wchar_t* path, const wchar_t* backup,
                                          const BY_HANDLE_FILE_INFORMATION* stage,
                                          const void* before, size_t before_len, bool* keep_backup)
{
    BY_HANDLE_FILE_INFORMATION compared, replaced;
    *keep_backup = true;
    if (!GetFileInformationByHandle(current, &compared)) return NA_PF_FILE_ERROR;
    for (unsigned i = 0; i < REPLACE_ATTEMPTS; ++i) {
        HANDLE original = open_read(backup);
        if (original != INVALID_HANDLE_VALUE) {
            const bool matched = GetFileInformationByHandle(original, &replaced) && same_file(&compared, &replaced);
            const na_pf_replace_t result = matched ? NA_PF_REPLACED : compare_file(original, before, before_len);
            if (!CloseHandle(original)) return NA_PF_FILE_ERROR;
            if (result == NA_PF_REPLACED) {
                *keep_backup = false;
                return result;
            }
            if (result == NA_PF_CHANGED) {
                /* An editor renamed over the target. Restore its file if ours still occupies the name. */
                HANDLE installed = open_read(path);
                BY_HANDLE_FILE_INFORMATION info;
                if (installed == INVALID_HANDLE_VALUE) return NA_PF_FILE_ERROR;
                const bool ours = GetFileInformationByHandle(installed, &info) && same_file(stage, &info);
                if (!CloseHandle(installed)) return NA_PF_FILE_ERROR;
                if (ours && MoveFileExW(backup, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                    *keep_backup = false;
                    return NA_PF_CHANGED;
                }
                if (!ours) return NA_PF_FILE_ERROR;
            } else if (!sharing_error(GetLastError())) break;
        } else if (!sharing_error(GetLastError())) break;
        if (i + 1 < REPLACE_ATTEMPTS) Sleep(REPLACE_DELAY_MS);
    }
    return NA_PF_FILE_ERROR;
}

static na_pf_replace_t install_stage(const wchar_t* path, const wchar_t* temp, const wchar_t* backup,
                                      bool private, const void* data, size_t len,
                                      const void* before, size_t before_len, bool compare,
                                      const BY_HANDLE_FILE_INFORMATION* stage, bool* keep_files, bool* keep_backup)
{
    for (unsigned i = 0; i < REPLACE_ATTEMPTS; ++i) {
        DWORD error = ERROR_SUCCESS;
        if (private) {
            if (MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return NA_PF_REPLACED;
            error = GetLastError();
        } else {
            HANDLE current = compare ? open_read(path) : INVALID_HANDLE_VALUE;
            if (compare && current == INVALID_HANDLE_VALUE) {
                error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND) return NA_PF_CHANGED;
            } else {
                na_pf_replace_t result = compare ? compare_file(current, before, before_len) : NA_PF_REPLACED;
                if (result == NA_PF_FILE_ERROR) error = GetLastError();
                if (result == NA_PF_REPLACED) {
                    if (ReplaceFileW(path, temp, backup, 0, NULL, NULL)) {
                        if (compare) result = verify_replacement(current, path, backup, stage,
                                                                  before, before_len, keep_backup);
                    } else {
                        error = GetLastError();
                        if (!compare && error == ERROR_FILE_NOT_FOUND) {
                            if (MoveFileExW(temp, path, MOVEFILE_WRITE_THROUGH)) return NA_PF_REPLACED;
                            error = GetLastError();
                        }
                        result = NA_PF_FILE_ERROR;
                    }
                }
                if (current != INVALID_HANDLE_VALUE && !CloseHandle(current)) result = NA_PF_FILE_ERROR;
                if (error == ERROR_SUCCESS) return result;
                if (error == ERROR_UNABLE_TO_MOVE_REPLACEMENT || error == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2) {
                    *keep_files = !restore_missing(path, backup, temp, compare ? before : data,
                                                   compare ? before_len : len, !compare, keep_backup);
                    if (*keep_files || *keep_backup || error == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2) {
                        return NA_PF_FILE_ERROR;
                    }
                }
            }
        }
        if (!sharing_error(error) && error != ERROR_UNABLE_TO_MOVE_REPLACEMENT &&
            error != ERROR_UNABLE_TO_REMOVE_REPLACED && error != ERROR_ALREADY_EXISTS) break;
        if (i + 1 < REPLACE_ATTEMPTS) Sleep(REPLACE_DELAY_MS);
    }
    return NA_PF_FILE_ERROR;
}

static na_pf_replace_t replace_file(const wchar_t* path, const void* data, size_t len,
                                     bool private, bool compare, const void* before, size_t before_len)
{
    static LONG sequence;
    wchar_t suffix[64];
    if (swprintf(suffix, sizeof(suffix) / sizeof(*suffix), L".na-tmp-%lu-%lu",
                 (unsigned long)GetCurrentProcessId(), (unsigned long)InterlockedIncrement(&sequence)) < 0) {
        return NA_PF_FILE_ERROR;
    }
    wchar_t* temp = with_suffix(path, suffix);
    wchar_t* backup = temp != NULL ? with_suffix(temp, L".bak") : NULL;
    na_pf_replace_t result = NA_PF_FILE_ERROR;
    if (backup != NULL && GetFileAttributesW(backup) == INVALID_FILE_ATTRIBUTES &&
        GetLastError() == ERROR_FILE_NOT_FOUND) {
        HANDLE file = create_stage(temp, private);
        if (file != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION stage;
            bool ok = write_all(file, data, len) && FlushFileBuffers(file) &&
                      (!compare || GetFileInformationByHandle(file, &stage));
            if (!CloseHandle(file)) ok = false;
            bool keep_files = false, keep_backup = false;
            if (ok) result = install_stage(path, temp, backup, private, data, len, before, before_len,
                                           compare, &stage, &keep_files, &keep_backup);
            if (!keep_files) {
                if (!delete_temporary(temp)) result = NA_PF_FILE_ERROR;
                if (!keep_backup && !delete_temporary(backup)) result = NA_PF_FILE_ERROR;
            }
        }
    }
    free(backup);
    free(temp);
    return result;
}

static na_pf_replace_t replace_locked(const char* path, const void* data, size_t len,
                                       bool private, bool compare, const void* before, size_t before_len)
{
    if ((data == NULL && len != 0) || (before == NULL && before_len != 0)) return NA_PF_FILE_ERROR;
    wchar_t* relative = na_win32_wide(path);
    if (relative == NULL) return NA_PF_FILE_ERROR;
    wchar_t* full = na_win32_absolute_path(relative);
    free(relative);
    if (full == NULL) return NA_PF_FILE_ERROR;
    HANDLE lock = lock_path(full);
    na_pf_replace_t result = NA_PF_FILE_ERROR;
    if (lock != INVALID_HANDLE_VALUE) {
        result = replace_file(full, data, len, private, compare, before, before_len);
        if (!CloseHandle(lock)) result = NA_PF_FILE_ERROR;
    }
    free(full);
    return result;
}

bool na_pf_file_replace(const char* path, const void* data, size_t len)
{
    return replace_locked(path, data, len, false, false, NULL, 0) == NA_PF_REPLACED;
}

bool na_pf_file_replace_private(const char* path, const void* data, size_t len)
{
    return replace_locked(path, data, len, true, false, NULL, 0) == NA_PF_REPLACED;
}

bool na_pf_file_delete(const char* path)
{
    wchar_t* wide = na_win32_wide(path);
    if (wide == NULL) return false;
    const BOOL deleted = DeleteFileW(wide);
    const DWORD error = deleted ? ERROR_SUCCESS : GetLastError();
    free(wide);
    return deleted || error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

na_pf_replace_t na_pf_file_replace_if(const char* path, const void* data, size_t len,
                                      const void* before, size_t before_len)
{
    return replace_locked(path, data, len, false, true, before, before_len);
}

static bool ensure_directory(const wchar_t* path)
{
    const DWORD attrs = GetFileAttributesW(path);
    if (attrs != INVALID_FILE_ATTRIBUTES) return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const int status = SHCreateDirectoryExW(NULL, path, NULL);
    return status == ERROR_SUCCESS || status == ERROR_ALREADY_EXISTS;
}

static bool append_log(const wchar_t* path, const wchar_t* archive, const void* data, size_t len, size_t rotate_at)
{
    WIN32_FILE_ATTRIBUTE_DATA attrs;
    if (rotate_at != 0 && GetFileAttributesExW(path, GetFileExInfoStandard, &attrs)) {
        const uint64_t size = (uint64_t)attrs.nFileSizeHigh << 32 | attrs.nFileSizeLow;
        if (size != 0 && (size >= rotate_at || len > rotate_at - size)) {
            if (!MoveFileExW(path, archive, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return false;
        }
    }
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, data, len);
    return CloseHandle(file) && ok;
}

bool na_pf_log_append(const char* directory, const char* data, size_t len, size_t rotate_at)
{
    if (data == NULL && len != 0) return false;
    wchar_t* wide = na_win32_wide(directory);
    if (wide == NULL) return false;
    wchar_t* full = na_win32_absolute_path(wide);
    free(wide);
    if (full == NULL) return false;
    wchar_t* path = with_suffix(full, L"\\netauth.log");
    wchar_t* archive = with_suffix(full, L"\\netauth.log.1");
    bool ok = false;
    if (path != NULL && archive != NULL && ensure_directory(full)) {
        HANDLE lock = lock_path(path);
        if (lock != INVALID_HANDLE_VALUE) {
            ok = append_log(path, archive, data, len, rotate_at);
            CloseHandle(lock);
        }
    }
    free(archive);
    free(path);
    free(full);
    return ok;
}
