#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

/*
 * FileGuard - Smart File Integrity & Duplicate Detection
 * C17 | Windows-first, no third-party dependencies
 *
 * Duplicate detection uses file size + 64-bit FNV-1a as a fast candidate
 * filter, then byte-for-byte comparison before declaring a duplicate.
 * FNV-1a is NOT a cryptographic integrity primitive.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>

#ifdef _WIN32
  #include <windows.h>
  #include <io.h>
  #define PATH_SEP '\\'
#else
  #include <dirent.h>
  #include <unistd.h>
  #include <limits.h>
  #define PATH_SEP '/'
#endif

#define HASH_OFFSET UINT64_C(14695981039346656037)
#define HASH_PRIME  UINT64_C(1099511628211)
#define READ_BUFFER 65536
#define INITIAL_CAPACITY 128

typedef struct {
    char *path;
    uint64_t size;
    uint64_t hash;
    int duplicate_of; /* index of original, or -1 */
    int readable;
} FileEntry;

typedef struct {
    FileEntry *items;
    size_t count;
    size_t capacity;
    uint64_t total_bytes;
    size_t unreadable;
    size_t directories;
} Scan;

static void usage(const char *exe) {
    printf("FileGuard - Smart File Integrity & Duplicate Detection\n\n");
    printf("Usage: %s <folder> [--csv <report.csv>] [--quiet]\n", exe);
    printf("  <folder>       Folder to scan recursively\n");
    printf("  --csv <file>   Export scan results to CSV\n");
    printf("  --quiet        Print summary only\n");
}

static char *copy_string(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}


static int join_path(const char *a, const char *b, char *out, size_t cap) {
    size_t n = strlen(a);
    int needs_sep = n > 0 && a[n - 1] != '/' && a[n - 1] != '\\';
    int written = snprintf(out, cap, "%s%s%s", a, needs_sep ? (PATH_SEP == '\\' ? "\\" : "/") : "", b);
    return written >= 0 && (size_t)written < cap;
}

static int reserve(Scan *scan) {
    if (scan->count < scan->capacity) return 1;
    size_t next = scan->capacity ? scan->capacity * 2 : INITIAL_CAPACITY;
    if (next < scan->capacity || next > SIZE_MAX / sizeof(FileEntry)) return 0;
    FileEntry *p = (FileEntry *)realloc(scan->items, next * sizeof(FileEntry));
    if (!p) return 0;
    scan->items = p;
    scan->capacity = next;
    return 1;
}

static int hash_file(const char *path, uint64_t *size_out, uint64_t *hash_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    unsigned char buffer[READ_BUFFER];
    uint64_t hash = HASH_OFFSET, size = 0;
    size_t n;
    while ((n = fread(buffer, 1, sizeof buffer, f)) > 0) {
        size += (uint64_t)n;
        for (size_t i = 0; i < n; ++i) {
            hash ^= buffer[i];
            hash *= HASH_PRIME;
        }
    }
    int ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok) return 0;
    *size_out = size;
    *hash_out = hash;
    return 1;
}

static int files_equal(const char *a, const char *b) {
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    if (!fa || !fb) {
        if (fa) fclose(fa);
        if (fb) fclose(fb);
        return 0;
    }
    unsigned char ba[READ_BUFFER], bb[READ_BUFFER];
    int equal = 1;
    for (;;) {
        size_t na = fread(ba, 1, sizeof ba, fa);
        size_t nb = fread(bb, 1, sizeof bb, fb);
        if (na != nb || memcmp(ba, bb, na) != 0) { equal = 0; break; }
        if (na == 0) {
            if (ferror(fa) || ferror(fb)) equal = 0;
            break;
        }
    }
    fclose(fa);
    fclose(fb);
    return equal;
}

static int add_file(Scan *scan, const char *path) {
    if (!reserve(scan)) return 0;
    FileEntry e;
    e.path = copy_string(path);
    if (!e.path) return 0;
    e.size = 0; e.hash = 0; e.duplicate_of = -1; e.readable = 0;
    if (hash_file(path, &e.size, &e.hash)) {
        e.readable = 1;
        scan->total_bytes += e.size;
    } else {
        scan->unreadable++;
    }
    scan->items[scan->count++] = e;
    return 1;
}

static void mark_duplicates(Scan *scan) {
    for (size_t i = 0; i < scan->count; ++i) {
        FileEntry *current = &scan->items[i];
        if (!current->readable) continue;
        for (size_t j = 0; j < i; ++j) {
            FileEntry *prior = &scan->items[j];
            if (prior->readable && prior->duplicate_of == -1 &&
                prior->size == current->size && prior->hash == current->hash &&
                files_equal(prior->path, current->path)) {
                current->duplicate_of = (int)j;
                break;
            }
        }
    }
}

#ifdef _WIN32
static int scan_directory(Scan *scan, const char *folder) {
    char pattern[4096];
    if (!join_path(folder, "*", pattern, sizeof pattern)) return 0;
    WIN32_FIND_DATAA data;
    HANDLE h = FindFirstFileA(pattern, &data);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
    int ok = 1;
    do {
        if (strcmp(data.cFileName, ".") == 0 || strcmp(data.cFileName, "..") == 0) continue;
        char full[4096];
        if (!join_path(folder, data.cFileName, full, sizeof full)) { ok = 0; continue; }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan->directories++;
            if (!scan_directory(scan, full)) ok = 0;
        } else {
            if (!add_file(scan, full)) ok = 0;
        }
    } while (FindNextFileA(h, &data));
    FindClose(h);
    return ok;
}
#else
static int scan_directory(Scan *scan, const char *folder) {
    DIR *dir = opendir(folder);
    if (!dir) return 0;
    struct dirent *entry;
    int ok = 1;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        char full[4096];
        if (!join_path(folder, entry->d_name, full, sizeof full)) { ok = 0; continue; }
        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            scan->directories++;
            if (!scan_directory(scan, full)) ok = 0;
        } else if (S_ISREG(st.st_mode)) {
            if (!add_file(scan, full)) ok = 0;
        }
    }
    closedir(dir);
    return ok;
}
#endif

static const char *status_for(const FileEntry *e) {
    if (!e->readable) return "UNREADABLE";
    return e->duplicate_of >= 0 ? "DUPLICATE" : "UNIQUE";
}

static void print_report(const Scan *scan, int quiet) {
    size_t duplicates = 0, unique = 0;
    uint64_t reclaimable = 0;
    for (size_t i = 0; i < scan->count; ++i) {
        const FileEntry *e = &scan->items[i];
        if (e->duplicate_of >= 0) { duplicates++; reclaimable += e->size; }
        else if (e->readable) unique++;
        if (!quiet) {
            printf("%-10s  %12" PRIu64 " bytes  %016" PRIx64 "  %s",
                   status_for(e), e->size, e->hash, e->path);
            if (e->duplicate_of >= 0)
                printf("  [same as: %s]", scan->items[e->duplicate_of].path);
            putchar('\n');
        }
    }
    printf("\n========== FILEGUARD SUMMARY ==========\n");
    printf("Files scanned       : %zu\n", scan->count);
    printf("Directories visited : %zu\n", scan->directories);
    printf("Unique readable     : %zu\n", unique);
    printf("Duplicate copies    : %zu\n", duplicates);
    printf("Unreadable files    : %zu\n", scan->unreadable);
    printf("Total scanned size  : %" PRIu64 " bytes\n", scan->total_bytes);
    printf("Potentially reclaimable: %" PRIu64 " bytes\n", reclaimable);
    printf("=======================================\n");
}

static int export_csv(const Scan *scan, const char *filename) {
    FILE *f = fopen(filename, "w");
    if (!f) {
        fprintf(stderr, "Error: cannot create CSV '%s': %s\n", filename, strerror(errno));
        return 0;
    }
    fprintf(f, "status,size_bytes,fnv1a64,path,duplicate_of\n");
    for (size_t i = 0; i < scan->count; ++i) {
        const FileEntry *e = &scan->items[i];
        fprintf(f, "%s,%" PRIu64 ",%016" PRIx64 ",\"", status_for(e), e->size, e->hash);
        for (const char *p = e->path; *p; ++p) {
            if (*p == '"') fputc('"', f);
            fputc(*p, f);
        }
        fprintf(f, "\",\"");
        if (e->duplicate_of >= 0) {
            const char *original = scan->items[e->duplicate_of].path;
            for (const char *p = original; *p; ++p) {
                if (*p == '"') fputc('"', f);
                fputc(*p, f);
            }
        }
        fprintf(f, "\"\n");
    }
    int ok = fclose(f) == 0;
    return ok;
}

static void cleanup(Scan *scan) {
    for (size_t i = 0; i < scan->count; ++i) free(scan->items[i].path);
    free(scan->items);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage(argv[0]);
        return argc < 2 ? 2 : 0;
    }
    const char *folder = argv[1], *csv = NULL;
    int quiet = 0;
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--quiet") == 0) quiet = 1;
        else if (strcmp(argv[i], "--csv") == 0 && i + 1 < argc) csv = argv[++i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); usage(argv[0]); return 2; }
    }
    struct stat st;
    if (stat(folder, &st) != 0) {
        fprintf(stderr, "Error: folder does not exist or cannot be accessed: %s\n", folder);
        return 2;
    }
#ifdef _WIN32
    if (!(GetFileAttributesA(folder) & FILE_ATTRIBUTE_DIRECTORY)) {
#else
    if (!S_ISDIR(st.st_mode)) {
#endif
        fprintf(stderr, "Error: input path is not a directory.\n");
        return 2;
    }

    Scan scan = {0};
    scan.directories = 1;
    clock_t start = clock();
    if (!scan_directory(&scan, folder)) {
        fprintf(stderr, "Warning: some paths could not be scanned or stored.\n");
    }
    mark_duplicates(&scan);
    double elapsed = (double)(clock() - start) / CLOCKS_PER_SEC;
    print_report(&scan, quiet);
    printf("Scan duration       : %.3f seconds\n", elapsed);
    int result = 0;
    if (csv && !export_csv(&scan, csv)) result = 1;
    else if (csv) printf("CSV report saved    : %s\n", csv);
    cleanup(&scan);
    return result;
}
