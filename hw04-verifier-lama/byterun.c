#define _GNU_SOURCE 1
#include "byterun.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

typedef struct __attribute__((packed)) {
    int32_t name_offset;
    int32_t offset;
    uint8_t flag;
} public_entry;

typedef struct __attribute__((packed)) {
    int32_t st_size;
    int32_t glob_size;
    int32_t pub_num;
} file_header;

_Noreturn void vm_error(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    fprintf(stderr, "VM Error: ");
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
    exit(EXIT_FAILURE);
}

void *checked_malloc(size_t size) {
    void *ptr = malloc(size);
    if (!ptr && size != 0) vm_error("Out of memory");
    return ptr;
}

void *checked_calloc(size_t count, size_t size) {
    void *ptr = calloc(count, size);
    if (!ptr && count != 0 && size != 0) vm_error("Out of memory");
    return ptr;
}

static inline const public_entry *get_public_entry(const bytefile *bf, uint32_t i) {
    if (i >= bf->public_symbols_number) {
        vm_error("Public symbol index %u out of bounds", i);
    }
    return (const public_entry *)(bf->public_ptr + (size_t)i * sizeof(public_entry));
}

uint32_t get_public_offset(const bytefile *bf, uint32_t i) {
    int32_t off = get_public_entry(bf, i)->offset;
    if (off < 0 || (uint32_t)off >= bf->code_size) {
        vm_error("Public symbol #%u offset %d out of code bounds", i, off);
    }
    return (uint32_t)off;
}

const char *get_public_name(const bytefile *bf, uint32_t i) {
    int32_t name_off = get_public_entry(bf, i)->name_offset;
    if (name_off < 0 || (uint32_t)name_off >= bf->stringtab_size) {
        vm_error("Public symbol #%u name offset %d out of string table bounds", i, name_off);
    }
    return &bf->string_ptr[name_off];
}

uint8_t get_public_flag(const bytefile *bf, uint32_t i) {
    return get_public_entry(bf, i)->flag;
}

// Загружает файл целиком и парсит смещения секций
bytefile *read_file(const char *fname) {
    FILE *f = fopen(fname, "rb");
    if (!f) vm_error("Cannot open file '%s': %s", fname, strerror(errno));

    if (fseeko(f, 0, SEEK_END) != 0) {
        int err = errno;
        fclose(f);
        vm_error("fseeko failed on '%s': %s", fname, strerror(err));
    }
    off_t file_size = ftello(f);
    if (file_size < 0) {
        int err = errno;
        fclose(f);
        vm_error("ftello failed on '%s': %s", fname, strerror(err));
    }
    rewind(f);

    if (file_size < (off_t)sizeof(file_header)) {
        fclose(f);
        vm_error("Corrupted file '%s': size (%lld bytes) is smaller than header (%zu bytes)",
                 fname, (long long)file_size, sizeof(file_header));
    }
    if ((uint64_t)file_size > (uint64_t)INT32_MAX) {
        fclose(f);
        vm_error("File '%s' is too large (%lld bytes)", fname, (long long)file_size);
    }

    char *raw = (char *)malloc((size_t)file_size);
    if (!raw) {
        fclose(f);
        vm_error("Out of memory");
    }

    if (fread(raw, 1, (size_t)file_size, f) != (size_t)file_size) {
        free(raw);
        fclose(f);
        vm_error("Failed to read file '%s'", fname);
    }
    fclose(f);

    file_header hdr;
    memcpy(&hdr, raw, sizeof(hdr));
    int32_t st_size   = hdr.st_size;
    int32_t glob_size = hdr.glob_size;
    int32_t pub_num   = hdr.pub_num;

    if (st_size < 0 || glob_size < 0 || pub_num < 0) {
        free(raw);
        vm_error("Corrupted header: negative field (stringtab=%d, globals=%d, publics=%d)",
                 (int)st_size, (int)glob_size, (int)pub_num);
    }

    // Защита от краша при переполнении int, если файл битый
    uint64_t pub_bytes = (uint64_t)(uint32_t)pub_num * sizeof(public_entry);
    uint64_t header_and_tables = sizeof(file_header) + pub_bytes + (uint64_t)(uint32_t)st_size;

    if (header_and_tables > (uint64_t)file_size) {
        free(raw);
        vm_error("Corrupted header: tables size (%llu) exceeds file size (%lld)",
                 (unsigned long long)header_and_tables, (long long)file_size);
    }

    uint64_t code_bytes = (uint64_t)file_size - header_and_tables;
    if (code_bytes == 0) {
        free(raw);
        vm_error("Corrupted bytecode: empty code section");
    }

    bytefile *bf = (bytefile *)calloc(1, sizeof(bytefile));
    if (!bf) {
        free(raw);
        vm_error("Out of memory");
    }

    bf->filename              = fname;
    bf->raw_data              = raw;
    bf->stringtab_size        = (uint32_t)st_size;
    bf->global_area_size      = (uint32_t)glob_size;
    bf->public_symbols_number = (uint32_t)pub_num;
    bf->public_ptr            = raw + sizeof(file_header);
    bf->string_ptr            = bf->public_ptr + pub_bytes;
    bf->code_ptr              = (uint8_t *)(bf->string_ptr + st_size);
    bf->code_size             = (uint32_t)code_bytes;

    // Страховка
    if (bf->stringtab_size > 0 && bf->string_ptr[bf->stringtab_size - 1] != '\0') {
        close_file(bf);
        vm_error("Corrupted string table: not null-terminated");
    }

    for (uint32_t i = 0; i < bf->public_symbols_number; ++i) {
        (void)get_public_name(bf, i);
        (void)get_public_offset(bf, i);
    }

    return bf;
}

void close_file(bytefile *bf) {
    if (!bf) return;
    free(bf->raw_data);
    free(bf);
}