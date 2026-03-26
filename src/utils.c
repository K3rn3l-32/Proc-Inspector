#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>

#include "proc_inspector.h"

void fatal(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

void warn(const char *msg) {
    int e = errno;
    fprintf(stderr, "[!] %s: %s\n", msg, strerror(e));
}

int safe_open(const char *path, int flags) {
    int fd = open(path, flags);
    if (fd < 0)
        return -1;
    return fd;
}

ssize_t safe_read(int fd, void *buf, size_t count) { //
    ssize_t total = 0;
    ssize_t n;

    while (total < (ssize_t)count) {
        n = read(fd, (char *)buf + total, count - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("read");
            return -1;
        }
        if (n == 0)
            break;
        total += n;
    }

    return total;
}


int has_permission(const char *perm, const char *required) {
    if (!perm || !required) return 0;

    for (size_t i = 0; i < strlen(required); i++) {
        if (!strchr(perm, required[i])) {
            return 0;
        }
    }
    return 1;
}

int str_contains(const char *haystack, const char *needle) {
    if (!haystack || !needle) return 0;
    return strstr(haystack, needle) != NULL;
}


int is_printable(unsigned char c) {
    return isprint(c);
}

void format_size(size_t size, char *out) {
    if (size >= 1024 * 1024)
        snprintf(out, 32, "%.2f MB", size / (1024.0 * 1024.0));
    else if (size >= 1024)
        snprintf(out, 32, "%.2f KB", size / 1024.0);
    else
        snprintf(out, 32, "%zu B", size);
}

void print_region(MemRegion *r) { //
    char size_str[32];
    format_size(r->end - r->start, size_str);

    printf("  0x%-16lx 0x%-16lx  %-6s  %-10s  %s\n",
       r->start,
       r->end,
       r->perms,
       size_str,
       r->name[0] != '\0' ? r->name : "[anon]");
}
void print_hex(const unsigned char *buf, size_t len, unsigned long base_addr) {
    for (size_t i = 0; i < len; i += HEX_WIDTH) {
        printf("  %016lx:  ", base_addr + i);

        for (size_t j = 0; j < HEX_WIDTH; j++) {
            if (i + j < len)
                printf("%02x ", buf[i + j]);
            else
                printf("   ");

            if (j == 7) printf(" "); 
        }

        printf(" |");
        for (size_t j = 0; j < HEX_WIDTH && i + j < len; j++) {
            printf("%c", is_printable(buf[i + j]) ? buf[i + j] : '.');
        }
        printf("|\n");
    }
}
int proc_info_init(ProcInfo *info) {
    info->regions = malloc(64 * sizeof(MemRegion));
    if (!info->regions) return -1;
    info->region_count = 0;
    info->region_cap   = 64;
    return 0;
}

void proc_info_free(ProcInfo *info) {
    free(info->regions);
    info->regions    = NULL;
    info->region_count = 0;
    info->region_cap   = 0;
}