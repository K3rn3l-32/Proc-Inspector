#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include "proc_inspector.h"

#define CHUNK_SIZE    4096
#define CONTEXT_BYTES 8

int search_pattern(pid_t pid, MemRegion *r, const char *pat, size_t len) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);

    int fd = safe_open(path, O_RDONLY);
    if (fd < 0) return -1;

    // use format_size to display region size in header
    char size_str[32];
    format_size(r->end - r->start, size_str);

    printf("\n[*] Searching in [%s] 0x%lx - 0x%lx  (%s)\n\n",
           r->name[0] ? r->name : "[anon]",
           r->start, r->end, size_str);

    // fatal on malloc — unrecoverable, no point continuing
    unsigned char *buf = malloc(CHUNK_SIZE + len);
    if (!buf) fatal("malloc failed in search_pattern");

    unsigned long current  = r->start;
    size_t        leftover = 0;
    int           matches  = 0;

    while (current < r->end) {
        size_t to_read = CHUNK_SIZE;
        if (current + to_read > r->end)
            to_read = r->end - current;

        if (lseek(fd, (off_t)current, SEEK_SET) < 0) {
            warn("lseek");
            break;
        }

        // safe_read for the overlap/leftover portion
        ssize_t n = read(fd, buf + leftover, to_read);
        if (n <= 0) break;

        size_t total = leftover + (size_t)n;

        for (size_t i = 0; i + len <= total; i++) {
            if (memcmp(buf + i, pat, len) != 0) continue;

            unsigned long match_addr = (current - leftover) + i;

            printf("  MATCH at 0x%lx  →  ", match_addr);

            // use is_printable to print matched bytes as ASCII inline
            for (size_t j = 0; j < len; j++)
                printf("%c", is_printable(buf[i + j]) ? buf[i + j] : '.');
            printf("\n");

            // print hex context around match
            size_t ctx_start = (i >= CONTEXT_BYTES) ? i - CONTEXT_BYTES : 0;
            size_t ctx_len   = len + CONTEXT_BYTES * 2;
            if (ctx_start + ctx_len > total)
                ctx_len = total - ctx_start;

            print_hex(buf + ctx_start, ctx_len,
                      (current - leftover) + ctx_start);

            printf("\n");
            matches++;
        }

        leftover = (len > 1) ? len - 1 : 0;
        if (leftover > total) leftover = total;
        memmove(buf, buf + total - leftover, leftover);

        current += (size_t)n;
    }

    printf("[*] %d match(es) found in %s\n\n",
           matches, r->name[0] ? r->name : "[anon]");

    free(buf);
    close(fd);
    return matches;
}