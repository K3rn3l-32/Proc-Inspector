#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include "proc_inspector.h"

#define CHUNK_SIZE 4096

void dump_region(pid_t pid, MemRegion *region, size_t limit) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = safe_open(path, O_RDONLY);
    if (fd < 0) {
        warn("open /proc/pid/mem");
        return;
    }
    
    size_t region_size = region->end - region->start;
    size_t to_read     = (limit > 0 && limit < region_size) ? limit : region_size;
    unsigned char *buf = malloc(CHUNK_SIZE);
    if (!buf) {
        warn("malloc");
        close(fd);
        return;
    }

    printf("\n[*] Dumping region 0x%lx - 0x%lx  [%s]  %s\n\n",
           region->start, region->end,
           region->perms,
           region->name[0] ? region->name : "[anon]");
    

    unsigned long current = region->start;
    size_t total_read     = 0;
    while (total_read < to_read) {
        size_t chunk = CHUNK_SIZE;
        if (total_read + chunk > to_read)
            chunk = to_read - total_read;

        if (lseek64(fd, (off64_t)current, SEEK_SET) < 0) {
            warn("lseek64");
            break;
        }

        ssize_t n = read(fd, buf, chunk);
        if (n <= 0) break;        // unmapped gap or end — stop cleanly

        print_hex(buf, (size_t)n, current);

        current    += (unsigned long)n;
        total_read += (size_t)n;
    }

    printf("\n[*] %zu bytes dumped.\n\n", total_read);

    free(buf);
    close(fd);
}