#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "proc_inspector.h"

int parse_maps(ProcInfo *info) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", info->pid);

    FILE *f = fopen(path, "r");
    if (!f) {
        warn("fopen maps");
        return -1;
    }

    char line[512];
    int count = 0;

    while (fgets(line, sizeof(line), f)) {
        if (info->region_count >= info->region_cap) {
            int new_cap = info->region_cap * 2;
            MemRegion *tmp = realloc(info->regions, new_cap * sizeof(MemRegion));
            if (!tmp) {
                warn("realloc regions");
                break;
            }
        info->regions    = tmp;
        info->region_cap = new_cap;
        }
        MemRegion *r = &info->regions[info->region_count];

        unsigned long start, end;
        char perms[5];
        char name[256] = "";

        int matched = sscanf(line, "%lx-%lx %4s %*s %*s %*s %255[^\n]",
                             &start, &end, perms, name);

        if (matched < 3) continue;

        r->start = start;
        r->end   = end;

        strncpy(r->perms, perms, sizeof(r->perms));
        r->perms[sizeof(r->perms) - 1] = '\0';

        if (matched == 4) {
            char *n = name;
            while (*n == ' ') n++;
            strncpy(r->name, n, sizeof(r->name));
            r->name[sizeof(r->name) - 1] = '\0';
        } else {
            r->name[0] = '\0';
        }

        info->region_count++;
    }
    fclose(f);
    return 0;
}
void print_maps(const ProcInfo *info) {
    printf("\n[*] Memory Regions (%d total) — PID %d (%s)\n\n",
           info->region_count, info->pid, info->comm);

    printf("  %-18s %-18s %-6s  %-10s  %s\n",
           "START", "END", "PERMS", "SIZE", "NAME");
    printf("  %-18s %-18s %-6s  %-10s  %s\n",
           "----------", "----------", "-----", "----", "----");

    for (int i = 0; i < info->region_count; i++) {
        print_region((MemRegion *)&info->regions[i]);
    }

    printf("\n");
}