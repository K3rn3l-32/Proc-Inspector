#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "proc_inspector.h"

void filter_regions(ProcInfo *info, const char *perm, const char *name_hint) {
    int count = 0;
    MemRegion *filtered = malloc(info->region_count * sizeof(MemRegion));
    if (!filtered) { warn("malloc filter"); return; }
    for (int i = 0; i < info->region_count; i++) {
        MemRegion *r = &info->regions[i];
        if (perm && !has_permission(r->perms, perm))
            continue;
        if (name_hint && !str_contains(r->name, name_hint))
            continue;
        filtered[count++] = *r;
    }
    memcpy(info->regions, filtered, count * sizeof(MemRegion));
    info->region_count = count;
    free(filtered);
}