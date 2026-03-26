#ifndef PROC_INSPECTOR_H
#define PROC_INSPECTOR_H

#include <sys/types.h>
#include <stddef.h>

#define HEX_WIDTH   16

typedef struct {
    unsigned long start, end;
    char perms[5];       
    char name[256];      
} MemRegion;

typedef struct {
    pid_t pid;
    char comm[64];
    char cmdline[1024];
    MemRegion *regions;
    int region_count;
    int region_cap;
} ProcInfo;

void list_procs(); //
int select_proc(pid_t pid , ProcInfo *out); //
int parse_maps(ProcInfo *info); //
void print_maps(const ProcInfo *info); //
void dump_region(pid_t pid, MemRegion *region, size_t limit); //
int search_pattern(pid_t pid, MemRegion *r, const char *pat, size_t len); //
void filter_regions(ProcInfo *info, const char *perm, const char *name_hint); //
void fatal(const char *msg); //
void warn(const char *msg); //
int safe_open(const char *path, int flags); //
ssize_t safe_read(int fd, void *buf, size_t count); //
int has_permission(const char *perm, const char *required); //
int str_contains(const char *haystack, const char *needle); //
int is_printable(unsigned char c); //
void format_size(size_t size, char *out);//
void print_region(MemRegion *r); //
void print_hex(const unsigned char *buf, size_t len, unsigned long base_addr);//
int  proc_info_init(ProcInfo *info);
void proc_info_free(ProcInfo *info);
#endif