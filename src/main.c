#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include "proc_inspector.h"

static void usage(const char *prog) {
    printf("\nUsage: %s [options]\n\n", prog);
    printf("  -p <pid>      select process by PID\n");
    printf("  -l            list all running processes\n");
    printf("  -m            show memory map\n");
    printf("  -d            dump all regions\n");
    printf("  -D <limit>    dump with byte limit per region\n");
    printf("  -s <string>   search for string in memory\n");
    printf("  -f <name>     filter regions by name (heap, stack, ...)\n");
    printf("  -r <perms>    filter regions by perms (r, rw, rwx, ...)\n");
    printf("  -h            show this help\n");
    printf("\nExamples:\n");
    printf("  %s -l\n", prog);
    printf("  %s -p 1234 -m\n", prog);
    printf("  %s -p 1234 -m -f heap\n", prog);
    printf("  %s -p 1234 -d -D 4096\n", prog);
    printf("  %s -p 1234 -s password\n", prog);
    printf("  %s -p 1234 -s password -f heap\n\n", prog);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    pid_t  pid        = -1;
    int    do_list    = 0;
    int    do_map     = 0;
    int    do_dump    = 0;
    size_t dump_limit = 0;
    char  *search_str = NULL;
    char  *filter_name = NULL;
    char  *filter_perm = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "p:lmdD:s:f:r:h")) != -1) {
        switch (opt) {
            case 'p':
                pid = (pid_t)atoi(optarg);
                if (pid <= 0) {
                    fprintf(stderr, "[!] Invalid PID: %s\n", optarg);
                    return EXIT_FAILURE;
                }
            break;
            case 'l': do_list     = 1;                   break;
            case 'm': do_map      = 1;                   break;
            case 'd': do_dump     = 1;                   break;
            case 'D': dump_limit  = (size_t)atol(optarg); break;
            case 's': search_str  = optarg;              break;
            case 'f': filter_name = optarg;              break;
            case 'r': filter_perm = optarg;              break;
            case 'h': usage(argv[0]); return EXIT_SUCCESS;
            default:  usage(argv[0]); return EXIT_FAILURE;
        }
    }

    if (do_list) {
        list_procs();
        return EXIT_SUCCESS;
    }

    if (pid < 0) {
        fprintf(stderr, "[!] No PID specified. Use -p <pid> or -l to list.\n");
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    ProcInfo info;
    if (proc_info_init(&info) < 0) {
        fprintf(stderr, "[!] Out of memory\n");
        return 1;
    }

    if (select_proc(pid, &info) < 0) {
        fprintf(stderr, "[!] Failed to select process PID %d — does it exist?\n", pid);
        return EXIT_FAILURE;
    }

    printf("\n[*] Process Selected\n");
    printf("    PID     : %d\n", info.pid);
    printf("    Name    : %s\n", info.comm);
    printf("    Cmdline : %s\n", info.cmdline);

    if (parse_maps(&info) < 0) {
        fatal("parse_maps");
    }

    if (filter_name || filter_perm) {
        filter_regions(&info, filter_perm, filter_name);
        printf("[*] Filter applied — %d region(s) remaining\n",
               info.region_count);
    }

    if (do_map) {
        print_maps(&info);
    }

    if (do_dump) {
        for (int i = 0; i < info.region_count; i++) {
            dump_region(pid, &info.regions[i], dump_limit);
        }
    }

    if (search_str) {
        size_t pat_len = strlen(search_str);
        int total_matches = 0;

        for (int i = 0; i < info.region_count; i++) {
            int m = search_pattern(pid, &info.regions[i],
                                   search_str, pat_len);
            if (m > 0) total_matches += m;
        }

        printf("[*] Total matches found: %d\n\n", total_matches);
    }
    proc_info_free(&info);
    return EXIT_SUCCESS;
}