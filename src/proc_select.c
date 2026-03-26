#include <stdio.h>
#include <dirent.h>
#include <ctype.h>  
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include "proc_inspector.h"


#define PROC_DIR "/proc"

void list_procs() {
    DIR *dir = opendir(PROC_DIR);
    if (!dir) {
        perror("opendir /proc");
        return;
    }
    struct dirent *entry;
    printf("\n  %-40s %s\n", "NAME", "PID");
    printf("  %-40s %s\n", "------------------------------", "-----");
    while ((entry = readdir(dir)) != NULL) {
        if (!isdigit(entry->d_name[0])) continue;

        char path[300];
        snprintf(path, sizeof(path), "/proc/%s/comm", entry->d_name);
        
        int fd = safe_open(path, O_RDONLY);
        if (fd < 0) continue;

        char buff[1024] ;
        ssize_t n = safe_read(fd , buff , sizeof(buff)-1);
        close(fd);
        if (n <= 0) continue;
        buff[n] = '\0';
        if (buff[n - 1] == '\n') buff[n - 1] = '\0';

        printf("  %-40s %s\n", buff, entry->d_name);
        
    }
    closedir(dir);
}

int select_proc(pid_t pid , ProcInfo *out) {
    out->pid = pid;
    char path[64];
    char path2[64];
    char buff[256];
    char buff2[4096];
    snprintf(path,sizeof(path),"/proc/%d/comm", pid );
    snprintf(path2,sizeof(path2),"/proc/%d/cmdline", pid );
    
    int fd = safe_open(path , O_RDONLY );
    if (fd < 0) return -1;

    ssize_t n = safe_read(fd ,buff,sizeof(buff));
    close(fd);
    if (n <= 0) return -1;
    buff[n] = '\0';
    if (buff[n-1] == '\n') buff[n-1] = '\0';
    strncpy(out->comm, buff, sizeof(out->comm));
    out->comm[sizeof(out->comm)-1] = '\0';
    

    int fd2 = safe_open(path2, O_RDONLY);
    if (fd2 < 0) {
        out->cmdline[0] = '\0';
        return 0;  
    }

    ssize_t n2 = safe_read(fd2, buff2 , sizeof(buff2)-1);
    close(fd2);

    if (n2 <= 0) {
        out->cmdline[0] = '\0';
    } else {
        for (ssize_t i = 0; i < n2; i++) {
            if (buff2[i] == '\0') 
                buff2[i] = ' ';
        }
        buff2[n2] = '\0';
        strncpy(out->cmdline, buff2, sizeof(out->cmdline));
        out->cmdline[sizeof(out->cmdline) - 1] = '\0';
    }
    return 0; 
}
