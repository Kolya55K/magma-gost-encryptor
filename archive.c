#include "archive.h"
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <dirent.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <unistd.h>
#define MKDIR(p) mkdir(p, 0777)
#endif

// Внутренняя функция записи
static void WriteFileToStream(FILE *stream, const char *base_path, const char *rel_path) {
    char full_path[1024];
    if (strlen(base_path) > 0)
        snprintf(full_path, sizeof(full_path), "%s/%s", base_path, rel_path);
    else
        snprintf(full_path, sizeof(full_path), "%s", rel_path);

    FILE *f_in = fopen(full_path, "rb");
    if (!f_in) {
        printf("Warning: Skipped %s\n", full_path);
        return;
    }

    fseek(f_in, 0, SEEK_END);
    int64_t f_size = ftell(f_in);
    fseek(f_in, 0, SEEK_SET);

    uint32_t name_len = strlen(rel_path);
    
    // Структура в потоке: [Len][Name][Size][Data]
    fwrite(&name_len, sizeof(uint32_t), 1, stream);
    fwrite(rel_path, 1, name_len, stream);
    fwrite(&f_size, sizeof(int64_t), 1, stream);

    uint8_t buffer[4096];
    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), f_in)) > 0) {
        fwrite(buffer, 1, bytes_read, stream);
    }
    
    fclose(f_in);
    printf("Added: %s (%ld bytes)\n", rel_path, (long)f_size);
}

void CountFiles(const char *path, uint32_t *count) {
    DIR *dir;
    struct dirent *entry;
    struct stat statbuf;

    if (!(dir = opendir(path))) {
        if (stat(path, &statbuf) == 0 && S_ISREG(statbuf.st_mode)) {
            (*count)++;
        }
        return;
    }

    while ((entry = readdir(dir)) != NULL) {
        char full_path[1024];
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);
        
        stat(full_path, &statbuf);
        if (S_ISDIR(statbuf.st_mode)) {
            CountFiles(full_path, count);
        } else {
            (*count)++;
        }
    }
    closedir(dir);
}

void ProcessDirectory(FILE *arch_temp, const char *base_path, const char *current_sub) {
    char search_path[1024];
    if (strlen(current_sub) == 0) 
        snprintf(search_path, sizeof(search_path), "%s", base_path);
    else 
        snprintf(search_path, sizeof(search_path), "%s/%s", base_path, current_sub);

    DIR *dir;
    struct dirent *entry;
    struct stat statbuf;

    // Проверка, если base_path - это файл
    if (strlen(current_sub) == 0) {
         if (stat(base_path, &statbuf) == 0 && S_ISREG(statbuf.st_mode)) {
             const char *fname = strrchr(base_path, '/');
             #ifdef _WIN32
             if(!fname) fname = strrchr(base_path, '\\');
             #endif
             if(!fname) fname = base_path; else fname++;
             
             WriteFileToStream(arch_temp, "", fname); 
             return;
         }
    }

    if (!(dir = opendir(search_path))) return;

    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char rel_path[1024];
        char abs_path[1024];
        
        if (strlen(current_sub) == 0)
            snprintf(rel_path, sizeof(rel_path), "%s", entry->d_name);
        else
            snprintf(rel_path, sizeof(rel_path), "%s/%s", current_sub, entry->d_name);

        snprintf(abs_path, sizeof(abs_path), "%s/%s", base_path, rel_path);
        
        stat(abs_path, &statbuf);
        if (S_ISDIR(statbuf.st_mode)) {
            ProcessDirectory(arch_temp, base_path, rel_path);
        } else {
            WriteFileToStream(arch_temp, base_path, rel_path);
        }
    }
    closedir(dir);
}

void MkDirRec(const char *path) {
    char tmp[1024];
    char *p = NULL;
    size_t len;
    snprintf(tmp, sizeof(tmp), "%s", path);
    len = strlen(tmp);
    if (tmp[len - 1] == '/') tmp[len - 1] = 0;
    for (p = tmp + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char t = *p;
            *p = 0;
            MKDIR(tmp);
            *p = t;
        }
    }
    MKDIR(tmp);
}
