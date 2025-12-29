#ifndef ARCHIVE_H
#define ARCHIVE_H

#include <stdio.h>
#include <stdint.h>

#define MAGIC_SIGNATURE 0x4D474D32 // "MGM2" (версия 2 с режимами)

typedef struct {
    uint32_t magic;       // Сигнатура
    uint8_t  mode;        // Режим шифрования (1=CTR, 2=CBC)
    uint8_t  iv[8];       // Синхропосылка
    uint32_t file_count;  // Количество файлов
    uint64_t payload_len; // Длина payload (важно для CBC с padding)
} ArchiveHeader;

// Рекурсивный обход папки и подсчет файлов
void CountFiles(const char *path, uint32_t *count);

// Рекурсивный обход папки и запись контента во временный файл
void ProcessDirectory(FILE *arch_temp, const char *base_path, const char *current_sub);

// Создание папок рекурсивно
void MkDirRec(const char *path);

#endif
