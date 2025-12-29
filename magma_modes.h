#ifndef MAGMA_MODES_H
#define MAGMA_MODES_H

#include <stddef.h>
#include <stdint.h>

// Режимы шифрования
typedef enum {
    MODE_CTR = 1,
    MODE_CBC = 2
} CipherMode;

// CTR режим (потоковый, без padding)
void Magma_CTR_Process(uint8_t *data, size_t len, const uint32_t *round_keys, uint8_t *iv);

// CBC режим (блочный, требует padding)
// Возвращает новую длину данных (с учётом padding)
size_t Magma_CBC_Encrypt(uint8_t *data, size_t len, const uint32_t *round_keys, const uint8_t *iv);
// Возвращает оригинальную длину данных (без padding)
size_t Magma_CBC_Decrypt(uint8_t *data, size_t len, const uint32_t *round_keys, const uint8_t *iv);

// PKCS7 Padding
size_t AddPadding(uint8_t *data, size_t len, size_t block_size);
size_t RemovePadding(uint8_t *data, size_t len, size_t block_size);

// Генерация ключа из пароля
void PasswordToKey(const char *password, uint8_t *key_out);

// Генерация случайной синхропосылки (IV)
void GenerateIV(uint8_t *iv);

#endif
