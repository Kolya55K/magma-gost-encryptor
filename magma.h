#ifndef MAGMA_H
#define MAGMA_H

#include <stdint.h>

// Базовое шифрование/расшифрование блока 64 бита (ECB)
void Magma_EncryptBlock(uint8_t *block, const uint32_t *keys);
void Magma_DecryptBlock(uint8_t *block, const uint32_t *keys);

// Развертывание ключа (из 32 байт в 32 раундовых ключа)
void Magma_KeySchedule(const uint8_t *key_bytes, uint32_t *round_keys);

#endif
