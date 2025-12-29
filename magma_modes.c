#include "magma_modes.h"
#include "magma.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define BLOCK_SIZE 8

// ==================== CTR Mode ====================

static void CTR_Increment(uint8_t *counter) {
    for (int i = 0; i < 8; i++) {
        counter[i]++;
        if (counter[i] != 0) break;
    }
}

void Magma_CTR_Process(uint8_t *data, size_t len, const uint32_t *round_keys, uint8_t *iv) {
    uint8_t counter[8];
    uint8_t gamma[8];
    memcpy(counter, iv, 8);

    size_t processed = 0;
    while (processed < len) {
        memcpy(gamma, counter, 8);
        Magma_EncryptBlock(gamma, round_keys);
        
        size_t block_limit = (len - processed) < 8 ? (len - processed) : 8;
        for (size_t i = 0; i < block_limit; i++) {
            data[processed + i] ^= gamma[i];
        }
        
        CTR_Increment(counter);
        processed += 8;
    }
    memcpy(iv, counter, 8);
}

// ==================== PKCS7 Padding ====================

size_t AddPadding(uint8_t *data, size_t len, size_t block_size) {
    // PKCS7: добавляем от 1 до block_size байт
    // Значение каждого байта = количество добавленных байт
    size_t padding_len = block_size - (len % block_size);
    for (size_t i = 0; i < padding_len; i++) {
        data[len + i] = (uint8_t)padding_len;
    }
    return len + padding_len;
}

size_t RemovePadding(uint8_t *data, size_t len, size_t block_size) {
    if (len == 0 || len % block_size != 0) return len;
    
    uint8_t padding_val = data[len - 1];
    
    // Проверка корректности padding
    if (padding_val == 0 || padding_val > block_size) return len;
    
    for (size_t i = 0; i < padding_val; i++) {
        if (data[len - 1 - i] != padding_val) return len; // Некорректный padding
    }
    
    return len - padding_val;
}

// ==================== CBC Mode ====================

size_t Magma_CBC_Encrypt(uint8_t *data, size_t len, const uint32_t *round_keys, const uint8_t *iv) {
    // Добавляем padding
    size_t padded_len = AddPadding(data, len, BLOCK_SIZE);
    
    uint8_t prev_block[BLOCK_SIZE];
    memcpy(prev_block, iv, BLOCK_SIZE);
    
    for (size_t offset = 0; offset < padded_len; offset += BLOCK_SIZE) {
        // XOR с предыдущим шифроблоком (или IV для первого блока)
        for (int i = 0; i < BLOCK_SIZE; i++) {
            data[offset + i] ^= prev_block[i];
        }
        
        // Шифруем блок
        Magma_EncryptBlock(&data[offset], round_keys);
        
        // Сохраняем для следующей итерации
        memcpy(prev_block, &data[offset], BLOCK_SIZE);
    }
    
    return padded_len;
}

size_t Magma_CBC_Decrypt(uint8_t *data, size_t len, const uint32_t *round_keys, const uint8_t *iv) {
    if (len == 0 || len % BLOCK_SIZE != 0) return len;
    
    uint8_t prev_cipher[BLOCK_SIZE];
    uint8_t curr_cipher[BLOCK_SIZE];
    memcpy(prev_cipher, iv, BLOCK_SIZE);
    
    for (size_t offset = 0; offset < len; offset += BLOCK_SIZE) {
        // Сохраняем текущий шифроблок до расшифровки
        memcpy(curr_cipher, &data[offset], BLOCK_SIZE);
        
        // Расшифровываем блок
        Magma_DecryptBlock(&data[offset], round_keys);
        
        // XOR с предыдущим шифроблоком
        for (int i = 0; i < BLOCK_SIZE; i++) {
            data[offset + i] ^= prev_cipher[i];
        }
        
        // Обновляем предыдущий блок
        memcpy(prev_cipher, curr_cipher, BLOCK_SIZE);
    }
    
    // Убираем padding
    return RemovePadding(data, len, BLOCK_SIZE);
}

// ==================== Key & IV Generation ====================

void PasswordToKey(const char *password, uint8_t *key_out) {
    for(int i = 0; i < 32; i++) key_out[i] = 0x55 ^ i;
    size_t pass_len = strlen(password);
    if(pass_len == 0) return;

    for(int round = 0; round < 1000; round++) {
        for(size_t i = 0; i < pass_len; i++) {
            uint8_t p = (uint8_t)password[i];
            key_out[i % 32] ^= p;
            key_out[(i + 1) % 32] += (p << 1);
            
            // Avalanche effect
            uint32_t tmp = 0;
            size_t idx = i % 28;
            memcpy(&tmp, &key_out[idx], 4);
            tmp = (tmp << 11) | (tmp >> 21);
            tmp ^= round;
            memcpy(&key_out[idx], &tmp, 4);
        }
    }
}

void GenerateIV(uint8_t *iv) {
    static int seeded = 0;
    if (!seeded) {
        srand((unsigned int)time(NULL) ^ (unsigned int)clock());
        seeded = 1;
    }
    for(int i = 0; i < 8; i++) {
        iv[i] = rand() % 256;
    }
}
