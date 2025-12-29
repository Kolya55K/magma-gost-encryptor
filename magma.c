#include "magma.h"

// Таблица подстановок (S-Box) id-tc26-gost-3412-2015-magma
static const uint8_t Pi[8][16] = {
    {12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1},
    {6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15},
    {11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0},
    {12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11},
    {7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12},
    {5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0},
    {8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7},
    {1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2}
};

static uint32_t rotl11(uint32_t x) {
    return (x << 11) | (x >> 21);
}

// Функция g: вход k (ключ раунда) и a (32 бита данных)
static uint32_t g(uint32_t k, uint32_t a) {
    uint32_t internal = (k + a);
    uint32_t output = 0;
    
    for (int i = 0; i < 8; i++) {
        uint8_t nibble = (internal >> (4 * i)) & 0x0F;
        nibble = Pi[i][nibble];
        output |= ((uint32_t)nibble << (4 * i));
    }
    
    return rotl11(output);
}

// =====================================================
// ИСПРАВЛЕНИЕ: Чтение ключа в Big-Endian порядке
// =====================================================
void Magma_KeySchedule(const uint8_t *key_bytes, uint32_t *round_keys) {
    uint32_t K[8];
    
    // Big-Endian: старший байт идёт первым
    for (int i = 0; i < 8; i++) {
        K[i] = ((uint32_t)key_bytes[i*4 + 0] << 24) |
               ((uint32_t)key_bytes[i*4 + 1] << 16) |
               ((uint32_t)key_bytes[i*4 + 2] << 8)  |
               ((uint32_t)key_bytes[i*4 + 3]);
    }
    
    // Раунды 1-24: K1...K8 повторяются 3 раза
    for (int i = 0; i < 24; i++) round_keys[i] = K[i % 8];
    // Раунды 25-32: K8...K1 (обратный порядок)
    for (int i = 0; i < 8; i++) round_keys[24 + i] = K[7 - i];
}

// =====================================================
// ИСПРАВЛЕНИЕ: Чтение/запись блока в Big-Endian,
// a1 из байтов 0-3 (старшая часть), a0 из байтов 4-7 (младшая)
// =====================================================
void Magma_EncryptBlock(uint8_t *block, const uint32_t *keys) {
    // Big-Endian чтение:
    // a1 - старшие 32 бита (байты 0-3)
    // a0 - младшие 32 бита (байты 4-7)
    uint32_t a1 = ((uint32_t)block[0] << 24) | ((uint32_t)block[1] << 16) |
                  ((uint32_t)block[2] << 8)  | ((uint32_t)block[3]);
    uint32_t a0 = ((uint32_t)block[4] << 24) | ((uint32_t)block[5] << 16) |
                  ((uint32_t)block[6] << 8)  | ((uint32_t)block[7]);

    // Раунды 1..31: G[K](a1, a0) = (a0, g(K, a0) ^ a1)
    for (int i = 0; i < 31; i++) {
        uint32_t t = g(keys[i], a0) ^ a1;
        a1 = a0;
        a0 = t;
    }
    
    // Раунд 32 (без перестановки): a1 = g(K, a0) ^ a1
    a1 = g(keys[31], a0) ^ a1;

    // Big-Endian запись: сначала a1 (старшая часть), потом a0 (младшая)
    block[0] = (a1 >> 24) & 0xFF;
    block[1] = (a1 >> 16) & 0xFF;
    block[2] = (a1 >> 8)  & 0xFF;
    block[3] = a1 & 0xFF;
    block[4] = (a0 >> 24) & 0xFF;
    block[5] = (a0 >> 16) & 0xFF;
    block[6] = (a0 >> 8)  & 0xFF;
    block[7] = a0 & 0xFF;
}

void Magma_DecryptBlock(uint8_t *block, const uint32_t *keys) {
    // Big-Endian чтение
    uint32_t a1 = ((uint32_t)block[0] << 24) | ((uint32_t)block[1] << 16) |
                  ((uint32_t)block[2] << 8)  | ((uint32_t)block[3]);
    uint32_t a0 = ((uint32_t)block[4] << 24) | ((uint32_t)block[5] << 16) |
                  ((uint32_t)block[6] << 8)  | ((uint32_t)block[7]);

    // Отмена раунда 32 (без перестановки)
    a1 = g(keys[31], a0) ^ a1;

    // Отмена раундов 31..1 (в обратном порядке)
    for (int i = 30; i >= 0; i--) {
        // Обратная перестановка (swap)
        uint32_t t = a1;
        a1 = a0;
        a0 = t;
        
        // ИСПРАВЛЕНО: XOR применяется к a1, g вычисляется от a0
        a1 = g(keys[i], a0) ^ a1;
    }

    // Big-Endian запись
    block[0] = (a1 >> 24) & 0xFF;
    block[1] = (a1 >> 16) & 0xFF;
    block[2] = (a1 >> 8)  & 0xFF;
    block[3] = a1 & 0xFF;
    block[4] = (a0 >> 24) & 0xFF;
    block[5] = (a0 >> 16) & 0xFF;
    block[6] = (a0 >> 8)  & 0xFF;
    block[7] = a0 & 0xFF;
}
