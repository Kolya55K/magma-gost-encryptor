class Magma:
    """
    Реализация блочного шифра ГОСТ Р 34.12-2018 (Магма)
    Размер блока: 64 бита
    Длина ключа: 256 бит
    """
    
    # S-блоки согласно RFC 8891
    S_BOX = [
        [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
        [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
        [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
        [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
        [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
        [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
        [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
        [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2]
    ]
    
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError(f"Ключ должен быть 32 байта (256 бит), получено {len(key)} байт")
        self.key = key
        self.subkeys = self._generate_subkeys()
    
    def _generate_subkeys(self):
        """Разбиение основного ключа на 8 подключей по 32 бита"""
        subkeys = []
        for i in range(8):
            # ИСПРАВЛЕНИЕ: используем big-endian для соответствия RFC 8891
            subkey = int.from_bytes(self.key[i*4:(i+1)*4], byteorder='big')
            subkeys.append(subkey)
        return subkeys
    
    def _t_transform(self, value):
        """Нелинейное преобразование T (подстановка через S-блоки)"""
        result = 0
        for i in range(8):
            nibble = (value >> (4 * i)) & 0x0F
            substituted = self.S_BOX[i][nibble]
            result |= substituted << (4 * i)
        return result
    
    def _g_transform(self, k, a):
        """G-преобразование (функция раунда)"""
        temp = (k + a) & 0xFFFFFFFF
        temp = self._t_transform(temp)
        temp = ((temp << 11) | (temp >> 21)) & 0xFFFFFFFF
        return temp
    
    def _feistel_round(self, left, right, subkey):
        """Один раунд сети Фейстеля"""
        return right, left ^ self._g_transform(subkey, right)
    
    def encrypt_block(self, block):
        """Шифрование одного 64-битного блока"""
        if len(block) != 8:
            raise ValueError("Блок должен быть 8 байт")
        
        # ИСПРАВЛЕНИЕ: big-endian для соответствия стандарту
        left = int.from_bytes(block[0:4], byteorder='big')
        right = int.from_bytes(block[4:8], byteorder='big')
        
        # Раунды 1-24: K0-K7 три раза
        for i in range(24):
            left, right = self._feistel_round(left, right, self.subkeys[i % 8])
        
        # Раунды 25-32: K7-K0 в обратном порядке
        for i in range(7, -1, -1):
            left, right = self._feistel_round(left, right, self.subkeys[i])
        
        # Финальный обмен
        right, left = left, right
        
        return left.to_bytes(4, byteorder='big') + right.to_bytes(4, byteorder='big')
    
    def decrypt_block(self, block):
        """Расшифрование одного 64-битного блока"""
        if len(block) != 8:
            raise ValueError("Блок должен быть 8 байт")
        
        left = int.from_bytes(block[0:4], byteorder='big')
        right = int.from_bytes(block[4:8], byteorder='big')
        
        # Раунды 1-8: K0-K7
        for i in range(8):
            left, right = self._feistel_round(left, right, self.subkeys[i])
        
        # Раунды 9-32: K7-K0 три раза
        for i in range(24):
            left, right = self._feistel_round(left, right, self.subkeys[7 - (i % 8)])
        
        right, left = left, right
        
        return left.to_bytes(4, byteorder='big') + right.to_bytes(4, byteorder='big')
    
    def encrypt(self, data, mode='ECB', iv=None):
        """Шифрование данных"""
        padding_length = 8 - (len(data) % 8)
        data += bytes([padding_length] * padding_length)
        
        result = b''
        
        if mode == 'ECB':
            for i in range(0, len(data), 8):
                result += self.encrypt_block(data[i:i+8])
        
        elif mode == 'CBC':
            if not iv or len(iv) != 8:
                raise ValueError("Для CBC нужен IV длиной 8 байт")
            previous_block = iv
            for i in range(0, len(data), 8):
                block = bytes(a ^ b for a, b in zip(data[i:i+8], previous_block))
                encrypted = self.encrypt_block(block)
                result += encrypted
                previous_block = encrypted
        
        return result
    
    def decrypt(self, data, mode='ECB', iv=None):
        """Расшифрование данных"""
        if len(data) % 8 != 0:
            raise ValueError("Длина должна быть кратна 8")
        
        result = b''
        
        if mode == 'ECB':
            for i in range(0, len(data), 8):
                result += self.decrypt_block(data[i:i+8])
        
        elif mode == 'CBC':
            if not iv or len(iv) != 8:
                raise ValueError("Для CBC нужен IV длиной 8 байт")
            previous_block = iv
            for i in range(0, len(data), 8):
                block = data[i:i+8]
                decrypted = self.decrypt_block(block)
                result += bytes(a ^ b for a, b in zip(decrypted, previous_block))
                previous_block = block
        
        padding_length = result[-1]
        return result[:-padding_length]


# ============= ТЕСТЫ =============

if __name__ == "__main__":
    print("=" * 60)
    print("ИСПРАВЛЕННАЯ ВЕРСИЯ - Тест с RFC 8891")
    print("=" * 60)
    
    # Официальный тестовый вектор
    test_key = bytes.fromhex('ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff')
    test_plaintext = bytes.fromhex('fedcba9876543210')
    test_expected = bytes.fromhex('4ee901e5c2d8ca3d')
    
    test_cipher = Magma(test_key)
    test_result = test_cipher.encrypt_block(test_plaintext)
    
    print(f"Открытый текст: {test_plaintext.hex()}")
    print(f"Ожидается:      {test_expected.hex()}")
    print(f"Получено:       {test_result.hex()}")
    print(f"✓ ТЕСТ ПРОЙДЕН!" if test_result == test_expected else "✗ Тест провален!")
    
    # Проверка расшифрования
    test_decrypted = test_cipher.decrypt_block(test_result)
    print(f"Расшифровано:   {test_decrypted.hex()}")
    print(f"✓ Обратимость OK!" if test_decrypted == test_plaintext else "✗ Ошибка!")
    
    print("\n" + "=" * 60)
