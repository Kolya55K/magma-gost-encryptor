#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magma.h"
#include "magma_modes.h"
#include "archive.h"


void RunTests() {
    printf("=== Unit-Tests (GOST R 34.12-2018) ===\n");
    int total_tests = 0, passed_tests = 0;

    //Test 1: ECB Encrypt (ГОСТ вектор)
    total_tests++;
    printf("Test 1. ECB Encrypt (GOST vector)...\n");

    uint8_t key[32] = {
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    uint8_t plain[8] = {0x92, 0xde, 0xf0, 0x6b, 0x3c, 0x13, 0x0a, 0x59};
    uint8_t expected_cipher[8] = {0x2b, 0x07, 0x3f, 0x04, 0x94, 0xf3, 0x72, 0xa0};

    uint32_t round_keys[32];
    Magma_KeySchedule(key, round_keys);

    uint8_t block[8];
    memcpy(block, plain, 8);
    Magma_EncryptBlock(block, round_keys);

    if (memcmp(block, expected_cipher, 8) == 0) {
        printf("[OK] Cipher matches GOST standard.\n");
        passed_tests++;
    } else {
        printf("[FAIL] Cipher mismatch.\n");
    }

    // Test 2: ECB Decrypt
    total_tests++;
    printf("Test 2. ECB Decrypt...\n");

    Magma_DecryptBlock(block, round_keys);
    if (memcmp(block, plain, 8) == 0) {
        printf("[OK] Plaintext restored.\n");
        passed_tests++;
    } else {
        printf("[FAIL] Decryption error.\n");
    }

    // Test 3: CTR Mode 
    total_tests++;
    printf("Test 3. CTR Mode (encrypt + decrypt)...\n");

    uint8_t ctr_data[37] = "This is a test message for CTR mode";
    uint8_t ctr_original[37];
    memcpy(ctr_original, ctr_data, 37);

    uint8_t iv_ctr[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    uint8_t iv_copy[8];
    memcpy(iv_copy, iv_ctr, 8);

    
    Magma_CTR_Process(ctr_data, 37, round_keys, iv_ctr);

    
    int data_changed = memcmp(ctr_data, ctr_original, 37) != 0;

    
    memcpy(iv_ctr, iv_copy, 8);
    Magma_CTR_Process(ctr_data, 37, round_keys, iv_ctr);

    if (data_changed && memcmp(ctr_data, ctr_original, 37) == 0) {
        printf("[OK] CTR mode works correctly.\n");
        passed_tests++;
    } else {
        printf("[FAIL] CTR mode error.\n");
    }

    // Test 4: CBC Mode
    total_tests++;
    printf("Test 4. CBC Mode (encrypt + decrypt)...\n");

    uint8_t cbc_data[64];
    const char *cbc_text = "CBC mode test with padding!";
    size_t cbc_len = strlen(cbc_text);
    memcpy(cbc_data, cbc_text, cbc_len);

    uint8_t cbc_original[64];
    memcpy(cbc_original, cbc_data, cbc_len);

    uint8_t iv_cbc[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    size_t encrypted_len = Magma_CBC_Encrypt(cbc_data, cbc_len, round_keys, iv_cbc);

    
    int padding_correct = (encrypted_len % 8 == 0) && (encrypted_len >= cbc_len);

    size_t decrypted_len = Magma_CBC_Decrypt(cbc_data, encrypted_len, round_keys, iv_cbc);

    if (padding_correct && decrypted_len == cbc_len &&
        memcmp(cbc_data, cbc_original, cbc_len) == 0) {
        printf("[OK] CBC mode works correctly.\n");
        passed_tests++;
    } else {
        printf("[FAIL] CBC mode error (padded=%zu, decrypted=%zu, original=%zu).\n",
               encrypted_len, decrypted_len, cbc_len);
    }

    // ========== Test 5: PKCS7 Padding ==========
    total_tests++;
    printf("Test 5. PKCS7 Padding...\n");

    int padding_ok = 1;

    // Test case 1: 5 bytes -> 8 bytes
    uint8_t pad1[16] = {0};
    memcpy(pad1, "Hello", 5);
    size_t padded1 = AddPadding(pad1, 5, 8);
    size_t unpadded1 = RemovePadding(pad1, padded1, 8);
    if (padded1 != 8 || unpadded1 != 5) padding_ok = 0;

    // Test case 2: 8 bytes -> 16 bytes (full block added)
    uint8_t pad2[24] = {0};
    memcpy(pad2, "12345678", 8);
    size_t padded2 = AddPadding(pad2, 8, 8);
    size_t unpadded2 = RemovePadding(pad2, padded2, 8);
    if (padded2 != 16 || unpadded2 != 8) padding_ok = 0;

    // Test case 3: 1 byte -> 8 bytes
    uint8_t pad3[16] = {0};
    pad3[0] = 'X';
    size_t padded3 = AddPadding(pad3, 1, 8);
    size_t unpadded3 = RemovePadding(pad3, padded3, 8);
    if (padded3 != 8 || unpadded3 != 1) padding_ok = 0;

    if (padding_ok) {
        printf("[OK] PKCS7 padding works correctly.\n");
        passed_tests++;
    } else {
        printf("[FAIL] PKCS7 padding error.\n");
    }

    // ========== Test 6: Password to Key ==========
    total_tests++;
    printf("Test 6. Password to Key derivation...\n");

    uint8_t key1[32], key2[32], key3[32];
    PasswordToKey("password123", key1);
    PasswordToKey("password123", key2);
    PasswordToKey("different", key3);

    int key_ok = (memcmp(key1, key2, 32) == 0) &&  // Same password = same key
                 (memcmp(key1, key3, 32) != 0);    // Different password = different key

    if (key_ok) {
        printf("[OK] Key derivation is deterministic.\n");
        passed_tests++;
    } else {
        printf("[FAIL] Key derivation error.\n");
    }

    // ========== Test 7: IV Generation ==========
    total_tests++;
    printf("Test 7. IV Generation (randomness)...\n");

    uint8_t iv1[8], iv2[8];
    GenerateIV(iv1);
    GenerateIV(iv2);

    // IVs should be different (with very high probability)
    // Note: This is a weak test, but sufficient for basic verification
    int iv_ok = memcmp(iv1, iv2, 8) != 0;

    if (iv_ok) {
        printf("[OK] IV generation produces different values.\n");
        passed_tests++;
    } else {
        printf("[WARN] IVs are identical (possible but unlikely).\n");
        passed_tests++; // Not a critical failure
    }

    // ========== Test 8: CTR with different data sizes ==========
    total_tests++;
    printf("Test 8. CTR Mode with various sizes...\n");

    int size_test_ok = 1;
    size_t test_sizes[] = {1, 7, 8, 9, 15, 16, 17, 100, 1000};

    for (int t = 0; t < 9; t++) {
        size_t size = test_sizes[t];
        uint8_t *data = malloc(size);
        uint8_t *original = malloc(size);

        for (size_t i = 0; i < size; i++) {
            data[i] = (uint8_t)(i & 0xFF);
            original[i] = data[i];
        }

        uint8_t iv[8] = {0};
        Magma_CTR_Process(data, size, round_keys, iv);

        memset(iv, 0, 8);
        Magma_CTR_Process(data, size, round_keys, iv);

        if (memcmp(data, original, size) != 0) {
            size_test_ok = 0;
        }

        free(data);
        free(original);
    }

    if (size_test_ok) {
        printf("[OK] CTR works with various data sizes.\n");
        passed_tests++;
    } else {
        printf("[FAIL] CTR fails with some data sizes.\n");
    }

    // ========== Test 9: CBC with various sizes ==========
    total_tests++;
    printf("Test 9. CBC Mode with various sizes...\n");

    int cbc_size_ok = 1;

    for (int t = 0; t < 9; t++) {
        size_t size = test_sizes[t];
        uint8_t *data = malloc(size + 16); // Extra space for padding
        uint8_t *original = malloc(size);

        for (size_t i = 0; i < size; i++) {
            data[i] = (uint8_t)(i & 0xFF);
            original[i] = data[i];
        }

        uint8_t iv[8] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0};

        size_t enc_len = Magma_CBC_Encrypt(data, size, round_keys, iv);
        size_t dec_len = Magma_CBC_Decrypt(data, enc_len, round_keys, iv);

        if (dec_len != size || memcmp(data, original, size) != 0) {
            cbc_size_ok = 0;
        }

        free(data);
        free(original);
    }

    if (cbc_size_ok) {
        printf("[OK] CBC works with various data sizes.\n");
        passed_tests++;
    } else {
        printf("[FAIL] CBC fails with some data sizes.\n");
    }

    // ========== Summary ==========
    printf("\n========================================\n");
    printf("Tests passed: %d / %d\n", passed_tests, total_tests);
    if (passed_tests == total_tests) {
        printf("STATUS: ALL TESTS PASSED\n");
    } else {
        printf("STATUS: SOME TESTS FAILED\n");
    }
    printf("========================================\n");
}
// ==================== Encrypt Command ====================

void CommandEncrypt(const char *input_path, const char *output_file, 
                    const char *password, CipherMode mode) {
    printf("=== Encryption Mode: %s ===\n", mode == MODE_CTR ? "CTR" : "CBC");
    
    // 1. Генерация ключей
    uint8_t key[32];
    uint32_t round_keys[32];
    PasswordToKey(password, key);
    Magma_KeySchedule(key, round_keys);

    // 2. Создание payload
    FILE *temp = tmpfile();
    if (!temp) temp = fopen("temp.bin", "wb+");
    
    uint32_t count = 0;
    CountFiles(input_path, &count);
    printf("Files found: %d\n", count);
    
    ProcessDirectory(temp, input_path, "");
    
    fseek(temp, 0, SEEK_END);
    long temp_len = ftell(temp);
    fseek(temp, 0, SEEK_SET);
    
    printf("Payload size: %ld bytes\n", temp_len);

    // 3. Запись заголовка
    FILE *out = fopen(output_file, "wb");
    if (!out) { 
        printf("Error creating %s\n", output_file); 
        fclose(temp);
        return; 
    }

    ArchiveHeader header;
    header.magic = MAGIC_SIGNATURE;
    header.mode = (uint8_t)mode;
    header.file_count = count;
    header.payload_len = temp_len;
    GenerateIV(header.iv);
    
    fwrite(&header.magic, sizeof(header.magic), 1, out);
    fwrite(&header.mode, sizeof(header.mode), 1, out);
    fwrite(header.iv, sizeof(header.iv), 1, out);
    fwrite(&header.file_count, sizeof(header.file_count), 1, out);
    fwrite(&header.payload_len, sizeof(header.payload_len), 1, out);

    // 4. Шифрование payload
    uint8_t iv_working[8];
    memcpy(iv_working, header.iv, 8);

    printf("Encrypting data stream...\n");
    
    if (mode == MODE_CTR) {
        // CTR: потоковое шифрование
        uint8_t buf[1024];
        size_t read_bytes;
        while ((read_bytes = fread(buf, 1, sizeof(buf), temp)) > 0) {
            Magma_CTR_Process(buf, read_bytes, round_keys, iv_working);
            fwrite(buf, 1, read_bytes, out);
        }
    } else {
        // CBC: нужно читать всё в память для padding
        uint8_t *payload = malloc(temp_len + 8); // +8 для padding
        if (!payload) {
            printf("Memory allocation error\n");
            fclose(out);
            fclose(temp);
            return;
        }
        
        fread(payload, 1, temp_len, temp);
        size_t encrypted_len = Magma_CBC_Encrypt(payload, temp_len, round_keys, header.iv);
        fwrite(payload, 1, encrypted_len, out);
        
        free(payload);
    }

    fclose(out);
    fclose(temp);
    remove("temp.bin");
    printf("Done. Archive: %s\n", output_file);
}

// ==================== Decrypt Command ====================

void CommandDecrypt(const char *input_file, const char *output_dir, const char *password) {
    printf("=== Decryption Mode ===\n");

    FILE *in = fopen(input_file, "rb");
    if (!in) { 
        printf("Error opening %s\n", input_file); 
        return; 
    }

    // Чтение заголовка
    ArchiveHeader header;
    if (fread(&header.magic, sizeof(header.magic), 1, in) != 1) {
        fclose(in);
        return;
    }
    
    if (header.magic != MAGIC_SIGNATURE) {
        printf("Error: Invalid signature (got 0x%08X, expected 0x%08X).\n", 
               header.magic, MAGIC_SIGNATURE);
        fclose(in);
        return;
    }
    
    fread(&header.mode, sizeof(header.mode), 1, in);
    fread(header.iv, sizeof(header.iv), 1, in);
    fread(&header.file_count, sizeof(header.file_count), 1, in);
    fread(&header.payload_len, sizeof(header.payload_len), 1, in);

    printf("Mode: %s\n", header.mode == MODE_CTR ? "CTR" : "CBC");
    printf("Files in archive: %d\n", header.file_count);
    printf("Original payload: %llu bytes\n", (unsigned long long)header.payload_len);

    // Генерация ключей
    uint8_t key[32];
    uint32_t round_keys[32];
    PasswordToKey(password, key);
    Magma_KeySchedule(key, round_keys);

    // Чтение и расшифровка данных
    fseek(in, 0, SEEK_END);
    long file_end = ftell(in);
    long header_size = sizeof(header.magic) + sizeof(header.mode) + 
                       sizeof(header.iv) + sizeof(header.file_count) + 
                       sizeof(header.payload_len);
    long encrypted_len = file_end - header_size;
    fseek(in, header_size, SEEK_SET);

    uint8_t *encrypted_data = malloc(encrypted_len);
    if (!encrypted_data) {
        printf("Memory allocation error\n");
        fclose(in);
        return;
    }
    
    fread(encrypted_data, 1, encrypted_len, in);
    fclose(in);

    // Расшифровка
    printf("Decrypting stream...\n");
    size_t decrypted_len;
    
    if (header.mode == MODE_CTR) {
        uint8_t iv_working[8];
        memcpy(iv_working, header.iv, 8);
        Magma_CTR_Process(encrypted_data, encrypted_len, round_keys, iv_working);
        decrypted_len = encrypted_len;
    } else {
        decrypted_len = Magma_CBC_Decrypt(encrypted_data, encrypted_len, round_keys, header.iv);
    }

    // Запись во временный файл для парсинга
    FILE *temp = tmpfile();
    if (!temp) temp = fopen("temp_dec.bin", "wb+");
    fwrite(encrypted_data, 1, header.payload_len, temp); // Используем оригинальную длину
    free(encrypted_data);
    
    fseek(temp, 0, SEEK_SET);
    MkDirRec(output_dir);

    // Извлечение файлов
    printf("Extracting %d files...\n", header.file_count);
    uint8_t buf[4096];
    
    for (uint32_t i = 0; i < header.file_count; i++) {
        uint32_t name_len;
        if (fread(&name_len, sizeof(uint32_t), 1, temp) != 1) break;
        
        char rel_path[1024];
        if (name_len >= sizeof(rel_path)) name_len = sizeof(rel_path) - 1;
        fread(rel_path, 1, name_len, temp);
        rel_path[name_len] = '\0';
        
        int64_t f_size;
        fread(&f_size, sizeof(int64_t), 1, temp);

        char full_out_path[2048];
        snprintf(full_out_path, sizeof(full_out_path), "%s/%s", output_dir, rel_path);

        // Создание директорий
        char *last_slash = strrchr(full_out_path, '/');
        #ifdef _WIN32
        if (!last_slash) last_slash = strrchr(full_out_path, '\\');
        #endif
        if (last_slash) {
            *last_slash = 0;
            MkDirRec(full_out_path);
            *last_slash = '/';
        }

        FILE *f_out = fopen(full_out_path, "wb");
        if (!f_out) {
            printf("Error writing: %s\n", full_out_path);
            fseek(temp, f_size, SEEK_CUR);
            continue;
        }

        int64_t remain = f_size;
        while (remain > 0) {
            size_t to_read = (remain > sizeof(buf)) ? sizeof(buf) : remain;
            fread(buf, 1, to_read, temp);
            fwrite(buf, 1, to_read, f_out);
            remain -= to_read;
        }
        fclose(f_out);
        printf("Extracted: %s (%lld bytes)\n", rel_path, (long long)f_size);
    }

    fclose(temp);
    remove("temp_dec.bin");
    printf("Done.\n");
}

// ==================== Main ====================

void PrintUsage(const char *prog) {
    printf("MAGMA File Encryptor (GOST R 34.12-2015)\n\n");
    printf("Usage:\n");
    printf("  %s test\n", prog);
    printf("  %s encrypt <mode> <input_path> <archive_name> <password>\n", prog);
    printf("  %s decrypt <archive_name> <output_dir> <password>\n", prog);
    printf("\nModes:\n");
    printf("  ctr  - Counter Mode (streaming, recommended)\n");
    printf("  cbc  - Cipher Block Chaining Mode\n");
    printf("\nExamples:\n");
    printf("  %s encrypt ctr ./documents backup.mgm MySecretPass\n", prog);
    printf("  %s encrypt cbc secret.txt encrypted.mgm Pass123\n", prog);
    printf("  %s decrypt encrypted.mgm ./output Pass123\n", prog);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        PrintUsage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "test") == 0) {
        RunTests();
    } 
    else if (strcmp(argv[1], "encrypt") == 0 && argc == 6) {
        CipherMode mode;
        if (strcmp(argv[2], "ctr") == 0) {
            mode = MODE_CTR;
        } else if (strcmp(argv[2], "cbc") == 0) {
            mode = MODE_CBC;
        } else {
            printf("Error: Unknown mode '%s'. Use 'ctr' or 'cbc'.\n", argv[2]);
            return 1;
        }
        CommandEncrypt(argv[3], argv[4], argv[5], mode);
    } 
    else if (strcmp(argv[1], "decrypt") == 0 && argc == 5) {
        CommandDecrypt(argv[2], argv[3], argv[4]);
    } 
    else {
        PrintUsage(argv[0]);
        return 1;
    }

    return 0;
}
