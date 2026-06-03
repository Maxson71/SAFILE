#pragma once

#include <cstdint>

#ifdef _WIN32
#define CRYPTO_API __declspec(dllexport)
#else
#define CRYPTO_API
#endif

extern "C" {

CRYPTO_API int encrypt_data(
    const std::uint8_t* plaintext,
    int plaintext_len,
    const std::uint8_t* key,
    int key_len,
    const std::uint8_t* nonce,
    int nonce_len,
    std::uint8_t* output,
    int* output_len,
    char* error_buffer,
    int error_buffer_len
);

CRYPTO_API int decrypt_data(
    const std::uint8_t* ciphertext_with_tag,
    int ciphertext_with_tag_len,
    const std::uint8_t* key,
    int key_len,
    const std::uint8_t* nonce,
    int nonce_len,
    std::uint8_t* output,
    int* output_len,
    char* error_buffer,
    int error_buffer_len
);

CRYPTO_API int encrypt_xts_unit(
    const std::uint8_t* plaintext,
    std::uint64_t plaintext_len,
    const std::uint8_t* key,
    std::uint64_t key_len,
    std::uint64_t data_unit_number,
    std::uint64_t data_unit_size,
    std::uint8_t* output,
    std::uint64_t* output_len,
    char* error_buffer,
    std::uint64_t error_buffer_len
);

CRYPTO_API int decrypt_xts_unit(
    const std::uint8_t* ciphertext,
    std::uint64_t ciphertext_len,
    const std::uint8_t* key,
    std::uint64_t key_len,
    std::uint64_t data_unit_number,
    std::uint64_t data_unit_size,
    std::uint8_t* output,
    std::uint64_t* output_len,
    char* error_buffer,
    std::uint64_t error_buffer_len
);

}
