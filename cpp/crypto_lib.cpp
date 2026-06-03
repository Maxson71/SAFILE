#include "crypto_lib.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>

namespace {

constexpr int kAes256KeySize = 32;
constexpr int kAes256XtsKeySize = 64;
constexpr int kGcmTagSize = 16;
constexpr int kRecommendedNonceSize = 12;
constexpr int kAesBlockSize = 16;

template <std::size_t Size>
class CleansedByteArray {
public:
    std::array<std::uint8_t, Size> value{};

    ~CleansedByteArray() {
        OPENSSL_cleanse(value.data(), value.size());
    }
};

void set_error(char* error_buffer, int error_buffer_len, const char* message) {
    if (error_buffer == nullptr || error_buffer_len <= 0) {
        return;
    }

    std::snprintf(error_buffer, static_cast<std::size_t>(error_buffer_len), "%s", message);
}

bool validate_common_parameters(
    const std::uint8_t* input,
    int input_len,
    const std::uint8_t* key,
    int key_len,
    const std::uint8_t* nonce,
    int nonce_len,
    std::uint8_t* output,
    int* output_len,
    char* error_buffer,
    int error_buffer_len
) {
    if (input == nullptr || input_len < 0) {
        set_error(error_buffer, error_buffer_len, "Invalid input buffer.");
        return false;
    }
    if (key == nullptr || key_len != kAes256KeySize) {
        set_error(error_buffer, error_buffer_len, "AES-256 requires a 32-byte key.");
        return false;
    }
    if (nonce == nullptr || nonce_len != kRecommendedNonceSize) {
        set_error(error_buffer, error_buffer_len, "AES-GCM requires a 12-byte nonce.");
        return false;
    }
    if (output == nullptr || output_len == nullptr) {
        set_error(error_buffer, error_buffer_len, "Invalid output buffer.");
        return false;
    }

    return true;
}

bool validate_xts_parameters(
    const std::uint8_t* input,
    int input_len,
    const std::uint8_t* key,
    int key_len,
    int data_unit_size,
    std::uint8_t* output,
    int* output_len,
    char* error_buffer,
    int error_buffer_len
) {
    if (input == nullptr || input_len <= 0) {
        set_error(error_buffer, error_buffer_len, "Invalid XTS input buffer.");
        return false;
    }
    if (key == nullptr || key_len != kAes256XtsKeySize) {
        set_error(error_buffer, error_buffer_len, "AES-256-XTS requires a 64-byte key.");
        return false;
    }
    if (std::memcmp(key, key + kAes256KeySize, kAes256KeySize) == 0) {
        set_error(error_buffer, error_buffer_len, "AES-XTS key halves must be different.");
        return false;
    }
    if (data_unit_size < kAesBlockSize || data_unit_size % kAesBlockSize != 0) {
        set_error(error_buffer, error_buffer_len, "AES-XTS data unit size must be a multiple of 16 bytes.");
        return false;
    }
    if (input_len % kAesBlockSize != 0) {
        set_error(error_buffer, error_buffer_len, "AES-XTS payload length must be a multiple of 16 bytes.");
        return false;
    }
    if (output == nullptr || output_len == nullptr) {
        set_error(error_buffer, error_buffer_len, "Invalid XTS output buffer.");
        return false;
    }

    return true;
}

bool process_xts(
    bool encrypt,
    const std::uint8_t* input,
    int input_len,
    const std::uint8_t* key,
    int key_len,
    std::uint64_t start_data_unit_number,
    int data_unit_size,
    std::uint8_t* output,
    int* output_len,
    char* error_buffer,
    int error_buffer_len
) {
    if (!validate_xts_parameters(input, input_len, key, key_len, data_unit_size, output, output_len, error_buffer, error_buffer_len)) {
        return false;
    }

    *output_len = 0;
    int total_written = 0;
    int offset = 0;

    while (offset < input_len) {
        const int chunk_len = std::min(data_unit_size, input_len - offset);
        if (chunk_len < kAesBlockSize) {
            set_error(error_buffer, error_buffer_len, "Each AES-XTS data unit must contain at least one block.");
            return false;
        }

        CleansedByteArray<kAesBlockSize> tweak;
        const std::uint64_t unit_number = start_data_unit_number + static_cast<std::uint64_t>(offset / data_unit_size);
        for (int index = 0; index < 8; ++index) {
            tweak.value[static_cast<std::size_t>(index)] = static_cast<std::uint8_t>((unit_number >> (8 * index)) & 0xFF);
        }

        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        if (!ctx) {
            set_error(error_buffer, error_buffer_len, "Failed to allocate OpenSSL XTS cipher context.");
            return false;
        }

        int len = 0;
        int written_this_unit = 0;
        const EVP_CIPHER* cipher = EVP_aes_256_xts();

        if (encrypt) {
            if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key, tweak.value.data()) != 1) {
                set_error(error_buffer, error_buffer_len, "Failed to initialize AES-XTS encryption.");
                return false;
            }
            if (EVP_EncryptUpdate(ctx.get(), output + offset, &len, input + offset, chunk_len) != 1) {
                set_error(error_buffer, error_buffer_len, "AES-XTS encryption failed during data processing.");
                return false;
            }
            written_this_unit += len;
            if (EVP_EncryptFinal_ex(ctx.get(), output + offset + written_this_unit, &len) != 1) {
                set_error(error_buffer, error_buffer_len, "AES-XTS encryption finalization failed.");
                return false;
            }
            written_this_unit += len;
        } else {
            if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, key, tweak.value.data()) != 1) {
                set_error(error_buffer, error_buffer_len, "Failed to initialize AES-XTS decryption.");
                return false;
            }
            if (EVP_DecryptUpdate(ctx.get(), output + offset, &len, input + offset, chunk_len) != 1) {
                set_error(error_buffer, error_buffer_len, "AES-XTS decryption failed during data processing.");
                return false;
            }
            written_this_unit += len;
            if (EVP_DecryptFinal_ex(ctx.get(), output + offset + written_this_unit, &len) != 1) {
                set_error(error_buffer, error_buffer_len, "AES-XTS decryption finalization failed.");
                return false;
            }
            written_this_unit += len;
        }

        if (written_this_unit != chunk_len) {
            set_error(error_buffer, error_buffer_len, "AES-XTS produced an unexpected output length.");
            return false;
        }

        offset += chunk_len;
        total_written += written_this_unit;
    }

    *output_len = total_written;
    return true;
}

bool process_xts_unit64(
    bool encrypt,
    const std::uint8_t* input,
    std::uint64_t input_len,
    const std::uint8_t* key,
    std::uint64_t key_len,
    std::uint64_t data_unit_number,
    std::uint64_t data_unit_size,
    std::uint8_t* output,
    std::uint64_t* output_len,
    char* error_buffer,
    std::uint64_t error_buffer_len
) {
    const int safe_error_buffer_len = error_buffer_len > static_cast<std::uint64_t>(std::numeric_limits<int>::max())
        ? std::numeric_limits<int>::max()
        : static_cast<int>(error_buffer_len);

    if (output_len == nullptr) {
        set_error(error_buffer, safe_error_buffer_len, "Invalid XTS output length pointer.");
        return false;
    }
    *output_len = 0;

    if (input_len > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        set_error(error_buffer, safe_error_buffer_len, "AES-XTS unit input is too large for OpenSSL EVP.");
        return false;
    }
    if (key_len > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        set_error(error_buffer, safe_error_buffer_len, "AES-XTS key length is too large.");
        return false;
    }
    if (data_unit_size > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        set_error(error_buffer, safe_error_buffer_len, "AES-XTS data unit size is too large.");
        return false;
    }
    if (input_len > data_unit_size) {
        set_error(error_buffer, safe_error_buffer_len, "AES-XTS unit input cannot exceed the data unit size.");
        return false;
    }

    int written = 0;
    const bool ok = process_xts(
        encrypt,
        input,
        static_cast<int>(input_len),
        key,
        static_cast<int>(key_len),
        data_unit_number,
        static_cast<int>(data_unit_size),
        output,
        &written,
        error_buffer,
        safe_error_buffer_len
    );
    if (!ok) {
        return false;
    }

    *output_len = static_cast<std::uint64_t>(written);
    return true;
}

}  // namespace

extern "C" int encrypt_data(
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
) {
    if (!validate_common_parameters(
            plaintext,
            plaintext_len,
            key,
            key_len,
            nonce,
            nonce_len,
            output,
            output_len,
            error_buffer,
            error_buffer_len)) {
        return 0;
    }
    *output_len = 0;

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        set_error(error_buffer, error_buffer_len, "Failed to allocate OpenSSL cipher context.");
        return 0;
    }

    int len = 0;
    int total_written = 0;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        set_error(error_buffer, error_buffer_len, "EVP_EncryptInit_ex failed.");
        return 0;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, nonce_len, nullptr) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to set AES-GCM nonce length.");
        return 0;
    }

    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to initialize AES-GCM key and nonce.");
        return 0;
    }

    if (EVP_EncryptUpdate(ctx.get(), output, &len, plaintext, plaintext_len) != 1) {
        set_error(error_buffer, error_buffer_len, "Encryption failed during data processing.");
        return 0;
    }
    total_written += len;

    if (EVP_EncryptFinal_ex(ctx.get(), output + total_written, &len) != 1) {
        set_error(error_buffer, error_buffer_len, "Encryption finalization failed.");
        return 0;
    }
    total_written += len;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kGcmTagSize, output + total_written) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to retrieve the AES-GCM authentication tag.");
        return 0;
    }
    total_written += kGcmTagSize;

    *output_len = total_written;
    return 1;
}

extern "C" int decrypt_data(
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
) {
    if (!validate_common_parameters(
            ciphertext_with_tag,
            ciphertext_with_tag_len,
            key,
            key_len,
            nonce,
            nonce_len,
            output,
            output_len,
            error_buffer,
            error_buffer_len)) {
        return 0;
    }
    *output_len = 0;

    if (ciphertext_with_tag_len < kGcmTagSize) {
        set_error(error_buffer, error_buffer_len, "Ciphertext is shorter than the AES-GCM tag.");
        return 0;
    }

    const int ciphertext_len = ciphertext_with_tag_len - kGcmTagSize;
    const std::uint8_t* tag = ciphertext_with_tag + ciphertext_len;

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        set_error(error_buffer, error_buffer_len, "Failed to allocate OpenSSL cipher context.");
        return 0;
    }

    int len = 0;
    int total_written = 0;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        set_error(error_buffer, error_buffer_len, "EVP_DecryptInit_ex failed.");
        return 0;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, nonce_len, nullptr) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to set AES-GCM nonce length.");
        return 0;
    }

    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to initialize AES-GCM key and nonce.");
        return 0;
    }

    if (EVP_DecryptUpdate(ctx.get(), output, &len, ciphertext_with_tag, ciphertext_len) != 1) {
        set_error(error_buffer, error_buffer_len, "Decryption failed during data processing.");
        return 0;
    }
    total_written += len;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagSize, const_cast<std::uint8_t*>(tag)) != 1) {
        set_error(error_buffer, error_buffer_len, "Failed to set the AES-GCM authentication tag.");
        return 0;
    }

    if (EVP_DecryptFinal_ex(ctx.get(), output + total_written, &len) != 1) {
        set_error(error_buffer, error_buffer_len, "Authentication failed. The password is incorrect or the container was modified.");
        return 0;
    }
    total_written += len;

    *output_len = total_written;
    return 1;
}

extern "C" int encrypt_xts_unit(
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
) {
    return process_xts_unit64(
        true,
        plaintext,
        plaintext_len,
        key,
        key_len,
        data_unit_number,
        data_unit_size,
        output,
        output_len,
        error_buffer,
        error_buffer_len
    ) ? 1 : 0;
}

extern "C" int decrypt_xts_unit(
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
) {
    return process_xts_unit64(
        false,
        ciphertext,
        ciphertext_len,
        key,
        key_len,
        data_unit_number,
        data_unit_size,
        output,
        output_len,
        error_buffer,
        error_buffer_len
    ) ? 1 : 0;
}
