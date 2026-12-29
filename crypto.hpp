#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace crypto {

std::vector<uint8_t> sha256(std::span<const uint8_t> data);

std::vector<uint8_t> derive_key(std::string_view passphrase, std::span<const uint8_t> salt);

std::vector<uint8_t> encrypt(
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce
);

std::vector<uint8_t> decrypt(
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce
);

} // namespace crypto

