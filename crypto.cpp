#include "crypto.hpp"

#include <array>
#include <bit>
#include <cstring>

namespace {

// --- SHA-256 Helpers ---
constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// --- ChaCha20 Helpers ---
uint32_t load32_le(const uint8_t* src) {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = std::rotl(d, 16);
    c += d; b ^= c; b = std::rotl(b, 12);
    a += b; d ^= a; d = std::rotl(d, 8);
    c += d; b ^= c; b = std::rotl(b, 7);
}

std::array<uint8_t, 64> chacha20_block(
    std::span<const uint8_t> key,
    uint32_t counter,
    std::span<const uint8_t> nonce
) {
    // "expand 32-byte k" ASCII constants + 8 key words + 1 counter + 3 nonce words
    std::array<uint32_t, 16> state = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        load32_le(&key[0]),  load32_le(&key[4]),  load32_le(&key[8]),  load32_le(&key[12]),
        load32_le(&key[16]), load32_le(&key[20]), load32_le(&key[24]), load32_le(&key[28]),
        counter,
        load32_le(&nonce[0]), load32_le(&nonce[4]), load32_le(&nonce[8])
    };

    auto working = state;
    for (int i = 0; i < 10; ++i) { // 10 double-rounds = 20 rounds
        quarter_round(working[0], working[4], working[8],  working[12]);
        quarter_round(working[1], working[5], working[9],  working[13]);
        quarter_round(working[2], working[6], working[10], working[14]);
        quarter_round(working[3], working[7], working[11], working[15]);

        quarter_round(working[0], working[5], working[10], working[15]);
        quarter_round(working[1], working[6], working[11], working[12]);
        quarter_round(working[2], working[7], working[8],  working[13]);
        quarter_round(working[3], working[4], working[9],  working[14]);
    }

    std::array<uint8_t, 64> out{};
    for (size_t i = 0; i < 16; ++i) {
        uint32_t word = working[i] + state[i];
        out[i * 4 + 0] = static_cast<uint8_t>(word & 0xff);
        out[i * 4 + 1] = static_cast<uint8_t>((word >> 8) & 0xff);
        out[i * 4 + 2] = static_cast<uint8_t>((word >> 16) & 0xff);
        out[i * 4 + 3] = static_cast<uint8_t>((word >> 24) & 0xff);
    }
    return out;
}

} // namespace

namespace crypto {

std::vector<uint8_t> sha256(std::span<const uint8_t> data) {
    std::array<uint32_t, 8> h = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    // Pad message to multiple of 64 bytes (512 bits)
    std::vector<uint8_t> msg(data.begin(), data.end());
    uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) {
        msg.push_back(0x00);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));
    }

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        std::array<uint32_t, 64> w{};
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[chunk + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(msg[chunk + i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (size_t i = 0; i < 64; ++i) {
            uint32_t S1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + kSha256K[i] + w[i];
            uint32_t S0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::vector<uint8_t> digest(32);
    for (size_t i = 0; i < 8; ++i) {
        digest[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xff);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xff);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xff);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xff);
    }
    explicit_bzero(msg.data(), msg.size());
    return digest;
}

std::vector<uint8_t> derive_key(std::string_view passphrase, std::span<const uint8_t> salt) {
    std::vector<uint8_t> buf(salt.begin(), salt.end());
    buf.insert(buf.end(), passphrase.begin(), passphrase.end());

    auto hash = sha256(buf);
    explicit_bzero(buf.data(), buf.size());

    // Stretch key over 100,000 rounds to slow down brute-force attacks
    for (int i = 0; i < 100'000; ++i) {
        hash = sha256(hash);
    }
    return hash;
}

std::vector<uint8_t> encrypt(
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce
) {
    std::vector<uint8_t> out(plaintext.size());
    uint32_t counter = 1;

    for (size_t offset = 0; offset < plaintext.size(); offset += 64) {
        auto keystream = chacha20_block(key, counter++, nonce);
        size_t block_len = std::min<size_t>(64, plaintext.size() - offset);
        for (size_t i = 0; i < block_len; ++i) {
            out[offset + i] = plaintext[offset + i] ^ keystream[i];
        }
        explicit_bzero(keystream.data(), keystream.size());
    }
    return out;
}

std::vector<uint8_t> decrypt(
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce
) {
    return encrypt(ciphertext, key, nonce);
}

} // namespace crypto

