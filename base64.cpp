#include "base64.hpp"

#include <array>
#include <stdexcept>

namespace {

constexpr char kAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

constexpr std::array<int8_t, 256> make_decode_table() {
    std::array<int8_t, 256> table{};
    table.fill(-1);
    for (int8_t i = 0; i < 64; ++i) {
        table[static_cast<uint8_t>(kAlphabet[i])] = i;
    }
    return table;
}

constexpr auto kDecodeTable = make_decode_table();

} // namespace

namespace base64 {

std::string encode(std::span<const uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    for (size_t i = 0; i < data.size(); i += 3) {
        uint32_t triple = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) triple |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < data.size()) triple |= static_cast<uint32_t>(data[i + 2]);

        out.push_back(kAlphabet[(triple >> 18) & 0x3f]);
        out.push_back(kAlphabet[(triple >> 12) & 0x3f]);
        out.push_back((i + 1 < data.size()) ? kAlphabet[(triple >> 6) & 0x3f] : '=');
        out.push_back((i + 2 < data.size()) ? kAlphabet[triple & 0x3f] : '=');
    }
    return out;
}

std::vector<uint8_t> decode(std::string_view encoded) {
    std::vector<uint8_t> out;
    out.reserve((encoded.size() / 4) * 3);

    uint32_t quad = 0;
    int count = 0;
    int pad = 0;

    for (char ch : encoded) {
        if (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') {
            continue; // Ignore whitespace/line breaks
        }
        if (ch == '=') {
            quad <<= 6;
            ++count;
            ++pad;
        } else {
            int8_t val = kDecodeTable[static_cast<uint8_t>(ch)];
            if (val < 0) {
                throw std::runtime_error("Invalid Base64 character in input");
            }
            quad = (quad << 6) | static_cast<uint32_t>(val);
            ++count;
        }

        if (count == 4) {
            out.push_back(static_cast<uint8_t>((quad >> 16) & 0xff));
            if (pad < 2) out.push_back(static_cast<uint8_t>((quad >> 8) & 0xff));
            if (pad < 1) out.push_back(static_cast<uint8_t>(quad & 0xff));
            quad = 0;
            count = 0;
            pad = 0;
        }
    }

    if (count != 0) {
        throw std::runtime_error("Truncated Base64 input");
    }
    return out;
}

} // namespace base64

