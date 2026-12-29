#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace base64 {

std::string encode(std::span<const uint8_t> data);

std::vector<uint8_t> decode(std::string_view encoded);

} // namespace base64


