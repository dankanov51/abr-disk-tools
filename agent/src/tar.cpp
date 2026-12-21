// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "tar.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace abr::agent::tar {

namespace {

// The largest size the ustar header's octal field holds.
constexpr std::uint64_t MAX_USTAR_SIZE = 077777777777ULL;

void putText(char* field, std::size_t width, const std::string& text) {
    std::memcpy(field, text.data(), std::min(width, text.size()));
}

void putOctal(char* field, std::size_t width, std::uint64_t value) {
    // width - 1 digits and a NUL
    std::string digits(width - 1, '0');
    for (std::size_t i = width - 1; i-- > 0 && value != 0; value >>= 3) {
        digits[i] = static_cast<char>('0' + (value & 7));
    }
    std::memcpy(field, digits.data(), width - 1);
}

// One pax record: "<length> <key>=<value>\n", where the length counts the whole record with its own digits.
std::string paxRecord(const std::string& key, const std::string& value) {
    const std::size_t rest = key.size() + value.size() + 3; // space, '=', newline
    std::size_t length = rest + 1;
    while (std::to_string(length).size() + rest != length) {
        length = std::to_string(length).size() + rest;
    }
    return std::to_string(length) + " " + key + "=" + value + "\n";
}

// A ustar name for tools that do not read pax: the path cut to fit, in plain ASCII.
std::string asciiName(const std::string& name, bool folder) {
    std::string ascii;
    for (const char c : name) {
        ascii += (static_cast<unsigned char>(c) < 0x80 && c != 0) ? c : '_';
    }
    const std::size_t room = folder ? 98 : 99;
    if (ascii.size() > room) {
        ascii = ascii.substr(ascii.size() - room);
    }
    return folder ? ascii + "/" : ascii;
}

std::string header(const std::string& name, char type, std::uint64_t size, std::int64_t mtime, unsigned mode) {
    char block[BLOCK] = {};
    putText(block, 100, name);
    putOctal(block + 100, 8, mode);
    putOctal(block + 108, 8, 0);
    putOctal(block + 116, 8, 0);
    putOctal(block + 124, 12, std::min(size, MAX_USTAR_SIZE));
    putOctal(block + 136, 12, static_cast<std::uint64_t>(std::max<std::int64_t>(mtime, 0)));
    std::memset(block + 148, ' ', 8);
    block[156] = type;
    std::memcpy(block + 257, "ustar\0" "00", 8);
    unsigned sum = 0;
    for (const char c : block) {
        sum += static_cast<unsigned char>(c);
    }
    char checksum[8];
    std::snprintf(checksum, sizeof checksum, "%06o", sum);
    std::memcpy(block + 148, checksum, 7); // six digits, a NUL, and the space that stays
    return std::string(block, BLOCK);
}

std::string entry(const std::string& name, char type, std::uint64_t size, std::int64_t mtime, unsigned mode) {
    const bool folder = type == '5';
    std::string records = paxRecord("path", folder ? name + "/" : name);
    if (size > MAX_USTAR_SIZE) {
        records += paxRecord("size", std::to_string(size));
    }
    std::string out = header("PaxHeaders/" + asciiName(name, false).substr(0, 80), 'x', records.size(), mtime, 0644);
    out += records;
    out += padding(records.size());
    out += header(asciiName(name, folder), type, folder ? 0 : size, mtime, mode);
    return out;
}

} // namespace

std::string entryName(const std::string& windowsPath) {
    std::string name;
    for (std::size_t i = 0; i < windowsPath.size(); ++i) {
        const char c = windowsPath[i];
        if (i == 1 && c == ':') {
            continue;
        }
        name += c == '\\' ? '/' : c;
    }
    while (!name.empty() && name.back() == '/') {
        name.pop_back();
    }
    return name;
}

std::string fileHeader(const std::string& name, std::uint64_t size, std::int64_t mtime) {
    return entry(name, '0', size, mtime, 0644);
}

std::string folderHeader(const std::string& name, std::int64_t mtime) {
    return entry(name, '5', 0, mtime, 0755);
}

std::string padding(std::uint64_t size) {
    return std::string((BLOCK - size % BLOCK) % BLOCK, '\0');
}

std::string end() {
    return std::string(2 * BLOCK, '\0');
}

} // namespace abr::agent::tar
