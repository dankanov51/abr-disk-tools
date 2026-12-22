// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "tar.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <tuple>
#include <vector>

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

std::string entry(const std::string& name, char type, std::uint64_t size, std::int64_t mtime, std::uint32_t ticks,
                  unsigned mode) {
    const bool folder = type == '5';
    std::string records = paxRecord("path", folder ? name + "/" : name);
    if (size > MAX_USTAR_SIZE) {
        records += paxRecord("size", std::to_string(size));
    }
    if (ticks != 0 || mtime < 0) {
        records += paxRecord("mtime", timeText(mtime, ticks));
    }
    std::string out = header("PaxHeaders/" + asciiName(name, false).substr(0, 80), 'x', records.size(), mtime, 0644);
    out += records;
    out += padding(records.size());
    out += header(asciiName(name, folder), type, folder ? 0 : size, mtime, mode);
    return out;
}

constexpr std::int64_t TICKS_PER_SECOND = 10'000'000;

// The time of a pax record, "1700000000.1234567", rounded down to 100 ns; throws when it is not a number.
std::pair<std::int64_t, std::uint32_t> parseTime(const std::string& text) {
    std::size_t end = 0;
    std::int64_t seconds = std::stoll(text, &end);
    std::int64_t ticks = 0;
    if (end < text.size() && text[end] == '.') {
        std::int64_t step = TICKS_PER_SECOND / 10;
        for (std::size_t i = end + 1; i < text.size() && std::isdigit(static_cast<unsigned char>(text[i])); ++i) {
            ticks += (text[i] - '0') * step;
            step /= 10;
        }
    }
    if (ticks != 0 && text[0] == '-') {
        // -5.25 is six seconds before 1970 and 0.75 after that
        --seconds;
        ticks = TICKS_PER_SECOND - ticks;
    }
    return {seconds, static_cast<std::uint32_t>(ticks)};
}

} // namespace

std::string timeText(std::int64_t mtime, std::uint32_t ticks) {
    if (ticks == 0) {
        return std::to_string(mtime);
    }
    const bool before = mtime < 0;
    const std::int64_t whole = before ? -(mtime + 1) : mtime;
    const std::int64_t rest = before ? TICKS_PER_SECOND - ticks : ticks;
    const std::string digits = std::to_string(rest);
    return (before ? "-" : "") + std::to_string(whole) + "." + std::string(7 - digits.size(), '0') + digits;
}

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

std::string fileHeader(const std::string& name, std::uint64_t size, std::int64_t mtime, std::uint32_t ticks) {
    return entry(name, '0', size, mtime, ticks, 0644);
}

std::string folderHeader(const std::string& name, std::int64_t mtime, std::uint32_t ticks) {
    return entry(name, '5', 0, mtime, ticks, 0755);
}

std::string padding(std::uint64_t size) {
    return std::string((BLOCK - size % BLOCK) % BLOCK, '\0');
}

std::string end() {
    return std::string(2 * BLOCK, '\0');
}

// ---- reading ----

namespace {

std::string field(const std::string& block, std::size_t at, std::size_t width) {
    const char* start = block.data() + at;
    const auto* nul = static_cast<const char*>(std::memchr(start, '\0', width));
    return std::string(start, nul ? static_cast<std::size_t>(nul - start) : width);
}

std::uint64_t number(const std::string& block, std::size_t at, std::size_t width) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(block.data() + at);
    if (bytes[0] & 0x80) {
        // base-256, as GNU tar writes sizes of 8 GiB and more
        std::uint64_t value = bytes[0] & 0x7f;
        for (std::size_t i = 1; i < width; ++i) {
            value = (value << 8) | bytes[i];
        }
        return value;
    }
    std::uint64_t value = 0;
    std::size_t i = 0;
    while (i < width && (bytes[i] == ' ' || bytes[i] == '\0')) {
        ++i; // leading spaces, or a field left empty
    }
    for (; i < width && bytes[i] >= '0' && bytes[i] <= '7'; ++i) {
        value = value * 8 + static_cast<std::uint64_t>(bytes[i] - '0');
    }
    return value;
}

bool checksumMatches(const std::string& block) {
    const std::uint64_t stored = number(block, 148, 8);
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < BLOCK; ++i) {
        sum += (i >= 148 && i < 156) ? ' ' : static_cast<unsigned char>(block[i]);
    }
    return sum == stored;
}

} // namespace

void Reader::feed(const char* bytes, std::size_t size) {
    while (size > 0 && state_ != State::Done) {
        switch (state_) {
        case State::Header: {
            const std::size_t take = std::min(size, BLOCK - block_.size());
            block_.append(bytes, take);
            bytes += take;
            size -= take;
            if (block_.size() == BLOCK) {
                header();
                block_.clear();
            }
            break;
        }
        case State::Extended: {
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(size, left_));
            extendedData_.append(bytes, take);
            bytes += take;
            size -= take;
            left_ -= take;
            if (left_ == 0) {
                extended();
                state_ = padding_ ? State::Padding : State::Header;
            }
            break;
        }
        case State::Data: {
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(size, left_));
            if (take > 0) {
                handler_.data(bytes, take);
            }
            bytes += take;
            size -= take;
            left_ -= take;
            if (left_ == 0) {
                handler_.end();
                state_ = padding_ ? State::Padding : State::Header;
            }
            break;
        }
        case State::Padding: {
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(size, padding_));
            bytes += take;
            size -= take;
            padding_ -= take;
            if (padding_ == 0) {
                state_ = State::Header;
            }
            break;
        }
        case State::Done:
            break;
        }
    }
}

void Reader::header() {
    if (std::all_of(block_.begin(), block_.end(), [](char c) { return c == '\0'; })) {
        state_ = State::Done;
        return;
    }
    if (!checksumMatches(block_)) {
        throw std::runtime_error("the archive holds a header that is not a tar header");
    }
    const char type = block_[156] == '\0' ? '0' : block_[156];
    const std::uint64_t size = number(block_, 124, 12);
    padding_ = (BLOCK - size % BLOCK) % BLOCK;
    if (type == 'x' || type == 'g' || type == 'L') {
        if (size > (16u << 20)) {
            throw std::runtime_error("the archive holds an extended header that is too large");
        }
        extendedType_ = type;
        extendedData_.clear();
        left_ = size;
        state_ = State::Extended;
        if (size == 0) {
            extended();
            state_ = State::Header;
        }
        return;
    }
    Entry entry;
    entry.type = type;
    std::string name = field(block_, 0, 100);
    if (field(block_, 257, 5) == "ustar") {
        const std::string prefix = field(block_, 345, 155);
        if (!prefix.empty()) {
            name = prefix + "/" + name;
        }
    }
    entry.name = nextName_.value_or(name);
    entry.size = nextSize_.value_or(size);
    std::tie(entry.mtime, entry.mtimeTicks) =
        nextMtime_.value_or(std::pair<std::int64_t, std::uint32_t>(number(block_, 136, 12), 0));
    nextName_.reset();
    nextSize_.reset();
    nextMtime_.reset();
    while (!entry.name.empty() && entry.name.back() == '/') {
        entry.name.pop_back();
    }
    // Only files carry data; a folder's size field is ignored, as tar does.
    const bool carriesData = entry.type == '0' || entry.type == '7';
    left_ = carriesData ? entry.size : 0;
    padding_ = carriesData ? (BLOCK - entry.size % BLOCK) % BLOCK : 0;
    handler_.begin(entry);
    if (left_ == 0) {
        handler_.end();
        state_ = padding_ ? State::Padding : State::Header;
    } else {
        state_ = State::Data;
    }
}

void Reader::extended() {
    if (extendedType_ == 'L') {
        nextName_ = extendedData_.substr(0, extendedData_.find('\0'));
        return;
    }
    if (extendedType_ != 'x') {
        return; // global records carry nothing a restore needs
    }
    std::size_t at = 0;
    while (at < extendedData_.size()) {
        const std::size_t space = extendedData_.find(' ', at);
        if (space == std::string::npos) {
            break;
        }
        std::size_t length = 0;
        try {
            length = std::stoul(extendedData_.substr(at, space - at));
        } catch (const std::exception&) {
            break;
        }
        if (length == 0 || at + length > extendedData_.size()) {
            break;
        }
        const std::string record = extendedData_.substr(space + 1, at + length - space - 2); // without the newline
        const std::size_t equals = record.find('=');
        if (equals != std::string::npos) {
            const std::string key = record.substr(0, equals);
            const std::string value = record.substr(equals + 1);
            try {
                if (key == "path") {
                    nextName_ = value;
                } else if (key == "size") {
                    nextSize_ = std::stoull(value);
                } else if (key == "mtime") {
                    nextMtime_ = parseTime(value);
                }
            } catch (const std::exception&) {
                // a record that is not a number is left out
            }
        }
        at += length;
    }
}

std::optional<std::string> windowsPath(const std::string& name, const std::string& targetFolder) {
    std::vector<std::string> parts;
    std::size_t at = 0;
    while (at <= name.size()) {
        const std::size_t slash = std::min(name.find('/', at), name.size());
        std::string part = name.substr(at, slash - at);
        if (!part.empty()) {
            parts.push_back(std::move(part));
        }
        at = slash + 1;
    }
    if (parts.empty()) {
        return std::nullopt;
    }
    const std::string& drive = parts.front();
    if (drive.size() != 1 || !std::isalpha(static_cast<unsigned char>(drive[0]))) {
        return std::nullopt;
    }
    for (std::size_t i = 1; i < parts.size(); ++i) {
        const std::string& part = parts[i];
        if (part == "." || part == "..") {
            return std::nullopt;
        }
        for (const char c : part) {
            if (static_cast<unsigned char>(c) < 0x20 || std::strchr("<>:\"|?*\\", c) != nullptr) {
                return std::nullopt;
            }
        }
    }
    const char letter = static_cast<char>(std::toupper(static_cast<unsigned char>(drive[0])));
    std::string path;
    if (targetFolder.empty()) {
        path = std::string(1, letter) + ":";
    } else {
        path = targetFolder;
        while (path.size() > 3 && path.back() == '\\') {
            path.pop_back();
        }
        if (path.back() != '\\') {
            path += '\\';
        }
        path += letter;
    }
    if (parts.size() == 1) {
        return targetFolder.empty() ? path + "\\" : path;
    }
    for (std::size_t i = 1; i < parts.size(); ++i) {
        path += "\\" + parts[i];
    }
    return path;
}

} // namespace abr::agent::tar
