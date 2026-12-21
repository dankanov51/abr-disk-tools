// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "file_rules.h"

#include <cctype>

namespace abr::agent {

namespace {

char fold(char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

} // namespace

bool wildcardMatch(std::string_view pattern, std::string_view text) {
    // Greedy matching with one point to return to after the last *: linear in practice.
    std::size_t p = 0;
    std::size_t t = 0;
    std::size_t star = std::string_view::npos;
    std::size_t resume = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || fold(pattern[p]) == fold(text[t]))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            resume = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++resume;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') {
        ++p;
    }
    return p == pattern.size();
}

bool isExcluded(const std::vector<std::string>& patterns, std::string_view fullPath, std::string_view name) {
    for (const auto& pattern : patterns) {
        const bool byPath = pattern.find('\\') != std::string::npos;
        if (wildcardMatch(pattern, byPath ? fullPath : name)) {
            return true;
        }
    }
    return false;
}

} // namespace abr::agent
