// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What an earlier backup held, as the server sends it with the order of an
// incremental or differential: one line for each file and folder,
//
//   f<tab>size<tab>time<tab>name    a file, with its time as the archive had it
//   d<tab><tab><tab>name            a folder
//
// The backup asks for each file it finds whether it is still the same, and at
// the end for what the machine no longer has.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace abr::agent {

class BaseIndex {
public:
    // Throws std::runtime_error when text is not an index.
    explicit BaseIndex(std::string text);

    // Whether the earlier backup holds the file name with this size and time. Either way the name is still there.
    bool unchanged(std::string_view name, std::uint64_t size, std::string_view time);
    // The name is still there, or cannot be told: what the earlier backup holds of it stays.
    void keep(std::string_view name);
    // The same for the name and everything below it, as for a folder that cannot be read.
    void keepTree(std::string_view name);
    // The names the earlier backup holds that nothing above asked for: they are gone, or no longer backed up.
    std::vector<std::string> gone() const;

private:
    struct Entry {
        std::string_view name;
        std::string_view size;
        std::string_view time;
        bool folder = false;
        bool seen = false;
    };
    Entry* find(std::string_view name);

    std::unique_ptr<const std::string> text_; // on the heap, so that entries_ still points into it after a move
    std::vector<Entry> entries_;              // sorted by name
};

} // namespace abr::agent
