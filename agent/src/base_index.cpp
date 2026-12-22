// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "base_index.h"

#include <algorithm>
#include <stdexcept>

namespace abr::agent {

BaseIndex::BaseIndex(std::string text) : text_(std::make_unique<const std::string>(std::move(text))) {
    const std::string_view all = *text_;
    entries_.reserve(static_cast<std::size_t>(std::count(all.begin(), all.end(), '\n')));
    for (std::size_t at = 0; at < all.size();) {
        const std::size_t end = std::min(all.find('\n', at), all.size());
        const std::string_view line = all.substr(at, end - at);
        at = end + 1;
        const std::size_t size = line.find('\t');
        const std::size_t time = size == std::string_view::npos ? size : line.find('\t', size + 1);
        const std::size_t name = time == std::string_view::npos ? time : line.find('\t', time + 1);
        if (name == std::string_view::npos || size != 1 || (line[0] != 'f' && line[0] != 'd')) {
            throw std::runtime_error("the list of files of the earlier backup cannot be read");
        }
        Entry entry;
        entry.folder = line[0] == 'd';
        entry.size = line.substr(size + 1, time - size - 1);
        entry.time = line.substr(time + 1, name - time - 1);
        entry.name = line.substr(name + 1);
        entries_.push_back(entry);
    }
    std::sort(entries_.begin(), entries_.end(), [](const Entry& a, const Entry& b) { return a.name < b.name; });
}

BaseIndex::Entry* BaseIndex::find(std::string_view name) {
    const auto found = std::lower_bound(entries_.begin(), entries_.end(), name,
                                        [](const Entry& entry, std::string_view key) { return entry.name < key; });
    return found != entries_.end() && found->name == name ? &*found : nullptr;
}

bool BaseIndex::unchanged(std::string_view name, std::uint64_t size, std::string_view time) {
    Entry* entry = find(name);
    if (entry == nullptr) {
        return false;
    }
    entry->seen = true;
    return !entry->folder && entry->size == std::to_string(size) && entry->time == time;
}

void BaseIndex::keep(std::string_view name) {
    if (Entry* entry = find(name)) {
        entry->seen = true;
    }
}

void BaseIndex::keepTree(std::string_view name) {
    keep(name);
    const std::string below = std::string(name) + "/";
    auto entry = std::lower_bound(entries_.begin(), entries_.end(), std::string_view(below),
                                  [](const Entry& item, std::string_view key) { return item.name < key; });
    for (; entry != entries_.end() && entry->name.substr(0, below.size()) == below; ++entry) {
        entry->seen = true;
    }
}

std::vector<std::string> BaseIndex::gone() const {
    std::vector<std::string> names;
    for (const auto& entry : entries_) {
        if (!entry.seen) {
            names.emplace_back(entry.name);
        }
    }
    return names;
}

} // namespace abr::agent
