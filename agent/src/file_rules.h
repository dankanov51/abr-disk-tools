// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Which files and folders a backup leaves out.

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace abr::agent {

// Whether text matches pattern, where * stands for any run of characters and ? for one, ignoring the case of ASCII
// letters as Windows does.
bool wildcardMatch(std::string_view pattern, std::string_view text);

// Whether an entry is left out: a pattern with a backslash is matched against its full path (C:\Users\*\AppData),
// any other against its name (*.tmp, Temp).
bool isExcluded(const std::vector<std::string>& patterns, std::string_view fullPath, std::string_view name);

} // namespace abr::agent
