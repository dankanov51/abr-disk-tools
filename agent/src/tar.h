// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The archive a file backup sends: a POSIX tar (pax) stream, which any tar
// and Python's tarfile read. Every entry carries its full UTF-8 path in a pax
// record, so long and non-ASCII names come through whole, and a size of 8 GiB
// or more in another one.
//
// Paths are kept as the drive letter and the folders, with forward slashes:
// C:\Users\a.txt is C/Users/a.txt in the archive.

#pragma once

#include <cstdint>
#include <string>

namespace abr::agent::tar {

constexpr std::size_t BLOCK = 512;

// The name of a Windows path (UTF-8) in the archive.
std::string entryName(const std::string& windowsPath);

// The header blocks of a file of size bytes, modified at mtime (seconds since 1970); the file's bytes follow,
// then padding(size).
std::string fileHeader(const std::string& name, std::uint64_t size, std::int64_t mtime);
// The header blocks of a folder.
std::string folderHeader(const std::string& name, std::int64_t mtime);
// The zeros that fill the last block of an entry of size bytes.
std::string padding(std::uint64_t size);
// The two zero blocks that end the archive.
std::string end();

} // namespace abr::agent::tar
