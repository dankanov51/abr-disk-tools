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
#include <optional>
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

// ---- reading, for a restore ----

struct Entry {
    std::string name; // as the archive names it, pax path first: "C/Users/a.txt"
    char type = '0';  // '0' a file, '5' a folder; others are links and devices, which a restore leaves out
    std::uint64_t size = 0;
    std::int64_t mtime = 0; // seconds since 1970
};

// What a Reader finds, in order: begin, the entry's bytes in pieces, end.
class Handler {
public:
    virtual ~Handler() = default;
    virtual void begin(const Entry& entry) = 0;
    virtual void data(const char* bytes, std::size_t size) = 0;
    virtual void end() = 0;
};

// Reads a tar stream as it comes in, in pieces of any size: ustar, pax (path, size, mtime) and GNU long names.
// Throws std::runtime_error on a header that is not a tar header.
class Reader {
public:
    explicit Reader(Handler& handler) : handler_(handler) {}
    void feed(const char* bytes, std::size_t size);
    // The archive's end blocks came.
    bool finished() const { return state_ == State::Done; }

private:
    enum class State { Header, Extended, Data, Padding, Done };
    void header();
    void extended();

    Handler& handler_;
    State state_ = State::Header;
    std::string block_;
    char extendedType_ = 0;
    std::string extendedData_;
    std::uint64_t left_ = 0;
    std::uint64_t padding_ = 0;
    std::optional<std::string> nextName_;
    std::optional<std::uint64_t> nextSize_;
    std::optional<std::int64_t> nextMtime_;
};

// Where an entry of the archive goes on the machine: C/Users/a.txt is C:\Users\a.txt, or below targetFolder
// (D:\Restore\C\Users\a.txt) when one is given. Nothing for a name that does not start with a drive letter, or
// that holds .., an empty part, or a character Windows does not take in a name.
std::optional<std::string> windowsPath(const std::string& name, const std::string& targetFolder);

} // namespace abr::agent::tar
