// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "file_backup.h"

#include "base_index.h"
#include "file_rules.h"
#include "sha256.h"
#include "tar.h"
#include "windows_util.h"

#include <algorithm>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <vector>

namespace abr::agent {

namespace {

constexpr DWORD READ_CHUNK = 1u << 20;
// A part goes out at the latest after this long, so the server sees that the agent is still at work while it reads
// folders that hold little.
constexpr ULONGLONG FLUSH_AFTER_MS = 60'000;
constexpr int SEND_ATTEMPTS = 6;
// Files that are only in the cloud (OneDrive and the like): reading them would download them first.
constexpr DWORD CLOUD_ONLY = FILE_ATTRIBUTE_OFFLINE | 0x00040000 /* RECALL_ON_OPEN */ | 0x00400000 /* RECALL_ON_DATA_ACCESS */;

struct OrderCancelled : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct ServiceStopping : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// The archive on its way to the server: bytes are gathered into parts of the order's size and sent in order.
class Uploader {
public:
    Uploader(const HttpsClient& client, const Identity& identity, const BackupOrder& order, HANDLE stopEvent)
        : client_(client), identity_(identity), path_("/agent/v1/orders/" + order.id + "/parts"),
          partBytes_(order.partBytes), stopEvent_(stopEvent), lastSent_(GetTickCount64()) {
        buffer_.reserve(partBytes_);
    }

    void write(const char* data, std::size_t size) {
        sha_.update(data, size);
        total_ += size;
        while (size > 0) {
            const std::size_t take = std::min(size, partBytes_ - buffer_.size());
            buffer_.append(data, take);
            data += take;
            size -= take;
            if (buffer_.size() == partBytes_) {
                send();
            }
        }
    }
    void write(const std::string& data) { write(data.data(), data.size()); }

    // Sends what has gathered when a part has not gone out for a while.
    void keepAlive() {
        if (!buffer_.empty() && GetTickCount64() - lastSent_ > FLUSH_AFTER_MS) {
            send();
        }
    }

    void finish() {
        if (!buffer_.empty()) {
            send();
        }
    }

    std::uint64_t total() const { return total_; }
    std::string digest() { return sha_.hex(); }

private:
    void send() {
        const std::string body = partPreamble(identity_.agentId, identity_.agentKey, index_) + buffer_;
        std::string problem;
        for (int attempt = 0; attempt < SEND_ATTEMPTS; ++attempt) {
            if (attempt > 0) {
                const DWORD waitMs = static_cast<DWORD>(std::min(5 << attempt, 60)) * 1000;
                if (WaitForSingleObject(stopEvent_, waitMs) == WAIT_OBJECT_0) {
                    throw ServiceStopping("the agent's service is stopping");
                }
            }
            try {
                const HttpResponse response = client_.post(path_, "application/octet-stream", body);
                if (response.status == 200) {
                    buffer_.clear();
                    ++index_;
                    lastSent_ = GetTickCount64();
                    return;
                }
                problem = "HTTP " + std::to_string(response.status) + ": " + errorMessage(response.body);
                if (response.status == 404 || response.status == 409) {
                    throw OrderCancelled(problem);
                }
                if (response.status < 500) {
                    throw std::runtime_error("the server refused part " + std::to_string(index_) + " (" + problem + ")");
                }
            } catch (const ConnectionError& error) {
                problem = error.what();
            }
            logLine("Sending part " + std::to_string(index_) + " failed (" + problem + "); trying again.");
        }
        throw std::runtime_error("part " + std::to_string(index_) + " could not be sent: " + problem);
    }

    const HttpsClient& client_;
    const Identity& identity_;
    std::string path_;
    std::size_t partBytes_;
    HANDLE stopEvent_;
    std::string buffer_;
    std::uint64_t index_ = 0;
    std::uint64_t total_ = 0;
    ULONGLONG lastSent_;
    Sha256 sha_;
};

struct UnixTime {
    std::int64_t seconds; // since 1970
    std::uint32_t ticks;  // and steps of 100 ns
};

UnixTime unixTime(const FILETIME& time) {
    ULARGE_INTEGER value;
    value.LowPart = time.dwLowDateTime;
    value.HighPart = time.dwHighDateTime;
    // 100 ns intervals since 1601
    return {static_cast<std::int64_t>(value.QuadPart / 10'000'000ULL) - 11'644'473'600LL,
            static_cast<std::uint32_t>(value.QuadPart % 10'000'000ULL)};
}

std::uint64_t fileSize(DWORD high, DWORD low) {
    return (static_cast<std::uint64_t>(high) << 32) | low;
}

// \\?\ in front, so paths longer than 260 characters open.
std::wstring longPath(const std::wstring& path) {
    return L"\\\\?\\" + path;
}

void enableBackupPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return;
    }
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, SE_BACKUP_NAME, &privileges.Privileges[0].Luid)) {
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
        if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
            logLine("The backup privilege is not available: files the agent's account may not read are skipped.");
        }
    }
    CloseHandle(token);
}

class Backup {
public:
    // base: what the backup that this one builds on held, or nullptr to send every file.
    Backup(Uploader& uploader, const BackupOrder& order, BaseIndex* base, HANDLE stopEvent)
        : uploader_(uploader), order_(order), base_(base), stopEvent_(stopEvent) {
        report_.usedBase = base != nullptr;
    }

    void run() {
        for (const auto& root : order_.paths) {
            std::wstring path = widen(root);
            while (path.size() > 3 && path.back() == L'\\') {
                path.pop_back();
            }
            WIN32_FILE_ATTRIBUTE_DATA data{};
            if (!GetFileAttributesExW(longPath(path).c_str(), GetFileExInfoStandard, &data)) {
                // A drive that is away for now, for one: what the earlier backup holds of it stays
                skip(root, errorText(GetLastError()));
                keepTree(tar::entryName(narrow(path)));
                continue;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                walk(path, data.ftLastWriteTime);
            } else {
                file(path, data.dwFileAttributes, data.ftLastWriteTime, fileSize(data.nFileSizeHigh, data.nFileSizeLow));
            }
        }
        writeChanges();
        uploader_.write(tar::end());
        uploader_.finish();
    }

    BackupReport& report() { return report_; }

private:
    void checkStop() {
        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            throw ServiceStopping("the agent's service was stopped during the backup");
        }
        uploader_.keepAlive();
    }

    void skip(const std::string& path, const std::string& message) {
        ++report_.skippedCount;
        if (report_.skipped.size() < MAX_REPORTED_SKIPPED) {
            report_.skipped.push_back({path, message});
        }
        logLine("Skipped " + path + ": " + message);
    }

    void keep(const std::string& name) {
        if (base_ != nullptr) {
            base_->keep(name);
        }
    }

    void keepTree(const std::string& name) {
        if (base_ != nullptr) {
            base_->keepTree(name);
        }
    }

    // The archive's last entry, for a job whose backups build on each other.
    void writeChanges() {
        if (order_.mode.empty()) {
            return;
        }
        std::string text;
        if (base_ != nullptr) {
            for (const auto& name : base_->gone()) {
                text += "R\t" + name + "\n";
                ++report_.removed;
            }
        }
        for (const auto& name : incomplete_) {
            text += "I\t" + name + "\n";
        }
        uploader_.write(tar::fileHeader(CHANGES_NAME, text.size(), 0));
        uploader_.write(text);
        uploader_.write(tar::padding(text.size()));
    }

    void walk(const std::wstring& root, const FILETIME& rootTime) {
        // Folders still to read, with their time; a stack, so the archive holds each folder's tree in one piece.
        std::vector<std::pair<std::wstring, FILETIME>> pending{{root, rootTime}};
        while (!pending.empty()) {
            const auto [folder, time] = pending.back();
            pending.pop_back();
            checkStop();
            const std::string folderText = narrow(folder);
            const std::string folderName = tar::entryName(folderText);
            const UnixTime folderTime = unixTime(time);
            uploader_.write(tar::folderHeader(folderName, folderTime.seconds, folderTime.ticks));
            keep(folderName);
            ++report_.folders;

            const std::wstring pattern = longPath(folder + (folder.back() == L'\\' ? L"*" : L"\\*"));
            WIN32_FIND_DATAW found{};
            HANDLE search = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &found, FindExSearchNameMatch, nullptr,
                                             FIND_FIRST_EX_LARGE_FETCH);
            if (search == INVALID_HANDLE_VALUE) {
                const DWORD error = GetLastError();
                if (error != ERROR_FILE_NOT_FOUND) {
                    skip(folderText, "the folder cannot be read: " + errorText(error));
                    keepTree(folderName);
                }
                continue;
            }
            std::vector<std::pair<std::wstring, FILETIME>> subfolders;
            do {
                const std::wstring name = found.cFileName;
                if (name == L"." || name == L"..") {
                    continue;
                }
                const std::wstring path = folder + (folder.back() == L'\\' ? L"" : L"\\") + name;
                const std::string pathText = narrow(path);
                if (isExcluded(order_.excludes, pathText, narrow(name))) {
                    continue;
                }
                if ((found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    // Junctions and folder links (such as "Application Data" in a profile) point at what is backed
                    // up where it really is, or outside the folder; following them could also loop. Files with a
                    // reparse point, such as deduplicated ones, are read through it.
                    continue;
                }
                if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    subfolders.emplace_back(path, found.ftLastWriteTime);
                } else {
                    file(path, found.dwFileAttributes, found.ftLastWriteTime,
                         fileSize(found.nFileSizeHigh, found.nFileSizeLow));
                }
            } while (FindNextFileW(search, &found));
            const DWORD ended = GetLastError();
            FindClose(search);
            if (ended != ERROR_NO_MORE_FILES) {
                skip(folderText, "the folder could not be read to its end: " + errorText(ended));
                keepTree(folderName);
            }
            // Reversed onto the stack, so the subfolders come out in the order the folder lists them
            pending.insert(pending.end(), subfolders.rbegin(), subfolders.rend());
        }
    }

    // size is what the folder lists; the copy takes the size the open file has.
    void file(const std::wstring& path, DWORD attributes, const FILETIME& time, std::uint64_t listedSize) {
        checkStop();
        const std::string pathText = narrow(path);
        const std::string name = tar::entryName(pathText);
        const UnixTime modified = unixTime(time);
        // Asked first: a file that cannot be read now stays as the earlier backup holds it
        if (base_ != nullptr && base_->unchanged(name, listedSize, tar::timeText(modified.seconds, modified.ticks))) {
            ++report_.unchanged;
            return;
        }
        if (attributes & CLOUD_ONLY) {
            skip(pathText, "the file is only in the cloud (such as OneDrive), not on this disk");
            return;
        }
        HANDLE handle = CreateFileW(longPath(path).c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            skip(pathText, error == ERROR_SHARING_VIOLATION
                               ? "another program holds the file open for itself"
                               : errorText(error));
            return;
        }
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(handle, &size)) {
            skip(pathText, errorText(GetLastError()));
            CloseHandle(handle);
            return;
        }
        const auto total = static_cast<std::uint64_t>(size.QuadPart);
        uploader_.write(tar::fileHeader(name, total, modified.seconds, modified.ticks));
        std::vector<char> chunk(READ_CHUNK);
        std::uint64_t done = 0;
        std::string problem;
        while (done < total) {
            const DWORD want = static_cast<DWORD>(std::min<std::uint64_t>(READ_CHUNK, total - done));
            DWORD read = 0;
            if (!ReadFile(handle, chunk.data(), want, &read, nullptr)) {
                problem = errorText(GetLastError());
                break;
            }
            if (read == 0) {
                problem = "the file became shorter while it was read";
                break;
            }
            uploader_.write(chunk.data(), read);
            done += read;
            if ((done & ((64u << 20) - 1)) < read) {
                checkStop();
            }
        }
        CloseHandle(handle);
        if (done < total) {
            // The header promised total bytes: the rest is zeros, and the report says the copy is not whole.
            std::fill(chunk.begin(), chunk.end(), '\0');
            for (std::uint64_t left = total - done; left > 0;) {
                const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(left, chunk.size()));
                uploader_.write(chunk.data(), take);
                left -= take;
            }
            skip(pathText, "only " + std::to_string(done) + " of " + std::to_string(total) +
                               " bytes could be read (" + problem + "); the copy in the backup is incomplete");
            incomplete_.push_back(name);
        } else {
            ++report_.files;
            report_.bytes += total;
        }
        uploader_.write(tar::padding(total));
    }

    Uploader& uploader_;
    const BackupOrder& order_;
    BaseIndex* base_;
    HANDLE stopEvent_;
    BackupReport report_;
    std::vector<std::string> incomplete_; // files whose copy is not whole: the next backup takes them again
};

// The next part of the index of the order's base.
std::string fetchBasePart(const HttpsClient& client, const Identity& identity, const BackupOrder& order,
                          std::uint64_t offset, HANDLE stopEvent) {
    std::string problem;
    for (int attempt = 0; attempt < SEND_ATTEMPTS; ++attempt) {
        if (attempt > 0) {
            const DWORD waitMs = static_cast<DWORD>(std::min(5 << attempt, 60)) * 1000;
            if (WaitForSingleObject(stopEvent, waitMs) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service is stopping");
            }
        }
        try {
            HttpResponse response =
                client.post("/agent/v1/orders/" + order.id + "/base", "application/json",
                            baseBody(identity.agentId, identity.agentKey, offset), MAX_PART_BYTES);
            if (response.status == 200) {
                if (response.body.empty()) {
                    throw std::runtime_error("the server sent nothing at offset " + std::to_string(offset));
                }
                return std::move(response.body);
            }
            problem = "HTTP " + std::to_string(response.status) + ": " + errorMessage(response.body);
            if (response.status == 404 || response.status == 409) {
                throw OrderCancelled(problem);
            }
            if (response.status < 500) {
                throw std::runtime_error("the server refused the list of files (" + problem + ")");
            }
        } catch (const ConnectionError& error) {
            problem = error.what();
        }
        logLine("Fetching the list of files of the earlier backup failed (" + problem + "); trying again.");
    }
    throw std::runtime_error("the list of files of the earlier backup could not be fetched: " + problem);
}

// What the backup that the order builds on held. Nothing when the order has no base, or when its index does not come
// whole: every file is sent then, and the server keeps the backup as a full one.
std::optional<BaseIndex> fetchBase(const HttpsClient& client, const Identity& identity, const BackupOrder& order,
                                   HANDLE stopEvent) {
    if (order.baseSha256.empty()) {
        return std::nullopt;
    }
    try {
        std::string text;
        Sha256 sha;
        while (text.size() < order.baseSize) {
            const std::string part = fetchBasePart(client, identity, order, text.size(), stopEvent);
            sha.update(part.data(), part.size());
            text += part;
        }
        if (sha.hex() != order.baseSha256) {
            throw std::runtime_error("the list of files that came differs from the one the server sent (SHA-256)");
        }
        return BaseIndex(std::move(text));
    } catch (const OrderCancelled&) {
        throw;
    } catch (const ServiceStopping&) {
        throw;
    } catch (const std::exception& error) {
        logLine("File backup " + order.id + " sends every file: " + error.what());
        return std::nullopt;
    }
}

void sendReport(const HttpsClient& client, const Identity& identity, const BackupOrder& order,
                const BackupReport& report) {
    const std::string path = "/agent/v1/orders/" + order.id + "/finish";
    for (int attempt = 0; attempt < 3; ++attempt) {
        try {
            const HttpResponse response = client.postJson(path, finishBody(identity.agentId, identity.agentKey, report));
            if (response.status != 200) {
                logLine("The server did not take the backup's report (HTTP " + std::to_string(response.status) +
                        "): " + errorMessage(response.body));
            }
            return;
        } catch (const ConnectionError& error) {
            logLine(std::string("Sending the backup's report failed: ") + error.what());
            Sleep(5000);
        }
    }
}

} // namespace

void runBackupOrder(const HttpsClient& client, const Identity& identity, const BackupOrder& order, HANDLE stopEvent) {
    std::string paths;
    for (const auto& path : order.paths) {
        paths += (paths.empty() ? "" : ", ") + path;
    }
    logLine("File backup " + order.id + " started: " + paths + ".");
    enableBackupPrivilege();
    BackupReport report;
    try {
        std::optional<BaseIndex> base = fetchBase(client, identity, order, stopEvent);
        Uploader uploader(client, identity, order, stopEvent);
        Backup backup(uploader, order, base ? &*base : nullptr, stopEvent);
        try {
            backup.run();
            report = backup.report();
            report.completed = true;
            report.archiveBytes = uploader.total();
            report.archiveSha256 = uploader.digest();
        } catch (...) {
            report = backup.report();
            throw;
        }
        logLine("File backup " + order.id + " done: " + std::to_string(report.files) + " files, " +
                std::to_string(report.bytes) + " bytes, " +
                (report.usedBase ? std::to_string(report.unchanged) + " unchanged, " + std::to_string(report.removed) +
                                       " removed, "
                                 : std::string()) + std::to_string(report.skippedCount) + " skipped.");
    } catch (const OrderCancelled& error) {
        logLine("File backup " + order.id + " stopped by the server: " + error.what());
        return;
    } catch (const std::exception& error) {
        report.completed = false;
        report.message = error.what();
        logLine("File backup " + order.id + " failed: " + report.message);
    }
    sendReport(client, identity, order, report);
}

} // namespace abr::agent
