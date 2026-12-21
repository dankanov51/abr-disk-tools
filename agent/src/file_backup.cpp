// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "file_backup.h"

#include "file_rules.h"
#include "tar.h"
#include "windows_util.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstdio>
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

class Sha256 {
public:
    Sha256() {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0 ||
            BCryptCreateHash(algorithm_, &hash_, nullptr, 0, nullptr, 0, 0) != 0) {
            throw std::runtime_error("cannot start SHA-256");
        }
    }
    ~Sha256() {
        if (hash_) {
            BCryptDestroyHash(hash_);
        }
        if (algorithm_) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
        }
    }
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    void update(const char* data, std::size_t size) {
        BCryptHashData(hash_, reinterpret_cast<PUCHAR>(const_cast<char*>(data)), static_cast<ULONG>(size), 0);
    }
    std::string hex() {
        unsigned char digest[32];
        BCryptFinishHash(hash_, digest, sizeof digest, 0);
        std::string out;
        char pair[3];
        for (const unsigned char byte : digest) {
            std::snprintf(pair, sizeof pair, "%02x", byte);
            out += pair;
        }
        return out;
    }

private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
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

std::int64_t unixTime(const FILETIME& time) {
    ULARGE_INTEGER value;
    value.LowPart = time.dwLowDateTime;
    value.HighPart = time.dwHighDateTime;
    // 100 ns intervals since 1601
    return static_cast<std::int64_t>(value.QuadPart / 10'000'000ULL) - 11'644'473'600LL;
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
    Backup(Uploader& uploader, const BackupOrder& order, HANDLE stopEvent)
        : uploader_(uploader), order_(order), stopEvent_(stopEvent) {}

    void run() {
        for (const auto& root : order_.paths) {
            std::wstring path = widen(root);
            while (path.size() > 3 && path.back() == L'\\') {
                path.pop_back();
            }
            WIN32_FILE_ATTRIBUTE_DATA data{};
            if (!GetFileAttributesExW(longPath(path).c_str(), GetFileExInfoStandard, &data)) {
                skip(root, errorText(GetLastError()));
                continue;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                walk(path, data.ftLastWriteTime);
            } else {
                file(path, data.dwFileAttributes, data.ftLastWriteTime);
            }
        }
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

    void walk(const std::wstring& root, const FILETIME& rootTime) {
        // Folders still to read, with their time; a stack, so the archive holds each folder's tree in one piece.
        std::vector<std::pair<std::wstring, FILETIME>> pending{{root, rootTime}};
        while (!pending.empty()) {
            const auto [folder, time] = pending.back();
            pending.pop_back();
            checkStop();
            const std::string folderText = narrow(folder);
            uploader_.write(tar::folderHeader(tar::entryName(folderText), unixTime(time)));
            ++report_.folders;

            const std::wstring pattern = longPath(folder + (folder.back() == L'\\' ? L"*" : L"\\*"));
            WIN32_FIND_DATAW found{};
            HANDLE search = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &found, FindExSearchNameMatch, nullptr,
                                             FIND_FIRST_EX_LARGE_FETCH);
            if (search == INVALID_HANDLE_VALUE) {
                const DWORD error = GetLastError();
                if (error != ERROR_FILE_NOT_FOUND) {
                    skip(folderText, "the folder cannot be read: " + errorText(error));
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
                    file(path, found.dwFileAttributes, found.ftLastWriteTime);
                }
            } while (FindNextFileW(search, &found));
            FindClose(search);
            // Reversed onto the stack, so the subfolders come out in the order the folder lists them
            pending.insert(pending.end(), subfolders.rbegin(), subfolders.rend());
        }
    }

    void file(const std::wstring& path, DWORD attributes, const FILETIME& time) {
        checkStop();
        const std::string pathText = narrow(path);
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
        uploader_.write(tar::fileHeader(tar::entryName(pathText), total, unixTime(time)));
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
        } else {
            ++report_.files;
            report_.bytes += total;
        }
        uploader_.write(tar::padding(total));
    }

    Uploader& uploader_;
    const BackupOrder& order_;
    HANDLE stopEvent_;
    BackupReport report_;
};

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
        Uploader uploader(client, identity, order, stopEvent);
        Backup backup(uploader, order, stopEvent);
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
                std::to_string(report.bytes) + " bytes, " + std::to_string(report.skippedCount) + " skipped.");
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
