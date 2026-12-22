// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "file_restore.h"

#include "sha256.h"
#include "tar.h"
#include "windows_util.h"

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <string>

namespace abr::agent {

namespace {

constexpr int FETCH_ATTEMPTS = 6;
constexpr const wchar_t* TEMPORARY_SUFFIX = L".abr-restore";

struct OrderCancelled : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct ServiceStopping : std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::wstring longPath(const std::wstring& path) {
    return L"\\\\?\\" + path;
}

FILETIME fileTime(std::int64_t unixSeconds, std::uint32_t ticks) {
    ULARGE_INTEGER value;
    value.QuadPart = static_cast<ULONGLONG>(std::max<std::int64_t>(unixSeconds + 11'644'473'600LL, 0)) * 10'000'000ULL + ticks;
    FILETIME time;
    time.dwLowDateTime = value.LowPart;
    time.dwHighDateTime = value.HighPart;
    return time;
}

void enablePrivileges() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return;
    }
    for (const wchar_t* name : {SE_BACKUP_NAME, SE_RESTORE_NAME}) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid)) {
            AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
        }
    }
    CloseHandle(token);
}

// Makes a folder and the folders above it; answers the error, or 0.
DWORD ensureFolder(const std::wstring& path) {
    // C:\a\b: from the first backslash after the drive on
    for (std::size_t at = path.find(L'\\', 3); ; at = path.find(L'\\', at + 1)) {
        const std::wstring part = at == std::wstring::npos ? path : path.substr(0, at);
        if (part.size() > 3 && !CreateDirectoryW(longPath(part).c_str(), nullptr)) {
            const DWORD error = GetLastError();
            if (error != ERROR_ALREADY_EXISTS) {
                return error;
            }
        }
        if (at == std::wstring::npos) {
            return 0;
        }
    }
}

std::wstring parentOf(const std::wstring& path) {
    const std::size_t slash = path.find_last_of(L'\\');
    return slash == std::wstring::npos ? path : path.substr(0, std::max<std::size_t>(slash, 3));
}

// Writes the archive's entries to the disk as they come.
class Writer : public tar::Handler {
public:
    Writer(const RestoreOrder& order, RestoreReport& report) : order_(order), report_(report) {}
    ~Writer() override { abandon(); }

    void begin(const tar::Entry& entry) override {
        current_ = entry;
        const auto target = tar::windowsPath(entry.name, order_.targetFolder);
        if (!target) {
            fail(entry.name, "the name is not a path on a drive of this machine");
            return;
        }
        path_ = widen(*target);
        shown_ = *target;
        if (entry.type == '5') {
            if (const DWORD error = ensureFolder(path_)) {
                fail(shown_, "the folder cannot be made: " + errorText(error));
            } else {
                ++report_.folders;
            }
            return;
        }
        if (entry.type != '0' && entry.type != '7') {
            fail(shown_, "a link or a device, which a restore leaves out");
            return;
        }
        const DWORD attributes = GetFileAttributesW(longPath(path_).c_str());
        exists_ = attributes != INVALID_FILE_ATTRIBUTES;
        if (exists_ && (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
            fail(shown_, "a folder of that name is there");
            return;
        }
        if (exists_ && !order_.overwrite) {
            ++report_.existingCount;
            if (report_.existing.size() < MAX_REPORTED_SKIPPED) {
                report_.existing.push_back({shown_, ""});
            }
            return;
        }
        if (const DWORD error = ensureFolder(parentOf(path_))) {
            fail(shown_, "its folder cannot be made: " + errorText(error));
            return;
        }
        temporary_ = path_ + TEMPORARY_SUFFIX;
        handle_ = CreateFileW(longPath(temporary_).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            handle_ = nullptr;
            fail(shown_, "it cannot be written: " + errorText(error));
        }
    }

    void data(const char* bytes, std::size_t size) override {
        if (handle_ == nullptr) {
            return;
        }
        while (size > 0) {
            DWORD written = 0;
            const DWORD want = static_cast<DWORD>(std::min<std::size_t>(size, 1u << 30));
            if (!WriteFile(handle_, bytes, want, &written, nullptr) || written == 0) {
                const DWORD error = GetLastError();
                abandon();
                fail(shown_, "writing it failed: " + errorText(error));
                return;
            }
            bytes += written;
            size -= written;
        }
    }

    void end() override {
        if (handle_ == nullptr) {
            return;
        }
        const FILETIME time = fileTime(current_.mtime, current_.mtimeTicks);
        SetFileTime(handle_, nullptr, nullptr, &time);
        CloseHandle(handle_);
        handle_ = nullptr;
        if (exists_) {
            // A read-only file would refuse to be replaced
            SetFileAttributesW(longPath(path_).c_str(), FILE_ATTRIBUTE_NORMAL);
        }
        if (!MoveFileExW(longPath(temporary_).c_str(), longPath(path_).c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            const DWORD error = GetLastError();
            DeleteFileW(longPath(temporary_).c_str());
            temporary_.clear();
            fail(shown_, error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED
                             ? "the file there is in use by another program: " + errorText(error)
                             : "it cannot be put in place: " + errorText(error));
            return;
        }
        temporary_.clear();
        ++report_.files;
        report_.bytes += current_.size;
    }

private:
    void fail(const std::string& path, const std::string& message) {
        ++report_.failedCount;
        if (report_.failed.size() < MAX_REPORTED_SKIPPED) {
            report_.failed.push_back({path, message});
        }
        logLine("Not restored " + path + ": " + message);
    }

    // Closes and removes a file that is not whole.
    void abandon() {
        if (handle_ != nullptr) {
            CloseHandle(handle_);
            handle_ = nullptr;
        }
        if (!temporary_.empty()) {
            DeleteFileW(longPath(temporary_).c_str());
            temporary_.clear();
        }
    }

    const RestoreOrder& order_;
    RestoreReport& report_;
    tar::Entry current_;
    std::wstring path_;
    std::wstring temporary_;
    std::string shown_;
    bool exists_ = false;
    HANDLE handle_ = nullptr;
};

std::string fetch(const HttpsClient& client, const Identity& identity, const RestoreOrder& order,
                  std::uint64_t offset, HANDLE stopEvent) {
    const std::string path = "/agent/v1/restores/" + order.id + "/data";
    const std::string body = restoreDataBody(identity.agentId, identity.agentKey, offset);
    std::string problem;
    for (int attempt = 0; attempt < FETCH_ATTEMPTS; ++attempt) {
        if (attempt > 0) {
            const DWORD waitMs = static_cast<DWORD>(std::min(5 << attempt, 60)) * 1000;
            if (WaitForSingleObject(stopEvent, waitMs) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service is stopping");
            }
        }
        try {
            HttpResponse response = client.post(path, "application/json", body, MAX_PART_BYTES + 4096);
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
                throw std::runtime_error("the server refused the restore's data (" + problem + ")");
            }
        } catch (const ConnectionError& error) {
            problem = error.what();
        }
        logLine("Fetching the restore's data at offset " + std::to_string(offset) + " failed (" + problem +
                "); trying again.");
    }
    throw std::runtime_error("the restore's data could not be fetched: " + problem);
}

void sendReport(const HttpsClient& client, const Identity& identity, const RestoreOrder& order,
                const RestoreReport& report) {
    const std::string path = "/agent/v1/restores/" + order.id + "/finish";
    for (int attempt = 0; attempt < 3; ++attempt) {
        try {
            const HttpResponse response =
                client.postJson(path, restoreFinishBody(identity.agentId, identity.agentKey, report));
            if (response.status != 200) {
                logLine("The server did not take the restore's report (HTTP " + std::to_string(response.status) +
                        "): " + errorMessage(response.body));
            }
            return;
        } catch (const ConnectionError& error) {
            logLine(std::string("Sending the restore's report failed: ") + error.what());
            Sleep(5000);
        }
    }
}

} // namespace

void runRestoreOrder(const HttpsClient& client, const Identity& identity, const RestoreOrder& order, HANDLE stopEvent) {
    logLine("Restore " + order.id + " started: " + std::to_string(order.size) + " bytes, " +
            (order.targetFolder.empty() ? std::string("to the files' own places") : "below " + order.targetFolder) +
            (order.overwrite ? ", replacing files that are there." : ", keeping files that are there."));
    enablePrivileges();
    RestoreReport report;
    try {
        Writer writer(order, report);
        tar::Reader reader(writer);
        Sha256 sha;
        std::uint64_t offset = 0;
        while (offset < order.size) {
            if (WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                throw ServiceStopping("the agent's service was stopped during the restore");
            }
            const std::string part = fetch(client, identity, order, offset, stopEvent);
            sha.update(part.data(), part.size());
            reader.feed(part.data(), part.size());
            offset += part.size();
        }
        if (sha.hex() != order.sha256) {
            throw std::runtime_error("the archive that came differs from the one the server sent (SHA-256); the "
                                     "files written so far are whole, the rest was not restored");
        }
        report.completed = true;
        logLine("Restore " + order.id + " done: " + std::to_string(report.files) + " files, " +
                std::to_string(report.existingCount) + " left as they were, " + std::to_string(report.failedCount) +
                " not written.");
    } catch (const OrderCancelled& error) {
        logLine("Restore " + order.id + " stopped by the server: " + error.what());
        return;
    } catch (const std::exception& error) {
        report.completed = false;
        report.message = error.what();
        logLine("Restore " + order.id + " failed: " + report.message);
    }
    sendReport(client, identity, order, report);
}

} // namespace abr::agent
