// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "windows_util.h"

#include <sddl.h>
#include <shlobj.h>

#include <cstdio>
#include <mutex>

namespace abr::agent {

namespace {

constexpr ULONGLONG MAX_LOG_BYTES = 5ull << 20;
// Protected (no inherited entries), full control for SYSTEM and the Administrators, inherited by what is inside.
constexpr wchar_t DATA_FOLDER_SDDL[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

bool g_console = false;
std::mutex g_logMutex;

void createProtectedFolder(const std::wstring& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(DATA_FOLDER_SDDL, SDDL_REVISION_1, &descriptor, nullptr)) {
        return;
    }
    SECURITY_ATTRIBUTES attributes{sizeof attributes, descriptor, FALSE};
    if (!CreateDirectoryW(path.c_str(), &attributes) && GetLastError() == ERROR_ALREADY_EXISTS) {
        // An existing folder is brought back to the same access, in case it was made by hand.
        SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor);
    }
    LocalFree(descriptor);
}

} // namespace

std::wstring widen(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring wide(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), length);
    return wide;
}

std::string narrow(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int length =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string utf8(static_cast<size_t>(length), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), length, nullptr, nullptr);
    return utf8;
}

std::string errorText(DWORD error) {
    wchar_t* buffer = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD length = FormatMessageW(flags, nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    if (length == 0) {
        // WinHTTP's errors live in its own module.
        length = FormatMessageW(flags | FORMAT_MESSAGE_FROM_HMODULE, GetModuleHandleW(L"winhttp.dll"), error, 0,
                                reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    }
    std::wstring text = length ? std::wstring(buffer, length) : L"";
    if (buffer) {
        LocalFree(buffer);
    }
    while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' || text.back() == L' ' || text.back() == L'.')) {
        text.pop_back();
    }
    return (text.empty() ? std::string("Windows error") : narrow(text)) + " (" + std::to_string(error) + ")";
}

std::wstring dataFolder() {
    static const std::wstring folder = [] {
        PWSTR programData = nullptr;
        std::wstring base = L"C:\\ProgramData";
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData))) {
            base = programData;
        }
        CoTaskMemFree(programData);
        const std::wstring vendor = base + L"\\AltaStor";
        CreateDirectoryW(vendor.c_str(), nullptr);
        const std::wstring agent = vendor + L"\\Agent";
        createProtectedFolder(agent);
        return agent;
    }();
    return folder;
}

void setConsoleMode(bool console) {
    g_console = console;
}

void logLine(const std::string& text) {
    SYSTEMTIME now;
    GetLocalTime(&now);
    char stamp[32];
    std::snprintf(stamp, sizeof stamp, "%04u-%02u-%02u %02u:%02u:%02u ", now.wYear, now.wMonth, now.wDay, now.wHour,
                  now.wMinute, now.wSecond);
    const std::string line = stamp + text + "\r\n";

    std::lock_guard lock(g_logMutex);
    if (g_console) {
        std::fputs((stamp + text + "\n").c_str(), stderr);
    }
    const std::wstring path = dataFolder() + L"\\agent.log";
    WIN32_FILE_ATTRIBUTE_DATA attributes;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) &&
        ((ULONGLONG(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow) > MAX_LOG_BYTES) {
        MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(file);
}

} // namespace abr::agent
