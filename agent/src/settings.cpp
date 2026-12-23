// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "settings.h"

#include "json.h"
#include "protocol.h"
#include "windows_util.h"

#include <wincrypt.h>

#include <stdexcept>
#include <vector>

namespace abr::agent {

namespace {

constexpr wchar_t SETTINGS_KEY[] = L"SOFTWARE\\AltaStor\\Agent";

std::string readValue(HKEY key, const wchar_t* name) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS || type != REG_SZ || bytes == 0) {
        return {};
    }
    std::wstring value(bytes / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(key, name, nullptr, nullptr, reinterpret_cast<BYTE*>(value.data()), &bytes) != ERROR_SUCCESS) {
        return {};
    }
    while (!value.empty() && value.back() == L'\0') {
        value.pop_back();
    }
    return narrow(value);
}

void writeValue(HKEY key, const wchar_t* name, const std::string& value) {
    const std::wstring wide = widen(value);
    const LSTATUS status = RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(wide.c_str()),
                                          static_cast<DWORD>((wide.size() + 1) * sizeof(wchar_t)));
    if (status != ERROR_SUCCESS) {
        throw std::runtime_error("cannot write the agent's settings: " + errorText(static_cast<DWORD>(status)));
    }
}

std::wstring statePath() {
    return dataFolder() + L"\\state.json";
}

std::string readFile(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return {};
    }
    std::string content;
    char buffer[4096];
    DWORD got = 0;
    while (ReadFile(file, buffer, sizeof buffer, &got, nullptr) && got > 0) {
        content.append(buffer, got);
    }
    CloseHandle(file);
    return content;
}

void writeFileAtomically(const std::wstring& path, const std::string& content) {
    const std::wstring temporary = path + L".new";
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("cannot write the agent's state: " + errorText(GetLastError()));
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(file, content.data(), static_cast<DWORD>(content.size()), &written, nullptr) &&
                    FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok || !MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw std::runtime_error("cannot write the agent's state: " + errorText(GetLastError()));
    }
}

std::string hex(const std::vector<BYTE>& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (const BYTE b : bytes) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

std::vector<BYTE> unhex(const std::string& text) {
    std::vector<BYTE> bytes;
    if (text.size() % 2) {
        return bytes;
    }
    for (size_t i = 0; i < text.size(); i += 2) {
        bytes.push_back(static_cast<BYTE>(std::stoi(text.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

std::string protect(const std::string& secret) {
    DATA_BLOB in{static_cast<DWORD>(secret.size()), reinterpret_cast<BYTE*>(const_cast<char*>(secret.data()))};
    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"SYS-PROTECT agent key", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        throw std::runtime_error("cannot protect the agent key: " + errorText(GetLastError()));
    }
    std::vector<BYTE> bytes(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return hex(bytes);
}

std::string unprotect(const std::string& stored) {
    std::vector<BYTE> bytes = unhex(stored);
    DATA_BLOB in{static_cast<DWORD>(bytes.size()), bytes.data()};
    DATA_BLOB out{};
    if (bytes.empty() || !CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return {};
    }
    std::string secret(reinterpret_cast<char*>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return secret;
}

} // namespace

Settings loadSettings() {
    Settings settings;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SETTINGS_KEY, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return settings;
    }
    settings.serverUrl = readValue(key, L"Server");
    settings.thumbprint = normalizeThumbprint(readValue(key, L"Thumbprint"));
    settings.token = readValue(key, L"Token");
    RegCloseKey(key);
    while (!settings.serverUrl.empty() && settings.serverUrl.back() == '/') {
        settings.serverUrl.pop_back();
    }
    return settings;
}

void saveSettings(const Settings& settings) {
    HKEY key = nullptr;
    const LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SETTINGS_KEY, 0, nullptr, 0,
                                           KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key, nullptr);
    if (status != ERROR_SUCCESS) {
        throw std::runtime_error("cannot open the agent's settings (run as an Administrator): " +
                                 errorText(static_cast<DWORD>(status)));
    }
    try {
        if (!settings.serverUrl.empty()) {
            writeValue(key, L"Server", settings.serverUrl);
        }
        if (!settings.thumbprint.empty()) {
            writeValue(key, L"Thumbprint", settings.thumbprint);
        }
        if (!settings.token.empty()) {
            writeValue(key, L"Token", settings.token);
        }
    } catch (...) {
        RegCloseKey(key);
        throw;
    }
    RegCloseKey(key);
}

void forgetToken() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SETTINGS_KEY, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS) {
        RegDeleteValueW(key, L"Token");
        RegCloseKey(key);
    }
}

std::optional<Identity> loadIdentity() {
    const std::string content = readFile(statePath());
    if (content.empty()) {
        return std::nullopt;
    }
    try {
        const json::Value state = json::parse(content);
        Identity identity;
        identity.agentId = state.stringAt("agent_id").value_or("");
        identity.agentKey = unprotect(state.stringAt("agent_key_dpapi").value_or(""));
        identity.serverUrl = state.stringAt("server_url").value_or("");
        identity.thumbprint = normalizeThumbprint(state.stringAt("thumbprint").value_or(""));
        identity.serverKey = normalizeHex(state.stringAt("server_key").value_or(""), 128);
        if (const json::Value* urls = state.find("server_urls"); urls != nullptr && urls->isArray()) {
            for (const auto& url : urls->asArray()) {
                if (url.isString()) {
                    identity.serverUrls.push_back(url.asString());
                }
            }
        }
        identity.signedUpAt = state.stringAt("signed_up_at").value_or(identity.serverUrl);
        if (identity.agentId.empty() || identity.agentKey.empty() || identity.serverUrl.empty()) {
            return std::nullopt;
        }
        return identity;
    } catch (const json::ParseError&) {
        return std::nullopt;
    }
}

void saveIdentity(const Identity& identity) {
    json::Array urls;
    for (const auto& url : identity.serverUrls) {
        urls.emplace_back(url);
    }
    const json::Object state{
        {"agent_id", identity.agentId},
        {"agent_key_dpapi", protect(identity.agentKey)},
        {"server_url", identity.serverUrl},
        {"thumbprint", identity.thumbprint},
        {"server_key", identity.serverKey},
        {"server_urls", std::move(urls)},
        {"signed_up_at", identity.signedUpAt},
    };
    writeFileAtomically(statePath(), json::write(json::Value(state)));
}

void forgetIdentity() {
    DeleteFileW(statePath().c_str());
}

} // namespace abr::agent
