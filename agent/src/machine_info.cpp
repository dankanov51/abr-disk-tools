// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "machine_info.h"

#include "version.h"
#include "windows_util.h"

#include <string>

namespace abr::agent {

namespace {

using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOEXW*);

std::wstring registryString(HKEY root, const wchar_t* path, const wchar_t* name) {
    wchar_t buffer[512];
    DWORD bytes = sizeof buffer;
    if (RegGetValueW(root, path, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buffer, &bytes) != ERROR_SUCCESS) {
        return {};
    }
    return buffer;
}

std::wstring computerName(COMPUTER_NAME_FORMAT format) {
    DWORD length = 0;
    GetComputerNameExW(format, nullptr, &length);
    if (length == 0) {
        return {};
    }
    std::wstring name(length, L'\0');
    if (!GetComputerNameExW(format, name.data(), &length)) {
        return {};
    }
    name.resize(length);
    return name;
}

OSVERSIONINFOEXW windowsVersion() {
    OSVERSIONINFOEXW info{};
    info.dwOSVersionInfoSize = sizeof info;
    // GetVersionEx answers what the manifest admits to; RtlGetVersion the truth.
    if (const auto ntdll = GetModuleHandleW(L"ntdll.dll")) {
        if (const auto rtlGetVersion = reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")))) {
            rtlGetVersion(&info);
        }
    }
    return info;
}

std::vector<Volume> fixedVolumes() {
    std::vector<Volume> volumes;
    wchar_t drives[512];
    const DWORD length = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives)), drives);
    if (length == 0 || length > std::size(drives)) {
        return volumes;
    }
    for (const wchar_t* drive = drives; *drive; drive += wcslen(drive) + 1) {
        if (GetDriveTypeW(drive) != DRIVE_FIXED) {
            continue;
        }
        Volume volume;
        volume.mountPoint = narrow(drive);
        wchar_t label[MAX_PATH + 1] = L"";
        wchar_t fileSystem[MAX_PATH + 1] = L"";
        if (GetVolumeInformationW(drive, label, MAX_PATH + 1, nullptr, nullptr, nullptr, fileSystem, MAX_PATH + 1)) {
            volume.label = narrow(label);
            volume.fileSystem = narrow(fileSystem);
        }
        ULARGE_INTEGER freeToCaller{}, total{}, free{};
        if (GetDiskFreeSpaceExW(drive, &freeToCaller, &total, &free)) {
            volume.sizeBytes = total.QuadPart;
            volume.freeBytes = free.QuadPart;
        }
        volumes.push_back(std::move(volume));
    }
    return volumes;
}

} // namespace

Machine describeMachine() {
    Machine machine;
    machine.machineId = narrow(registryString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid"));
    machine.hostname = narrow(computerName(ComputerNameDnsHostname));
    if (machine.hostname.empty()) {
        machine.hostname = narrow(computerName(ComputerNameNetBIOS));
    }
    machine.domain = narrow(computerName(ComputerNameDnsDomain));

    const OSVERSIONINFOEXW version = windowsVersion();
    machine.osVersion = std::to_string(version.dwMajorVersion) + "." + std::to_string(version.dwMinorVersion) + "." +
                        std::to_string(version.dwBuildNumber);
    machine.osKind = version.wProductType == VER_NT_WORKSTATION ? "client" : "server";
    std::string product = narrow(registryString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                                L"ProductName"));
    // Windows 11 still calls itself Windows 10 in ProductName; its build number tells.
    if (machine.osKind == "client" && version.dwBuildNumber >= 22000 && product.rfind("Windows 10", 0) == 0) {
        product.replace(0, 10, "Windows 11");
    }
    machine.osName = product.empty() ? "Windows" : product;
    machine.agentVersion = ABR_AGENT_VERSION;
    machine.volumes = fixedVolumes();
    return machine;
}

} // namespace abr::agent
