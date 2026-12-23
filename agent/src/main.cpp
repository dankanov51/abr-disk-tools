// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// abr-agent: the SYS-PROTECT backup agent for Windows clients and servers.
//
// Started by the service control manager it runs as the service AltaStorAgent;
// from a console it takes a command:
//
//   abr-agent register --server <url> --token <token> [--thumbprint <sha256>]
//   abr-agent check      sign up if needed, report once, say how it went
//   abr-agent status     the settings and whether the agent has signed up
//   abr-agent run        run in this console until Ctrl+C, for testing
//   abr-agent --version

#include "agent_loop.h"
#include "protocol.h"
#include "settings.h"
#include "version.h"
#include "windows_util.h"

#include <cstdio>
#include <string>
#include <vector>

namespace abr::agent {
namespace {

constexpr wchar_t SERVICE_NAME[] = L"AltaStorAgent";

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
HANDLE g_stopEvent = nullptr;

void reportServiceStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkpoint = 1;
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = exitCode;
    status.dwWaitHint = waitHint;
    status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_statusHandle, &status);
}

DWORD WINAPI serviceControl(DWORD control, DWORD, LPVOID, LPVOID) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        reportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 10'000);
        SetEvent(g_stopEvent);
        return NO_ERROR;
    }
    return control == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI serviceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(SERVICE_NAME, serviceControl, nullptr);
    if (!g_statusHandle) {
        return;
    }
    reportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 3'000);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        reportServiceStatus(SERVICE_STOPPED, GetLastError());
        return;
    }
    reportServiceStatus(SERVICE_RUNNING);
    runAgent(g_stopEvent);
    CloseHandle(g_stopEvent);
    reportServiceStatus(SERVICE_STOPPED);
}

BOOL WINAPI consoleControl(DWORD) {
    SetEvent(g_stopEvent);
    return TRUE;
}

void usage() {
    std::fputs(
        "abr-agent " ABR_AGENT_VERSION ", the SYS-PROTECT backup agent for Windows\n"
        "\n"
        "  abr-agent register --server <url> --token <token> [--thumbprint <sha256>]\n"
        "                   set the backup server, sign up and report once\n"
        "  abr-agent check    sign up if needed, report once, and say how it went\n"
        "  abr-agent status   show the settings and whether the agent has signed up\n"
        "  abr-agent run      run in this console until Ctrl+C\n"
        "  abr-agent --version\n"
        "\n"
        "The service AltaStorAgent runs the agent; the installer sets it up. Its log is\n"
        "%ProgramData%\\AltaStor\\Agent\\agent.log.\n",
        stdout);
}

int commandRegister(const std::vector<std::string>& args) {
    Settings settings;
    for (size_t i = 1; i + 1 < args.size(); i += 2) {
        if (args[i] == "--server") {
            settings.serverUrl = args[i + 1];
        } else if (args[i] == "--token") {
            settings.token = args[i + 1];
        } else if (args[i] == "--thumbprint") {
            settings.thumbprint = normalizeThumbprint(args[i + 1]);
            if (settings.thumbprint.empty()) {
                std::fputs("--thumbprint must be a SHA-256 fingerprint: 64 hex digits, colons allowed.\n", stderr);
                return 2;
            }
        } else {
            std::fprintf(stderr, "Unknown option %s.\n", args[i].c_str());
            return 2;
        }
    }
    if (args.size() % 2 == 0 || settings.serverUrl.empty() || settings.token.empty()) {
        std::fputs("register needs --server <url> and --token <token>.\n", stderr);
        return 2;
    }
    // The token there makes the next round sign up anew, also for a machine that was signed up before.
    saveSettings(settings);
    if (!signUpAndReportOnce()) {
        std::fputs("The agent could not sign up; see the lines above. The service tries again on its own.\n", stderr);
        return 1;
    }
    std::fputs("Signed up. The machine shows in the console under Inventory, Windows Client / Server.\n", stdout);
    return 0;
}

int commandStatus() {
    const Settings settings = loadSettings();
    const auto identity = loadIdentity();
    if (identity) {
        std::printf("Signed up:   agent %s\n", identity->agentId.c_str());
        std::printf("Server:      %s\n", identity->serverUrl.c_str());
        std::printf("Fingerprint: %s\n", identity->thumbprint.empty() ? "(none, Windows checks the certificate)"
                                                                      : identity->thumbprint.c_str());
        std::printf("New certificate: %s\n",
                    identity->serverKey.empty() ? "not followed until the server has introduced itself (needs a current server)"
                                                : "followed when the server proves that it is its own");
    } else {
        std::puts("Signed up:   no");
    }
    if (!settings.token.empty()) {
        std::printf("Next:        sign up at %s with the registration token set\n",
                    settings.serverUrl.empty() ? "(no server set)" : settings.serverUrl.c_str());
    }
    return 0;
}

int runCommand(const std::vector<std::string>& args) {
    setConsoleMode(true);
    const std::string& command = args[0];
    try {
        if (command == "--version" || command == "version") {
            std::puts(ABR_AGENT_VERSION);
            return 0;
        }
        if (command == "register") {
            return commandRegister(args);
        }
        if (command == "check") {
            return signUpAndReportOnce() ? 0 : 1;
        }
        if (command == "status") {
            return commandStatus();
        }
        if (command == "run") {
            g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            SetConsoleCtrlHandler(consoleControl, TRUE);
            runAgent(g_stopEvent);
            return 0;
        }
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    usage();
    return command == "help" || command == "--help" || command == "-h" ? 0 : 2;
}

} // namespace
} // namespace abr::agent

int wmain(int argc, wchar_t** argv) {
    using namespace abr::agent;
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        args.push_back(narrow(argv[i]));
    }
    if (!args.empty()) {
        return runCommand(args);
    }
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(SERVICE_NAME), serviceMain}, {nullptr, nullptr}};
    if (StartServiceCtrlDispatcherW(table)) {
        return 0;
    }
    if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
        usage();
        return 2;
    }
    std::fprintf(stderr, "Cannot start the service: %s\n", errorText(GetLastError()).c_str());
    return 1;
}
