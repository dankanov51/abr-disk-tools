// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "agent_loop.h"

#include "file_backup.h"
#include "file_restore.h"
#include "https.h"
#include "machine_info.h"
#include "protocol.h"
#include "settings.h"
#include "windows_util.h"

#include <algorithm>
#include <optional>
#include <vector>

namespace abr::agent {

namespace {

constexpr int RETRY_MIN_SECONDS = 15;
constexpr int RETRY_MAX_SECONDS = 300;

enum class Outcome { Ok, Retry, NeedsSignUp };

struct Step {
    Outcome outcome;
    int waitSeconds;
    // The orders the answer to the report held, with the identity to carry them out under
    std::vector<BackupOrder> orders = {};
    std::vector<RestoreOrder> restores = {};
    std::optional<Identity> identity = std::nullopt;
};

// The identity to report with: a new one when the settings hold a registration token (a first installation, or one
// that moves the agent to a server), else the one in place. Nothing when there is none (logged).
std::optional<Identity> ensureIdentity(const Machine& machine) {
    const Settings settings = loadSettings();
    if (settings.token.empty()) {
        if (auto identity = loadIdentity()) {
            return identity;
        }
        logLine("Not signed up and no registration token. Install the agent with the command the console shows "
                "(Inventory, Windows Client / Server, Download agent), or run: abr-agent register --server <url> "
                "--token <token>");
        return std::nullopt;
    }
    if (settings.serverUrl.empty()) {
        logLine("A registration token is set but no backup server. Run: abr-agent register --server <url> --token "
                "<token>");
        return std::nullopt;
    }
    const HttpsClient client(settings.serverUrl, settings.thumbprint);
    const HttpResponse response = client.postJson("/agent/v1/register", registerBody(settings.token, machine));
    if (response.status != 200) {
        logLine("Sign-up at " + settings.serverUrl + " refused (HTTP " + std::to_string(response.status) +
                "): " + errorMessage(response.body));
        return std::nullopt;
    }
    const Registration registration = parseRegistration(response.body);
    const Identity identity{registration.agentId, registration.agentKey, settings.serverUrl, settings.thumbprint};
    saveIdentity(identity);
    forgetToken();
    logLine("Signed up at " + settings.serverUrl + " as agent " + identity.agentId + ".");
    return identity;
}

Step reportOnce() {
    const Machine machine = describeMachine();
    const auto identity = ensureIdentity(machine);
    if (!identity) {
        return {Outcome::Retry, RETRY_MAX_SECONDS};
    }
    const HttpsClient client(identity->serverUrl, identity->thumbprint);
    const HttpResponse response =
        client.postJson("/agent/v1/heartbeat", heartbeatBody(identity->agentId, identity->agentKey, machine));
    if (response.status == 200) {
        return {Outcome::Ok, parsePollSeconds(response.body), parseOrders(response.body),
                parseRestoreOrders(response.body), identity};
    }
    if (response.status == 401 && errorCode(response.body) == "agent_unauthorized") {
        logLine("The server no longer knows this agent (removed from the inventory, or signed up again elsewhere). "
                "It signs up again when it is given a new registration token.");
        return {Outcome::NeedsSignUp, RETRY_MIN_SECONDS};
    }
    logLine("Report to " + identity->serverUrl + " refused (HTTP " + std::to_string(response.status) +
            "): " + errorMessage(response.body));
    return {Outcome::Retry, RETRY_MIN_SECONDS};
}

Step guardedReport() {
    try {
        return reportOnce();
    } catch (const std::exception& error) {
        logLine(error.what());
    }
    return {Outcome::Retry, RETRY_MIN_SECONDS};
}

} // namespace

void runAgent(HANDLE stopEvent) {
    logLine("SYS-PROTECT agent started.");
    int retrySeconds = RETRY_MIN_SECONDS;
    bool reported = false;
    while (true) {
        Step step = guardedReport();
        if (step.outcome == Outcome::NeedsSignUp) {
            forgetIdentity();
        }
        int waitSeconds = step.waitSeconds;
        if ((!step.orders.empty() || !step.restores.empty()) && step.identity) {
            const HttpsClient client(step.identity->serverUrl, step.identity->thumbprint);
            // Restores first: someone is waiting for their files
            for (const auto& order : step.restores) {
                if (WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                    break;
                }
                runRestoreOrder(client, *step.identity, order, stopEvent);
            }
            for (const auto& order : step.orders) {
                if (WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                    break;
                }
                runBackupOrder(client, *step.identity, order, stopEvent);
            }
            // Report again soon: the server may have more for the agent, and it sees that it is back
            waitSeconds = std::min(waitSeconds, MIN_POLL_SECONDS);
        }
        if (step.outcome == Outcome::Ok) {
            if (!reported) {
                logLine("Reporting to the backup server every " + std::to_string(waitSeconds) + " seconds.");
            }
            reported = true;
            retrySeconds = RETRY_MIN_SECONDS;
        } else {
            reported = false;
            waitSeconds = std::min(std::max(waitSeconds, retrySeconds), RETRY_MAX_SECONDS);
            retrySeconds = std::min(retrySeconds * 2, RETRY_MAX_SECONDS);
        }
        if (WaitForSingleObject(stopEvent, static_cast<DWORD>(waitSeconds) * 1000) == WAIT_OBJECT_0) {
            break;
        }
    }
    logLine("SYS-PROTECT agent stopped.");
}

bool signUpAndReportOnce() {
    const Step step = guardedReport();
    if (step.outcome == Outcome::NeedsSignUp) {
        forgetIdentity();
    }
    return step.outcome == Outcome::Ok;
}

} // namespace abr::agent
