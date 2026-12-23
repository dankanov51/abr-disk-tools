// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "agent_loop.h"

#include "file_backup.h"
#include "file_restore.h"
#include "https.h"
#include "machine_info.h"
#include "protocol.h"
#include "server_proof.h"
#include "settings.h"
#include "windows_util.h"

#include <algorithm>
#include <optional>
#include <vector>

namespace abr::agent {

namespace {

constexpr int RETRY_MIN_SECONDS = 15;
constexpr int RETRY_MAX_SECONDS = 300;
// An address the server only may have gets less time than the one in use.
constexpr int GUESS_CONNECT_TIMEOUT_MS = 5'000;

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
    const ServerIntroduction server = parseIntroduction(response.body);
    const Identity identity{registration.agentId, registration.agentKey, settings.serverUrl, settings.thumbprint,
                            server.key,           server.urls,           settings.serverUrl};
    saveIdentity(identity);
    forgetToken();
    logLine("Signed up at " + settings.serverUrl + " as agent " + identity.agentId + ".");
    return identity;
}

// Accepts another certificate of the server when it proves that it is its own, and pins that one from then on.
CertificateCheck followServer(const Identity& identity) {
    return [identity](const std::string& url, const std::string& seen) {
        if (!serverProves(url, seen, identity.serverKey)) {
            return false;
        }
        logLine("The server has a new certificate (fingerprint " + seen +
                ") and proved that it is its own. The agent accepts it from now on.");
        if (auto current = loadIdentity(); current && current->agentId == identity.agentId) {
            current->thumbprint = seen;
            saveIdentity(*current);
        }
        return true;
    };
}

struct Report {
    HttpResponse response;
    Identity identity; // with the address and the certificate the server answered with
};

// Reports to the server at the address in use, or, when it is not reached there, at another one it may have. The
// server is checked at each before the agent's key is sent. Throws the first address's error when none answers.
Report sendReport(const Identity& identity, const Machine& machine, HANDLE stopEvent) {
    const std::string body = heartbeatBody(identity.agentId, identity.agentKey, machine);
    const auto candidates =
        serverCandidates(identity.serverUrl, identity.serverUrls, identity.signedUpAt, loadSettings().serverUrl);
    std::string firstError;
    for (const auto& url : candidates) {
        const bool guess = url != identity.serverUrl;
        if (guess && stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
            break;
        }
        HttpsClient client(url, identity.thumbprint, followServer(identity));
        if (guess) {
            client.setConnectTimeout(GUESS_CONNECT_TIMEOUT_MS);
        }
        try {
            HttpResponse response = client.postJson("/agent/v1/heartbeat", body);
            // At another address only this server's own answers count, not those of something in front of it.
            if (guess && response.status != 200) {
                continue;
            }
            Identity reached = loadIdentity().value_or(identity);
            if (guess) {
                logLine("The server is not reached at " + identity.serverUrl + " but at " + url +
                        ". The agent uses that address from now on.");
                reached.serverUrl = url;
                saveIdentity(reached);
            }
            return {std::move(response), std::move(reached)};
        } catch (const ConnectionError& error) {
            if (firstError.empty()) {
                firstError = error.what();
            }
        }
    }
    throw ConnectionError(firstError);
}

Step reportOnce(HANDLE stopEvent) {
    Machine machine = describeMachine();
    const auto known = ensureIdentity(machine);
    if (!known) {
        return {Outcome::Retry, RETRY_MAX_SECONDS};
    }
    machine.serverKey = known->serverKey;
    const auto [response, reached] = sendReport(*known, machine, stopEvent);
    std::optional<Identity> identity = reached;
    if (response.status == 200) {
        // Remember what the server says about itself, for when its certificate or its address changes.
        const ServerIntroduction server = parseIntroduction(response.body);
        if (!server.key.empty()) {
            identity->serverKey = server.key;
            identity->serverUrls = server.urls;
            if (*identity != reached) {
                saveIdentity(*identity);
            }
        }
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

Step guardedReport(HANDLE stopEvent) {
    try {
        return reportOnce(stopEvent);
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
        Step step = guardedReport(stopEvent);
        if (step.outcome == Outcome::NeedsSignUp) {
            forgetIdentity();
        }
        int waitSeconds = step.waitSeconds;
        if ((!step.orders.empty() || !step.restores.empty()) && step.identity) {
            const HttpsClient client(step.identity->serverUrl, step.identity->thumbprint,
                                     followServer(*step.identity));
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
    const Step step = guardedReport(nullptr);
    if (step.outcome == Outcome::NeedsSignUp) {
        forgetIdentity();
    }
    return step.outcome == Outcome::Ok;
}

} // namespace abr::agent
