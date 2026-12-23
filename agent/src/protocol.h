// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the agent and the backup server say to each other (abr-core,
// doc/WindowsAgent.md), apart from how it travels: the bodies of the sign-up
// and the heartbeat, and the reading of the answers. No Windows in here, so it
// is tested on every system.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace abr::agent {

struct Volume {
    std::string mountPoint; // "C:\"
    std::string label;
    std::string fileSystem; // "NTFS"
    std::optional<std::uint64_t> sizeBytes;
    std::optional<std::uint64_t> freeBytes;
};

struct Machine {
    std::string machineId; // the Windows MachineGuid
    std::string hostname;
    std::string domain;     // the Active Directory DNS domain, empty in a workgroup
    std::string osName;     // "Windows Server 2022 Standard"
    std::string osVersion;  // "10.0.20348"
    std::string osKind;     // "client" or "server"
    std::string agentVersion;
    std::vector<Volume> volumes;
    std::string serverKey; // the key of the server's agent identity the agent holds, empty for none
};

struct Registration {
    std::string agentId;
    std::string agentKey;
    int pollSeconds = 0;
};

// The server's limits on a poll interval it answers: anything outside is taken as the nearest bound.
// A file backup the server asks for in the answer to a report.
struct BackupOrder {
    std::string id;
    std::vector<std::string> paths;    // "C:\Users"
    std::vector<std::string> excludes; // "*.tmp", "C:\Users\*\AppData"
    std::size_t partBytes = 0;
    // "full", "incremental" or "differential" of a job whose backups build on each other: the archive then ends with
    // the list of what changed. Empty for a job that makes a full backup every time.
    std::string mode;
    // The index of the backup that this one builds on (base_index.h), to fetch from the server; no SHA-256: none.
    std::uint64_t baseSize = 0;
    std::string baseSha256;
};

// The last entry of an archive whose order has a mode: a line "R<tab>name" for each file and folder that is gone since
// the base, and "I<tab>name" for each file whose copy is not whole.
constexpr const char* CHANGES_NAME = ".abr-changes";

// What the agent says when it is done with an order.
struct SkippedEntry {
    std::string path;
    std::string message;
};

struct BackupReport {
    bool completed = false;
    std::string message;
    std::uint64_t files = 0;
    std::uint64_t folders = 0;
    std::uint64_t bytes = 0;
    std::uint64_t skippedCount = 0;
    std::vector<SkippedEntry> skipped; // the first MAX_REPORTED_SKIPPED
    bool usedBase = false; // the archive holds only what changed since the order's base
    std::uint64_t unchanged = 0;
    std::uint64_t removed = 0;
    std::uint64_t archiveBytes = 0;
    std::string archiveSha256; // lower-case hex
};

// Files of a backup that the server asks the agent to write back, in the answer to a report.
struct RestoreOrder {
    std::string id;
    std::uint64_t size = 0;       // of the archive to fetch
    std::string sha256;           // of the archive, lower-case hex
    std::string targetFolder;     // empty: each file goes back where it was; else below this folder ("D:\Restore")
    bool overwrite = false;       // replace files that are there
    std::size_t partBytes = 0;
};

struct RestoreReport {
    bool completed = false;
    std::string message;
    std::uint64_t files = 0;
    std::uint64_t folders = 0;
    std::uint64_t bytes = 0;
    std::uint64_t existingCount = 0;
    std::vector<SkippedEntry> existing; // files left as they were, the first MAX_REPORTED_SKIPPED
    std::uint64_t failedCount = 0;
    std::vector<SkippedEntry> failed;   // files that could not be written, the first MAX_REPORTED_SKIPPED
};

constexpr std::size_t DEFAULT_PART_BYTES = 8u << 20;
constexpr std::size_t MIN_PART_BYTES = 64u << 10;
constexpr std::size_t MAX_PART_BYTES = 32u << 20;
constexpr std::size_t MAX_REPORTED_SKIPPED = 200;

constexpr int MIN_POLL_SECONDS = 5;
constexpr int MAX_POLL_SECONDS = 3600;
constexpr int DEFAULT_POLL_SECONDS = 30;

// POST /agent/v1/register
std::string registerBody(const std::string& token, const Machine& machine);
// POST /agent/v1/heartbeat. The agent's ID and key travel in the body, so that they are sent only after the
// server's certificate has been checked (see https.cpp).
std::string heartbeatBody(const std::string& agentId, const std::string& agentKey, const Machine& machine);

// What the answers to a sign-up and to a report say about the server, for when its certificate or address changes.
struct ServerIntroduction {
    std::string key;               // its agent identity: ECDSA P-256, X and Y in upper-case hex; empty when it says none
    std::vector<std::string> urls; // where else it may be reached, https:// only
};
ServerIntroduction parseIntroduction(const std::string& body);

constexpr std::size_t MAX_SERVER_URLS = 8;

// The addresses to try, in order and each once: the one in use, the one in the settings, the one the agent signed up at
// and the ones the server named. Any but the first only when it starts with https://.
std::vector<std::string> serverCandidates(const std::string& inUse, const std::vector<std::string>& announced,
                                          const std::string& signedUpAt, const std::string& inSettings);

// POST /agent/v1/server-proof: the server proves that the certificate it serves is its own.
std::string proofBody(const std::string& nonce);
// The signature in the answer, r and s in upper-case hex; empty when there is none.
std::string parseProofSignature(const std::string& body);
// What the server signs: the agent's nonce (lower-case hex) and the SHA-256 of the certificate the agent saw
// (upper-case hex).
std::string proofMessage(const std::string& nonce, const std::string& certificate);

// The answer to a sign-up; throws std::runtime_error when it lacks the agent's ID or key.
Registration parseRegistration(const std::string& body);
// The poll interval of a heartbeat's answer, within bounds; DEFAULT_POLL_SECONDS when it has none.
int parsePollSeconds(const std::string& body);
// error.code of an error answer, empty when the body has none.
std::string errorCode(const std::string& body);
// error.message of an error answer, else the body itself, shortened.
std::string errorMessage(const std::string& body);

// A SHA-256 fingerprint as the server shows it ("AB:CD:..."), or as typed, in upper-case hex without separators;
// empty when it is not 64 hex digits.
std::string normalizeThumbprint(const std::string& text);
// The same for hex of any other length: digits hex digits, or empty.
std::string normalizeHex(const std::string& text, std::size_t digits);

// The file-backup orders in the answer to a report; an order of another type, or one without an ID or a path, is
// left out.
std::vector<BackupOrder> parseOrders(const std::string& body);
// The line a part of an archive starts with: JSON with the agent's ID and key and the part's index, then a newline.
std::string partPreamble(const std::string& agentId, const std::string& agentKey, std::uint64_t index);
// POST /agent/v1/orders/<id>/base: the next part of the index of the order's base, from offset.
std::string baseBody(const std::string& agentId, const std::string& agentKey, std::uint64_t offset);
std::string finishBody(const std::string& agentId, const std::string& agentKey, const BackupReport& report);

// The restore orders in the answer to a report; one without an ID or a SHA-256 is left out.
std::vector<RestoreOrder> parseRestoreOrders(const std::string& body);
// POST /agent/v1/restores/<id>/data: the next part of the restore's archive, from offset.
std::string restoreDataBody(const std::string& agentId, const std::string& agentKey, std::uint64_t offset);
// POST /agent/v1/restores/<id>/finish
std::string restoreFinishBody(const std::string& agentId, const std::string& agentKey, const RestoreReport& report);

} // namespace abr::agent
