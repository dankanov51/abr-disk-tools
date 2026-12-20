// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The agent's JSON and protocol, on any system: ctest --test-dir build-agent.

#include "json.h"
#include "protocol.h"

#include <cstdio>
#include <functional>
#include <stdexcept>
#include <string>

using namespace abr::agent;

namespace {

int g_failures = 0;

void check(bool ok, const std::string& what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

bool throws(const std::function<void()>& run) {
    try {
        run();
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

Machine sampleMachine() {
    Machine machine;
    machine.machineId = "6f1c1a2e-0b7d-4a0e-9d55-5c3b2b0f0a11";
    machine.hostname = "FS01";
    machine.domain = "corp.example";
    machine.osName = "Windows Server 2022 Standard";
    machine.osVersion = "10.0.20348";
    machine.osKind = "server";
    machine.agentVersion = "1.0.0";
    machine.volumes.push_back({"C:\\", "System \"boot\"", "NTFS", 137438953472ull, 42949672960ull});
    machine.volumes.push_back({"D:\\", "", "ReFS", std::nullopt, std::nullopt});
    return machine;
}

void jsonRoundTrips() {
    const auto value = json::parse(R"({"a":[1,2.5,-3e2,true,false,null],"b":"x\"\\\/\n\u00e9\ud83d\ude00","c":{}})");
    check(value.find("a")->asArray().size() == 6, "array length");
    check(value.find("a")->asArray()[2].asNumber() == -300, "exponent");
    check(value.stringAt("b") == std::string("x\"\\/\n\xc3\xa9\xf0\x9f\x98\x80"), "escapes and surrogates");
    check(json::write(json::parse(json::write(value))) == json::write(value), "write is stable");
    check(json::write(json::Value(std::string("\x01"))) == "\"\\u0001\"", "control characters escaped");
    check(json::write(json::Value(std::uint64_t{1} << 40)) == "1099511627776", "large integers stay whole");

    for (const char* bad : {"", "{", "[1,]", "{\"a\"}", "\"\\x\"", "1 2", "\"\\ud800\"", "nul", "{\"a\":1,}"}) {
        check(throws([&] { json::parse(bad); }), std::string("refuses ") + bad);
    }
    std::string deep(100, '[');
    check(throws([&] { json::parse(deep); }), "refuses deep nesting");
}

void bodiesCarryTheMachine() {
    const auto registration = json::parse(registerBody("abrt_token", sampleMachine()));
    check(registration.stringAt("token") == std::string("abrt_token"), "token");
    check(registration.stringAt("machine_id") == std::string("6f1c1a2e-0b7d-4a0e-9d55-5c3b2b0f0a11"), "machine_id");
    check(registration.stringAt("os_kind") == std::string("server"), "os_kind");
    const auto& volumes = registration.find("volumes")->asArray();
    check(volumes.size() == 2, "two volumes");
    check(volumes[0].stringAt("label") == std::string("System \"boot\""), "label with quotes");
    check(volumes[0].numberAt("size_bytes") == 137438953472.0, "size_bytes");
    check(volumes[1].find("size_bytes") == nullptr, "unknown size left out");

    const auto heartbeat = json::parse(heartbeatBody("id-1", "abra_key", sampleMachine()));
    check(heartbeat.stringAt("agent_id") == std::string("id-1"), "agent_id");
    check(heartbeat.stringAt("agent_key") == std::string("abra_key"), "agent_key");
    check(heartbeat.find("token") == nullptr, "no token in a heartbeat");
    check(heartbeat.find("machine_id") == nullptr, "no machine_id in a heartbeat");
}

void answersAreRead() {
    const Registration registration = parseRegistration(R"({"agent_id":"a1","agent_key":"k1","poll_seconds":30})");
    check(registration.agentId == "a1" && registration.agentKey == "k1", "registration");
    check(registration.pollSeconds == 30, "registration poll");
    check(throws([] { parseRegistration(R"({"agent_id":"a1"})"); }), "registration without key");
    check(throws([] { parseRegistration("<html>"); }), "registration not JSON");

    check(parsePollSeconds(R"({"poll_seconds":60,"orders":[]})") == 60, "poll");
    check(parsePollSeconds(R"({"poll_seconds":0})") == MIN_POLL_SECONDS, "poll floor");
    check(parsePollSeconds(R"({"poll_seconds":1e9})") == MAX_POLL_SECONDS, "poll ceiling");
    check(parsePollSeconds("oops") == DEFAULT_POLL_SECONDS, "poll default");

    const std::string error = R"({"error":{"code":"agent_unauthorized","message":"Unknown agent."}})";
    check(errorCode(error) == "agent_unauthorized", "error code");
    check(errorMessage(error) == "Unknown agent.", "error message");
    check(errorCode("Bad Gateway").empty(), "no error code");
    check(errorMessage("Bad Gateway") == "Bad Gateway", "plain error message");
}

void thumbprintsAreNormalized() {
    const std::string colons =
        "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89";
    const std::string plain = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    check(normalizeThumbprint(colons) == plain, "colons and case");
    check(normalizeThumbprint(plain) == plain, "already plain");
    check(normalizeThumbprint("AB:CD").empty(), "too short");
    check(normalizeThumbprint(plain.substr(0, 63) + "G").empty(), "not hex");
}

} // namespace

int main() {
    jsonRoundTrips();
    bodiesCarryTheMachine();
    answersAreRead();
    thumbprintsAreNormalized();
    if (g_failures) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::puts("all checks passed");
    return 0;
}
