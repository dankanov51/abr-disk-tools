// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The agent's JSON and protocol, on any system: ctest --test-dir build-agent.

#include "base_index.h"
#include "file_rules.h"
#include "json.h"
#include "protocol.h"
#include "tar.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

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

void ordersAreRead() {
    const auto orders = parseOrders(R"({"poll_seconds":30,"orders":[
        {"id":"o1","type":"file-backup","paths":["C:\\Users","D:\\Data"],"excludes":["*.tmp"],"part_bytes":1048576},
        {"id":"o2","type":"restore","paths":["C:\\"]},
        {"id":"","type":"file-backup","paths":["C:\\"]},
        {"id":"o3","type":"file-backup","paths":[]},
        {"id":"o4","type":"file-backup","paths":["E:\\"],"part_bytes":1}]})");
    check(orders.size() == 2, "only whole file-backup orders");
    check(orders[0].id == "o1" && orders[0].paths.size() == 2 && orders[0].paths[1] == "D:\\Data", "order paths");
    check(orders[0].excludes.size() == 1 && orders[0].excludes[0] == "*.tmp", "order excludes");
    check(orders[0].partBytes == (1u << 20), "order part size");
    check(orders[1].partBytes == MIN_PART_BYTES, "part size floor");
    check(parseOrders(R"({"poll_seconds":30})").empty(), "no orders");

    check(orders[0].mode.empty() && orders[0].baseSha256.empty(), "an order without a mode or a base");
    const auto building = parseOrders(R"({"orders":[{"id":"o5","type":"file-backup","paths":["C:\\Users"],
        "mode":"incremental","base":{"size":5000000000,"sha256":"abc"}}]})");
    check(building.size() == 1 && building[0].mode == "incremental", "an incremental order");
    check(building[0].baseSize == 5'000'000'000ULL && building[0].baseSha256 == "abc", "its base");
    check(json::parse(baseBody("a1", "k1", 9)).numberAt("offset") == 9.0, "base offset");

    const std::string preamble = partPreamble("a1", "k1", 7);
    check(preamble.back() == '\n', "preamble ends the line");
    const auto header = json::parse(preamble.substr(0, preamble.size() - 1));
    check(header.stringAt("agent_key") == "k1" && header.numberAt("index") == 7.0, "preamble members");

    BackupReport report;
    report.completed = true;
    report.files = 3;
    report.archiveBytes = 5'000'000'000ULL;
    report.archiveSha256 = "ab";
    report.skippedCount = 1;
    report.usedBase = true;
    report.unchanged = 12;
    report.skipped.push_back({"C:\\pagefile.sys", "in use"});
    const auto body = json::parse(finishBody("a1", "k1", report));
    check(body.stringAt("status") == "completed", "finish status");
    check(body.numberAt("archive_bytes") == 5'000'000'000.0, "finish large size");
    check(body.find("used_base")->asBool() && body.numberAt("unchanged") == 12.0, "finish base");
    check(body.find("skipped")->asArray()[0].stringAt("message") == "in use", "finish skipped");
}

void exclusionsMatch() {
    check(wildcardMatch("*.tmp", "Report.TMP"), "extension, any case");
    check(!wildcardMatch("*.tmp", "report.tmpx"), "whole name");
    check(wildcardMatch("?emp", "Temp"), "question mark");
    check(wildcardMatch("*", ""), "star matches nothing");
    check(wildcardMatch("a*b*c", "aXXbYYc") && !wildcardMatch("a*b*c", "aXXbYY"), "several stars");
    const std::vector<std::string> patterns{"*.tmp", "C:\\Users\\*\\AppData", "~$*"};
    check(isExcluded(patterns, "C:\\Users\\anna\\AppData", "AppData"), "path pattern");
    check(!isExcluded(patterns, "D:\\AppData", "AppData"), "path pattern elsewhere");
    check(isExcluded(patterns, "C:\\x\\~$Brief.docx", "~$Brief.docx"), "name pattern");
    check(!isExcluded(patterns, "C:\\x\\Brief.docx", "Brief.docx"), "kept");
}

unsigned headerSum(const std::string& block) {
    unsigned sum = 0;
    for (std::size_t i = 0; i < tar::BLOCK; ++i) {
        sum += (i >= 148 && i < 156) ? ' ' : static_cast<unsigned char>(block[i]);
    }
    return sum;
}

void tarHeadersAreWellFormed() {
    check(tar::entryName("C:\\Users\\anna\\a.txt") == "C/Users/anna/a.txt", "entry name");
    check(tar::entryName("C:\\") == "C", "drive root");
    const std::string longName = "C/" + std::string(150, 'x') + "/\xc3\xa4.txt";
    const std::string header = tar::fileHeader(longName, 10'000'000'000ULL, 1'700'000'000);
    check(header.size() % tar::BLOCK == 0, "whole blocks");
    check(header[156] == 'x' && header[tar::BLOCK * (header.size() / tar::BLOCK - 1) + 156] == '0', "pax then file");
    const std::string records = header.substr(tar::BLOCK, header.find('\0', tar::BLOCK) - tar::BLOCK);
    check(records.find(" path=" + longName + "\n") != std::string::npos, "pax path");
    check(records.find(" size=10000000000\n") != std::string::npos, "pax size");
    // Each record's length counts itself
    std::size_t at = 0;
    while (at < records.size()) {
        const std::size_t length = std::strtoul(records.c_str() + at, nullptr, 10);
        check(length > 0 && records[at + length - 1] == '\n', "pax record length");
        at += length ? length : records.size();
    }
    const std::string last = header.substr(header.size() - tar::BLOCK);
    check(std::strtoul(last.c_str() + 148, nullptr, 8) == headerSum(last), "checksum");
    check(std::string(last.c_str() + 257, 5) == "ustar", "magic");
    check(tar::padding(1).size() == 511 && tar::padding(512).empty(), "padding");
    check(tar::folderHeader("C/Users", 0).size() == 3 * tar::BLOCK, "folder header");
    check(tar::end() == std::string(1024, '\0'), "end");

    // ABR_TAR_SAMPLE=<file> writes a small archive, for a check with another tar
    if (const char* sample = std::getenv("ABR_TAR_SAMPLE")) {
        std::ofstream out(sample, std::ios::binary);
        out << tar::folderHeader("C/Data", 1'700'000'000);
        const std::string text = "hello";
        out << tar::fileHeader(longName, text.size(), 1'700'000'000) << text << tar::padding(text.size());
        out << tar::end();
    }
}

} // namespace

void restoreOrdersAreRead() {
    const std::string sha(64, 'a');
    const auto orders = parseRestoreOrders(
        R"({"orders":[{"id":"b1","type":"file-backup","paths":["C:\\Data"]},)"
        R"({"id":"r1","type":"file-restore","size":10240,"sha256":")" + sha +
        R"(","target_folder":"D:\\Restore","overwrite":true,"part_bytes":1},)"
        R"({"id":"r2","type":"file-restore","size":1,"sha256":")" + sha + R"(","target_folder":null},)"
        R"({"id":"r3","type":"file-restore","sha256":"short"}]})");
    check(orders.size() == 2, "two restore orders, the backup and the broken one left out");
    if (orders.size() == 2) {
        check(orders[0].id == "r1" && orders[0].size == 10240, "restore id and size");
        check(orders[0].targetFolder == "D:\\Restore" && orders[0].overwrite, "target folder and overwrite");
        check(orders[0].partBytes == MIN_PART_BYTES, "part size within bounds");
        check(orders[1].targetFolder.empty() && !orders[1].overwrite, "original places, no overwrite");
    }
    check(parseOrders(R"({"orders":[{"id":"r1","type":"file-restore","sha256":")" + sha + R"("}]})").empty(),
          "a backup reader leaves restores out");
    const auto data = json::parse(restoreDataBody("a", "k", 8388608));
    check(data.numberAt("offset") == 8388608.0 && data.stringAt("agent_key") == std::string("k"), "data body");
    RestoreReport report;
    report.completed = true;
    report.files = 3;
    report.existingCount = 1;
    report.existing.push_back({"C:\\a.txt", ""});
    const auto finish = json::parse(restoreFinishBody("a", "k", report));
    check(finish.stringAt("status") == std::string("completed"), "restore status");
    check(finish.numberAt("existing_count") == 1.0 && finish.find("existing")->asArray().size() == 1, "existing");
}

struct Collected : tar::Handler {
    std::vector<tar::Entry> entries;
    std::vector<std::string> contents;
    int ends = 0;
    void begin(const tar::Entry& entry) override {
        entries.push_back(entry);
        contents.emplace_back();
    }
    void data(const char* bytes, std::size_t size) override { contents.back().append(bytes, size); }
    void end() override { ++ends; }
};

void tarArchivesAreRead() {
    const std::string longName = "C/" + std::string(150, 'x') + "/\xc3\xa9t\xc3\xa9.txt";
    std::string archive = tar::folderHeader("C/Users", 1700000000);
    archive += tar::fileHeader("C/Users/a.txt", 5, 1700000001) + "hello" + tar::padding(5);
    archive += tar::fileHeader(longName, 0, 1700000002);
    archive += tar::fileHeader("D/big.bin", 1500, 1700000003) + std::string(1500, 'z') + tar::padding(1500);
    archive += tar::end();
    // Fed in pieces of every size, the archive reads the same
    for (const std::size_t piece : {std::size_t(1), std::size_t(7), std::size_t(512), std::size_t(100000)}) {
        Collected found;
        tar::Reader reader(found);
        for (std::size_t at = 0; at < archive.size(); at += piece) {
            reader.feed(archive.data() + at, std::min(piece, archive.size() - at));
        }
        const std::string label = " (pieces of " + std::to_string(piece) + ")";
        check(reader.finished(), "the end blocks are seen" + label);
        check(found.entries.size() == 4 && found.ends == 4, "four entries" + label);
        if (found.entries.size() == 4) {
            check(found.entries[0].name == "C/Users" && found.entries[0].type == '5', "a folder" + label);
            check(found.entries[1].name == "C/Users/a.txt" && found.contents[1] == "hello", "a file" + label);
            check(found.entries[1].mtime == 1700000001, "its time" + label);
            check(found.entries[2].name == longName && found.entries[2].size == 0, "a long UTF-8 name" + label);
            check(found.contents[3] == std::string(1500, 'z'), "a file of several blocks" + label);
        }
    }
    Collected broken;
    tar::Reader reader(broken);
    std::string notTar(512, 'q');
    check(throws([&] { reader.feed(notTar.data(), notTar.size()); }), "a block that is not a header is refused");
}

void restorePathsAreChecked() {
    check(tar::windowsPath("C/Users/a.txt", "") == std::string("C:\\Users\\a.txt"), "back where it was");
    check(tar::windowsPath("c", "") == std::string("C:\\"), "a drive's root");
    check(tar::windowsPath("C/Users/a.txt", "D:\\Restore\\") == std::string("D:\\Restore\\C\\Users\\a.txt"),
          "below a folder");
    check(tar::windowsPath("C/Users", "E:\\") == std::string("E:\\C\\Users"), "below a drive's root");
    check(!tar::windowsPath("C/../Windows/x", ""), ".. is refused");
    check(!tar::windowsPath("Users/a.txt", ""), "a name without a drive is refused");
    check(!tar::windowsPath("C/a:b", ""), "a colon in a name is refused");
    check(!tar::windowsPath("", ""), "an empty name is refused");
}

void timesKeepTheirFraction() {
    check(tar::timeText(1700000000, 0) == "1700000000", "whole seconds");
    check(tar::timeText(1700000000, 1234567) == "1700000000.1234567", "100 ns steps");
    check(tar::timeText(1700000000, 50) == "1700000000.0000050", "small fraction");
    check(tar::timeText(-6, 7'500'000) == "-5.2500000", "before 1970");
    const std::pair<std::int64_t, std::uint32_t> times[] = {{1700000000, 1234567}, {-6, 7'500'000}, {-7, 0}, {0, 1}, {-1, 9'999'999}};
    for (const auto& [seconds, ticks] : times) {
        Collected found;
        tar::Reader reader(found);
        const std::string archive = tar::folderHeader("C/Users", seconds, ticks) +
                                    tar::fileHeader("C/a.txt", 0, seconds, ticks) + tar::end();
        reader.feed(archive.data(), archive.size());
        check(found.entries.size() == 2, "two entries with a fraction");
        for (const auto& entry : found.entries) {
            check(entry.mtime == seconds && entry.mtimeTicks == ticks,
                  "the time " + tar::timeText(seconds, ticks) + " comes back whole");
        }
    }
}

void changesAreFound() {
    BaseIndex base("f\t5\t1700000000.1234567\tC/Data/a.txt\n"
                   "d\t\t\tC/Data\n"
                   "d\t\t\tC/Data/locked\n"
                   "f\t1\t1\tC/Data/locked/x\n"
                   "f\t1\t1\tC/Data/locked file\n"
                   "f\t9\t2\tC/Data/open.pst\n"
                   "f\t0\t?\tC/Data/part.bin\n"
                   "d\t\t\tC/Data/was a folder\n");
    base.keep("C/Data");
    check(base.unchanged("C/Data/a.txt", 5, "1700000000.1234567"), "the same size and time");
    check(!base.unchanged("C/Data/a.txt", 6, "1700000000.1234567"), "another size");
    check(!base.unchanged("C/Data/a.txt", 5, "1700000000.1234568"), "another time");
    check(!base.unchanged("C/Data/part.bin", 0, "1"), "a copy that was not whole is taken again");
    check(!base.unchanged("C/Data/new.txt", 5, "1"), "a new file");
    check(!base.unchanged("C/Data/was a folder", 0, ""), "a folder that became a file");
    base.keepTree("C/Data/locked");
    base.keep("C/Data/open.pst");
    check(base.gone() == std::vector<std::string>{"C/Data/locked file"}, "only what nothing asked for is gone");
    check(BaseIndex("").gone().empty(), "an empty index");
    check(throws([] { BaseIndex("f\t5\tC/a.txt\n"); }), "a line that is not an entry is refused");
}

void serversIntroduceThemselves() {
    const std::string key(128, 'A');
    const auto server = parseIntroduction(R"({"server_key":")" + std::string(128, 'a') +
                                          R"(","server_urls":["https://backup","http://10.0.0.5",7,"https://10.0.0.5:8443"]})");
    check(server.key == key, "the server's key in upper case");
    check(server.urls == std::vector<std::string>{"https://backup", "https://10.0.0.5:8443"}, "only https addresses");
    check(parseIntroduction(R"({"server_key":"AB"})").key.empty(), "a short key is none");
    check(parseIntroduction("{}").urls.empty() && parseIntroduction("nonsense").key.empty(), "an older server");
    std::string many = R"({"server_urls":[)";
    for (int i = 0; i < 20; ++i) {
        many += (i ? "," : "") + std::string("\"https://h") + std::to_string(i) + "\"";
    }
    check(parseIntroduction(many + "]}").urls.size() == MAX_SERVER_URLS, "a bounded number of addresses");
}

void addressesAreTriedInOrder() {
    check(serverCandidates("https://a", {"https://b", "https://a", "https://c"}, "https://c", "https://d") ==
              std::vector<std::string>{"https://a", "https://d", "https://c", "https://b"},
          "the one in use, those set by hand, those the server named, each once");
    check(serverCandidates("http://test", {"http://b"}, "http://test", "") == std::vector<std::string>{"http://test"},
          "never a guess without https");
}

void proofsAreAskedFor() {
    check(proofBody("ab") == R"({"nonce":"ab"})", "the nonce");
    check(proofMessage("ab", "CD") == "SYS-PROTECT agent server proof v1\nab\nCD\n", "what the server signs");
    check(parseProofSignature(R"({"signature":")" + std::string(128, 'b') + "\"}") == std::string(128, 'B'), "a signature");
    check(parseProofSignature(R"({"signature":"BB"})").empty(), "a short signature");
}

int main() {
    serversIntroduceThemselves();
    addressesAreTriedInOrder();
    proofsAreAskedFor();
    timesKeepTheirFraction();
    changesAreFound();
    ordersAreRead();
    exclusionsMatch();
    tarHeadersAreWellFormed();
    restoreOrdersAreRead();
    tarArchivesAreRead();
    restorePathsAreChecked();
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
