// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Where the agent keeps what it knows.
//
// Settings -- the server, its certificate's fingerprint and the registration
// token -- are in HKLM\SOFTWARE\AltaStor\Agent, where the installer writes the
// MSI properties SERVER, THUMBPRINT and TOKEN, and where `abr-agent register`
// writes them by hand. They are what the next sign-up uses; a token there means
// "sign up (again)", and is deleted once the agent has.
//
// The agent's identity -- its ID and key, the server and fingerprint it
// signed up with or followed the server to, and the key by which it knows the
// server when these change -- is in state.json in the data folder
// (%ProgramData%\AltaStor\Agent, SYSTEM and Administrators only), the key
// encrypted with DPAPI for the machine. So an upgrade, which installs the
// settings anew and empty when it is given none, leaves a signed-up agent as
// it was.

#pragma once

#include <optional>
#include <string>
#include <vector>

namespace abr::agent {

struct Settings {
    std::string serverUrl;  // https://backup.example
    std::string thumbprint; // upper-case hex, empty to trust the server's certificate through Windows
    std::string token;      // the registration token, until the agent has signed up
};

struct Identity {
    std::string agentId;
    std::string agentKey;
    std::string serverUrl;  // where the server was last reached
    std::string thumbprint; // of the certificate the server last proved to be its own
    // What the server said about itself over a checked connection (protocol.h, ServerIntroduction); empty from a server
    // or an agent before 1.4.0.
    std::string serverKey = {};
    std::vector<std::string> serverUrls = {};
    std::string signedUpAt = {}; // the address the agent signed up at

    bool operator==(const Identity&) const = default;
};

Settings loadSettings();
// Writes the settings given; an empty field is left as it is.
void saveSettings(const Settings& settings);
void forgetToken();

std::optional<Identity> loadIdentity();
void saveIdentity(const Identity& identity);
void forgetIdentity();

} // namespace abr::agent
