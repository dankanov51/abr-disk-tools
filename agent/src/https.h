// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// HTTPS to the backup server through WinHTTP.
//
// With a pinned fingerprint the server's certificate is accepted when, and
// only when, its SHA-256 equals the pin, whoever issued it -- the server's own
// certificate is self-signed until an administrator installs another. Without
// one, Windows checks it as for any web site. Either way the check is made
// after the TLS handshake and before the body is sent, and secrets travel only
// in the body.

#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>

namespace abr::agent {

struct HttpResponse {
    unsigned status = 0;
    std::string body;
};

struct ConnectionError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class HttpsClient {
public:
    // serverUrl: https://host[:port]; thumbprint: upper-case hex SHA-256, or empty.
    HttpsClient(std::string serverUrl, std::string thumbprint);

    // POSTs a JSON body to path and answers the response; throws ConnectionError when there is none, or when the
    // server's certificate is refused.
    HttpResponse postJson(const std::string& path, const std::string& body) const;
    // The same with a body of another type, such as a part of a backup archive.
    // maxResponseBytes: a longer answer is a ConnectionError; a part of a restore's archive needs more than the 1 MiB
    // of every other answer.
    HttpResponse post(const std::string& path, const std::string& contentType, const std::string& body,
                      std::size_t maxResponseBytes = 1u << 20) const;

private:
    std::string serverUrl_;
    std::string thumbprint_;
};

} // namespace abr::agent
