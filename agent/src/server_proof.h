// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A server whose certificate is not the pinned one proves that it is still the
// same server.
//
// The agent sends a random nonce, nothing secret, and the server answers with a
// signature, by the key of its agent identity, over that nonce and the SHA-256
// of the certificate it serves. The agent checks it against the certificate it
// saw itself: whoever stands in between can fetch the real server's signature,
// but not one for a certificate of their own.

#pragma once

#include <string>

namespace abr::agent {

// Whether signature (r and s in hex) is serverKey's (X and Y in hex) over message: ECDSA P-256 with SHA-256.
bool signatureIsValid(const std::string& serverKey, const std::string& message, const std::string& signature);

// Asks the server at url, which serves the certificate seen, for its proof. False when it does not give a valid one;
// throws ConnectionError when there is no answer.
bool serverProves(const std::string& url, const std::string& seen, const std::string& serverKey);

} // namespace abr::agent
