// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "server_proof.h"

#include "https.h"
#include "protocol.h"
#include "sha256.h"
#include "windows_util.h"

#include <bcrypt.h>

#include <stdexcept>
#include <vector>

namespace abr::agent {

namespace {

std::vector<UCHAR> bytesOf(const std::string& hex) {
    std::vector<UCHAR> bytes;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        bytes.push_back(static_cast<UCHAR>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

std::string randomNonce() {
    UCHAR bytes[32];
    if (BCryptGenRandom(nullptr, bytes, sizeof bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        throw std::runtime_error("cannot make a random number");
    }
    static const char digits[] = "0123456789abcdef";
    std::string hex;
    for (const UCHAR b : bytes) {
        hex += digits[b >> 4];
        hex += digits[b & 15];
    }
    return hex;
}

} // namespace

bool signatureIsValid(const std::string& serverKey, const std::string& message, const std::string& signature) {
    const std::string key = normalizeHex(serverKey, 128);
    const std::string rs = normalizeHex(signature, 128);
    if (key.empty() || rs.empty()) {
        return false;
    }
    Sha256 hash;
    hash.update(message.data(), message.size());
    std::vector<UCHAR> digest = bytesOf(hash.hex());
    std::vector<UCHAR> signatureBytes = bytesOf(rs);

    const BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32};
    std::vector<UCHAR> blob(reinterpret_cast<const UCHAR*>(&header), reinterpret_cast<const UCHAR*>(&header) + sizeof header);
    const std::vector<UCHAR> point = bytesOf(key);
    blob.insert(blob.end(), point.begin(), point.end());

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }
    BCRYPT_KEY_HANDLE handle = nullptr;
    bool valid = false;
    if (BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB, &handle, blob.data(),
                            static_cast<ULONG>(blob.size()), 0) == 0) {
        valid = BCryptVerifySignature(handle, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                                      signatureBytes.data(), static_cast<ULONG>(signatureBytes.size()), 0) == 0;
        BCryptDestroyKey(handle);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return valid;
}

bool serverProves(const std::string& url, const std::string& seen, const std::string& serverKey) {
    if (serverKey.empty() || seen.empty()) {
        return false;
    }
    const std::string nonce = randomNonce();
    // Pinned to the certificate in question, so that the answer comes from whoever serves it.
    const HttpsClient client(url, seen);
    const HttpResponse response = client.postJson("/agent/v1/server-proof", proofBody(nonce));
    return response.status == 200 &&
           signatureIsValid(serverKey, proofMessage(nonce, seen), parseProofSignature(response.body));
}

} // namespace abr::agent
