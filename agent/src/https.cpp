// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#include "https.h"

#include "version.h"
#include "windows_util.h"

#include <wincrypt.h>
#include <winhttp.h>

#include <cstdlib>
#include <memory>

namespace abr::agent {

namespace {

// Sending a part of a backup archive and waiting for the answer may take longer on a slow line.
constexpr int TRANSFER_TIMEOUT_MS = 300'000;

struct HandleCloser {
    void operator()(HINTERNET handle) const {
        if (handle) {
            WinHttpCloseHandle(handle);
        }
    }
};
using Handle = std::unique_ptr<void, HandleCloser>;

// Thrown before any body is sent.
struct OtherCertificate : ConnectionError {
    explicit OtherCertificate(std::string fingerprint)
        : ConnectionError("the server's certificate is not the one the agent was installed for (fingerprint " +
                          (fingerprint.empty() ? std::string("unreadable") : fingerprint) +
                          "), and the server did not prove that it is its own. If the server was set up anew, install "
                          "the agent with a new file from the console."),
          seen(std::move(fingerprint)) {}
    std::string seen;
};

[[noreturn]] void fail(const std::string& what, DWORD error = GetLastError()) {
    throw ConnectionError(what + ": " + errorText(error));
}

std::string certificateFingerprint(HINTERNET request) {
    PCCERT_CONTEXT certificate = nullptr;
    DWORD size = sizeof certificate;
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate, &size) || !certificate) {
        return {};
    }
    BYTE hash[32];
    DWORD hashSize = sizeof hash;
    const BOOL ok = CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, certificate->pbCertEncoded,
                                          certificate->cbCertEncoded, hash, &hashSize);
    CertFreeCertificateContext(certificate);
    if (!ok || hashSize != sizeof hash) {
        return {};
    }
    static const char digits[] = "0123456789ABCDEF";
    std::string hex;
    for (const BYTE b : hash) {
        hex += digits[b >> 4];
        hex += digits[b & 15];
    }
    return hex;
}

// Plain HTTP only for a test server on purpose: the agent's secrets would travel in clear.
bool plainHttpAllowed() {
    const char* value = std::getenv("ABR_AGENT_ALLOW_HTTP");
    return value && std::string(value) == "1";
}

} // namespace

HttpsClient::HttpsClient(std::string serverUrl, std::string thumbprint, CertificateCheck onOtherCertificate)
    : serverUrl_(std::move(serverUrl)), thumbprint_(std::move(thumbprint)),
      onOtherCertificate_(std::move(onOtherCertificate)) {}

HttpResponse HttpsClient::postJson(const std::string& path, const std::string& body) const {
    return post(path, "application/json", body);
}

HttpResponse HttpsClient::post(const std::string& path, const std::string& contentType, const std::string& body,
                               std::size_t maxResponseBytes) const {
    try {
        return postOnce(path, contentType, body, maxResponseBytes);
    } catch (const OtherCertificate& other) {
        if (other.seen.empty() || !onOtherCertificate_ || !onOtherCertificate_(serverUrl_, other.seen)) {
            throw;
        }
        thumbprint_ = other.seen;
    }
    return postOnce(path, contentType, body, maxResponseBytes);
}

HttpResponse HttpsClient::postOnce(const std::string& path, const std::string& contentType, const std::string& body,
                                   std::size_t maxResponseBytes) const {
    const std::wstring url = widen(serverUrl_);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof parts;
    wchar_t host[256] = L"";
    parts.lpszHostName = host;
    parts.dwHostNameLength = static_cast<DWORD>(std::size(host));
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &parts)) {
        fail("the server address " + serverUrl_ + " is not a URL");
    }
    const bool secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    if (!secure && !plainHttpAllowed()) {
        throw ConnectionError("the server address " + serverUrl_ + " must start with https://");
    }

    const std::wstring agent = L"abr-agent/" + widen(ABR_AGENT_VERSION);
    Handle session(WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                               WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        // Windows before 8.1 has no automatic proxy; the configured one (netsh winhttp) is the next best.
        session.reset(WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                                  WINHTTP_NO_PROXY_BYPASS, 0));
    }
    if (!session) {
        fail("cannot start WinHTTP");
    }
    WinHttpSetTimeouts(session.get(), connectTimeoutMs_, connectTimeoutMs_, TRANSFER_TIMEOUT_MS, TRANSFER_TIMEOUT_MS);

    Handle connection(WinHttpConnect(session.get(), host, parts.nPort, 0));
    if (!connection) {
        fail("cannot reach " + serverUrl_);
    }
    const std::wstring widePath = widen(path);
    Handle request(WinHttpOpenRequest(connection.get(), L"POST", widePath.c_str(), nullptr, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0));
    if (!request) {
        fail("cannot open a request to " + serverUrl_);
    }
    if (secure && !thumbprint_.empty()) {
        DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                      SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof flags)) {
            fail("cannot set the certificate check");
        }
    }

    const std::wstring headers = L"Content-Type: " + widen(contentType) + L"\r\nAccept: application/json\r\n";
    if (!WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0,
                            static_cast<DWORD>(body.size()), 0)) {
        fail("cannot connect to " + serverUrl_);
    }
    // The handshake is done and nothing secret has been sent yet.
    if (secure && !thumbprint_.empty()) {
        const std::string seen = certificateFingerprint(request.get());
        if (seen != thumbprint_) {
            throw OtherCertificate(seen);
        }
    }
    DWORD written = 0;
    if (!body.empty() && !WinHttpWriteData(request.get(), body.data(), static_cast<DWORD>(body.size()), &written)) {
        fail("cannot send to " + serverUrl_);
    }
    if (!WinHttpReceiveResponse(request.get(), nullptr)) {
        fail("no answer from " + serverUrl_);
    }

    HttpResponse response;
    DWORD status = 0;
    DWORD statusSize = sizeof status;
    WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
    response.status = status;
    while (true) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &available)) {
            fail("the answer from " + serverUrl_ + " broke off");
        }
        if (available == 0) {
            break;
        }
        std::string chunk(available, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk.data(), available, &read)) {
            fail("the answer from " + serverUrl_ + " broke off");
        }
        response.body.append(chunk.data(), read);
        if (response.body.size() > maxResponseBytes) {
            throw ConnectionError("the answer from " + serverUrl_ + " is too large");
        }
    }
    return response;
}

} // namespace abr::agent
