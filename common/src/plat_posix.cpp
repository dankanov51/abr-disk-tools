// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The POSIX half of the host shim
//
#include "plat.h"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>

#ifdef __linux__
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#endif

namespace {

// Set from a signal handler, so it may only be a plain flag.
volatile sig_atomic_t g_interrupted = 0;

extern "C" void onInterrupt(int)
{
    g_interrupted = 1;
}

}

void Plat::installInterruptHandler()
{
    struct sigaction action = {};

    action.sa_handler = onInterrupt;
    sigemptyset(&action.sa_mask);

    // SA_RESETHAND puts the default disposition back, so a second Ctrl-C still
    // kills the process outright if a hypervisor call is wedged and the copy
    // loop never gets to look at the flag.
    action.sa_flags = SA_RESETHAND;
    sigaction(SIGINT, &action, nullptr);
    sigaction(SIGTERM, &action, nullptr);

    // The process that reads the tool's output may end before it, as the worker of a stopped backup task does.
    // Writing to its closed pipe then fails instead of killing the tool, which can still discard a partial backup.
    struct sigaction ignore = {};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    sigaction(SIGPIPE, &ignore, nullptr);
}

bool Plat::interruptRequested()
{
    return g_interrupted != 0;
}

std::vector<std::string> Plat::arguments(int argc, char* argv[])
{
    std::vector<std::string> arguments;

    arguments.reserve(static_cast<size_t>(argc < 0 ? 0 : argc));
    for (int i = 0; i < argc; ++i) {
        arguments.emplace_back(argv[i]);
    }
    return arguments;
}

std::filesystem::path Plat::path(const std::string& utf8)
{
    // A POSIX path is bytes, and the tool's strings are already those bytes.
    return std::filesystem::path(utf8);
}

#ifdef __linux__
namespace {

constexpr uint64_t kWritebackStep = 32ull << 20;

bool onNetworkShare(int fd)
{
    struct statfs info = {};
    if (fstatfs(fd, &info) != 0) {
        return false;
    }
    switch (static_cast<uint32_t>(info.f_type)) {
    case 0xFF534D42: // CIFS
    case 0xFE534D42: // SMB 2 and later
    case 0x6969:     // NFS
        return true;
    default:
        return false;
    }
}

// The descriptor this process writes the file through. A second one would be a second open of the file on the share,
// which can cost the first its permission to cache.
int openDescriptor(const std::string& path)
{
    std::error_code ec;
    const std::filesystem::path wanted = std::filesystem::canonical(path, ec);
    if (ec) {
        return -1;
    }
    for (std::filesystem::directory_iterator it("/proc/self/fd", ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code linkError;
        if (std::filesystem::read_symlink(it->path(), linkError) == wanted && !linkError) {
            return std::atoi(it->path().filename().c_str());
        }
    }
    return -1;
}

}

Plat::SteadyWriteback::SteadyWriteback(const std::string& utf8Path)
    : m_path(utf8Path)
    , m_fd(openDescriptor(utf8Path))
{
    if (m_fd >= 0 && !onNetworkShare(m_fd)) {
        m_fd = -1;
    }
}

bool Plat::SteadyWriteback::advance()
{
    struct stat info = {};
    if (m_fd < 0 || fstat(m_fd, &info) != 0) {
        return true;
    }
    const uint64_t size = static_cast<uint64_t>(info.st_size);
    if (size < m_started + kWritebackStep) {
        return true;
    }

    int failed = 0;
    if (m_started > m_sent
        && sync_file_range(m_fd, static_cast<off_t>(m_sent), static_cast<off_t>(m_started - m_sent),
                           SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER) != 0) {
        failed = errno;
    } else if (sync_file_range(m_fd, static_cast<off_t>(m_started), static_cast<off_t>(size - m_started),
                               SYNC_FILE_RANGE_WRITE) != 0) {
        failed = errno;
    }
    if (failed == EINVAL || failed == ESPIPE || failed == ENOSYS || failed == EINTR) {
        // Not offered here, or stopped by a signal the copy loop looks at itself: closing the file sends the rest.
        m_fd = -1;
        return true;
    }
    if (failed != 0) {
        std::cerr << "Error: writing '" << m_path << "' failed: " << std::strerror(failed) << "\n";
        return false;
    }
    m_sent = m_started;
    m_started = size;
    return true;
}
#else
Plat::SteadyWriteback::SteadyWriteback(const std::string& utf8Path) : m_path(utf8Path) {}
bool Plat::SteadyWriteback::advance() { return true; }
#endif

// Nothing to set: stdin, stdout and stderr are byte streams here, and a
// terminal needs no telling that what it is being sent is UTF-8.
Plat::StdioSetup::StdioSetup() = default;
Plat::StdioSetup::~StdioSetup() = default;
