// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Carrying out a file-backup order: the agent reads the order's folders,
// leaves out what its exclusions name, packs the rest into a tar archive and
// sends it to the server in parts as it goes, so nothing of the size of the
// backup is kept on the machine. It then tells the server what it backed up
// and what it could not read.
//
// Files are read with the backup privilege, so the agent's account
// (LocalSystem) reads them whatever their permissions, and shared with other
// writers, so a file that another program has open is read as it is at that
// moment. A file that a program holds exclusively is skipped and named in the
// report; snapshots (VSS) come in a later version.
//
// An order that builds on an earlier backup names its index (base_index.h),
// which the agent fetches first: a file whose size and time are still the same
// is left out, and the archive's last entry lists what is gone.

#pragma once

#include "https.h"
#include "protocol.h"
#include "settings.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace abr::agent {

// Carries out one order and reports its outcome to the server. Never throws: a failure is logged and reported.
// stopEvent set (the service is stopping) ends the backup as failed.
void runBackupOrder(const HttpsClient& client, const Identity& identity, const BackupOrder& order, HANDLE stopEvent);

} // namespace abr::agent
