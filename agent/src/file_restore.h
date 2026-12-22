// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Carrying out a restore order: the agent fetches the archive of the files to
// restore from the server in parts, reads it as it comes and writes each file
// back where it was (C/Users/a.txt to C:\Users\a.txt) or below the order's
// folder (D:\Restore\C\Users\a.txt). Nothing of the size of the restore is
// kept on the machine besides the files themselves.
//
// A file is written under a temporary name beside its place and moved there
// once it is whole, with its time from the backup, so a broken transfer
// leaves no half file in its place. A file that is there already is replaced
// only when the order says so; otherwise it is left as it is and named in the
// report. The agent writes with the restore privilege, so its account
// (LocalSystem) writes whatever the folders' permissions; the files take the
// permissions of the folder they are written into.

#pragma once

#include "https.h"
#include "protocol.h"
#include "settings.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace abr::agent {

void runRestoreOrder(const HttpsClient& client, const Identity& identity, const RestoreOrder& order, HANDLE stopEvent);

} // namespace abr::agent
