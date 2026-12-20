// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace abr::agent {

// The agent's work until stopEvent is set: wait for settings, sign up with the registration token, then report in at
// the interval the server answers. Never throws; every failure is logged and tried again later.
void runAgent(HANDLE stopEvent);

// One sign-up and one report, for `abr-agent register` and `abr-agent check`: true when both worked.
bool signUpAndReportOnce();

} // namespace abr::agent
