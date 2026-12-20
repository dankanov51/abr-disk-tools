// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

#pragma once

#include "protocol.h"

namespace abr::agent {

// This machine as the agent reports it: its MachineGuid, names, Windows version and fixed volumes.
Machine describeMachine();

} // namespace abr::agent
