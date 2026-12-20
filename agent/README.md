# abr-agent

The AltaStor backup agent for Windows clients and servers (Windows 10 and Server 2016 and later), and its installer
`abr-agent.msi`. It is the machine side of the backup server's inventory source **Windows Client / Server**
(`abr-core`, `doc/WindowsAgent.md`).

This first stage signs the machine up with the backup server and reports it, with its fixed volumes, every 30
seconds. File backup and restore follow.

## How it works

- The service `AltaStorAgent` (LocalSystem, automatic start) runs `abr-agent.exe` from
  `C:\Program Files\AltaStor\Agent`.
- Its settings are in `HKLM\SOFTWARE\AltaStor\Agent`: `Server`, `Thumbprint` and, until the agent has signed up,
  `Token`. The installer writes them from the MSI properties `SERVER`, `THUMBPRINT` and `TOKEN`; an upgrade without
  them keeps the ones in place.
- After signing up it keeps its ID and key in `%ProgramData%\AltaStor\Agent\state.json`, the key encrypted with
  DPAPI for the machine, in a folder only SYSTEM and the Administrators can open, and deletes the token. Its log is
  `agent.log` there.
- The agent opens every connection itself, over HTTPS. With a fingerprint it accepts exactly the certificate whose
  SHA-256 that is, whoever issued it, and sends its secrets only after the check; without one Windows checks the
  certificate. `http://` is refused unless `ABR_AGENT_ALLOW_HTTP=1` (for a test server only).
- A server that no longer knows the agent (removed from the inventory) is logged; the agent signs up again once it
  is given a new token.

## Installing

The console shows the command, with a fresh token, under **Inventory, Windows Client / Server, Download agent**:

```
msiexec /i abr-agent.msi /qn SERVER="https://backup.example" TOKEN="abrt_..." THUMBPRINT="AB:CD:..."
```

Installed without them, the service waits; then, as an Administrator:

```
"C:\Program Files\AltaStor\Agent\abr-agent.exe" register --server https://backup.example --token abrt_... --thumbprint AB:CD:...
```

`abr-agent status` shows the settings, `abr-agent check` signs up if needed and reports once, `abr-agent run` runs
the agent in the console.

## Building

It needs nothing but Windows itself (WinHTTP, DPAPI, the service control manager), so it builds without vcpkg and
the submodules. Cross built on Linux with MinGW-w64 (the UCRT toolchain of the top-level README) and wixl:

```bash
sudo apt install g++-mingw-w64-ucrt64 wixl msitools
cmake -S agent -B build-agent -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-agent        # build-agent/abr-agent.exe and build-agent/abr-agent.msi
```

`-DABR_AGENT_VERSION=26.12.0` sets the version. The backup server offers the MSI for download from
`ALTASTOR_AGENT_MSI_PATH`, or from `tools/abr-agent/abr-agent.msi` of its installation.

The JSON and the protocol are the same on every system and tested on Linux:

```bash
cmake -S agent -B build-agent-linux -G Ninja && cmake --build build-agent-linux && ctest --test-dir build-agent-linux
```

## Layout

| File | What |
| --- | --- |
| `src/main.cpp` | the service and the commands |
| `src/agent_loop.cpp` | sign-up and the reports, with retries |
| `src/https.cpp` | WinHTTP, the certificate pin |
| `src/settings.cpp` | the registry settings, the DPAPI-protected identity |
| `src/machine_info.cpp` | MachineGuid, names, Windows version, fixed volumes |
| `src/protocol.cpp`, `src/json.cpp` | the messages, on any system |
| `installer/abr-agent.wxs` | the MSI |
| `test/protocol_test.cpp` | tests of the messages |
