# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)
#
# abr-agent, the backup agent for Windows clients and servers, and its
# installer abr-agent.msi.
#
# It needs nothing but Windows itself (WinHTTP, DPAPI, the service control
# manager), so it builds on its own, without vcpkg and the submodules:
#
#   cmake -S agent -B build-agent -G Ninja \
#         -DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/mingw-w64-x86_64.cmake"   (a full path:
#         CMake looks for a relative one beside agent/, not here)
#   cmake --build build-agent                # abr-agent.exe, abr-agent.msi
#
# On Linux without a toolchain file it builds and runs the tests of the parts
# that are not Windows: ctest --test-dir build-agent.
#
#   ABR_AGENT_VERSION   the version, 1.4.0 by default; the MSI's ProductVersion
#                       takes its first three numbers
cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{ABR_AGENT_TOOLCHAIN})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{ABR_AGENT_TOOLCHAIN}")
endif()

set(ABR_AGENT_VERSION "1.4.0" CACHE STRING "Version of abr-agent and its MSI")
string(REGEX MATCH "^[0-9]+\\.[0-9]+\\.[0-9]+" ABR_AGENT_MSI_VERSION "${ABR_AGENT_VERSION}")
if(NOT ABR_AGENT_MSI_VERSION)
    message(FATAL_ERROR "ABR_AGENT_VERSION=${ABR_AGENT_VERSION} does not start with three numbers.")
endif()

project(abr-agent VERSION ${ABR_AGENT_MSI_VERSION} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

configure_file(src/version.h.in "${CMAKE_CURRENT_BINARY_DIR}/generated/version.h" @ONLY)

# What is the same on every system: the JSON, the protocol, the tar archive and the exclusions.
add_library(abr-agent-protocol STATIC src/json.cpp src/protocol.cpp src/tar.cpp src/file_rules.cpp src/base_index.cpp)
target_include_directories(abr-agent-protocol PUBLIC src "${CMAKE_CURRENT_BINARY_DIR}/generated")
if(MSVC)
    target_compile_options(abr-agent-protocol PUBLIC /W4 /utf-8)
else()
    target_compile_options(abr-agent-protocol PUBLIC -Wall -Wextra)
endif()

enable_testing()
add_executable(abr-agent-protocol-test test/protocol_test.cpp)
target_link_libraries(abr-agent-protocol-test PRIVATE abr-agent-protocol)
if(NOT CMAKE_CROSSCOMPILING)
    add_test(NAME abr-agent-protocol COMMAND abr-agent-protocol-test)
endif()

if(NOT WIN32)
    return()
endif()

enable_language(RC)
add_executable(abr-agent
    src/main.cpp
    src/agent_loop.cpp
    src/file_backup.cpp
    src/file_restore.cpp
    src/https.cpp
    src/machine_info.cpp
    src/server_proof.cpp
    src/settings.cpp
    src/windows_util.cpp
    src/abr-agent.rc)
target_link_libraries(abr-agent PRIVATE abr-agent-protocol winhttp crypt32 advapi32 shell32 ole32 bcrypt)
target_compile_definitions(abr-agent PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
if(MINGW)
    # wmain, and no MinGW runtime DLLs to ship beside the service.
    target_link_options(abr-agent PRIVATE -municode -static)
endif()

# The installer, with wixl (msitools) when it is there. On Windows the WiX
# Toolset builds the same .wxs (wix build installer/abr-agent.wxs).
find_program(ABR_WIXL wixl)
find_program(ABR_MSIBUILD msibuild)
if(ABR_WIXL AND ABR_MSIBUILD)
    set(ABR_AGENT_LICENSES "${CMAKE_CURRENT_SOURCE_DIR}/..")
    set(ABR_AGENT_MSI "${CMAKE_CURRENT_BINARY_DIR}/abr-agent.msi")
    add_custom_command(
        OUTPUT "${ABR_AGENT_MSI}"
        COMMAND "${ABR_WIXL}" --arch x64
                -D "Version=${ABR_AGENT_MSI_VERSION}"
                -D "AgentExe=$<TARGET_FILE:abr-agent>"
                -D "Licenses=${ABR_AGENT_LICENSES}"
                -o "${ABR_AGENT_MSI}"
                "${CMAKE_CURRENT_SOURCE_DIR}/installer/abr-agent.wxs"
        # wixl leaves the Secure attribute out; the settings have to reach the elevated part of the installation.
        COMMAND "${ABR_MSIBUILD}" "${ABR_AGENT_MSI}" -q
                "UPDATE `Property` SET `Value` = 'SERVER;TOKEN;THUMBPRINT;WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED' WHERE `Property` = 'SecureCustomProperties'"
        DEPENDS abr-agent "${CMAKE_CURRENT_SOURCE_DIR}/installer/abr-agent.wxs"
                "${ABR_AGENT_LICENSES}/LICENSE" "${ABR_AGENT_LICENSES}/NOTICE"
                "${ABR_AGENT_LICENSES}/THIRD-PARTY-NOTICES.md"
        COMMENT "Building abr-agent.msi"
        VERBATIM)
    add_custom_target(abr-agent-msi ALL DEPENDS "${ABR_AGENT_MSI}")
else()
    message(STATUS "wixl or msibuild not found: abr-agent.msi is not built (apt install wixl msitools, or the WiX "
                   "Toolset on Windows).")
endif()
