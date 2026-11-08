// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// All rights reserved.
/*
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "x86oemcommands.hpp"

#include "oemcommands.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ipmid/api-types.hpp>
#include <ipmid/api.hpp>
#include <phosphor-logging/lg2.hpp>

#include <cstdint>
#include <filesystem>
#include <system_error>

namespace ipmi
{
namespace nvidia
{
namespace x86
{

static ipmi::RspType<> ipmiSetExpertMode(ipmi::Context::ptr ctx, uint8_t mode)
{
    std::error_code ec;

    if (mode == 1)
    {
        std::filesystem::create_directories(expertModeDir, ec);
        if (ec)
        {
            lg2::error("Failed to create {DIR}: {ERROR}", "DIR", expertModeDir,
                       "ERROR", ec.message());
            return ipmi::responseUnspecifiedError();
        }
        std::filesystem::permissions(expertModeDir,
                                     std::filesystem::perms::owner_all |
                                         std::filesystem::perms::group_read |
                                         std::filesystem::perms::group_exec |
                                         std::filesystem::perms::others_read |
                                         std::filesystem::perms::others_exec,
                                     std::filesystem::perm_options::replace,
                                     ec);
        if (ec)
        {
            lg2::error("Failed to set permissions on {DIR}: {ERROR}", "DIR",
                       expertModeDir, "ERROR", ec.message());
            return ipmi::responseUnspecifiedError();
        }

        int fd = open(expertModeFlagPath,
                      O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                      0644);
        if (fd < 0)
        {
            lg2::error("Failed to open {PATH}", "PATH", expertModeFlagPath);
            return ipmi::responseUnspecifiedError();
        }
        struct stat status;
        bool regular = fstat(fd, &status) == 0 && S_ISREG(status.st_mode);
        int closeResult = close(fd);
        if (!regular)
        {
            lg2::error("Failed to verify regular flag file {PATH}", "PATH",
                       expertModeFlagPath);
            return ipmi::responseUnspecifiedError();
        }
        if (closeResult != 0)
        {
            lg2::error("Failed to close {PATH}", "PATH", expertModeFlagPath);
            return ipmi::responseUnspecifiedError();
        }
        lg2::info(
            "BIOS expert-mode request set to {MODE} via IPMI channel {CHANNEL}",
            "MODE", mode, "CHANNEL", ctx->channel);
        return ipmi::responseSuccess();
    }

    if (mode == 0)
    {
        // A missing flag file returns false without setting ec.
        std::filesystem::remove(expertModeFlagPath, ec);
        if (ec)
        {
            lg2::error("Failed to remove {PATH}: {ERROR}", "PATH",
                       expertModeFlagPath, "ERROR", ec.message());
            return ipmi::responseUnspecifiedError();
        }
        lg2::info(
            "BIOS expert-mode request set to {MODE} via IPMI channel {CHANNEL}",
            "MODE", mode, "CHANNEL", ctx->channel);
        return ipmi::responseSuccess();
    }

    return ipmi::responseParmOutOfRange();
}

static ipmi::RspType<uint8_t> ipmiGetExpertMode(ipmi::message::Payload& req)
{
    // Match Viking BIOS-debug GET: accept and ignore unused request bytes.
    req.trailingOk = true;

    std::error_code ec;
    bool enabled = std::filesystem::exists(expertModeFlagPath, ec);
    if (ec)
    {
        lg2::error("Failed to check {PATH}: {ERROR}", "PATH",
                   expertModeFlagPath, "ERROR", ec.message());
        return ipmi::responseUnspecifiedError();
    }
    return ipmi::responseSuccess(static_cast<uint8_t>(enabled ? 1 : 0));
}

} // namespace x86
} // namespace nvidia
} // namespace ipmi

static void registerX86OemFunctions() __attribute__((constructor));
static void registerX86OemFunctions()
{
    lg2::info("Registering NetFn:[{NETFN}], Cmd:[{CMD}]", "NETFN", lg2::hex,
              ipmi::nvidia::netFnOemNV, "CMD", lg2::hex,
              ipmi::nvidia::x86::cmdSetExpertMode);
    if (!ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemNV,
                               ipmi::nvidia::x86::cmdSetExpertMode,
                               ipmi::Privilege::Admin,
                               ipmi::nvidia::x86::ipmiSetExpertMode))
    {
        lg2::error("Failed to register NetFn:[{NETFN}], Cmd:[{CMD}]", "NETFN",
                   lg2::hex, ipmi::nvidia::netFnOemNV, "CMD", lg2::hex,
                   ipmi::nvidia::x86::cmdSetExpertMode);
    }

    lg2::info("Registering NetFn:[{NETFN}], Cmd:[{CMD}]", "NETFN", lg2::hex,
              ipmi::nvidia::netFnOemNV, "CMD", lg2::hex,
              ipmi::nvidia::x86::cmdGetExpertMode);
    if (!ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemNV,
                               ipmi::nvidia::x86::cmdGetExpertMode,
                               ipmi::Privilege::Admin,
                               ipmi::nvidia::x86::ipmiGetExpertMode))
    {
        lg2::error("Failed to register NetFn:[{NETFN}], Cmd:[{CMD}]", "NETFN",
                   lg2::hex, ipmi::nvidia::netFnOemNV, "CMD", lg2::hex,
                   ipmi::nvidia::x86::cmdGetExpertMode);
    }
}
