/*
 * SPDX-FileCopyrightText: Copyright (c) 2022-2024 NVIDIA CORPORATION &
 * AFFILIATES. All rights reserved. SPDX-License-Identifier: Apache-2.0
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

#include "oemcommands.hpp"
#include "oemcommandsBF.hpp"

#include <boost/process/child.hpp>
#include <ipmid/api-types.hpp>
#include <ipmid/api.hpp>
#include <ipmid/utils.hpp>
#include <phosphor-logging/log.hpp>
#include <sdbusplus/bus.hpp>

#include <string>
#include <variant>

using namespace phosphor::logging;

namespace
{

constexpr uint8_t localChannel = 0x08;

const char* ctlBMC3PortSwitchModeService = "xyz.openbmc_project.Settings";
const char* ctlBMC3PortSwitchModeBMCObj =
    "/xyz/openbmc_project/control/ThreePortSwitchPortsMode";
const char* ctlBMC3PortSwitchModeIntf =
    "xyz.openbmc_project.Control.ThreePortSwitchPortsMode";
const char* ctlBMC3PortSwitchMode = "ThreePortSwitchPortsMode";
const char* dbusPropertyInterface = "org.freedesktop.DBus.Properties";
const char* systemdServiceBf = "org.freedesktop.systemd1";
const char* systemdUnitIntfBf = "org.freedesktop.systemd1.Unit";
const char* switchModeSystemdObj =
    "/org/freedesktop/systemd1/unit/3port_2dswitch_2dmode_2eservice";

template <typename... ArgTypes>
static int executeCmd(const char* path, ArgTypes&&... tArgs)
{
    boost::process::child execProg(path, const_cast<char*>(tArgs)...);
    execProg.wait();
    return execProg.exit_code();
}

} // namespace

namespace ipmi
{

ipmi::RspType<uint8_t> ipmicmd3PortSwitchGetMode(ipmi::Context::ptr ctx)
{
    try
    {
        auto method = ctx->bus->new_method_call(ctlBMC3PortSwitchModeService,
                                                ctlBMC3PortSwitchModeBMCObj,
                                                dbusPropertyInterface, "Get");
        method.append(ctlBMC3PortSwitchModeIntf, ctlBMC3PortSwitchMode);
        auto reply = ctx->bus->call(method);
        if (reply.is_method_error())
        {
            log<level::ERR>("ipmicmd3PortSwitchGetMode: Get Dbus error",
                            entry("SERVICE=%s", ctlBMC3PortSwitchModeService));
            return ipmi::responseResponseError();
        }

        std::variant<std::string> variantValue;
        reply.read(variantValue);

        auto strValue = std::get<std::string>(variantValue);
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.All")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enum3PortSwitchAllowAll);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.BMC")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enum3PortSwitchAllowBMC);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.DPU")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enum3PortSwitchAllowDPU);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.None")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enum3PortSwitchDenyNone);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.Disabled")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enum3PortSwitchDisabled);
        }

        log<level::ERR>("ipmicmd3PortSwitchGetMode: Invalid Mode");
        return ipmi::responseResponseError();
    }
    catch (const std::exception& e)
    {
        log<level::ERR>("ipmicmd3PortSwitchGetMode error",
                        entry("ERROR=%s", e.what()));
        return ipmi::response(ipmi::ccResponseError);
    }
}

ipmi::RspType<uint8_t> ipmicmd3PortSwitchSetMode(ipmi::Context::ptr ctx,
                                               uint8_t parameter)
{
    if (ctx->channel != localChannel)
    {
        log<level::ERR>("Running the command is allowed only from BMC");
        return ipmi::response(ipmi::ccResponseError);
    }
    std::string strValue;
    switch (parameter)
    {
        case ipmi::nvidia::enum3PortSwitchAllowAll:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.All";
            break;
        case ipmi::nvidia::enum3PortSwitchAllowBMC:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.BMC";
            break;
        case ipmi::nvidia::enum3PortSwitchAllowDPU:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.DPU";
            break;
        case ipmi::nvidia::enum3PortSwitchDenyNone:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.None";
            break;
        case ipmi::nvidia::enum3PortSwitchDisabled:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.Disabled";
            break;
        default:
            log<level::ERR>("ipmicmd3PortSwitchSetMode: Invalid Mode");
            return ipmi::responseInvalidFieldRequest();
    }

    // Set 3-port switch mode
    try
    {
        std::variant<std::string> variantValue(strValue);

        auto method = ctx->bus->new_method_call(ctlBMC3PortSwitchModeService,
                                                ctlBMC3PortSwitchModeBMCObj,
                                                dbusPropertyInterface, "Set");
        method.append(ctlBMC3PortSwitchModeIntf, ctlBMC3PortSwitchMode,
                      variantValue);
        auto reply = ctx->bus->call(method);
    }
    catch (const std::exception& e)
    {
        log<level::ERR>("ipmicmd3PortSwitchSetMode error",
                        entry("ERROR=%s", e.what()));
        return ipmi::responseUnspecifiedError();
    }

    // Restart 3-port switch control service
    try
    {
        auto method = ctx->bus->new_method_call(systemdServiceBf,
                                                switchModeSystemdObj,
                                                systemdUnitIntfBf, "Restart");
        method.append("replace");
        ctx->bus->call_noreply(method);
    }
    catch (const std::exception& e)
    {
        log<level::ERR>("Failed to restart 3-port switch control service",
                        phosphor::logging::entry("EXCEPTION=%s", e.what()));
        return ipmi::responseUnspecifiedError();
    }

    return ipmi::responseSuccess(parameter);
}

ipmi::RspType<uint8_t> ipmiBFResetControl(ipmi::Context::ptr ctx,
                                          uint8_t resetOption)
{
    int response;
    switch (resetOption)
    {
        case 0x02: // arm soft reset
            response = executeCmd("/usr/sbin/mlnx_bf_reset_control",
                                  "arm_soft_reset");
            break;
        case 0x03: // 3-port OOB switch reset
            response = executeCmd("/usr/sbin/mlnx_bf_reset_control",
                                  "do_3port_switch_reset");
            if (!response) // switch returns to a default mode after a reset-
                           // need to change the 3-port switch ports mode to
                           // that mode (0x00)
                ipmicmd3PortSwitchSetMode(ctx,
                                        ipmi::nvidia::enum3PortSwitchAllowAll);
            break;
        case 0x04: // arm hard reset - nsrst - secondary DPU (BF2/BF3 only)
            response = executeCmd("/usr/sbin/mlnx_bf_reset_control",
                                  "bf2_nic_bmc_ctrl1");
            break;
        case 0x05: // arm soft reset - secondary DPU (BF2/BF3 only)
            response = executeCmd("/usr/sbin/mlnx_bf_reset_control",
                                  "bf2_nic_bmc_ctrl0");
            break;
        default:
            return ipmi::response(ipmi::ccInvalidFieldRequest);
    }

    if (response)
    {
        log<level::ERR>("Reset Command failed.",
                        phosphor::logging::entry("rc= %d", response));
        return ipmi::response(ipmi::ccResponseError);
    }

    return ipmi::response(ipmi::ccSuccess);
}

} // namespace ipmi

void register3PortSwitchHandlers() __attribute__((constructor(103)));

void register3PortSwitchHandlers()
{
    using namespace phosphor::logging;

    // <BF Reset Control> (0xA1)
    log<level::NOTICE>(
        "Registering ", entry("NetFn:[%02Xh], ", ipmi::nvidia::netFnOemGlobal),
        entry("Cmd:[%02Xh]", ipmi::nvidia::app::cmdBFResetControl));

    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmdBFResetControl,
                          ipmi::Privilege::Admin, ipmi::ipmiBFResetControl);

    // <3-Port Switch Mode Get> (0x97)
    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmd3PortSwitchGetMode,
                          ipmi::Privilege::Admin,
                          ipmi::ipmicmd3PortSwitchGetMode);

    // <3-Port Switch Mode Set> (0x98)
    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmd3PortSwitchSetMode,
                          ipmi::Privilege::sysIface,
                          ipmi::ipmicmd3PortSwitchSetMode);
}
