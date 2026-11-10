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

#include <boost/filesystem.hpp>
#include <boost/process/v2/process.hpp>
#include <ipmid/api-types.hpp>
#include <ipmid/api.hpp>
#include <ipmid/utils.hpp>
#include <phosphor-logging/log.hpp>
#include <sdbusplus/bus.hpp>

#include <string>
#include <vector>

using namespace phosphor::logging;

namespace
{

constexpr uint8_t localChannel = 0x08;

const char* ctlBMCEthSwitchModeService = "xyz.openbmc_project.Settings";
const char* ctlBMCEthSwitchModeBMCObj =
    "/xyz/openbmc_project/control/three_port_switch_ports_mode";
const char* ctlBMCEthSwitchModeIntf =
    "xyz.openbmc_project.Control.ThreePortSwitchPortsMode";
const char* ctlBMCEthSwitchMode = "ThreePortSwitchPortsMode";
const char* systemdServiceBf = "org.freedesktop.systemd1";
const char* systemdUnitIntfBf = "org.freedesktop.systemd1.Unit";
const char* switchModeSystemdObj =
    "/org/freedesktop/systemd1/unit/eth_2dswitch_2dmode_2eservice";

template <typename... ArgTypes>
static int executeCmd(const char* path, ArgTypes&&... tArgs)
{
    boost::process::v2::process execProg(
        *getIoContext(), boost::filesystem::path(path),
        std::vector<std::string>{std::string(tArgs)...});
    execProg.wait();
    return execProg.exit_code();
}

} // namespace

namespace ipmi
{

ipmi::RspType<uint8_t> ipmicmdEthSwitchGetMode(ipmi::Context::ptr ctx)
{
    try
    {
        std::string strValue;
        if (auto ec = ipmi::getDbusProperty(
                ctx, ctlBMCEthSwitchModeService, ctlBMCEthSwitchModeBMCObj,
                ctlBMCEthSwitchModeIntf, ctlBMCEthSwitchMode, strValue);
            ec)
        {
            log<level::ERR>("ipmicmdEthSwitchGetMode: Get Dbus error",
                            entry("SERVICE=%s", ctlBMCEthSwitchModeService));
            return ipmi::responseResponseError();
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.All")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enumEthSwitchAllowAll);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.BMC")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enumEthSwitchAllowBMC);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.DPU")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enumEthSwitchAllowDPU);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.None")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enumEthSwitchDenyNone);
        }
        if (strValue ==
            "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.Disabled")
        {
            return ipmi::responseSuccess(ipmi::nvidia::enumEthSwitchDisabled);
        }

        log<level::ERR>("ipmicmdEthSwitchGetMode: Invalid Mode");
        return ipmi::responseResponseError();
    }
    catch (const std::exception& e)
    {
        log<level::ERR>("ipmicmdEthSwitchGetMode error",
                        entry("ERROR=%s", e.what()));
        return ipmi::response(ipmi::ccResponseError);
    }
}

ipmi::RspType<uint8_t> ipmicmdEthSwitchSetMode(ipmi::Context::ptr ctx,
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
        case ipmi::nvidia::enumEthSwitchAllowAll:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.All";
            break;
        case ipmi::nvidia::enumEthSwitchAllowBMC:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.BMC";
            break;
        case ipmi::nvidia::enumEthSwitchAllowDPU:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.DPU";
            break;
        case ipmi::nvidia::enumEthSwitchDenyNone:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.None";
            break;
        case ipmi::nvidia::enumEthSwitchDisabled:
            strValue =
                "xyz.openbmc_project.Control.ThreePortSwitchPortsMode.Modes.Disabled";
            break;
        default:
            log<level::ERR>("ipmicmdEthSwitchSetMode: Invalid Mode");
            return ipmi::responseInvalidFieldRequest();
    }

    // Set the switch mode
    try
    {
        if (auto ec = ipmi::setDbusProperty(
                ctx, ctlBMCEthSwitchModeService, ctlBMCEthSwitchModeBMCObj,
                ctlBMCEthSwitchModeIntf, ctlBMCEthSwitchMode, strValue);
            ec)
        {
            log<level::ERR>("ipmicmdEthSwitchSetMode: Set Dbus error",
                            entry("ERROR=%s", ec.message().c_str()));
            return ipmi::responseUnspecifiedError();
        }
    }
    catch (const std::exception& e)
    {
        log<level::ERR>("ipmicmdEthSwitchSetMode error",
                        entry("ERROR=%s", e.what()));
        return ipmi::responseUnspecifiedError();
    }

    // Restart the switch control service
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
        log<level::ERR>("Failed to restart the switch control service",
                        phosphor::logging::entry("EXCEPTION=%s", e.what()));
        return ipmi::responseUnspecifiedError();
    }

    return ipmi::responseSuccess(parameter);
}

// BF Reset Control (0xA1): only sub-option 0x03, the switch reset.
ipmi::RspType<uint8_t> ipmiBFResetControl(ipmi::Context::ptr ctx,
                                          uint8_t resetOption)
{
    int response = 0;

    if (resetOption != 0x03)
    {
        return ipmi::response(ipmi::ccInvalidFieldRequest);
    }

    response = executeCmd("/usr/sbin/mlnx_bf_reset_control",
                          "do_eth_switch_reset");
    if (response)
    {
        log<level::ERR>("Reset Command failed.",
                        phosphor::logging::entry("rc= %d", response));
        return ipmi::response(ipmi::ccResponseError);
    }

    ipmicmdEthSwitchSetMode(ctx, ipmi::nvidia::enumEthSwitchAllowAll);

    return ipmi::response(ipmi::ccSuccess);
}

} // namespace ipmi

void registerEthSwitchHandlers() __attribute__((constructor(103)));

void registerEthSwitchHandlers()
{
    using namespace phosphor::logging;

    // <BF Reset Control> (0xA1)
    log<level::NOTICE>(
        "Registering ", entry("NetFn:[%02Xh], ", ipmi::nvidia::netFnOemGlobal),
        entry("Cmd:[%02Xh]", ipmi::nvidia::app::cmdBFResetControl));

    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmdBFResetControl,
                          ipmi::Privilege::Admin, ipmi::ipmiBFResetControl);

    // <Switch Mode Get> (0x97)
    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmdEthSwitchGetMode,
                          ipmi::Privilege::Admin,
                          ipmi::ipmicmdEthSwitchGetMode);

    // <Switch Mode Set> (0x98)
    ipmi::registerHandler(ipmi::prioOemBase, ipmi::nvidia::netFnOemGlobal,
                          ipmi::nvidia::app::cmdEthSwitchSetMode,
                          ipmi::Privilege::sysIface,
                          ipmi::ipmicmdEthSwitchSetMode);
}
