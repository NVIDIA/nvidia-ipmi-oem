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

#pragma once

#include <cstdint>

namespace ipmi
{
namespace nvidia
{
constexpr auto ethSwitchI2cBusBF2 = 0xe;
constexpr auto ethSwitchI2caddressBF2 = 0x5f;
constexpr auto cecI2cAddressBF2 = 0x55;
constexpr auto cecI2cBusBF2 = 0x7;

constexpr auto cecI2cAddressBF3 = 0x52;
constexpr auto cecI2cBusBF3 = 0xf;
constexpr auto ethSwitchI2cBusBF3 = 10;
constexpr auto ethSwitchI2caddressBF3 = 0x5f;
constexpr auto enum3PortSwitchAllowAll = 0x00;
constexpr auto enum3PortSwitchAllowBMC = 0x01;
constexpr auto enum3PortSwitchAllowDPU = 0x02;
constexpr auto enum3PortSwitchDenyNone = 0x1F;
constexpr auto enum3PortSwitchDisabled = 0x2F;
constexpr auto enumGuestTunnelQuery = 0x00;
constexpr auto enumGuestTunnelDisable = 0x01;
constexpr auto enumGuestTunnelEnable = 0x02;
constexpr auto enumBIOSModeNormal = 0x0;
constexpr auto enumBIOSModeDebug = 0x1;
constexpr auto enumBIOSModeQuery = 0x2;

namespace app
{

constexpr auto cmdBFResetControl = 0xA1;

constexpr auto cmdEnterLiveFish = 0x92;
constexpr auto cmdExitLiveFish = 0x93;
constexpr auto cmdSupportLaunchpad = 0x94;
constexpr auto cmd3PortEthSwitchStatus = 0x95;
constexpr auto cmdForceSocHardRst = 0x96;
constexpr auto cmd3PortSwitchGetMode = 0x97;
constexpr auto cmd3PortSwitchSetMode = 0x98;
constexpr auto cmdNetworkReprovisioning = 0x99;
constexpr auto cmdNicGetExternalHostPrivileges = 0x9A;
constexpr auto cmdNicSetExternalHostPrivilege = 0x9B;
constexpr auto cmdNicGetSmartnicMode = 0x9C;
constexpr auto cmdNicSetSmartnicMode = 0x9D;
constexpr auto cmdNicGetHostAccess = 0x9E;
constexpr auto cmdNicSetHostAccess = 0x9F;
constexpr auto cmdNicGetStrap = 0xA2;
constexpr auto cmdNicGetOsState = 0xA3;
constexpr auto cmdPowerCapEnabledGet = 0xC4;
constexpr auto cmdPowerCapEnabledSet = 0xC5;
constexpr auto cmdPowerCapMaxGet = 0xC6;
constexpr auto cmdPowerCapMaxSet = 0xC7;
constexpr auto cmdPowerPowerCapGet = 0xC8;
constexpr auto cmdPowerPowerCapSet = 0xC9;
constexpr auto cmdPowerCapMinGet = 0xCA;
constexpr auto cmdPowerCapMinSet = 0xCB;
constexpr auto CmdERoTReset = 0xD2;
constexpr auto cmdGuestTunnel = 0xFD;
constexpr auto cmdBIOSMode = 0x24;

} // namespace app

namespace misc
{
constexpr auto cmdGetBootStrapAccount = 0x02;
constexpr auto cmdCreateBootStrapAccount = 0xF2;
constexpr auto cmdCGetDpuOsAccount = 0xF3;
constexpr auto cmdCreateDpuOsAccount = 0xF4;
constexpr auto cmdSetBiosPassword = 0x36;
constexpr auto cmdGetBiosPassword = 0x37;
} // namespace misc

namespace chassis
{} // namespace chassis
} // namespace nvidia
} // namespace ipmi
