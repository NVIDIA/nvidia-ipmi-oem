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

#pragma once

#include <cstdint>

namespace ipmi
{
namespace nvidia
{
namespace x86
{
// Purpose: SBIOS reads this request during POST to expose BIOS debug controls.
//
// Wire: NetFn 0x3C; both commands require Administrator privilege.
// SET 0x06 takes one byte: 00 clears the request, 01 sets it, and other values
// return completion code 0xC9. GET 0x08 returns one byte: 00 if the request is
// clear, 01 if set. Unused GET request bytes are ignored for Viking
// compatibility.
//
// Lifetime: the flag is stored on tmpfs under /var/volatile. It survives host
// reboot and ipmid restart, and clears on SET00 or BMC reboot. POST completion
// does not clear it in this implementation.
// SET00 does not revert BIOS settings already changed. GET reports the request,
// not the current BIOS debug configuration.
//
// Reference: NVBug 6429529, BIOS expert-mode SET/GET commands.
constexpr auto cmdSetExpertMode = 0x06;
constexpr auto cmdGetExpertMode = 0x08;

constexpr auto expertModeDir = "/var/volatile/nvidia-ipmi-oem";
constexpr auto expertModeFlagPath = "/var/volatile/nvidia-ipmi-oem/expert-mode";
} // namespace x86
} // namespace nvidia
} // namespace ipmi
