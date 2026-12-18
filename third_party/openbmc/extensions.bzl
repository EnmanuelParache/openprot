# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""The OCP Secure Firmware Recovery tool of OpenBMC.

`libocp` of `phosphor-bmc-code-mgmt` is under review at OpenBMC (Gerrit
changes 92450 and 92451). The pinned branch adds the FIFO push and the
transport for the I3C socket of the Caliptra MCU emulator, which the QEMU of
`third_party/qemu/arm_i3c.bzl` also serves.
"""

load("@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")

def _openbmc_libocp_repos():
    # Branch `caliptra-ocp-recovery` of swenson/openbmc.
    git_repository(
        name = "openbmc_libocp",
        remote = "https://github.com/swenson/openbmc.git",
        commit = "66e2d8a04b068a25e563ee630622f1d00fce6a9e",
        build_file = Label(":BUILD.libocp.bazel"),
    )

openbmc = module_extension(
    implementation = lambda _: _openbmc_libocp_repos(),
)
