# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""QEMU with an I3C target mode for the AST1060, built from source.

The fork adds a target mode to the DesignWare I3C core and an `i3c-socket`
controller device, so a program on the host can play the I3C controller of the
AST1060 under QEMU. The commit below is pinned, and the build needs the host
packages that `third_party/qemu/README.md` lists.
"""

load("@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")

_QEMU_FORK = "https://github.com/EnmanuelParache/qemu.git"

# Branch `i3c-target-mode` of the fork.
_QEMU_COMMIT = "ea30379ee7539e5d5861296bcdccd3b01fdbd0de"

# A full QEMU build takes 10 to 15 minutes, so the repository rule gets an hour.
_BUILD_TIMEOUT_SECONDS = 3600

def _qemu_arm_i3c_build_impl(rctx):
    src_root = rctx.path(rctx.attr.src).dirname
    res = rctx.execute(
        [
            rctx.path(rctx.attr._build_script),
            src_root,
            rctx.path("build"),
            rctx.path("qemu-system-arm"),
        ],
        quiet = False,
        timeout = _BUILD_TIMEOUT_SECONDS,
    )
    if res.return_code != 0:
        fail("Failed to build QEMU:\n" + res.stdout + res.stderr)
    rctx.file("BUILD.bazel", """\
package(default_visibility = ["//visibility:public"])

exports_files(["qemu-system-arm"])
""")

_qemu_arm_i3c_build = repository_rule(
    implementation = _qemu_arm_i3c_build_impl,
    attrs = {
        "src": attr.label(
            doc = "A file at the root of the QEMU source repository.",
        ),
        "_build_script": attr.label(
            default = ":build_qemu_arm.sh",
            executable = True,
            cfg = "exec",
        ),
    },
)

def _qemu_arm_i3c_repos():
    git_repository(
        name = "qemu_arm_i3c_src",
        remote = _QEMU_FORK,
        commit = _QEMU_COMMIT,
        build_file_content = """exports_files(["configure"])""",
    )
    _qemu_arm_i3c_build(
        name = "qemu_arm_i3c",
        src = "@qemu_arm_i3c_src//:configure",
    )

qemu_arm_i3c = module_extension(
    implementation = lambda _: _qemu_arm_i3c_repos(),
)
