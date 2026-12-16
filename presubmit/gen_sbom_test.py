# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""Tests for the source SBOM generator."""

import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from presubmit import gen_sbom

_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
_BITFLAGS_SUM = "1b8e56985ec62d17e9c1001dc89c88ecd7dc08e47eba5ec7c29c7b5eeecde967"

_LOCK_A = f"""\
version = 4

[[package]]
name = "bitflags"
version = "2.9.1"
source = "{_REGISTRY}"
checksum = "{_BITFLAGS_SUM}"

[[package]]
name = "embedded-io"
version = "0.6.1"
source = "{_REGISTRY}"
checksum = "edd0f118536f44f5ccd48bcb8b111bdc3de888b58c74639dfb034a357d0f206d"

[[package]]
name = "mctp"
version = "0.2.0"
source = "git+https://github.com/CodeConstruct/mctp-rs.git?rev=9e52b62#9e52b626863b916d900ca1ddfdd9215baf0f80fc"

[[package]]
name = "rust_crates"
version = "0.0.0"
dependencies = ["bitflags"]
"""

_LOCK_B = f"""\
version = 4

[[package]]
name = "bitflags"
version = "2.9.1"
source = "{_REGISTRY}"
checksum = "{_BITFLAGS_SUM}"

[[package]]
name = "syn"
version = "1.0.109"
source = "{_REGISTRY}"
checksum = "72b64191b275b66ffe2469e8af2c1cfe3bafa67b529ead792a6d0160888b4237"

[[package]]
name = "syn"
version = "2.0.117"
source = "{_REGISTRY}"
checksum = "e665b8803e7b1d2a727f4023456bbbbe74b4b4c6d2f2e0e3e5b1c8e2d0f6a1b"

[[package]]
name = "mctp"
version = "0.2.0"
source = "git+https://github.com/CodeConstruct/mctp-rs.git#5a7b9067b4a4515b05ef8b5f4948ba542e8ae1c9"

[[package]]
name = "rust_caliptra_crates"
version = "0.0.0"
"""

_MODULE_LOCK = json.dumps(
    {
        "lockFileVersion": 28,
        "registryFileHashes": {
            "https://bcr.bazel.build/bazel_registry.json": "aaa",
            "https://bcr.bazel.build/modules/rules_rust/0.70.0/MODULE.bazel": "b",
            "https://bcr.bazel.build/modules/rules_rust/0.70.0/source.json": "c",
            "https://bcr.bazel.build/modules/rules_rust/0.69.0/MODULE.bazel": "d",
            "https://bcr.bazel.build/modules/bazel_skylib/1.9.0/MODULE.bazel": "e",
            "https://bcr.bazel.build/modules/bazel_skylib/1.9.0/source.json": "f",
        },
    }
)


def _collect(locks=(_LOCK_A, _LOCK_B), module_lock=_MODULE_LOCK):
    return gen_sbom.collect_packages(list(locks), module_lock)


class CratesTest(unittest.TestCase):
    def test_root_packages_without_a_source_are_skipped(self):
        names = {p.name for p in gen_sbom.crates_from_cargo_locks([_LOCK_A])}
        self.assertNotIn("rust_crates", names)

    def test_same_crate_in_two_lockfiles_is_listed_once(self):
        crates = gen_sbom.crates_from_cargo_locks([_LOCK_A, _LOCK_B])
        self.assertEqual([p.version for p in crates if p.name == "bitflags"], ["2.9.1"])

    def test_versions_of_one_crate_are_listed_separately(self):
        crates = gen_sbom.crates_from_cargo_locks([_LOCK_B])
        self.assertEqual(
            sorted(p.version for p in crates if p.name == "syn"),
            ["1.0.109", "2.0.117"],
        )

    def test_git_crates_at_different_commits_are_listed_separately(self):
        crates = gen_sbom.crates_from_cargo_locks([_LOCK_A, _LOCK_B])
        self.assertEqual(
            sorted(p.download_location for p in crates if p.name == "mctp"),
            [
                "git+https://github.com/CodeConstruct/mctp-rs.git"
                "@5a7b9067b4a4515b05ef8b5f4948ba542e8ae1c9",
                "git+https://github.com/CodeConstruct/mctp-rs.git"
                "@9e52b626863b916d900ca1ddfdd9215baf0f80fc",
            ],
        )

    def test_registry_crate_fields(self):
        crates = {p.name: p for p in gen_sbom.crates_from_cargo_locks([_LOCK_A])}
        bitflags = crates["bitflags"]
        self.assertEqual(bitflags.purl, "pkg:cargo/bitflags@2.9.1")
        self.assertEqual(
            bitflags.download_location,
            "https://crates.io/api/v1/crates/bitflags/2.9.1/download",
        )
        self.assertEqual(bitflags.sha256, _BITFLAGS_SUM)
        self.assertIsNone(bitflags.comment)

    def test_git_crate_has_no_checksum_and_records_its_source(self):
        mctp = {p.name: p for p in gen_sbom.crates_from_cargo_locks([_LOCK_A])}["mctp"]
        self.assertIsNone(mctp.sha256)
        self.assertIn("git+https://github.com/CodeConstruct", mctp.comment)

    def test_unknown_source_is_kept_without_a_download_location(self):
        lock = (
            '[[package]]\nname = "odd"\nversion = "1.0.0"\n'
            'source = "registry+https://example.com/index"\n'
        )
        (odd,) = gen_sbom.crates_from_cargo_locks([lock])
        self.assertEqual(odd.download_location, "NOASSERTION")
        self.assertIn("Unrecognised", odd.comment)

    def test_version_with_plus_is_percent_encoded_in_the_purl(self):
        lock = (
            '[[package]]\nname = "x"\nversion = "1.0.0+build.5"\n'
            f'source = "{_REGISTRY}"\nchecksum = "00"\n'
        )
        (x,) = gen_sbom.crates_from_cargo_locks([lock])
        self.assertEqual(x.purl, "pkg:cargo/x@1.0.0%2Bbuild.5")


class BazelModulesTest(unittest.TestCase):
    def test_only_selected_modules_are_listed(self):
        modules = gen_sbom.bazel_modules_from_lock(_MODULE_LOCK)
        self.assertEqual(
            sorted((p.name, p.version) for p in modules),
            [("bazel_skylib", "1.9.0"), ("rules_rust", "0.70.0")],
        )

    def test_module_fields(self):
        modules = {p.name: p for p in gen_sbom.bazel_modules_from_lock(_MODULE_LOCK)}
        rules_rust = modules["rules_rust"]
        self.assertEqual(rules_rust.purl, "pkg:generic/rules_rust@0.70.0")
        self.assertEqual(
            rules_rust.download_location,
            "https://bcr.bazel.build/modules/rules_rust/0.70.0/",
        )
        self.assertIsNone(rules_rust.sha256)
        self.assertIn("not of the module source", rules_rust.comment)

    def test_lockfile_without_registry_hashes_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "registryFileHashes"):
            gen_sbom.bazel_modules_from_lock('{"lockFileVersion": 99}')

    def test_lockfile_that_is_not_json_is_an_error(self):
        with self.assertRaises(ValueError):
            gen_sbom.bazel_modules_from_lock("not json")

    def test_lockfile_without_selected_modules_is_an_error(self):
        lock = json.dumps(
            {
                "registryFileHashes": {
                    "https://bcr.bazel.build/modules/a/1/MODULE.bazel": "x"
                }
            }
        )
        with self.assertRaisesRegex(ValueError, "no BCR modules"):
            gen_sbom.bazel_modules_from_lock(lock)


class CollectTest(unittest.TestCase):
    def test_crates_and_modules_are_combined_and_sorted(self):
        packages = _collect()
        keys = [(p.name, p.version) for p in packages]
        self.assertEqual(keys, sorted(keys))
        self.assertIn(("rules_rust", "0.70.0"), keys)
        self.assertIn(("embedded-io", "0.6.1"), keys)

    def test_result_does_not_depend_on_lockfile_order(self):
        self.assertEqual(_collect((_LOCK_A, _LOCK_B)), _collect((_LOCK_B, _LOCK_A)))


class SpdxTest(unittest.TestCase):
    def _document(self, locks=(_LOCK_A, _LOCK_B)):
        return gen_sbom.build_spdx(
            "openprot",
            "0123456789abcdef0123456789abcdef01234567",
            "2026-12-11T10:00:00-05:00",
            _collect(locks),
        )

    def test_document_header(self):
        doc = self._document()
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["dataLicense"], "CC0-1.0")
        self.assertEqual(doc["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertEqual(doc["creationInfo"]["created"], "2026-12-11T15:00:00Z")
        self.assertTrue(
            doc["documentNamespace"].endswith(
                "/spdx/openprot-0123456789abcdef0123456789abcdef01234567"
            )
        )

    def test_spdx_ids_are_unique_and_valid(self):
        ids = [p["SPDXID"] for p in self._document()["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        for spdx_id in ids:
            self.assertRegex(spdx_id, r"^SPDXRef-[A-Za-z0-9.-]+$")

    def test_every_package_is_related_to_the_root(self):
        doc = self._document()
        ids = {p["SPDXID"] for p in doc["packages"]}
        depends = {
            r["relatedSpdxElement"]
            for r in doc["relationships"]
            if r["relationshipType"] == "DEPENDS_ON"
        }
        self.assertEqual(depends, ids - {"SPDXRef-RootPackage"})
        self.assertIn(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-RootPackage",
            },
            doc["relationships"],
        )

    def test_licenses_are_not_asserted_for_dependencies(self):
        for package in self._document()["packages"][1:]:
            self.assertEqual(package["licenseConcluded"], "NOASSERTION")
            self.assertEqual(package["licenseDeclared"], "NOASSERTION")

    def test_checksums_only_for_packages_that_have_one(self):
        by_name = {p["name"]: p for p in self._document()["packages"]}
        self.assertEqual(
            by_name["bitflags"]["checksums"],
            [{"algorithm": "SHA256", "checksumValue": _BITFLAGS_SUM}],
        )
        self.assertNotIn("checksums", by_name["rules_rust"])

    def test_output_is_stable_and_independent_of_lockfile_order(self):
        self.assertEqual(
            json.dumps(self._document((_LOCK_A, _LOCK_B))),
            json.dumps(self._document((_LOCK_B, _LOCK_A))),
        )

    def test_naive_timestamp_is_taken_as_utc(self):
        self.assertEqual(
            gen_sbom._utc_timestamp("2026-12-11T10:00:00"),
            "2026-12-11T10:00:00Z",
        )


_PIGWEED_PATCH = "third_party/pigweed/channel_respond_after_read.patch"
_MCU_PATCH = "third_party/caliptra/caliptra-mcu-sw/emulator_i3c_recovery_fifo.patch"
_SW_PATCH = "third_party/caliptra/caliptra-sw/caliptra_sw_rustcrypto.patch"
_DEVBUNDLE_INTEGRITY = "sha256-LGKvET6WY+P4kwrZMSnkBrkqxS1f/ES/rmkPBQmfnwg="
_DEVBUNDLE_SHA256 = base64.b64decode(_DEVBUNDLE_INTEGRITY[len("sha256-") :]).hex()

_MODULE_BAZEL = f"""\
# Comment with (unbalanced parentheses
git_override(
    module_name = "pigweed",
    commit = "4b642c8c361dda7a3cc0cfe384d17287d8cbe05b",
    patch_strip = 1,
    patches = [
        "//third_party/pigweed:channel_respond_after_read.patch",
    ],
    remote = "https://pigweed.googlesource.com/pigweed/pigweed",
)

git_override(
    module_name = "ureg",
    commit = "4762ed5eef323a4267720a6b6da287c88738f901",
    remote = "https://github.com/chipsalliance/caliptra-ureg",
)

archive_override(
    module_name = "opentitan_devbundle",
    integrity = "{_DEVBUNDLE_INTEGRITY}",
    url = "https://github.com/lowRISC/opentitan/releases/download/devbundle-2026-06-02-1/devbundle.tar.xz",
)

http_file = use_repo_rule("@bazel_tools//tools/build_defs/repo:http.bzl", "http_file")

http_file(
    name = "caliptra_fpga_bitstream",
    downloaded_file_path = "caliptra-bitstream.pdi",
    sha256 = "bb4892661af8769104694e5bd307a993264460a286437e0d8bc3b2f1de60173d",
    urls = ["https://storage.googleapis.com/caliptra-github-ci-bitstreams/v1/a2cd177353b7f06170766f367743b98c900b1d7b/runtime_a2cd177.pdi"],
)

http_file(
    name = "caliptra_ss_otp_ctrl_mmap",
    sha256 = "1c9dad8e3bf3b114ac55a81abcd692076f48c0c91a9519972725c1d284ecb033",
    urls = ["https://raw.githubusercontent.com/chipsalliance/caliptra-ss/726db5ba926ec523f72962d8703d605fdd479ec9/src/fuse_ctrl/data/otp_ctrl_mmap.hjson"],
)
"""

_PAC_BZL = """\
load("@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")
load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")

def _impl(module_ctx):
    http_archive(
        name = "vcell",
        urls = ["https://crates.io/api/v1/crates/vcell/0.1.2/download"],
        sha256 = "876e32dcadfe563a4289e994f7cb391197f362b6315dc45e8ba4aa6f564a4b3c",
    )

    git_repository(
        name = "ast1060_pac",
        remote = "https://github.com/AspeedTech-BMC/ast1060-pac.git",
        commit = "35ce8190e9b40deff918300b69d23079ca15a3f4",
    )
"""

_CALIPTRA_EXTENSIONS = """\
def _caliptra_repos_impl(module_ctx):
    git_repository(
        name = "caliptra_mcu_sw",
        commit = CALIPTRA_VERSIONS["caliptra_mcu_sw"],
        remote = "https://github.com/chipsalliance/caliptra-mcu-sw",
        patches = [
            # Lets a host test fill and drain the FIFO (see //product/x)
            "//third_party/caliptra/caliptra-mcu-sw:emulator_i3c_recovery_fifo.patch",
        ],
    )
    git_repository(
        name = "caliptra_sw",
        commit = CALIPTRA_VERSIONS["caliptra_sw"],
        remote = "https://github.com/chipsalliance/caliptra-sw",
        patches = [
            "//third_party/caliptra/caliptra-sw:caliptra_sw_rustcrypto.patch",
        ],
    )
"""

_CALIPTRA_VERSIONS = """\
CALIPTRA_VERSIONS = {
    "caliptra_cfi": "72c75dc70cde4120a9ce149d4f5cb21621399958",
    "caliptra_dpe": "f2b7121b69aa2bd05e69cee57f7a6993a07e5fef",
    "caliptra_mcu_sw": "47d6c1bda2389583ff514eb5990233b3c89b6812",
    "caliptra_sw": "757b7445b18483d624612f03b195cbff2b415963",
    "release_tag": "",
    "ureg": "4762ed5eef323a4267720a6b6da287c88738f901",
}
"""

_HSM_BZL = """\
def _hsm_repos():
    http_archive(
        name = "cloud_kms_hsm",
        url = "https://github.com/GoogleCloudPlatform/kms-integrations/releases/download/pkcs11-v1.8/libkmsp11-1.8-linux-amd64.tar.gz",
        sha256 = "3b932f22a8abb631442c3276e9c309554c81855526b74fbc9edaddcb57a557f7",
    )
"""

_QEMU_BZL = """\
def _qemu_opentitan_repos():
    QEMU_VERSION = "v10.2.0-2026-06-14"

    url = "/".join([
        "https://github.com/lowRISC/qemu/releases/download",
        QEMU_VERSION,
        "qemu-ot-earlgrey-{}-x86_64-unknown-linux-gnu.tar.gz".format(QEMU_VERSION),
    ])

    http_archive(
        name = "qemu_opentitan_src",
        url = url,
        sha256 = "0162acd6a5d262669910592304cd7771a4b4944889305357a22dcf10706dab36",
        patch_cmds = ["touch {}".format(_ARCHIVE_MARKER_FILE)],
    )
"""

_REQUIREMENTS = """\
#    pip-compile --generate-hashes --output-file=requirements.txt requirements.in
#
hjson==3.1.0 \\
    --hash=sha256:55af475a27cf83a7969c808399d7bccdec8fb836a07ddbd574587593b9cdcf75 \\
    --hash=sha256:65713cdcf13214fb554eb8b4ef803419733f4f5e551047c9b711098ab7186b89
    # via -r requirements.in
pyelftools==0.29 \\
    --hash=sha256:519f38cf412f073b2d7393aa4682b0190fa901f7c3fa0bff2b82d537690c7fc1
    # via -r requirements.in
"""

_VENDORED_MD = """\
# Vendored RTL Constants

**Upstream commit:** `76d47da22f2310207ae72224f3835969f5a6d274`
"""

_REPO_FILES = {
    "MODULE.bazel": _MODULE_BAZEL,
    "third_party/ast1060_pac.bzl": _PAC_BZL,
    "third_party/caliptra/extensions.bzl": _CALIPTRA_EXTENSIONS,
    "third_party/caliptra/versions.bzl": _CALIPTRA_VERSIONS,
    "third_party/hsm/extensions.bzl": _HSM_BZL,
    "third_party/qemu/extensions.bzl": _QEMU_BZL,
    "third_party/qemu/requirements.txt": _REQUIREMENTS,
    "third_party/opentitan_rtl/VENDORED_FROM.md": _VENDORED_MD,
    _PIGWEED_PATCH: "pigweed patch",
    _MCU_PATCH: "mcu patch",
    _SW_PATCH: "sw patch",
}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _write_repo(root: Path, files=_REPO_FILES) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _by_name(packages):
    return {p.name: p for p in packages}


class CallBodiesTest(unittest.TestCase):
    def test_nested_parentheses_comments_and_strings_do_not_end_a_call(self):
        text = (
            "other(1)\n"
            "rule(\n"
            '    a = "x)y",  # ) in a comment\n'
            '    b = fn("z", (1, 2)),\n'
            ")\n"
        )
        (body,) = gen_sbom._call_bodies(text, "rule")
        self.assertIn('b = fn("z", (1, 2))', body)

    def test_comment_lines_and_other_names_are_not_calls(self):
        text = '# rule(a = "x")\nmy_rule(a = "y")\nrule = 1\n'
        self.assertEqual(gen_sbom._call_bodies(text, "rule"), [])

    def test_unbalanced_call_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "unbalanced"):
            gen_sbom._call_bodies('rule(a = "x"', "rule")


class ModulePinsTest(unittest.TestCase):
    def _pins(self, root=None):
        return _by_name(gen_sbom.module_pins(_MODULE_BAZEL, root))

    def test_git_overrides(self):
        pins = self._pins()
        pigweed, ureg = pins["pigweed"], pins["ureg"]
        self.assertEqual(
            pigweed.download_location,
            "git+https://pigweed.googlesource.com/pigweed/pigweed"
            "@4b642c8c361dda7a3cc0cfe384d17287d8cbe05b",
        )
        self.assertEqual(
            pigweed.purl, "pkg:generic/pigweed@4b642c8c361dda7a3cc0cfe384d17287d8cbe05b"
        )
        self.assertEqual(
            ureg.purl,
            "pkg:github/chipsalliance/caliptra-ureg"
            "@4762ed5eef323a4267720a6b6da287c88738f901",
        )
        self.assertIsNone(ureg.comment)

    def test_patch_hashes_come_from_the_patch_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_repo(Path(tmp))
            pigweed = self._pins(Path(tmp))["pigweed"]
        self.assertIn(_PIGWEED_PATCH, pigweed.comment)
        self.assertIn(_sha256("pigweed patch"), pigweed.comment)

    def test_patch_hash_is_unknown_without_a_repo_root(self):
        self.assertIn("sha256 unknown", self._pins()["pigweed"].comment)

    def test_archive_override_decodes_the_integrity_hash(self):
        devbundle = self._pins()["opentitan-devbundle"]
        self.assertEqual(devbundle.sha256, _DEVBUNDLE_SHA256)
        self.assertEqual(devbundle.version, "devbundle-2026-06-02-1")
        self.assertTrue(devbundle.download_location.endswith("devbundle.tar.xz"))

    def test_other_integrity_algorithms_are_an_error(self):
        text = (
            'archive_override(module_name = "m", integrity = "sha512-AA==", url = "u")'
        )
        with self.assertRaisesRegex(ValueError, "unsupported integrity"):
            gen_sbom.module_pins(text, None)

    def test_http_files_are_versioned_by_the_commit_in_the_url(self):
        pins = self._pins()
        bitstream = pins["caliptra_fpga_bitstream"]
        self.assertEqual(bitstream.version, "a2cd177353b7f06170766f367743b98c900b1d7b")
        self.assertTrue(bitstream.sha256.startswith("bb489266"))
        mmap = pins["caliptra_ss_otp_ctrl_mmap"]
        self.assertEqual(mmap.version, "726db5ba926ec523f72962d8703d605fdd479ec9")

    def test_missing_field_is_an_error(self):
        text = 'git_override(module_name = "x", remote = "https://example.com/x")'
        with self.assertRaisesRegex(ValueError, "commit"):
            gen_sbom.module_pins(text, None)

    def test_http_file_without_urls_is_an_error(self):
        text = 'http_file(name = "x", sha256 = "00")'
        with self.assertRaisesRegex(ValueError, "no urls"):
            gen_sbom.module_pins(text, None)


class OtherPinsTest(unittest.TestCase):
    def test_pac_and_vcell(self):
        pins = _by_name(gen_sbom.ast1060_pac_pins(_PAC_BZL))
        self.assertEqual(
            pins["ast1060-pac"].purl,
            "pkg:github/aspeedtech-bmc/ast1060-pac"
            "@35ce8190e9b40deff918300b69d23079ca15a3f4",
        )
        self.assertEqual(pins["vcell"].purl, "pkg:cargo/vcell@0.1.2")
        self.assertTrue(pins["vcell"].sha256.startswith("876e32dc"))

    def test_caliptra_repos_use_the_commits_in_versions_bzl(self):
        pins = _by_name(
            gen_sbom.caliptra_pins(_CALIPTRA_EXTENSIONS, _CALIPTRA_VERSIONS, None)
        )
        self.assertEqual(set(pins), {"caliptra-sw", "caliptra-mcu-sw"})
        self.assertEqual(
            pins["caliptra-sw"].version, "757b7445b18483d624612f03b195cbff2b415963"
        )
        self.assertEqual(
            pins["caliptra-mcu-sw"].download_location,
            "git+https://github.com/chipsalliance/caliptra-mcu-sw"
            "@47d6c1bda2389583ff514eb5990233b3c89b6812",
        )
        self.assertIn(_MCU_PATCH, pins["caliptra-mcu-sw"].comment)

    def test_new_caliptra_versions_key_is_an_error(self):
        versions = _CALIPTRA_VERSIONS.replace(
            '"release_tag"', '"caliptra_new": "abc",\n    "release_tag"'
        )
        with self.assertRaisesRegex(ValueError, "caliptra_new"):
            gen_sbom.caliptra_pins(_CALIPTRA_EXTENSIONS, versions, None)

    def test_caliptra_repo_without_a_pinned_commit_is_an_error(self):
        text = 'git_repository(name = "x", remote = "https://github.com/a/b")'
        with self.assertRaisesRegex(ValueError, "no pinned commit"):
            gen_sbom.caliptra_pins(text, _CALIPTRA_VERSIONS, None)

    def test_hsm_library(self):
        (hsm,) = gen_sbom.hsm_pin(_HSM_BZL)
        self.assertEqual(hsm.version, "pkcs11-v1.8")
        self.assertTrue(hsm.sha256.startswith("3b932f22"))

    def test_qemu_url_is_assembled_from_its_pieces(self):
        (qemu,) = gen_sbom.qemu_pin(_QEMU_BZL)
        self.assertEqual(qemu.version, "v10.2.0-2026-06-14")
        self.assertEqual(
            qemu.download_location,
            "https://github.com/lowRISC/qemu/releases/download/v10.2.0-2026-06-14/"
            "qemu-ot-earlgrey-v10.2.0-2026-06-14-x86_64-unknown-linux-gnu.tar.gz",
        )
        self.assertTrue(qemu.sha256.startswith("0162acd6"))

    def test_qemu_without_a_version_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "QEMU version"):
            gen_sbom.qemu_pin("http_archive(name = 'x')")

    def test_python_pins_record_every_allowed_hash(self):
        pins = _by_name(gen_sbom.python_pins(_REQUIREMENTS))
        self.assertEqual(set(pins), {"hjson", "pyelftools"})
        self.assertEqual(pins["hjson"].purl, "pkg:pypi/hjson@3.1.0")
        self.assertIn("2 allowed hashes", pins["hjson"].comment)
        self.assertIn("1 allowed hashes", pins["pyelftools"].comment)

    def test_vendored_opentitan_commit(self):
        (opentitan,) = gen_sbom.vendored_opentitan(_VENDORED_MD)
        self.assertEqual(
            opentitan.purl,
            "pkg:github/lowrisc/opentitan@76d47da22f2310207ae72224f3835969f5a6d274",
        )

    def test_vendored_file_without_a_commit_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "no upstream commit"):
            gen_sbom.vendored_opentitan("# nothing here\n")

    def test_pin_packages_reads_every_pin_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_repo(Path(tmp))
            names = {p.name for p in gen_sbom.pin_packages(Path(tmp))}
        self.assertEqual(
            names,
            {
                "pigweed",
                "ureg",
                "opentitan-devbundle",
                "caliptra_fpga_bitstream",
                "caliptra_ss_otp_ctrl_mmap",
                "ast1060-pac",
                "vcell",
                "caliptra-sw",
                "caliptra-mcu-sw",
                "cloud_kms_hsm",
                "qemu-opentitan",
                "hjson",
                "pyelftools",
                "opentitan",
            },
        )


class DriftGuardTest(unittest.TestCase):
    def _files(self):
        return {
            name: text
            for name, text in _REPO_FILES.items()
            if name.endswith((".bzl", "MODULE.bazel"))
        }

    def test_the_known_fetch_rules_pass(self):
        gen_sbom.check_fetch_calls(self._files())

    def test_a_fetch_rule_in_a_new_file_is_an_error(self):
        files = self._files() | {"third_party/new.bzl": "    http_archive(\n    )\n"}
        with self.assertRaisesRegex(ValueError, "third_party/new.bzl"):
            gen_sbom.check_fetch_calls(files)

    def test_an_extra_fetch_rule_in_a_known_file_is_an_error(self):
        files = self._files()
        files["MODULE.bazel"] += 'http_file(name = "new", sha256 = "0", urls = [])\n'
        with self.assertRaisesRegex(ValueError, "MODULE.bazel"):
            gen_sbom.check_fetch_calls(files)

    def test_a_removed_fetch_rule_is_an_error(self):
        files = self._files()
        files["third_party/hsm/extensions.bzl"] = "# no fetches\n"
        with self.assertRaisesRegex(ValueError, "hsm"):
            gen_sbom.check_fetch_calls(files)

    def test_loads_and_comments_are_not_fetch_calls(self):
        files = self._files() | {
            "third_party/other.bzl": (
                'load("//x:http.bzl", "http_archive")\n'
                '# http_archive(name = "x")\n'
                'http_file = use_repo_rule("//x:http.bzl", "http_file")\n'
            )
        }
        gen_sbom.check_fetch_calls(files)

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_scan_reads_tracked_bzl_and_module_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo(root, {"MODULE.bazel": "x", "a/b.bzl": "y", "c.txt": "z"})
            _write_repo(root, {"third_party/testdata/t.bzl": "w"})
            (root / "untracked.bzl").write_text("u")
            subprocess.run(["git", "-C", tmp, "init", "-q"], check=True)
            subprocess.run(
                ["git", "-C", tmp, "add", "MODULE.bazel", "a", "c.txt"], check=True
            )
            subprocess.run(["git", "-C", tmp, "add", "third_party"], check=True)
            self.assertEqual(
                gen_sbom._fetch_scan_files(root), {"MODULE.bazel": "x", "a/b.bzl": "y"}
            )

    def test_scan_outside_a_git_checkout_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "skip-drift-check"):
                gen_sbom._fetch_scan_files(Path(tmp))


class CollectPinsTest(unittest.TestCase):
    def test_pins_are_added_and_listed_once(self):
        pin = gen_sbom.Package("pigweed", "abc", "pkg:generic/pigweed@abc", "git+u@abc")
        packages = _collect_with_pins([pin, pin])
        self.assertEqual([p.name for p in packages].count("pigweed"), 1)


def _collect_with_pins(pins):
    return gen_sbom.collect_packages([_LOCK_A], _MODULE_LOCK, pins)


class MainTest(unittest.TestCase):
    def _run(
        self,
        module_lock=_MODULE_LOCK,
        locks=(_LOCK_A, _LOCK_B),
        extra=("--skip-drift-check",),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo(root)
            lock_paths = []
            for i, text in enumerate(locks):
                path = root / f"Cargo{i}.lock"
                path.write_text(text)
                lock_paths.append(str(path))
            (root / "MODULE.bazel.lock").write_text(module_lock)
            out = root / "sbom.json"
            code = gen_sbom.main(
                [
                    "--cargo-lock",
                    *lock_paths,
                    "--module-lock",
                    str(root / "MODULE.bazel.lock"),
                    "--repo-root",
                    tmp,
                    "--commit",
                    "0123456789abcdef0123456789abcdef01234567",
                    "--created",
                    "2026-12-11T15:00:00Z",
                    "--output",
                    str(out),
                    *extra,
                ]
            )
            return code, (json.loads(out.read_text()) if out.exists() else None)

    def test_writes_a_document_with_crates_modules_and_pins(self):
        code, doc = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["packages"][0]["name"], "openprot")
        names = {p["name"] for p in doc["packages"]}
        self.assertLessEqual({"bitflags", "rules_rust", "pigweed", "hjson"}, names)

    def test_bad_module_lock_returns_an_error_and_writes_nothing(self):
        code, doc = self._run(module_lock="{}")
        self.assertEqual(code, 1)
        self.assertIsNone(doc)

    def test_drift_check_failure_returns_an_error_and_writes_nothing(self):
        code, doc = self._run(extra=())
        self.assertEqual(code, 1)
        self.assertIsNone(doc)


if __name__ == "__main__":
    unittest.main()
