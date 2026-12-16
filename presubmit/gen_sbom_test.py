# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""Tests for the source SBOM generator."""

import json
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


class MainTest(unittest.TestCase):
    def _run(self, module_lock=_MODULE_LOCK, locks=(_LOCK_A, _LOCK_B)):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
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
                    "--commit",
                    "0123456789abcdef0123456789abcdef01234567",
                    "--created",
                    "2026-12-11T15:00:00Z",
                    "--output",
                    str(out),
                ]
            )
            return code, (json.loads(out.read_text()) if out.exists() else None)

    def test_writes_a_document(self):
        code, doc = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["packages"][0]["name"], "openprot")
        self.assertGreater(len(doc["packages"]), 5)

    def test_bad_module_lock_returns_an_error_and_writes_nothing(self):
        code, doc = self._run(module_lock="{}")
        self.assertEqual(code, 1)
        self.assertIsNone(doc)


if __name__ == "__main__":
    unittest.main()
