# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""Generate an SPDX 2.3 SBOM for the OpenPRoT source and its locked dependencies.

The SBOM is built from the lockfiles in the repository, not from a build:

  * Every Cargo.lock passed with --cargo-lock. Crates are listed once per
    name, version and source, with the checksum for registry crates and the
    commit for git crates. Entries without a source are the first-party or
    synthetic root packages and are skipped.
  * The Bazel Central Registry modules that MODULE.bazel.lock selected.

The output is deterministic: packages are sorted, and the creation time and
document namespace come from the commit being released.
"""

import argparse
import dataclasses
import json
import re
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

NOASSERTION = "NOASSERTION"
_DEFAULT_REPO_URL = "https://github.com/OpenPRoT/openprot"
_CRATES_IO_SOURCES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "registry+sparse+https://index.crates.io/",
)
_BCR_SOURCE_JSON = re.compile(
    r"^https://bcr\.bazel\.build/modules/(?P<name>[^/]+)/(?P<version>[^/]+)"
    r"/source\.json$"
)


@dataclasses.dataclass(frozen=True)
class Package:
    """A third-party component in the source tree's locked dependencies."""

    name: str
    version: str
    purl: str
    download_location: str
    sha256: str | None = None
    comment: str | None = None


def _cargo_purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{quote(version, safe='')}"


def _crates_io_download(name: str, version: str) -> str:
    return f"https://crates.io/api/v1/crates/{name}/{version}/download"


def _package_from_lock(pkg: dict) -> Package:
    name, version, source = pkg["name"], pkg["version"], pkg["source"]
    comment = None
    if source in _CRATES_IO_SOURCES:
        download = _crates_io_download(name, version)
    elif source.startswith("git+"):
        url = source[len("git+") :].split("#")[0].split("?")[0]
        commit = source.split("#")[1] if "#" in source else ""
        download = f"git+{url}@{commit}" if commit else f"git+{url}"
        comment = f"Fetched from git: {source}"
    else:
        download = NOASSERTION
        comment = f"Unrecognised Cargo source: {source}"
    return Package(
        name=name,
        version=version,
        purl=_cargo_purl(name, version),
        download_location=download,
        sha256=pkg.get("checksum"),
        comment=comment,
    )


def crates_from_cargo_locks(lock_texts: list[str]) -> list[Package]:
    """The crates of all lockfiles, one per name, version and source."""
    unique: dict[tuple[str, str, str], dict] = {}
    for text in lock_texts:
        for pkg in tomllib.loads(text).get("package", []):
            if "source" not in pkg:
                continue  # Root and workspace packages are first-party.
            unique.setdefault((pkg["name"], pkg["version"], pkg["source"]), pkg)
    return [_package_from_lock(pkg) for pkg in unique.values()]


def bazel_modules_from_lock(lock_text: str) -> list[Package]:
    """The BCR modules that MODULE.bazel.lock selected.

    `registryFileHashes` has a `MODULE.bazel` key for every module version seen
    during resolution but a `source.json` key only for the selected ones. The
    values are hashes of the registry metadata, not of the module sources.
    """
    try:
        hashes = json.loads(lock_text)["registryFileHashes"]
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"MODULE.bazel.lock has no registryFileHashes: {exc}")

    packages = []
    for key in hashes:
        match = _BCR_SOURCE_JSON.match(key)
        if match:
            name, version = match["name"], match["version"]
            packages.append(
                Package(
                    name=name,
                    version=version,
                    purl=f"pkg:generic/{name}@{quote(version, safe='')}",
                    download_location=(
                        f"https://bcr.bazel.build/modules/{name}/{version}/"
                    ),
                    comment=(
                        "Bazel module selected in MODULE.bazel.lock. The "
                        "lockfile records a hash of the registry metadata, "
                        "not of the module source."
                    ),
                )
            )
    if not packages:
        raise ValueError(
            "no BCR modules found in MODULE.bazel.lock; has the lockfile "
            "format changed?"
        )
    return packages


def collect_packages(
    cargo_lock_texts: list[str], module_lock_text: str
) -> list[Package]:
    """All packages, sorted by name, version and source."""
    packages = crates_from_cargo_locks(cargo_lock_texts)
    packages += bazel_modules_from_lock(module_lock_text)
    if not packages:
        raise ValueError("no packages found")
    return sorted(
        packages,
        key=lambda p: (p.name, p.version, p.purl, p.download_location),
    )


def _spdx_id(prefix: str, *parts: str) -> str:
    return "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", "-".join((prefix, *parts)))


def _utc_timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_spdx(
    root_name: str,
    commit: str,
    created: str,
    packages: list[Package],
    repo_url: str = _DEFAULT_REPO_URL,
) -> dict:
    """An SPDX 2.3 document describing `root_name` and its dependencies."""
    root_id = "SPDXRef-RootPackage"
    spdx_packages = [
        {
            "name": root_name,
            "SPDXID": root_id,
            "versionInfo": commit,
            "downloadLocation": f"git+{repo_url}@{commit}",
            "filesAnalyzed": False,
            "supplier": "Organization: OpenPRoT",
            "licenseConcluded": NOASSERTION,
            "licenseDeclared": "Apache-2.0",
            "copyrightText": NOASSERTION,
        }
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_id,
        }
    ]

    seen: dict[str, int] = {}
    for package in packages:
        base = _spdx_id("Package", package.name, package.version)
        seen[base] = seen.get(base, 0) + 1
        spdx_id = base if seen[base] == 1 else f"{base}-{seen[base]}"
        entry = {
            "name": package.name,
            "SPDXID": spdx_id,
            "versionInfo": package.version,
            "downloadLocation": package.download_location,
            "filesAnalyzed": False,
            "licenseConcluded": NOASSERTION,
            "licenseDeclared": NOASSERTION,
            "copyrightText": NOASSERTION,
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": package.purl,
                }
            ],
        }
        if package.sha256:
            entry["checksums"] = [
                {"algorithm": "SHA256", "checksumValue": package.sha256}
            ]
        if package.comment:
            entry["comment"] = package.comment
        spdx_packages.append(entry)
        relationships.append(
            {
                "spdxElementId": root_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{root_name}-sbom",
        "documentNamespace": f"{repo_url}/spdx/{root_name}-{commit}",
        "creationInfo": {
            "created": _utc_timestamp(created),
            "creators": ["Tool: openprot-gen-sbom"],
        },
        "packages": spdx_packages,
        "relationships": relationships,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo-lock", type=Path, nargs="+", required=True)
    parser.add_argument("--module-lock", type=Path, required=True)
    parser.add_argument("--name", default="openprot", help="Root package name.")
    parser.add_argument("--commit", required=True, help="Released commit SHA.")
    parser.add_argument("--created", required=True, help="Commit time, ISO 8601.")
    parser.add_argument("--repo-url", default=_DEFAULT_REPO_URL)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        packages = collect_packages(
            [path.read_text() for path in args.cargo_lock],
            args.module_lock.read_text(),
        )
        document = build_spdx(
            args.name, args.commit, args.created, packages, args.repo_url
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"gen_sbom: {exc}", file=sys.stderr)
        return 1

    args.output.write_text(json.dumps(document, indent=2) + "\n")
    print(f"SBOM for {args.name} @ {args.commit}: {len(packages)} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
