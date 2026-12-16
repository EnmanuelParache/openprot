# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
"""Generate an SPDX 2.3 SBOM for the OpenPRoT source and its locked dependencies.

The SBOM is built from the lockfiles in the repository, not from a build:

  * Every Cargo.lock passed with --cargo-lock. Crates are listed once per
    name, version and source, with the checksum for registry crates and the
    commit for git crates. Entries without a source are the first-party or
    synthetic root packages and are skipped.
  * The Bazel Central Registry modules that MODULE.bazel.lock selected.
  * The dependencies pinned outside the lockfiles: the git and archive
    overrides and `http_file` repos in MODULE.bazel, the repos declared in
    third_party/*.bzl, the Python requirements and the vendored OpenTitan
    constants. A check fails if a fetch rule appears in a file the script does
    not know, so a new pin cannot be left out of the SBOM unnoticed.

The output is deterministic: packages are sorted, and the creation time and
document namespace come from the commit being released.
"""

import argparse
import base64
import collections
import dataclasses
import hashlib
import json
import re
import subprocess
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


_FETCH_RULES = (
    "archive_override",
    "git_override",
    "git_repository",
    "http_archive",
    "http_file",
    "http_jar",
    "new_git_repository",
)
_FETCH_CALL = re.compile(
    r"^[^#\n]*?\b(" + "|".join(_FETCH_RULES) + r")\(", re.MULTILINE
)

# The fetch rules that gen_sbom.py reads, per file. A rule anywhere else, or a
# different count in one of these files, fails the drift check.
_KNOWN_FETCH_CALLS = {
    "MODULE.bazel": {"archive_override": 1, "git_override": 2, "http_file": 2},
    "third_party/ast1060_pac.bzl": {"git_repository": 1, "http_archive": 1},
    "third_party/caliptra/extensions.bzl": {"git_repository": 2},
    "third_party/hsm/extensions.bzl": {"http_archive": 1},
    "third_party/qemu/extensions.bzl": {"http_archive": 1},
}

# Keys of CALIPTRA_VERSIONS. The cfi and dpe repos are listed through the
# git crates in Cargo.lock and ureg through its git_override, so only the two
# git_repository pins are listed from this file.
_CALIPTRA_KEYS = {
    "caliptra_cfi",
    "caliptra_dpe",
    "caliptra_mcu_sw",
    "caliptra_sw",
    "release_tag",
    "ureg",
}


def check_fetch_calls(files: dict[str, str]) -> None:
    """Fails if a fetch rule is used in a file this script does not read."""
    found = {}
    for path, text in files.items():
        counts = collections.Counter(_FETCH_CALL.findall(text))
        if counts:
            found[path] = dict(counts)
    problems = [
        f"{path}: found {found.get(path, {})}, expected "
        f"{_KNOWN_FETCH_CALLS.get(path, {})}"
        for path in sorted(found.keys() | _KNOWN_FETCH_CALLS.keys())
        if found.get(path) != _KNOWN_FETCH_CALLS.get(path)
    ]
    if problems:
        raise ValueError(
            "fetch rules changed; read the new pins in gen_sbom.py and update "
            "_KNOWN_FETCH_CALLS: " + "; ".join(problems)
        )


def _fetch_scan_files(repo_root: Path) -> dict[str, str]:
    """The tracked Starlark files that can declare external repositories."""
    try:
        listing = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(
            f"cannot list files with git ({exc}); use --skip-drift-check "
            "outside a git checkout"
        )
    files = {}
    for name in listing.split("\0"):
        if "testdata" in name:
            continue
        if name.endswith(".bzl") or Path(name).name == "MODULE.bazel":
            files[name] = (repo_root / name).read_text()
    return files


def _call_bodies(text: str, rule: str) -> list[str]:
    """The text between the parentheses of every `rule(...)` call."""
    bodies = []
    for match in re.finditer(rf"^[^#\n]*?\b{rule}\(", text, re.MULTILINE):
        start = i = match.end()
        depth, quote_char = 1, None
        while i < len(text) and depth:
            char = text[i]
            if quote_char:
                if char == "\\":
                    i += 1
                elif char == quote_char:
                    quote_char = None
            elif char in "\"'":
                quote_char = char
            elif char == "#":
                i = text.find("\n", i)
                if i == -1:
                    break
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            i += 1
        if depth:
            raise ValueError(f"unbalanced parentheses in a {rule}() call")
        bodies.append(text[start : i - 1])
    return bodies


def _fields(body: str) -> dict[str, str]:
    """The `key = "value"` fields of a call body."""
    return dict(re.findall(r'\b(\w+)\s*=\s*"([^"]*)"', body))


def _strings(body: str, key: str) -> list[str]:
    """The strings of a `key = [...]` list in a call body."""
    match = re.search(rf"\b{key}\s*=\s*\[(.*?)\]", body, re.DOTALL)
    return re.findall(r'"([^"]+)"', match.group(1)) if match else []


def _require(fields: dict[str, str], *keys: str, where: str) -> None:
    missing = [k for k in keys if k not in fields]
    if missing:
        raise ValueError(f"{where} has no {missing}; has the format changed?")


def _git_purl(remote: str, name: str, commit: str) -> str:
    match = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", remote)
    if match:
        owner, repo = match.group(1).lower(), match.group(2).lower()
        return f"pkg:github/{owner}/{repo}@{commit}"
    return f"pkg:generic/{name}@{commit}"


def _git_package(
    name: str, remote: str, commit: str, comment: str | None = None
) -> Package:
    return Package(
        name=name,
        version=commit,
        purl=_git_purl(remote, name, commit),
        download_location=f"git+{remote}@{commit}",
        comment=comment,
    )


def _archive_package(
    name: str, version: str, url: str, sha256: str, comment: str | None = None
) -> Package:
    return Package(
        name=name,
        version=version,
        purl=f"pkg:generic/{name}@{quote(version, safe='')}",
        download_location=url,
        sha256=sha256,
        comment=comment,
    )


def _patch_comment(labels: list[str], repo_root: Path | None) -> str | None:
    """Names and hashes the patch files that Bazel applies to a repository."""
    if not labels:
        return None
    parts = []
    for label in labels:
        path = label.lstrip("/").replace(":", "/")
        digest = "unknown"
        if repo_root is not None:
            digest = hashlib.sha256((repo_root / path).read_bytes()).hexdigest()
        parts.append(f"{path} (sha256 {digest})")
    return "Local patches applied: " + "; ".join(parts)


def _tag_from_url(url: str) -> str | None:
    match = re.search(r"/download/([^/]+)/", url)
    return match.group(1) if match else None


def module_pins(module_text: str, repo_root: Path | None) -> list[Package]:
    """The overrides and `http_file` repos declared in MODULE.bazel."""
    packages = []
    for body in _call_bodies(module_text, "git_override"):
        fields = _fields(body)
        _require(fields, "module_name", "commit", "remote", where="git_override")
        packages.append(
            _git_package(
                fields["module_name"],
                fields["remote"],
                fields["commit"],
                _patch_comment(_strings(body, "patches"), repo_root),
            )
        )
    for body in _call_bodies(module_text, "archive_override"):
        fields = _fields(body)
        _require(fields, "module_name", "integrity", "url", where="archive_override")
        algorithm, _, encoded = fields["integrity"].partition("-")
        if algorithm != "sha256":
            raise ValueError(f"unsupported integrity: {fields['integrity']}")
        packages.append(
            _archive_package(
                fields["module_name"].replace("_", "-"),
                _tag_from_url(fields["url"]) or fields["module_name"],
                fields["url"],
                base64.b64decode(encoded).hex(),
            )
        )
    for body in _call_bodies(module_text, "http_file"):
        fields = _fields(body)
        _require(fields, "name", "sha256", where="http_file")
        urls = _strings(body, "urls")
        if not urls:
            raise ValueError(f"http_file {fields['name']} has no urls")
        commit = re.search(r"[0-9a-f]{40}", urls[0])
        packages.append(
            _archive_package(
                fields["name"],
                commit.group(0) if commit else fields["sha256"][:12],
                urls[0],
                fields["sha256"],
            )
        )
    return packages


def ast1060_pac_pins(bzl_text: str) -> list[Package]:
    """The AST1060 PAC and the vcell crate it needs."""
    packages = []
    for body in _call_bodies(bzl_text, "git_repository"):
        fields = _fields(body)
        _require(fields, "remote", "commit", where="ast1060_pac git_repository")
        packages.append(_git_package("ast1060-pac", fields["remote"], fields["commit"]))
    for body in _call_bodies(bzl_text, "http_archive"):
        fields = _fields(body)
        _require(fields, "sha256", where="vcell http_archive")
        match = re.search(r"crates/vcell/([^/]+)/download", body)
        if not match:
            raise ValueError("cannot find the vcell version in ast1060_pac.bzl")
        version = match.group(1)
        packages.append(
            Package(
                name="vcell",
                version=version,
                purl=_cargo_purl("vcell", version),
                download_location=_crates_io_download("vcell", version),
                sha256=fields["sha256"],
            )
        )
    return packages


def caliptra_pins(
    extensions_text: str, versions_text: str, repo_root: Path | None
) -> list[Package]:
    """The caliptra-sw and caliptra-mcu-sw repos at the commits in versions.bzl."""
    versions = dict(re.findall(r'"(\w+)":\s*"([^"]*)"', versions_text))
    unknown = versions.keys() - _CALIPTRA_KEYS
    if unknown:
        raise ValueError(
            f"new keys in CALIPTRA_VERSIONS: {sorted(unknown)}; decide "
            "whether gen_sbom.py lists them"
        )
    packages = []
    for body in _call_bodies(extensions_text, "git_repository"):
        fields = _fields(body)
        _require(fields, "remote", where="caliptra git_repository")
        key = re.search(r'CALIPTRA_VERSIONS\["(\w+)"\]', body)
        if not key or key.group(1) not in versions:
            raise ValueError("caliptra git_repository has no pinned commit")
        packages.append(
            _git_package(
                fields["remote"].rstrip("/").rsplit("/", 1)[-1],
                fields["remote"],
                versions[key.group(1)],
                _patch_comment(_strings(body, "patches"), repo_root),
            )
        )
    return packages


def hsm_pin(bzl_text: str) -> list[Package]:
    """The Cloud KMS PKCS#11 library."""
    packages = []
    for body in _call_bodies(bzl_text, "http_archive"):
        fields = _fields(body)
        _require(fields, "name", "url", "sha256", where="hsm http_archive")
        packages.append(
            _archive_package(
                fields["name"],
                _tag_from_url(fields["url"]) or fields["name"],
                fields["url"],
                fields["sha256"],
            )
        )
    return packages


def qemu_pin(bzl_text: str) -> list[Package]:
    """The prebuilt lowRISC QEMU, whose URL the extension assembles."""
    version = re.search(r'QEMU_VERSION\s*=\s*"([^"]+)"', bzl_text)
    base = re.search(r'"(https://[^"]+/releases/download)"', bzl_text)
    template = re.search(r'"(qemu-[^"]*\{\}[^"]*)"', bzl_text)
    if not (version and base and template):
        raise ValueError("cannot read the QEMU version and URL pieces")
    url = "/".join(
        [base.group(1), version.group(1), template.group(1).format(version.group(1))]
    )
    packages = []
    for body in _call_bodies(bzl_text, "http_archive"):
        fields = _fields(body)
        _require(fields, "sha256", where="qemu http_archive")
        packages.append(
            _archive_package("qemu-opentitan", version.group(1), url, fields["sha256"])
        )
    return packages


def python_pins(requirements_text: str) -> list[Package]:
    """The packages pinned with hashes in a pip-compile requirements file."""
    packages = []
    current: dict | None = None
    for line in requirements_text.splitlines():
        pin = re.match(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", line)
        digest = re.search(r"--hash=sha256:([0-9a-f]+)", line)
        if pin:
            current = {"name": pin.group(1), "version": pin.group(2), "hashes": []}
            packages.append(current)
        elif digest and current:
            current["hashes"].append(digest.group(1))
    return [
        Package(
            name=p["name"],
            version=p["version"],
            purl=f"pkg:pypi/{p['name'].lower()}@{p['version']}",
            download_location=(f"https://pypi.org/project/{p['name']}/{p['version']}/"),
            comment=(
                f"Pinned with {len(p['hashes'])} allowed hashes: "
                + ", ".join(p["hashes"])
            ),
        )
        for p in packages
    ]


def vendored_opentitan(markdown_text: str) -> list[Package]:
    """The OpenTitan commit that the vendored constants were extracted from."""
    match = re.search(r"Upstream commit:\*\*\s*`([0-9a-f]{40})`", markdown_text)
    if not match:
        raise ValueError("no upstream commit in VENDORED_FROM.md")
    return [
        _git_package(
            "opentitan",
            "https://github.com/lowRISC/opentitan",
            match.group(1),
            "Constants extracted into third_party/opentitan_rtl; not a Bazel "
            "dependency.",
        )
    ]


def pin_packages(repo_root: Path) -> list[Package]:
    """The dependencies pinned outside the lockfiles, read from `repo_root`."""

    def read(path: str) -> str:
        return (repo_root / path).read_text()

    return (
        module_pins(read("MODULE.bazel"), repo_root)
        + ast1060_pac_pins(read("third_party/ast1060_pac.bzl"))
        + caliptra_pins(
            read("third_party/caliptra/extensions.bzl"),
            read("third_party/caliptra/versions.bzl"),
            repo_root,
        )
        + hsm_pin(read("third_party/hsm/extensions.bzl"))
        + qemu_pin(read("third_party/qemu/extensions.bzl"))
        + python_pins(read("third_party/qemu/requirements.txt"))
        + vendored_opentitan(read("third_party/opentitan_rtl/VENDORED_FROM.md"))
    )


def collect_packages(
    cargo_lock_texts: list[str],
    module_lock_text: str,
    pins: list[Package] | None = None,
) -> list[Package]:
    """All packages once each, sorted by name, version and source."""
    packages = crates_from_cargo_locks(cargo_lock_texts)
    packages += bazel_modules_from_lock(module_lock_text)
    packages += pins or []
    unique = {(p.name, p.version, p.purl, p.download_location): p for p in packages}
    if not unique:
        raise ValueError("no packages found")
    return [unique[key] for key in sorted(unique)]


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
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root, for the pinned dependencies and patch hashes.",
    )
    parser.add_argument(
        "--skip-drift-check",
        action="store_true",
        help="Do not scan the tracked files for unknown fetch rules (needs git).",
    )
    parser.add_argument("--name", default="openprot", help="Root package name.")
    parser.add_argument("--commit", required=True, help="Released commit SHA.")
    parser.add_argument("--created", required=True, help="Commit time, ISO 8601.")
    parser.add_argument("--repo-url", default=_DEFAULT_REPO_URL)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        if not args.skip_drift_check:
            check_fetch_calls(_fetch_scan_files(args.repo_root))
        packages = collect_packages(
            [path.read_text() for path in args.cargo_lock],
            args.module_lock.read_text(),
            pin_packages(args.repo_root),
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
