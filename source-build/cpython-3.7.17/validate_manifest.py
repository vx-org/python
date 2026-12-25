"""Offline contract validator for the CPython 3.7.17 source-build manifest.

Compatible with Python 3.7+ using only the standard library. Never executes
package.py and never fetches or extracts archives.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
HEX40_RE = re.compile(r"^[a-f0-9]{40}$")
WINDOWS_PATH_RE = re.compile(r"(?i)(?<![a-z0-9])[a-z]:[\\/]|\\\\[^\\\s]+\\[^\\\s]+")
URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"']+")
SIGNED_QUERY_KEYS = {
    "sig", "signature", "token", "access_token", "auth", "authorization",
    "credential", "jwt", "policy", "key-pair-id", "api_key", "apikey",
}
FORBIDDEN_WINDOWS_DEPS = {"bdb", "readline", "gettext", "openssl-bin"}
HISTORICAL_VERSION = "3.7.9"


class ManifestError(ValueError):
    """Raised when the CPython 3.7.17 source-build contract is violated."""


def sha256_file(path: Path) -> str:
    """Compute a lowercase SHA-256 digest without relying on Python 3.11 APIs."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def no_duplicate_keys(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("JSON contains a duplicate object key: {0}".format(key))
        result[key] = value
    return result


def read_json(path: Path) -> Dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)
    if not isinstance(data, dict):
        raise ManifestError("manifest root must be a JSON object")
    return data


def validate_https_url(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError("{0} must be a non-empty HTTPS URL".format(label))
    parsed = urllib.parse.urlsplit(value)
    valid = (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and not parsed.fragment
        and "\\" not in value
        and not any(ch.isspace() or ord(ch) < 32 for ch in value)
    )
    if not valid:
        raise ManifestError("{0} must be a clean HTTPS URL without credentials or fragments".format(label))
    keys = {k.casefold() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}
    if (keys & SIGNED_QUERY_KEYS) or any(k.startswith(("x-amz-", "x-goog-")) for k in keys):
        raise ManifestError("{0} must not contain temporary or signed query parameters".format(label))
    return value


def scan_public_json(value: object, label: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            scan_public_json(key, label)
            scan_public_json(item, label)
    elif isinstance(value, list):
        for item in value:
            scan_public_json(item, label)
    elif isinstance(value, str):
        if WINDOWS_PATH_RE.search(value):
            raise ManifestError("public JSON contains a Windows local path: {0}".format(label))
        for match in URL_IN_TEXT_RE.finditer(value):
            validate_https_url(match.group(), label)


def safe_flat_name(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or "/" in value or "\\" in value or ":" in value:
        raise ManifestError("{0} must be a flat archive filename".format(label))
    if value in {".", ".."} or value.endswith((" ", ".")):
        raise ManifestError("{0} is not a safe portable filename".format(label))
    return value


def safe_relative_posix(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ManifestError("{0} must be a portable relative POSIX path".format(label))
    parsed = PurePosixPath(value)
    if parsed.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        raise ManifestError("{0} must stay inside its root".format(label))
    return value


def validate_pin(sha256_value: object, size_value: object, label: str) -> None:
    if not isinstance(sha256_value, str) or not HEX64_RE.match(sha256_value):
        raise ManifestError("{0} requires a lowercase 64-hex SHA-256 pin".format(label))
    if type(size_value) is not int or size_value <= 0:
        raise ManifestError("{0} requires a positive integer byte size".format(label))


def validate_package_py(path: Path, expected_version: str) -> None:
    """AST-validate package.py without executing it."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path), feature_version=(3, 7))
    assignments: Dict[str, object] = {}
    commands_body: Optional[ast.FunctionDef] = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            key = node.targets[0].id
            if key in assignments:
                raise ManifestError("package.py contains duplicate assignment: {0}".format(key))
            assignments[key] = ast.literal_eval(node.value)
        elif isinstance(node, ast.FunctionDef) and node.name == "commands":
            commands_body = node
    if assignments.get("name") != "python":
        raise ManifestError("package.py must declare name = 'python'")
    if assignments.get("version") != expected_version:
        raise ManifestError("package.py version must match manifest runtime version")
    if assignments.get("version") == HISTORICAL_VERSION:
        raise ManifestError("source-build package.py must not reuse historical version 3.7.9")
    if assignments.get("variants") != [["platform-windows", "arch-x86_64"]]:
        raise ManifestError("source-build package.py must declare only windows/x86_64 variant")
    if commands_body is None:
        raise ManifestError("package.py must define commands()")
    commands_source = ast.dump(commands_body)
    if "PYTHONHOME" in source or "PYTHONPATH" in source:
        raise ManifestError("package.py must not set PYTHONHOME or PYTHONPATH")
    if "PATH" not in commands_source:
        raise ManifestError("package.py commands() must configure PATH")


def validate_manifest(
    manifest_path: Path,
    package_py_path: Optional[Path] = None,
    sources_dir: Optional[Path] = None,
    repo_root: Optional[Path] = None,
) -> Dict[str, object]:
    manifest = read_json(manifest_path)
    scan_public_json(manifest, manifest_path.name)

    schema_version = manifest.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise ManifestError("schema_version must be integer 1")
    build_revision = manifest.get("build_revision")
    if type(build_revision) is not int or build_revision < 1:
        raise ManifestError("build_revision must be a positive integer")
    if manifest.get("distribution_status") != "recipe-only-not-distributed":
        raise ManifestError("distribution_status must remain 'recipe-only-not-distributed' until license audit closes")
    if manifest.get("upstream_security_maintenance") != "none-eol":
        raise ManifestError("upstream_security_maintenance must explicitly declare 'none-eol'")

    runtime = manifest.get("runtime")
    if not isinstance(runtime, dict):
        raise ManifestError("runtime section must be an object")
    version = runtime.get("version")
    if not isinstance(version, str) or not version.startswith("3.7."):
        raise ManifestError("runtime.version must be a CPython 3.7.x version")
    if version == HISTORICAL_VERSION:
        raise ManifestError("source-build manifest must remain separate from historical 3.7.9")
    git_commit = runtime.get("git_commit")
    if not isinstance(git_commit, str) or not HEX40_RE.match(git_commit):
        raise ManifestError("runtime.git_commit must be a 40-hex SHA")
    safe_flat_name(runtime.get("archive_name"), "runtime.archive_name")
    validate_https_url(runtime.get("source_url"), "runtime.source_url")
    validate_pin(runtime.get("sha256"), runtime.get("size"), "runtime")
    if not runtime.get("digest_origin"):
        raise ManifestError("runtime.digest_origin is required")

    toolchain = manifest.get("toolchain")
    if not isinstance(toolchain, dict):
        raise ManifestError("toolchain section must be an object")
    if (toolchain.get("platform"), toolchain.get("arch"), toolchain.get("triple")) != (
        "windows",
        "x86_64",
        "x86_64-pc-windows-msvc",
    ):
        raise ManifestError("initial source-build target must be x86_64-pc-windows-msvc")

    patches = manifest.get("patches")
    if not isinstance(patches, list):
        raise ManifestError("patches must be a list")
    for idx, patch in enumerate(patches):
        if not isinstance(patch, dict):
            raise ManifestError("patches[{0}] must be an object".format(idx))
        safe_relative_posix(patch.get("path"), "patches[{0}].path".format(idx))
        if not isinstance(patch.get("sha256"), str) or not HEX64_RE.match(patch["sha256"]):
            raise ManifestError("patches[{0}].sha256 must be a lowercase 64-hex pin".format(idx))

    deps = manifest.get("dependencies")
    if not isinstance(deps, list) or not deps:
        raise ManifestError("dependencies must be a non-empty list")
    seen_names = set()
    seen_archives = set()
    seen_externals = set()
    for dep in deps:
        if not isinstance(dep, dict):
            raise ManifestError("dependency entry must be an object")
        name = dep.get("name")
        if not isinstance(name, str) or not name:
            raise ManifestError("dependency name must be a non-empty string")
        lower_name = name.casefold()
        if lower_name in FORBIDDEN_WINDOWS_DEPS:
            raise ManifestError("forbidden dependency in Windows source closure: {0}".format(name))
        if lower_name in seen_names:
            raise ManifestError("duplicate dependency name: {0}".format(name))
        seen_names.add(lower_name)
        archive_name = safe_flat_name(dep.get("archive_name"), "dependency {0} archive_name".format(name))
        if archive_name.casefold() in seen_archives:
            raise ManifestError("duplicate dependency archive_name: {0}".format(archive_name))
        seen_archives.add(archive_name.casefold())
        commit = dep.get("git_commit")
        if not isinstance(commit, str) or not HEX40_RE.match(commit):
            raise ManifestError("dependency {0} requires a 40-hex git_commit".format(name))
        validate_https_url(dep.get("source_url"), "dependency {0} source_url".format(name))
        validate_pin(dep.get("sha256"), dep.get("size"), "dependency {0}".format(name))
        if not dep.get("license") or not dep.get("digest_origin"):
            raise ManifestError("dependency {0} requires license and digest_origin".format(name))
        externals_dir_name = safe_flat_name(
            dep.get("externals_dir_name"),
            "dependency {0} externals_dir_name".format(name),
        )
        if externals_dir_name.casefold() in seen_externals:
            raise ManifestError("duplicate dependency externals_dir_name: {0}".format(externals_dir_name))
        seen_externals.add(externals_dir_name.casefold())
        license_files = dep.get("license_files", [])
        if not isinstance(license_files, list):
            raise ManifestError("dependency {0} license_files must be a list".format(name))
        seen_licenses = set()
        for idx, rel_license in enumerate(license_files):
            rel = safe_relative_posix(rel_license, "dependency {0} license_files[{1}]".format(name, idx))
            if rel.casefold() in seen_licenses:
                raise ManifestError("duplicate license file in dependency {0}: {1}".format(name, rel))
            seen_licenses.add(rel.casefold())

    rez = manifest.get("rez_contract")
    if not isinstance(rez, dict):
        raise ManifestError("rez_contract section must be an object")
    if rez.get("package_version") != version or rez.get("build_revision") != build_revision:
        raise ManifestError("rez_contract version/build_revision must match manifest identity")
    if rez.get("variants") != [["platform-windows", "arch-x86_64"]]:
        raise ManifestError("rez_contract variants must list only windows/x86_64")
    if "PYTHONHOME" in str(rez.get("path_entries")) or "PYTHONPATH" in str(rez.get("path_entries")):
        raise ManifestError("rez_contract path_entries must not reference PYTHONHOME/PYTHONPATH")

    if package_py_path is not None:
        validate_package_py(package_py_path, version)

    verified_archives = 0
    if sources_dir is not None:
        entries = [runtime] + deps
        for entry in entries:
            archive_path = sources_dir / str(entry["archive_name"])
            if not archive_path.is_file() or archive_path.is_symlink():
                raise ManifestError("missing or non-regular source archive: {0}".format(entry["archive_name"]))
            if archive_path.stat().st_size != entry["size"]:
                raise ManifestError("size mismatch for source archive: {0}".format(entry["archive_name"]))
            if sha256_file(archive_path) != entry["sha256"]:
                raise ManifestError("SHA-256 mismatch for source archive: {0}".format(entry["archive_name"]))
            verified_archives += 1

    if repo_root is not None:
        historical_recipe = read_json(repo_root / "recipe.json")
        if historical_recipe.get("version") != HISTORICAL_VERSION:
            raise ManifestError("historical recipe.json version unexpectedly changed")
        manifest_resolved = manifest_path.resolve()
        if (repo_root / "metadata").resolve() in manifest_resolved.parents:
            raise ManifestError("source-build manifest must not be placed inside historical metadata/")

    return {
        "status": "valid-source-build-contract",
        "artifact_id": manifest.get("artifact_id"),
        "runtime_version": version,
        "build_revision": build_revision,
        "distribution_status": manifest.get("distribution_status"),
        "dependencies": len(deps),
        "verified_archives": verified_archives,
        "historical_3_7_9_untouched": repo_root is not None,
    }


def main() -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=here / "build-manifest.json")
    parser.add_argument("--package-py", type=Path, default=here / "package.py")
    parser.add_argument("--sources-dir", type=Path)
    parser.add_argument("--repo-root", type=Path)
    args = parser.parse_args()
    report = validate_manifest(
        args.manifest.resolve(),
        args.package_py.resolve() if args.package_py else None,
        args.sources_dir.resolve() if args.sources_dir else None,
        args.repo_root.resolve() if args.repo_root else None,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ManifestError, OSError, ValueError, KeyError, TypeError) as exc:
        raise SystemExit("manifest validation failed ({0}): {1}".format(type(exc).__name__, exc))
