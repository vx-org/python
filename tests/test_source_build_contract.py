"""Offline contract tests for the CPython 3.7.17 Windows source-build path."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_BUILD_DIR = REPO_ROOT / "source-build" / "cpython-3.7.17"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


validate_mod = _load_module("validate_manifest", SOURCE_BUILD_DIR / "validate_manifest.py")
build_mod = _load_module("build_windows", SOURCE_BUILD_DIR / "build_windows.py")
verify_mod = _load_module("verify_runtime", SOURCE_BUILD_DIR / "verify_runtime.py")


class SourceBuildContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _load_real_manifest(self):
        return json.loads((SOURCE_BUILD_DIR / "build-manifest.json").read_text(encoding="utf-8"))

    def _write_manifest(self, data):
        path = self.root / "build-manifest.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_real_manifest_and_package_py_pass_contract(self):
        report = validate_mod.validate_manifest(
            SOURCE_BUILD_DIR / "build-manifest.json",
            package_py_path=SOURCE_BUILD_DIR / "package.py",
            repo_root=REPO_ROOT,
        )
        self.assertEqual(report["status"], "valid-source-build-contract")
        self.assertEqual(report["runtime_version"], "3.7.17")
        self.assertEqual(report["distribution_status"], "recipe-only-not-distributed")
        self.assertTrue(report["historical_3_7_9_untouched"])

    def test_all_new_python_files_parse_as_python_3_7(self):
        files = [
            SOURCE_BUILD_DIR / "validate_manifest.py",
            SOURCE_BUILD_DIR / "build_windows.py",
            SOURCE_BUILD_DIR / "verify_runtime.py",
            SOURCE_BUILD_DIR / "package.py",
            Path(__file__).resolve(),
        ]
        for path in files:
            with self.subTest(file=path.name):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 7))

    def test_rejects_historical_version_collision_and_premature_publish(self):
        data = self._load_real_manifest()
        bad_version = copy.deepcopy(data)
        bad_version["runtime"]["version"] = "3.7.9"
        with self.assertRaisesRegex(validate_mod.ManifestError, "3.7.9"):
            validate_mod.validate_manifest(self._write_manifest(bad_version))

        bad_status = copy.deepcopy(data)
        bad_status["distribution_status"] = "published"
        with self.assertRaisesRegex(validate_mod.ManifestError, "recipe-only-not-distributed"):
            validate_mod.validate_manifest(self._write_manifest(bad_status))

        bad_eol = copy.deepcopy(data)
        bad_eol["upstream_security_maintenance"] = "supported"
        with self.assertRaisesRegex(validate_mod.ManifestError, "none-eol"):
            validate_mod.validate_manifest(self._write_manifest(bad_eol))

    def test_rejects_forbidden_dependencies_and_local_paths(self):
        data = self._load_real_manifest()
        for name in ("bdb", "readline", "gettext", "openssl-bin"):
            mutated = copy.deepcopy(data)
            mutated["dependencies"].append(
                {
                    "name": name,
                    "version": "1.0",
                    "externals_dir_name": name,
                    "git_commit": "a" * 40,
                    "archive_name": "{0}.tar.gz".format(name),
                    "source_url": "https://example.org/{0}.tar.gz".format(name),
                    "sha256": "0" * 64,
                    "size": 100,
                    "digest_origin": "test",
                    "license": "test",
                }
            )
            with self.subTest(dep=name), self.assertRaisesRegex(validate_mod.ManifestError, "forbidden dependency"):
                validate_mod.validate_manifest(self._write_manifest(mutated))

        leaked = copy.deepcopy(data)
        leaked["reproducibility_notes"].append(r"Built in C:\Users\dev\python")
        with self.assertRaisesRegex(validate_mod.ManifestError, "Windows local path"):
            validate_mod.validate_manifest(self._write_manifest(leaked))

        signed = copy.deepcopy(data)
        signed["runtime"]["source_url"] = "https://example.org/py.tar.xz?X-Amz-Signature=secret"
        with self.assertRaisesRegex(validate_mod.ManifestError, "signed query"):
            validate_mod.validate_manifest(self._write_manifest(signed))

    def test_rejects_duplicate_json_keys(self):
        path = self.root / "dup.json"
        path.write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
        with self.assertRaisesRegex(validate_mod.ManifestError, "duplicate"):
            validate_mod.read_json(path)

    def test_sources_dir_verification_checks_exact_bytes(self):
        data = self._load_real_manifest()
        payload = b"pinned source bytes"
        digest = hashlib.sha256(payload).hexdigest()
        data["runtime"]["sha256"] = digest
        data["runtime"]["size"] = len(payload)
        data["dependencies"] = [data["dependencies"][0]]
        data["dependencies"][0]["sha256"] = digest
        data["dependencies"][0]["size"] = len(payload)
        manifest_path = self._write_manifest(data)
        sources_dir = self.root / "sources"
        sources_dir.mkdir()
        (sources_dir / data["runtime"]["archive_name"]).write_bytes(payload)
        (sources_dir / data["dependencies"][0]["archive_name"]).write_bytes(payload)
        report = validate_mod.validate_manifest(manifest_path, sources_dir=sources_dir)
        self.assertEqual(report["verified_archives"], 2)

        (sources_dir / data["runtime"]["archive_name"]).write_bytes(b"corrupted")
        with self.assertRaisesRegex(validate_mod.ManifestError, "mismatch"):
            validate_mod.validate_manifest(manifest_path, sources_dir=sources_dir)

    def test_package_py_rejects_pythonhome_and_extra_variants(self):
        bad_env = self.root / "package.py"
        bad_env.write_text(
            'name = "python"\nversion = "3.7.17"\nvariants = [["platform-windows", "arch-x86_64"]]\n'
            'def commands():\n    env.PYTHONHOME = "{root}"\n    env.PATH.prepend("{root}")\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(validate_mod.ManifestError, "PYTHONHOME"):
            validate_mod.validate_package_py(bad_env, "3.7.17")

        bad_variant = self.root / "package_var.py"
        bad_variant.write_text(
            'name = "python"\nversion = "3.7.17"\n'
            'variants = [["platform-windows", "arch-x86_64"], ["platform-linux", "arch-x86_64"]]\n'
            'def commands():\n    env.PATH.prepend("{root}/payload/install")\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(validate_mod.ManifestError, "only windows/x86_64"):
            validate_mod.validate_package_py(bad_variant, "3.7.17")

    def test_safe_extract_tar_accepts_regular_and_rejects_traversal_and_symlinks(self):
        good = self.root / "good.tar.gz"
        with tarfile.open(good, "w:gz") as archive:
            data = b"hello"
            info = tarfile.TarInfo("pkg-1.0/README")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        extracted = build_mod.safe_extract_tar(good, self.root / "out")
        self.assertEqual((extracted / "README").read_bytes(), b"hello")

        traversal = self.root / "traversal.tar.gz"
        with tarfile.open(traversal, "w:gz") as archive:
            info = tarfile.TarInfo("../escape.txt")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        with self.assertRaisesRegex(validate_mod.ManifestError, "escapes"):
            build_mod.safe_extract_tar(traversal, self.root / "out_bad")

        symlink = self.root / "symlink.tar.gz"
        with tarfile.open(symlink, "w:gz") as archive:
            info = tarfile.TarInfo("pkg-1.0/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        with self.assertRaisesRegex(validate_mod.ManifestError, "not a regular"):
            build_mod.safe_extract_tar(symlink, self.root / "out_sym")

    def test_dry_run_plan_and_deterministic_sha256sums(self):
        plan = build_mod.run_build(
            SOURCE_BUILD_DIR / "build-manifest.json",
            SOURCE_BUILD_DIR / "package.py",
            self.root / "work",
            self.root / "stage",
            with_openssl=True,
            fetch_only=False,
            dry_run=True,
        )
        self.assertEqual(plan["mode"], "dry-run")
        self.assertFalse(plan["will_modify_historical_3_7_9"])
        self.assertFalse(plan["will_publish_binaries"])
        self.assertIn("Python-3.7.17.tar.xz", plan["archives_to_fetch"])

        sample = self.root / "sample"
        (sample / "b").mkdir(parents=True)
        (sample / "a.txt").write_bytes(b"a")
        (sample / "b" / "c.txt").write_bytes(b"c")
        sums = sample / "sha256sums.txt"
        count = build_mod.write_sha256sums(sample, sums)
        self.assertEqual(count, 2)
        raw = sums.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        lines = raw.decode("ascii").strip().split("\n")
        self.assertTrue(lines[0].endswith("  a.txt"))
        self.assertTrue(lines[1].endswith("  b/c.txt"))

    def test_toml_quoted_key_and_preserve_unrelated_fixture(self):
        result = verify_mod.run_toml_fixture_check()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["servers_found"], ["unrelated", "quoted.server", "blender"])

    def test_verify_interpreter_runs_toml_fixture_in_target_subprocess(self):
        fake_python = self.root / "python.exe"
        fake_python.write_bytes(b"")
        calls = []

        def fake_check_output(cmd, env=None, universal_newlines=None):
            calls.append((cmd, env))
            if "-c" in cmd:
                return json.dumps({
                    "version": "3.7.17",
                    "openssl_version": None,
                    "sqlite_version": "3.31.1",
                    "venv_ok": True,
                    "relocation_ok": True,
                })
            if "--toml-fixture-only" in cmd:
                return json.dumps({
                    "toml_fixture": {"status": "ok", "servers_found": ["unrelated", "quoted.server", "blender"]}
                })
            raise AssertionError("unexpected command: {0}".format(cmd))

        with mock.patch.object(verify_mod.subprocess, "check_output", side_effect=fake_check_output):
            report = verify_mod.verify_interpreter(fake_python, expect_ssl=False, check_native_ext=False)
        self.assertEqual(report["status"], "VX_PYTHON_3717_SOURCE_SMOKE_OK")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][0][0], str(fake_python))
        self.assertIn("--toml-fixture-only", calls[1][0])

    def test_native_extension_check_fails_when_vcvars_missing(self):
        fake_python = self.root / "python.exe"
        fake_python.write_bytes(b"")
        missing = self.root / "missing-vcvars64.bat"
        with mock.patch.object(verify_mod, "find_vcvars64", return_value=missing):
            with self.assertRaisesRegex(FileNotFoundError, "vcvars64.bat not found"):
                verify_mod.run_native_extension_check(fake_python, {})

    def test_format_cmd_args_handles_spaces_and_trailing_backslashes(self):
        rendered = build_mod.format_cmd_args([
            r"C:\Program Files\MSBuild\MSBuild.exe",
            r"/p:ExternalsDir=C:\My Work\src\externals\\",
            r"/p:Other=C:\Space Dir\\",
            "/p:NoSpace=ok",
        ])
        self.assertIn(r'"C:\Program Files\MSBuild\MSBuild.exe"', rendered)
        self.assertIn(r'/p:ExternalsDir="C:\My Work\src\externals\\\\"', rendered)
        self.assertIn(r'/p:Other="C:\Space Dir\\\\"', rendered)
        self.assertIn("/p:NoSpace=ok", rendered)
        # Ensure single trailing backslash is doubled so \" never escapes the quote.
        single = build_mod.format_cmd_args(["/p:ExternalsDir=C:\\My Work\\externals\\"])
        self.assertEqual(single, '/p:ExternalsDir="C:\\My Work\\externals\\\\"')

    def test_build_repro_env_and_plan_include_flags(self):
        self.assertEqual(build_mod.build_repro_env(["/Brepro"]), {"CL": "/Brepro", "_LINK_": "/Brepro"})
        self.assertEqual(build_mod.build_repro_env([]), {})
        plan = build_mod.run_build(
            SOURCE_BUILD_DIR / "build-manifest.json",
            SOURCE_BUILD_DIR / "package.py",
            self.root / "work",
            self.root / "stage",
            with_openssl=False,
            fetch_only=False,
            dry_run=True,
        )
        self.assertEqual(plan["reproducibility_flags"], ["/Brepro"])

    def test_run_with_vcvars_adds_extra_path_and_env(self):
        perl_dir = self.root / "Strawberry" / "perl" / "bin"
        perl_dir.mkdir(parents=True)
        captured = {}

        def fake_run(cmd, check=None, cwd=None, env=None):
            captured["env"] = env
            captured["batch"] = Path(cmd[-1]).read_text(encoding="utf-8")

        with mock.patch.object(build_mod.subprocess, "run", side_effect=fake_run):
            build_mod.run_with_vcvars(
                self.root / "vcvars64.bat",
                ["msbuild.exe", "/p:ExternalsDir=C:\\My Work\\externals"],
                cwd=self.root,
                extra_path_entries=[perl_dir],
                extra_env={"CL": "/Brepro", "_LINK_": "/Brepro"},
            )
        self.assertTrue(captured["env"]["PATH"].startswith(str(perl_dir)))
        self.assertEqual(captured["env"]["CL"], "/Brepro")
        self.assertEqual(captured["env"]["_LINK_"], "/Brepro")
        self.assertIn('/p:ExternalsDir="C:\\My Work\\externals"', captured["batch"])

    def _create_fake_build_tree(self, manifest, *, with_openssl: bool):
        src = self.root / "cpython"
        ext = src / "externals"
        out = src / "PCbuild" / "amd64"
        out.mkdir(parents=True)
        (src / "Lib").mkdir(parents=True)
        (src / "Lib" / "os.py").write_text("# os\n", encoding="utf-8")
        (src / "Include").mkdir(parents=True)
        (src / "Include" / "Python.h").write_text("/* h */\n", encoding="utf-8")
        (src / "PC").mkdir(parents=True)
        (src / "PC" / "pyconfig.h").write_text("/* cfg */\n", encoding="utf-8")
        (src / "LICENSE").write_text("PSF\n", encoding="utf-8")
        for name in (
            "python.exe",
            "pythonw.exe",
            "python3.dll",
            "python37.dll",
            "vcruntime140.dll",
            "venvlauncher.exe",
            "venvwlauncher.exe",
            "_sqlite3.pyd",
            "sqlite3.dll",
            "_bz2.pyd",
            "_lzma.pyd",
            "python37.lib",
        ):
            (out / name).write_bytes(b"bin")
        if with_openssl:
            for name in ("_ssl.pyd", "_hashlib.pyd", "libcrypto-1_1-x64.dll", "libssl-1_1-x64.dll"):
                (out / name).write_bytes(b"ssl")
        for dep in manifest["dependencies"]:
            if not with_openssl and dep["name"] == "openssl":
                continue
            dep_dir = ext / dep["externals_dir_name"]
            dep_dir.mkdir(parents=True, exist_ok=True)
            for rel_license in dep.get("license_files", []):
                lic_path = dep_dir / rel_license
                lic_path.parent.mkdir(parents=True, exist_ok=True)
                lic_path.write_text("LICENSE {0}\n".format(dep["name"]), encoding="utf-8")
        return src, ext

    def test_stage_payload_requires_core_artifacts_and_preserves_multi_licenses(self):
        manifest = self._load_real_manifest()
        src, ext = self._create_fake_build_tree(manifest, with_openssl=False)
        stage_ok = self.root / "stage_ok"
        info = build_mod.stage_payload(
            manifest,
            SOURCE_BUILD_DIR / "build-manifest.json",
            src,
            ext,
            stage_ok,
            with_openssl=False,
            vs_version="17.14.0",
            sdk_version="10.0.22621.0",
            package_py_path=SOURCE_BUILD_DIR / "package.py",
        )
        self.assertEqual(info["provenance"]["toolchain"]["reproducibility_flags"], ["/Brepro"])
        self.assertTrue((stage_ok / "payload" / "licenses" / "LICENSE.bzip2.txt").is_file())

        # Missing core executable must fail.
        (src / "PCbuild" / "amd64" / "python.exe").unlink()
        with self.assertRaisesRegex(validate_mod.ManifestError, "python.exe"):
            build_mod.stage_payload(
                manifest,
                SOURCE_BUILD_DIR / "build-manifest.json",
                src,
                ext,
                self.root / "stage_no_exe",
                with_openssl=False,
                vs_version="17.14.0",
                sdk_version="10.0.22621.0",
                package_py_path=SOURCE_BUILD_DIR / "package.py",
            )
        (src / "PCbuild" / "amd64" / "python.exe").write_bytes(b"bin")

        # Missing OpenSSL DLLs when with_openssl=True must fail.
        with self.assertRaisesRegex(validate_mod.ManifestError, "_ssl.pyd"):
            build_mod.stage_payload(
                manifest,
                SOURCE_BUILD_DIR / "build-manifest.json",
                src,
                ext,
                self.root / "stage_no_ssl",
                with_openssl=True,
                vs_version="17.14.0",
                sdk_version="10.0.22621.0",
                package_py_path=SOURCE_BUILD_DIR / "package.py",
            )

        # Multiple license files for one dependency must not overwrite each other.
        manifest_multi = copy.deepcopy(manifest)
        bzip_dep = manifest_multi["dependencies"][0]
        bzip_dep["license_files"] = ["LICENSE", "NOTICE"]
        (ext / bzip_dep["externals_dir_name"] / "NOTICE").write_text("NOTICE\n", encoding="utf-8")
        stage_multi = self.root / "stage_multi"
        build_mod.stage_payload(
            manifest_multi,
            SOURCE_BUILD_DIR / "build-manifest.json",
            src,
            ext,
            stage_multi,
            with_openssl=False,
            vs_version="17.14.0",
            sdk_version="10.0.22621.0",
            package_py_path=SOURCE_BUILD_DIR / "package.py",
        )
        licenses_dir = stage_multi / "payload" / "licenses"
        self.assertTrue((licenses_dir / "LICENSE.bzip2.1-LICENSE").is_file())
        self.assertTrue((licenses_dir / "LICENSE.bzip2.2-NOTICE").is_file())

        # Missing required dependency license must fail.
        (ext / bzip_dep["externals_dir_name"] / "NOTICE").unlink()
        with self.assertRaisesRegex(validate_mod.ManifestError, "NOTICE"):
            build_mod.stage_payload(
                manifest_multi,
                SOURCE_BUILD_DIR / "build-manifest.json",
                src,
                ext,
                self.root / "stage_no_lic",
                with_openssl=False,
                vs_version="17.14.0",
                sdk_version="10.0.22621.0",
                package_py_path=SOURCE_BUILD_DIR / "package.py",
            )

    def test_rejects_bool_schema_version_duplicate_externals_and_bad_licenses(self):
        data = self._load_real_manifest()

        bool_schema = copy.deepcopy(data)
        bool_schema["schema_version"] = True
        with self.assertRaisesRegex(validate_mod.ManifestError, "schema_version"):
            validate_mod.validate_manifest(self._write_manifest(bool_schema))

        dup_ext = copy.deepcopy(data)
        dup_ext["dependencies"][1]["externals_dir_name"] = dup_ext["dependencies"][0]["externals_dir_name"]
        with self.assertRaisesRegex(validate_mod.ManifestError, "duplicate dependency externals_dir_name"):
            validate_mod.validate_manifest(self._write_manifest(dup_ext))

        bad_lic = copy.deepcopy(data)
        bad_lic["dependencies"][0]["license_files"] = ["../escape"]
        with self.assertRaisesRegex(validate_mod.ManifestError, "must stay inside its root"):
            validate_mod.validate_manifest(self._write_manifest(bad_lic))

        dup_lic = copy.deepcopy(data)
        dup_lic["dependencies"][0]["license_files"] = ["LICENSE", "license"]
        with self.assertRaisesRegex(validate_mod.ManifestError, "duplicate license file"):
            validate_mod.validate_manifest(self._write_manifest(dup_lic))


if __name__ == "__main__":
    unittest.main()
