"""Focused regression tests for native image assembly."""

import importlib.util
import json
import pathlib
import os
import subprocess
import tempfile
import unittest
from unittest import mock


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        name, pathlib.Path(__file__).with_name(f"{name}.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lockfile = load_script("lockfile")
notices = load_script("notices")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.config = self.root / "apko.yaml"
        self.config.write_text("archs: [x86_64, aarch64]\n")

    def package(self, arch, local=False, version="1-r0"):
        return {
            "name": "talos-nyckelpiga" if local else "wolfi-baselayout",
            "architecture": arch,
            "version": version,
            "url": "./packages/test.apk" if local else "https://example.com/test.apk",
        }

    def write_lock(self, name, packages):
        path = self.root / name
        path.write_text(json.dumps({
            "config": {"checksum": lockfile.config_checksum(self.config)},
            "contents": {"packages": packages},
        }))
        return path

    def test_native_merge_uses_only_requested_architecture_and_pinned_version(self):
        committed = self.write_lock("committed", [
            self.package("x86_64"), self.package("aarch64"),
        ])
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                local = self.package(arch, local=True)
                fresh = self.write_lock("fresh", [
                    local, self.package(arch, version="2-r0"),
                ])
                out = self.root / "out"
                lockfile.merge(committed, fresh, self.config, out)
                self.assertEqual(json.loads(out.read_text())["contents"]["packages"], [
                    local, self.package(arch),
                ])

    def test_combined_merge_rejects_missing_arm64_runtime_package(self):
        committed = self.write_lock("committed", [self.package("x86_64")])
        fresh = self.write_lock("fresh", [
            self.package(arch, local=local)
            for arch in ("x86_64", "aarch64") for local in (False, True)
        ])
        with self.assertRaisesRegex(SystemExit, "lock is out of step"):
            lockfile.merge(committed, fresh, self.config, self.root / "out")

    def test_runtime_lock_is_bound_to_original_config(self):
        fresh = self.write_lock("fresh", [
            self.package("aarch64"), self.package("aarch64", local=True),
        ])
        out = self.root / "out"
        lockfile.strip(fresh, out, self.config)
        result = json.loads(out.read_text())
        self.assertEqual(result["contents"]["packages"], [self.package("aarch64")])
        self.assertEqual(result["config"]["checksum"], lockfile.config_checksum(self.config))
        self.config.write_text("changed\n")
        with self.assertRaisesRegex(SystemExit, "changed since its lock"):
            lockfile.merge(out, fresh, self.config, self.root / "merged")

    def test_notices_include_arm_only_crates_without_duplicates(self):
        def pkg(name):
            return {
                "id": name, "name": name, "version": "1", "license": "MIT",
                "source": "this repository",
            }

        targets = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
        out_json, out_md = self.root / "notices.json", self.root / "notices.md"
        with (
            mock.patch.object(notices, "metadata", side_effect=targets) as metadata,
            mock.patch.object(notices, "linked_packages", side_effect=[
                [pkg("shared"), pkg("x86-only")],
                [pkg("shared"), pkg("arm-only")],
            ]),
            mock.patch.object(notices, "notice_files", return_value={"LICENSE": "test"}),
        ):
            notices.main(out_json, out_md, *targets)
        self.assertEqual(metadata.call_args_list, [mock.call(t) for t in targets])
        self.assertEqual(
            [c["name"] for c in json.loads(out_json.read_text())["crates"]],
            ["arm-only", "shared", "x86-only"],
        )

    def test_assembly_rejects_missing_arm64_artifact(self):
        packages = self.root / "packages"
        (packages / "x86_64").mkdir(parents=True)
        (packages / "x86_64" / "APKINDEX.tar.gz").touch()
        (packages / "melange-x86_64.rsa.pub").touch()
        lib = pathlib.Path(__file__).with_name("lib.sh").resolve()
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; package_keyring', "test", str(lib)],
            cwd=self.root,
            env={**os.environ, "SOURCE_DATE_EPOCH": "1", "IMAGE_ARCHS": "x86_64 aarch64"},
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing package index or public key for aarch64", result.stderr)


if __name__ == "__main__":
    unittest.main()
