import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("gen_dockerfiles.py")
SPEC = importlib.util.spec_from_file_location("gen_dockerfiles", MODULE_PATH)
gen_dockerfiles = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen_dockerfiles)


class AptBootstrapRetryTests(unittest.TestCase):
    def run_bootstrap(self, update_results, install_results):
        dockerfile = gen_dockerfiles.render(
            "ubuntu26.04", gen_dockerfiles.DISTS["ubuntu26.04"], patch_libhimmelblau=False,
        )
        instruction = next(line for line in dockerfile.replace("\\\n", "").splitlines()
                           if line.startswith("RUN --mount=type=cache,target=/var/cache/apt"))
        self.assertIn("--mount=type=cache,target=/var/cache/apt,sharing=locked", instruction)
        self.assertIn("--mount=type=cache,target=/var/lib/apt,sharing=locked", instruction)
        command = re.sub(r"^RUN(?:\s+--mount=\S+)+\s+", "", instruction)
        with tempfile.TemporaryDirectory(prefix="apt-retry-") as temporary:
            root = Path(temporary)
            helpers = root / "bin"
            helpers.mkdir()
            lists = root / "lists"
            lists.mkdir()
            (lists / "index").write_text("stale cached index")
            # Execute the actual rendered shell loop, but neither its path
            # cleanup nor its commands can reach the host's APT installation.
            command = command.replace("/var/lib/apt/lists", str(lists))
            self.assertNotIn("/var/", command)
            scripts = {
                "apt-get": """#!/bin/sh
set -eu
strict_update=0
if [ "$1" = '-o' ]; then
    [ "$2" = 'APT::Update::Error-Mode=any' ] || exit 91
    strict_update=1
    shift 2
fi
operation=$1
printf '%s\\n' "$operation" >> "$APT_TEST_ROOT/trace"
if [ "$operation" = update ]; then
    [ "$strict_update" -eq 1 ] || exit 91
    [ ! -e "$APT_TEST_ROOT/lists/index" ] || exit 92
    set -- $APT_UPDATE_RESULTS
elif [ "$operation" = install ]; then
    [ -e "$APT_TEST_ROOT/lists/index" ] || exit 93
    set -- $APT_INSTALL_RESULTS
else
    exit 94
fi
count=0
if [ -r "$APT_TEST_ROOT/$operation.count" ]; then
    read -r count < "$APT_TEST_ROOT/$operation.count"
fi
count=$((count + 1))
printf '%s\\n' "$count" > "$APT_TEST_ROOT/$operation.count"
index=1
while [ "$index" -lt "$count" ] && [ "$#" -gt 1 ]; do
    shift
    index=$((index + 1))
done
result=$1
if [ "$result" -eq 0 ] && [ "$operation" = update ]; then
    printf '%s\\n' 'fresh index' > "$APT_TEST_ROOT/lists/index"
elif [ "$result" -ne 0 ] && [ "$operation" = install ]; then
    printf '%s\\n' 'E: Failed to fetch package: 404 Not Found' >&2
fi
exit "$result"
""",
                "rm": """#!/bin/sh
set -eu
[ "$1" = '-rf' ] || exit 95
shift
for path in "$@"; do
    case "$path" in "$APT_TEST_ROOT/lists/"*) ;; *) exit 96 ;; esac
done
printf '%s\\n' clear >> "$APT_TEST_ROOT/trace"
/bin/rm -rf -- "$@"
""",
                "sleep": """#!/bin/sh
printf 'sleep %s\\n' "$1" >> "$APT_TEST_ROOT/trace"
""",
            }
            for name, source in scripts.items():
                helper = helpers / name
                helper.write_text(source)
                helper.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh", "-c", command], cwd=root, text=True, capture_output=True, timeout=5,
                env={**os.environ, "PATH": str(helpers), "APT_TEST_ROOT": str(root),
                     "APT_UPDATE_RESULTS": " ".join(map(str, update_results)),
                     "APT_INSTALL_RESULTS": " ".join(map(str, install_results))},
            )
            return result, (root / "trace").read_text().splitlines()

    def test_transient_install_404_refreshes_indexes_then_succeeds(self):
        result, trace = self.run_bootstrap([0, 0], [100, 0])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("404 Not Found", result.stderr)
        self.assertEqual(trace, ["clear", "update", "install", "sleep 10",
                                 "clear", "update", "install", "clear"])

    def test_persistent_install_failure_is_bounded_and_preserves_exit_status(self):
        result, trace = self.run_bootstrap([0], [100])
        self.assertEqual(result.returncode, 100, result.stderr)
        self.assertEqual(trace, ["clear", "update", "install", "sleep 10",
                                 "clear", "update", "install", "sleep 20",
                                 "clear", "update", "install"])

    def test_failed_updates_never_install_with_old_indexes(self):
        result, trace = self.run_bootstrap([42], [0])
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(trace, ["clear", "update", "sleep 10", "clear", "update",
                                 "sleep 20", "clear", "update"])

    def test_transient_update_failure_installs_only_after_successful_refresh(self):
        result, trace = self.run_bootstrap([100, 0], [0])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["clear", "update", "sleep 10", "clear", "update",
                                 "install", "clear"])


class Arm64RpmDockerfileTests(unittest.TestCase):
    def test_arm64_rpm_installs_packaging_tools_in_target_image(self):
        dockerfile = gen_dockerfiles.render(
            "fedora44",
            gen_dockerfiles.DISTS["fedora44"],
            patch_libhimmelblau=False,
            arch="arm64",
        )

        self.assertNotIn("FROM --platform=linux/amd64 rust:latest AS tooling", dockerfile)
        self.assertNotIn("COPY --from=tooling", dockerfile)
        self.assertIn("FROM fedora:44", dockerfile)
        self.assertIn("cargo install cargo-generate-rpm", dockerfile)
        self.assertNotIn("cargo-deb", dockerfile)


class PackagingToolTests(unittest.TestCase):
    def test_cached_compilation_still_generates_uncached_configuration_assets(self):
        for name, config in gen_dockerfiles.DISTS.items():
            if config["family"] not in ("deb", "rpm", "zypper") or name == "test":
                continue
            for arch in gen_dockerfiles.ARCH_MAP:
                with self.subTest(distro=name, arch=arch):
                    dockerfile = gen_dockerfiles.render(
                        name, config, patch_libhimmelblau=False, arch=arch
                    )
                    self.assertLess(dockerfile.index("make conf-examples"), dockerfile.index("cargo build "))

    def test_rpm_images_install_native_dependency_scanner(self):
        for name, config in gen_dockerfiles.DISTS.items():
            if config["family"] not in ("rpm", "zypper"):
                continue
            for arch in gen_dockerfiles.ARCH_MAP:
                with self.subTest(distro=name, arch=arch):
                    dockerfile = gen_dockerfiles.render(
                        name, config, patch_libhimmelblau=False, arch=arch
                    )
                    self.assertIn("rpm-build", dockerfile.split())

    def test_packaging_tools_match_distro_family_on_each_architecture(self):
        for name, config in gen_dockerfiles.DISTS.items():
            for arch in gen_dockerfiles.ARCH_MAP:
                with self.subTest(distro=name, arch=arch):
                    dockerfile = gen_dockerfiles.render(
                        name, config, patch_libhimmelblau=False, arch=arch
                    )
                    family = config["family"]
                    if family == "deb":
                        self.assertIn("cargo install cargo-deb", dockerfile)
                        self.assertNotIn("cargo-generate-rpm", dockerfile)
                    elif family in ("rpm", "zypper"):
                        self.assertIn("cargo install cargo-generate-rpm", dockerfile)
                        self.assertNotIn("cargo-deb", dockerfile)
                    else:
                        self.assertNotIn("cargo install", dockerfile)

    def test_rpm_release_defaults_to_one_and_can_be_overridden(self):
        dockerfile = gen_dockerfiles.render(
            "rocky9",
            gen_dockerfiles.DISTS["rocky9"],
            patch_libhimmelblau=False,
            arch="amd64",
        )

        self.assertIn(r'''RPM_INTERNAL_RELEASE=\"${RPM_PACKAGE_RELEASE:-1}\"''', dockerfile)
        self.assertIn(
            r'''--set-metadata \"release = '${RPM_INTERNAL_RELEASE}'\"''',
            dockerfile,
        )

    def test_interdependent_rpms_require_matching_versions(self):
        dockerfile = gen_dockerfiles.render(
            "rocky9",
            gen_dockerfiles.DISTS["rocky9"],
            patch_libhimmelblau=False,
            arch="amd64",
        )

        expected = {
            "src/nss": "himmelblau",
            "src/pam": "himmelblau",
            "src/broker": "himmelblau",
            "src/sso": "himmelblau-broker",
            "src/o365": "himmelblau",
        }
        self.assertIn("RPM_INTERNAL_VERSION=$(cargo metadata --no-deps", dockerfile)
        for crate, dependency in expected.items():
            with self.subTest(crate=crate):
                self.assertIn(
                    f"cargo generate-rpm -p {crate} "
                    + r'''--set-metadata \"release = '${RPM_INTERNAL_RELEASE}'\" '''
                    + r'''--set-metadata \"requires = { '''
                    + f"{dependency} = '= ${{RPM_INTERNAL_VERSION}}-${{RPM_INTERNAL_RELEASE}}'"
                    + r''' }\"''',
                    dockerfile,
                )


class DebianBuildTests(unittest.TestCase):
    def test_questing_arm64_ports_match_base_image(self):
        config = gen_dockerfiles.DISTS["ubuntu25.10"]
        sources = gen_dockerfiles.build_multiarch_sources(config)
        self.assertEqual(re.findall(r"^Suites: (.+)$", sources, re.MULTILINE), [
            "questing questing-updates questing-backports",
            "questing-security",
        ])

    @unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("make"), "requires dpkg-deb and make")
    def test_arm64_collection_keeps_apparmor_relationships(self):
        repo = MODULE_PATH.parent.parent
        distro = "ubuntu24.04"
        target = gen_dockerfiles.ARCH_MAP["arm64"]["rust_target"]
        cmd = gen_dockerfiles.build_deb_final_cmd([], distro, cross_target=target)
        package_dir = re.search(r"--package-dir=([^ ]+)", cmd).group(1)
        plan = subprocess.check_output(
            ["make", "-n", "DOCKER=docker", f"arm64-{distro}"], cwd=repo, text=True,
        )
        collect = next(shlex.split(line)[0] for line in plan.splitlines()
                       if "*.deb" in line and "./packaging/" in line)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "packaging").mkdir()
            (root / "pkg/DEBIAN").mkdir(parents=True)
            (root / "pkg/DEBIAN/control").write_text(
                "Package: himmelblau-apparmor\nVersion: 4.0.12-ubuntu24.04\nArchitecture: arm64\n"
                "Maintainer: Test <test@example.org>\nDescription: collection fixture\n"
            )
            # cargo-deb produces both paths; only one copy gets patched.
            name = "himmelblau-apparmor_4.0.12-ubuntu24.04_arm64.deb"
            native = root / "target/debian"
            cross = root / "target" / target / "debian"
            for directory in (native, cross):
                directory.mkdir(parents=True)
            subprocess.run(["dpkg-deb", "-b", root / "pkg", native / name], check=True)
            shutil.copyfile(native / name, cross / name)
            subprocess.run([
                sys.executable, repo / "scripts/patch_apparmor_deb_relationships.py",
                f"--distro={distro}", f"--package-dir={package_dir}",
            ], cwd=root, check=True)
            subprocess.run(["/bin/sh", "-c", collect], cwd=root, check=True)
            for field in ("Breaks", "Replaces"):
                value = subprocess.check_output(
                    ["dpkg-deb", "-f", root / "packaging" / name, field], text=True,
                )
                self.assertEqual(value.strip(), f"pam-himmelblau (<= 4.0.0-{distro}~20260518)")

    def test_all_debian_recipes_compile_once_then_package_without_building(self):
        for name, config in gen_dockerfiles.DISTS.items():
            if config["family"] != "deb" or name == "test":
                continue
            for arch in gen_dockerfiles.ARCH_MAP:
                for orchestrator in (False, True):
                    with self.subTest(distro=name, arch=arch, orchestrator=orchestrator):
                        dockerfile = gen_dockerfiles.render(
                            name, config, patch_libhimmelblau=False, arch=arch,
                            with_orchestrator=orchestrator,
                        )
                        build, = re.findall(r"cargo build [^&\n]+", dockerfile)
                        pack = re.findall(r"cargo deb [^&\n]+", dockerfile)
                        names = [pkg for pkg, _ in gen_dockerfiles.selected_packages(orchestrator)
                                 if pkg != "selinux"]
                        self.assertEqual(re.findall(r" -p ([\w-]+)", build),
                                         names + ["aad-tool", "himmelblau_unix_common"])
                        self.assertEqual([re.search(r" -p ([\w-]+)", cmd)[1] for cmd in pack], names)
                        self.assertIn("--release", build)
                        self.assertEqual("--features himmelblau_unix_common/tpm" in build,
                                         bool(config.get("tpm")))
                        self.assertLess(dockerfile.index(build), dockerfile.index(pack[0]))
                        self.assertIn("${CARGO_PATCH_ARG}", build)
                        target = gen_dockerfiles.ARCH_MAP[arch]["rust_target"]
                        target_arg = f"--target={target}"
                        for cmd in [build, *pack]:
                            self.assertEqual(target_arg in cmd, arch != "amd64")
                        for pkg, cmd in zip(names, pack):
                            self.assertIn("--no-build", cmd)
                            self.assertIn("${CARGO_PATCH_ARG}", cmd)
                            self.assertNotIn("--features", cmd)
                            self.assertIn(f"--deb-revision={name}${{DEB_REVISION_APPEND}}", cmd)
                            self.assertEqual("--multiarch=same" in cmd, pkg in ("pam_himmelblau", "nss_himmelblau"))
                        directory = "target/debian" if arch == "amd64" else f"target/{target}/debian"
                        self.assertIn(f"patch_apparmor_deb_relationships.py --distro={name} --package-dir={directory}",
                                      dockerfile)

    def test_no_tpm_build_does_not_add_tpm_feature(self):
        cmd = gen_dockerfiles.build_deb_final_cmd([], "debian12")
        self.assertNotIn("--features", cmd)
        self.assertEqual(cmd.count("cargo build "), 1)


class SleRepositoryTests(unittest.TestCase):
    def test_sle_uses_public_repositories_without_registration(self):
        expected = {
            "sle15sp7": (
                "registry.suse.com/bci/ruby:2.5",
                "https://download.opensuse.org/repositories/openSUSE:/Backports:/SLE-15-SP7/standard/",
            ),
            "sle16": (
                "registry.suse.com/bci/bci-base:16.0",
                "https://download.opensuse.org/distribution/leap/16.0/repo/oss",
            ),
        }

        self.assertNotIn("sle15sp6", gen_dockerfiles.DISTS)

        for name, (image, repository) in expected.items():
            with self.subTest(distro=name):
                config = gen_dockerfiles.DISTS[name]
                dockerfile = gen_dockerfiles.render(
                    name, config, patch_libhimmelblau=False, arch="amd64"
                )
                self.assertNotIn("scc", config)
                self.assertIn(f"FROM {image}", dockerfile)
                if repository:
                    self.assertIn(repository, dockerfile)
                if name == "sle15sp7":
                    self.assertIn("openSUSE:/Backports:/SLE-15-SP7:/Update", dockerfile)
                    self.assertIn("clang14", dockerfile)
                    self.assertNotIn("opensuse/leap:15.6", dockerfile)
                self.assertNotIn("SUSEConnect", dockerfile)
                self.assertNotIn("scc_regcode", dockerfile)


if __name__ == "__main__":
    unittest.main()
