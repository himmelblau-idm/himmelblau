#!/usr/bin/env python3
"""Build candidate packages and check their services in disposable systemd containers."""

import argparse
import copy
from contextlib import contextmanager
import hashlib
import importlib.util
import inspect
import json
import os
import tomllib
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

from auth_smoke_matrix import SCENARIOS

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {
    "ubuntu26.04": ("ubuntu24.04", "docker.io/ubuntu:26.04", "deb"),
    "fedora44": ("fedora43", "docker.io/fedora:44", "rpm"),
}
PACKAGES = {"himmelblau", "nss-himmelblau"}
AUTH_PACKAGES = PACKAGES | {"pam-himmelblau", "himmelblau-broker", "himmelblau-sso"}
TIMING_RECORDS = []
TIMING_FILE = None


def run(*args, timeout=900, check=True):
    print("+", " ".join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), check=check, timeout=timeout)


def record_timing(phase, started, *, success=True, **labels):
    record = {"phase": phase, "seconds": round(time.monotonic() - started, 3),
              "result": "success" if success else "failure", **labels}
    TIMING_RECORDS.append(record)
    print("smoke-timing:", json.dumps(record, sort_keys=True), flush=True)
    if TIMING_FILE is not None:
        TIMING_FILE.parent.mkdir(parents=True, exist_ok=True)
        with TIMING_FILE.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")


@contextmanager
def timed(phase, **labels):
    started = time.monotonic()
    success = False
    try:
        yield
        success = True
    finally:
        record_timing(phase, started, success=success, **labels)


def timing_summary(command, target):
    if not TIMING_RECORDS:
        return
    phases = {}
    for record in TIMING_RECORDS:
        phases.setdefault(record["phase"], []).append(record)
    lines = [f"### Package smoke timings: {target} / {command}", "",
             "| Phase | Count | Total seconds | Failed |",
             "| --- | ---: | ---: | ---: |"]
    for phase, records in phases.items():
        lines.append(f"| {phase} | {len(records)} | {sum(r['seconds'] for r in records):.1f} | "
                     f"{sum(r['result'] != 'success' for r in records)} |")
    scenarios = [r for r in TIMING_RECORDS if r["phase"] == "scenario_total"]
    if scenarios:
        lines += ["", "Slowest scenarios (including setup, diagnostics and cleanup):", "",
                  "| Scenario | Seconds | Result |", "| --- | ---: | --- |"]
        for record in sorted(scenarios, key=lambda r: r["seconds"], reverse=True)[:10]:
            lines.append(f"| {record['scenario']} | {record['seconds']:.1f} | {record['result']} |")
    lines += ["", "Suite/scenario totals include their component phases. "
              "Cache transfer durations are reported by the separate restore/save workflow steps. "
              "All per-scenario measurements are in `timings.jsonl`.", ""]
    summary = "\n".join(lines)
    print(summary, flush=True)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(summary + "\n")


def render_builder(generator, target):
    fallback, image, _ = TARGETS[target]
    # Older stable branches lack these two distro entries. Reuse their own
    # family recipe with only the target image changed, without editing source.
    config = copy.deepcopy(generator.DISTS[target if target in generator.DISTS else fallback])
    config["image"] = image
    if config.get("scc"):
        raise ValueError("Smoke builds must not require registration secrets")
    kwargs = {"patch_libhimmelblau": False} if "patch_libhimmelblau" in inspect.signature(generator.render).parameters else {}
    return generator.render(target, config, **kwargs)


def load_generator(path):
    spec = importlib.util.spec_from_file_location("smoke_generator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def builder_image(target):
    return "himmelblau-smoke-build-" + target


def prepare_builder(target, cache_directory=None):
    """Cache only the dependency/tool image; project compilation happens at run time."""
    image = builder_image(target)
    with tempfile.TemporaryDirectory(prefix="smoke-builder-") as tmp:
        dockerfile = Path(tmp) / "Dockerfile"
        dockerfile.write_text(render_builder(load_generator(ROOT / "scripts/gen_dockerfiles.py"), target))
        command = ["docker", "build"]
        if cache_directory is not None:
            cache_directory = cache_directory.resolve()
            # Export into a new directory so old, unreferenced layer blobs do
            # not accumulate indefinitely in each Actions cache entry.
            next_cache = cache_directory.with_name(cache_directory.name + "-new")
            if any(path == ROOT or path in ROOT.parents for path in (cache_directory, next_cache)):
                raise ValueError("The builder cache must not contain the source checkout")
            if next_cache.exists():
                shutil.rmtree(next_cache)
            command = ["docker", "buildx", "build", "--load", "--pull"]
            if (cache_directory / "index.json").is_file():
                command += ["--cache-from", f"type=local,src={cache_directory}"]
            command += ["--cache-to", f"type=local,dest={next_cache},mode=max,ignore-error=true"]
        try:
            with timed("builder_image", target=target):
                run(*command, "--platform", "linux/amd64", "--progress", "plain",
                    "-t", image, "-f", dockerfile, ROOT, timeout=5400)
            if cache_directory is not None and (next_cache / "index.json").is_file():
                if cache_directory.exists():
                    shutil.rmtree(cache_directory)
                next_cache.rename(cache_directory)
            # Include the complete image identity: a system-library update
            # must not restore compiled outputs from an older distro image.
            toolchain = subprocess.check_output(
                ["docker", "run", "--rm", "--network", "none", "--entrypoint", "rustc", image, "-vV"],
                text=True, timeout=30).strip()
            image_id = subprocess.check_output(
                ["docker", "image", "inspect", "--format", "{{.Id}}", image], text=True, timeout=30).strip()
            identity = hashlib.sha256(f"{target}\nlinux/amd64\n{image_id}\n{toolchain}".encode()).hexdigest()
            print(f"Smoke builder: {image_id}\n{toolchain}\nCargo cache identity: {identity}", flush=True)
            if path := os.environ.get("GITHUB_OUTPUT"):
                with open(path, "a", encoding="utf-8") as stream:
                    stream.write(f"cache-identity={identity}\n")
        except Exception:
            run("docker", "image", "rm", "-f", image, check=False, timeout=60)
            raise
    return image


def build_mounts(cargo_cache):
    mounts = ["-v", str(ROOT) + ":/himmelblau",
              "-v", str(ROOT / "target") + ":/himmelblau/target"]
    if cargo_cache is not None:
        cargo_cache = cargo_cache.resolve()
        # Mount only download caches: mounting CARGO_HOME itself would hide
        # the Rust toolchain and packaging executables baked into the image.
        for directory in ("registry", "git"):
            path = cargo_cache / directory
            path.mkdir(parents=True, exist_ok=True)
            mounts += ["-v", f"{path}:/root/.cargo/{directory}"]
    return mounts


def build(target, artifacts, authentication=False, *, with_policy=False, reuse_builder=False, cargo_cache=None):
    _, _, fmt = TARGETS[target]
    wanted = AUTH_PACKAGES if authentication else PACKAGES
    selected = wanted | ({"himmelblau-selinux" if fmt == "rpm" else "himmelblau-apparmor"} if with_policy else set())
    image = builder_image(target)
    artifacts.mkdir(parents=True, exist_ok=False)
    # Cache release compilation directories only, never package output. Keep
    # this check even with caches so old candidates cannot pass as this PR.
    output = ROOT / "target" / ("debian" if fmt == "deb" else "generate-rpm")
    if output.exists() and any(output.glob("*." + fmt)):
        raise ValueError("Refusing pre-existing package artifacts")
    (ROOT / "target").mkdir(exist_ok=True)
    (ROOT / "packaging").mkdir(exist_ok=True)
    mounts = build_mounts(cargo_cache)
    try:
        if not reuse_builder:
            prepare_builder(target)
        with timed("package_build", target=target):
            run("docker", "run", "--rm", "--platform", "linux/amd64", *mounts, image, timeout=12600)
        if authentication:
            with timed("fixture_build", target=target):
                run("docker", "run", "--rm", "--platform", "linux/amd64", *mounts,
                    "-w", "/himmelblau", "--entrypoint", "python3", image,
                    "tests/blaud/build.py", timeout=2100)
            shutil.copyfile(ROOT / "target/blaud/client-source-inventory.json", artifacts / "client-source-inventory.json")
            shutil.copyfile(ROOT / "target/blaud/release/blaud", artifacts / "blaud")
            (artifacts / "blaud").chmod(0o755)
            shutil.copyfile(ROOT / "target/blaud/release/auth-client", artifacts / "auth-client")
            (artifacts / "auth-client").chmod(0o755)
        with timed("candidate_validation", target=target):
            found = set()
            for path in sorted(output.glob("*." + fmt)):
                query = ["dpkg-deb", "--field", "/source/" + str(path.relative_to(ROOT)), "Package"] if fmt == "deb" else ["rpm", "-qp", "--qf", "%{NAME}", "/source/" + str(path.relative_to(ROOT))]
                name = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "-v", str(ROOT) + ":/source:ro", "--entrypoint", query[0], image, *query[1:]], text=True, timeout=30).strip()
                if name in selected:
                    if name in found:
                        raise ValueError("Duplicate package: " + name)
                    found.add(name)
                    destination = artifacts if name in wanted else artifacts / "policy"
                    destination.mkdir(exist_ok=True)
                    shutil.copyfile(path, destination / path.name)
            if found != selected:
                raise ValueError("Missing candidate packages: " + repr(selected - found))
    finally:
        run("docker", "image", "rm", "-f", image, check=False, timeout=60)


def runtime_containerfile(target, authentication=False):
    _, image, fmt = TARGETS[target]
    install = ("apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates python3" if fmt == "deb" else "dnf -y install systemd dbus ca-certificates python3 && dnf clean all")
    if authentication:
        install += (" && apt-get install -y --no-install-recommends dbus-x11 util-linux openssl" if fmt == "deb"
                    else " && dnf -y install dbus-x11 util-linux openssl && dnf clean all")
    return (f"FROM {image}\nRUN {install}\n"
            "RUN rm -f /etc/machine-id /var/lib/dbus/machine-id /usr/sbin/policy-rc.d && touch /etc/machine-id\n"
            "STOPSIGNAL SIGRTMIN+3\nCMD [\"/usr/lib/systemd/systemd\"]\n")


def candidate_packages(target, artifacts, authentication):
    _, _, fmt = TARGETS[target]
    packages = sorted(artifacts.glob("*." + fmt))
    if authentication and not all((artifacts / binary).is_file() for binary in ("blaud", "auth-client")):
        raise ValueError("Missing CI-only authentication executables")
    allowed_counts = {len(AUTH_PACKAGES)} if authentication else {len(PACKAGES), len(AUTH_PACKAGES)}
    if len(packages) not in allowed_counts:
        if authentication:
            raise ValueError("Expected exactly the five authentication candidate packages")
        raise ValueError("Expected exactly the two candidate packages or the five authentication candidate packages")
    return packages


def build_runtime(target, diagnostics, image, authentication):
    context = diagnostics / "image"
    context.mkdir()
    (context / "Containerfile").write_text(runtime_containerfile(target, authentication))
    run("podman", "build", "-t", image, context)


def start_guest(name, image, artifacts, *, offline=False, prepared=False, previous=None):
    # The suite's prepared image is local and never pulled from a registry.
    # Authentication instances never have external networking, even at boot.
    network = ["--network=none"] if offline else []
    previous_mount = ["-v", str(previous.resolve()) + ":/previous:ro"] if previous else []
    run("podman", "run", "--detach", "--name", name, "--pull=never", *network, *previous_mount,
        "--privileged", "--systemd=always", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/tmp",
        "--tmpfs", "/run/lock", "-v", str(artifacts) + ":/packages:ro",
        "-v", str(ROOT / '.github/scripts') + ":/smoke:ro", image)
    boot = ["boot", "prepared"] if prepared else ["boot"]
    run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", *boot, timeout=150)


def install_packages(target, name, packages):
    _, _, fmt = TARGETS[target]
    paths = ["/packages/" + p.name for p in packages]
    command = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", *paths] if fmt == "deb" else ["dnf", "install", "-y", *paths]
    run("podman", "exec", name, *command)


def collect_diagnostics(name, diagnostics, authentication):
    if authentication:
        try:
            for source, dest in (("events.json", "auth-events.json"), ("requests.jsonl", "auth-requests.jsonl")):
                run("podman", "cp", name + ":/run/fake-entra/" + source, diagnostics / dest, check=False, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as error:
            print("Authentication diagnostic collection failed:", error)
    for label, args in [("container", ["inspect", name]), ("logs", ["logs", name]),
                        ("journal", ["exec", name, "journalctl", "--no-pager", "-b", "-n", "2000"]),
                        ("units", ["exec", name, "systemctl", "--no-pager", "status", "himmelblaud", "himmelblaud-tasks"])]:
        try:
            with (diagnostics / (label + ".log")).open("w") as log:
                subprocess.run(["podman", *args], stdout=log, stderr=subprocess.STDOUT, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            print("Diagnostic collection failed:", error)


def prepare_runtime(target, artifacts, diagnostics, base_image, prepared_image):
    """Install once in a normally booted guest, then freeze the pre-probe filesystem."""
    packages = candidate_packages(target, artifacts, authentication=True)
    diagnostics.mkdir(parents=True, exist_ok=False)
    name = "himmelblau-smoke-" + target
    started = time.monotonic()
    success = False
    try:
        with timed("runtime_image", target=target):
            build_runtime(target, diagnostics, base_image, authentication=True)
        with timed("guest_setup", target=target, scenario="preparation"):
            start_guest(name, base_image, artifacts)
        with timed("package_installation", target=target):
            install_packages(target, name, packages)
        # Persist temporary masks in the snapshot, so clones cannot start
        # unconfigured daemons before their scenario is ready.
        run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "hold", timeout=150)
        # Stop systemd and all services before committing; never snapshot a live
        # database. This occurs before the basic probe or any fixture setup,
        # account lookup, TLS fixture CA, or login. Bind mounts and volatile
        # tmpfs contents are not included. Keep image-local machine identity
        # consistent with any credentials created by the native postinst.
        with timed("guest_snapshot", target=target):
            run("podman", "stop", "--time", "30", name, timeout=60)
            run("podman", "commit", "--include-volumes=false", name, prepared_image, timeout=900)
        (diagnostics / "passed").write_text("Native package installation and image preparation passed\n")
        success = True
    except Exception:
        collect_diagnostics(name, diagnostics, authentication=False)
        raise
    finally:
        try:
            run("podman", "rm", "--force", "--time", "10", name, check=False, timeout=60)
        except BaseException:
            success = False
            raise
        finally:
            record_timing("guest_preparation", started, target=target, success=success)


def smoke(target, artifacts, diagnostics, authentication=False, authentication_scenario="fallback",
          *, prepared_image=None, previous=None, scenario="active"):
    if authentication_scenario not in SCENARIOS:
        raise ValueError("Unknown authentication scenario")
    if previous and authentication:
        raise ValueError("Authentication and upgrade scenarios require separate guests")
    packages = candidate_packages(target, artifacts, authentication)
    name = "himmelblau-smoke-" + target
    if previous:
        name += "-upgrade-" + scenario
    _, _, fmt = TARGETS[target]
    image = prepared_image or name + ":runtime"
    diagnostics.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    labels = {"target": target, "scenario": diagnostics.name}
    success = False
    try:
        if prepared_image is None:
            with timed("runtime_image", **labels):
                build_runtime(target, diagnostics, image, authentication)
        with timed("guest_setup", **labels):
            start_guest(name, image, artifacts, offline=authentication and prepared_image is not None,
                        prepared=prepared_image is not None, previous=previous)
            if prepared_image is None and previous is None:
                install_packages(target, name, packages)
        if previous:
            old = sorted(previous.glob("*." + fmt))
            if len(old) != 2:
                raise ValueError("Expected exactly two previous-version packages")
            install(name, fmt, ["/previous/" + p.name for p in old])
            run("podman", "exec", name, "python3", "/smoke/package_upgrade_guest.py", "prepare", scenario, timeout=600)
            candidates = [p for p in packages if package_name(name, fmt, p.name) in PACKAGES]
            if len(candidates) != len(PACKAGES):
                raise ValueError("Upgrade requires exactly the daemon and NSS candidates")
            install(name, fmt, ["/packages/" + p.name for p in candidates])
            candidate = next(p for p in packages if package_name(name, fmt, p.name) == "himmelblau")
            query = ["dpkg-deb", "--field", "/packages/" + candidate.name, "Version"] if fmt == "deb" else ["rpm", "-qp", "--qf", "%{VERSION}-%{RELEASE}", "/packages/" + candidate.name]
            expected = subprocess.check_output(["podman", "exec", name, *query], text=True, timeout=30).strip()
            verify = ["podman", "exec", name, "python3", "/smoke/package_upgrade_guest.py", "verify", scenario, expected]
            run(*verify, "--transaction", timeout=600)
            # Restart PID 1 with the same writable filesystem, approximating a
            # reboot for service enablement and host-bound credentials.
            run("podman", "restart", "--time", "30", name, timeout=120)
            run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "boot", timeout=150)
            run(*verify, timeout=600)
            message = "Package upgrade checks passed\n"
        elif authentication:
            if prepared_image is None:
                # Standalone smoke still needs the network for native installation.
                run("podman", "network", "disconnect", "podman", name)
            with timed("fixture_setup", **labels):
                run("podman", "exec", name, "python3", "/smoke/auth_smoke_setup.py", authentication_scenario)
            with timed("scenario_execution", **labels):
                run("podman", "exec", name, "python3", "/smoke/auth_smoke_guest.py", "test", authentication_scenario, timeout=660)
            message = "Authentication integration checks passed\n"
        else:
            with timed("scenario_execution", **labels):
                run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "services", timeout=600)
            message = "Package installation, service lifecycle and basic NSS checks passed\n"
        (diagnostics / "passed").write_text(message)
        success = True
    finally:
        try:
            try:
                with timed("diagnostic_collection", **labels):
                    collect_diagnostics(name, diagnostics, authentication)
            finally:
                with timed("guest_cleanup", **labels):
                    run("podman", "rm", "--force", "--time", "10", name, check=False, timeout=60)
        except BaseException:
            success = False
            raise
        finally:
            record_timing("scenario_total", started, success=success, **labels)


def discard_sdk_guest(name):
    """Retry cleanup once; never continue with an unconfirmed guest removal."""
    for attempt in range(2):
        try:
            # --ignore only tolerates a missing container (e.g. a partial
            # start or a prior removal that succeeded despite a timeout).
            run("podman", "rm", "--force", "--ignore", "--time", "10", name, timeout=60)
            return
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            print(f"SDK guest cleanup attempt {attempt + 1} failed: {error}", flush=True)
    raise RuntimeError(f"Could not discard SDK guest {name}; refusing to reuse it")


def smoke_sdk_batch(target, artifacts, diagnostics, prepared_image, scenarios):
    """Reuse only the SDK-only guest, rotating backend/PKI and client per case."""
    name = "himmelblau-smoke-" + target
    active = False
    failed = []
    try:
        for scenario in scenarios:
            if SCENARIOS[scenario].get("driver") != "sdk":
                raise ValueError("Non-SDK scenario in shared guest")
            case = diagnostics / scenario
            case.mkdir(parents=True, exist_ok=False)
            started = time.monotonic()
            labels = {"target": target, "scenario": scenario, "driver": "sdk"}
            setup_complete = False
            try:
                if not active:
                    with timed("guest_setup", **labels):
                        start_guest(name, prepared_image, artifacts, offline=True, prepared=True)
                    active = True
                with timed("fixture_setup", **labels):
                    run("podman", "exec", name, "python3", "/smoke/auth_smoke_setup.py", scenario, "--shared-sdk")
                setup_complete = True
                with timed("scenario_execution", **labels):
                    run("podman", "exec", name, "python3", "/smoke/auth_smoke_guest.py", "test", scenario, timeout=660)
                (case / "passed").write_text("SDK protocol checks passed\n")
            except Exception as error:
                print(f"{scenario}: SDK smoke test failed: {error}", flush=True)
                failed.append(scenario)
            finally:
                try:
                    # Never attribute the preceding case's logs to a failed reset.
                    with timed("diagnostic_collection", **labels):
                        collect_diagnostics(name, case, authentication=setup_complete)
                except BaseException:
                    if scenario not in failed:
                        failed.append(scenario)
                    raise
                finally:
                    try:
                        if scenario in failed:
                            # A timed-out exec or failed reset may leave a client
                            # running. Discard the entire guest before continuing.
                            active = False
                            with timed("guest_cleanup", **labels):
                                discard_sdk_guest(name)
                    finally:
                        record_timing("scenario_total", started, success=scenario not in failed, **labels)
    finally:
        if active:
            with timed("guest_cleanup", target=target, driver="sdk"):
                discard_sdk_guest(name)
    return failed


def smoke_all(target, artifacts, diagnostics):
    # Unique, job-local tags prevent a stale image from being accepted. Never
    # upload them, share them across PRs, or commit a post-authentication guest.
    tag = uuid.uuid4().hex
    base = f"localhost/himmelblau-smoke-{target}:base-{tag}"
    prepared = f"localhost/himmelblau-smoke-{target}:prepared-{tag}"
    started = time.monotonic()
    failed = []
    completed = False
    try:
        prepare_runtime(target, artifacts, diagnostics / "preparation", base, prepared)
        sdk_scenarios = [name for name, profile in SCENARIOS.items() if profile.get("driver") == "sdk"]
        installed_scenarios = [name for name in SCENARIOS if name not in sdk_scenarios]
        for scenario in (None, *installed_scenarios):
            name = scenario or "basic"
            try:
                smoke(target, artifacts, diagnostics / name, authentication=scenario is not None,
                      authentication_scenario=scenario or "fallback", prepared_image=prepared)
            except Exception as error:
                # Match the previous shell loop: a failed case must not hide
                # subsequent scenarios or their request witnesses.
                print(f"{name}: smoke test failed: {error}", flush=True)
                failed.append(name)
        failed.extend(smoke_sdk_batch(target, artifacts, diagnostics, prepared, sdk_scenarios))
        completed = True
    finally:
        try:
            for image in (prepared, base):
                run("podman", "image", "rm", "-f", image, check=False, timeout=120)
        except BaseException:
            completed = False
            raise
        finally:
            record_timing("suite", started, target=target, success=completed and not failed)
    if failed:
        raise RuntimeError("Failed smoke scenarios: " + ", ".join(failed))


def install(container, fmt, paths):
    command = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", *paths] if fmt == "deb" else ["dnf", "install", "-y", "--setopt=install_weak_deps=False", *paths]
    run("podman", "exec", container, *command)


def package_name(container, fmt, filename):
    query = ["dpkg-deb", "--field", "/packages/" + filename, "Package"] if fmt == "deb" else ["rpm", "-qp", "--qf", "%{NAME}", "/packages/" + filename]
    return subprocess.check_output(["podman", "exec", container, *query], text=True, timeout=30).strip()


def fetch_previous(target):
    if not os.environ.get("CLOUDSMITH_ENTITLEMENT_TOKEN"):
        raise ValueError("CLOUDSMITH_ENTITLEMENT_TOKEN is required for upgrade tests")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    output = ROOT / "previous-artifacts"
    output.mkdir(exist_ok=False)
    # No secret in arguments: Docker forwards only this variable from the
    # environment. The disposable downloader is separate from candidate builds.
    run("docker", "run", "--rm", "--platform", "linux/amd64", "--env", "CLOUDSMITH_ENTITLEMENT_TOKEN",
        "-v", str(output) + ":/downloads", "-v", str(ROOT / "smoke-artifacts") + ":/candidate:ro", "-v", str(ROOT / ".github/scripts") + ":/smoke:ro",
        TARGETS[target][1], "sh", "-ec",
        "if command -v apt-get >/dev/null; then apt-get update && apt-get install -y python3; else dnf install -y python3; fi; exec python3 /smoke/fetch_previous_packages.py \"$1\" \"$2\" /downloads/packages --candidate-packages /candidate",
        "sh", target, version, timeout=900)


def main():
    global TIMING_FILE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare-build", "build", "smoke", "smoke-all", "fetch-previous", "upgrade"])
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--authentication", action="store_true", help="Test installed authentication mechanisms and protocol edges with fake Entra")
    parser.add_argument("--authentication-scenario", choices=SCENARIOS, default="fallback")
    parser.add_argument("--builder-cache", type=Path, help="Local BuildKit cache for prepare-build (requires buildx)")
    parser.add_argument("--cargo-cache", type=Path, help="Cargo registry/git cache mounted into both build containers")
    parser.add_argument("--reuse-builder", action="store_true", help="Use the image created by prepare-build")
    parser.add_argument("--with-policy", action="store_true")
    args = parser.parse_args()
    TIMING_FILE = ROOT / "smoke-diagnostics" / "timings.jsonl"
    artifacts = (ROOT / "smoke-artifacts").resolve()
    try:
        if args.command == "prepare-build":
            prepare_builder(args.target, args.builder_cache)
        elif args.command == "build":
            build(args.target, artifacts, args.authentication,
                  with_policy=args.with_policy, reuse_builder=args.reuse_builder, cargo_cache=args.cargo_cache)
        elif args.command == "fetch-previous":
            fetch_previous(args.target)
        elif args.command == "upgrade":
            failures = []
            for scenario in ("active", "disabled"):
                try:
                    smoke(args.target, artifacts, (ROOT / "smoke-diagnostics" / scenario).resolve(),
                          previous=ROOT / "previous-artifacts/packages", scenario=scenario)
                except (subprocess.SubprocessError, OSError, ValueError, RuntimeError) as error:
                    print(f"Upgrade scenario {scenario} failed: {error}", flush=True)
                    failures.append(scenario)
            if failures:
                raise RuntimeError("Upgrade scenarios failed: " + ", ".join(failures))
        elif args.command == "smoke-all":
            smoke_all(args.target, artifacts, (ROOT / "smoke-diagnostics").resolve())
        else:
            diagnostics = (ROOT / "smoke-diagnostics").resolve()
            diagnostics /= args.authentication_scenario if args.authentication else "basic"
            smoke(args.target, artifacts, diagnostics, args.authentication, args.authentication_scenario)
    finally:
        timing_summary(args.command, args.target)


if __name__ == "__main__":
    main()
