#!/usr/bin/env python3
"""Build candidate packages and check their services in disposable systemd containers."""

import argparse
import copy
import importlib.util
import inspect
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


def run(*args, timeout=900, check=True):
    print("+", " ".join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), check=check, timeout=timeout)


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


def build(target, artifacts, authentication=False):
    _, _, fmt = TARGETS[target]
    wanted = AUTH_PACKAGES if authentication else PACKAGES
    image = "himmelblau-smoke-build-" + target
    artifacts.mkdir(parents=True, exist_ok=False)
    # A clean CI checkout prevents stale packages from masquerading as this PR.
    output = ROOT / "target" / ("debian" if fmt == "deb" else "generate-rpm")
    if output.exists() and any(output.glob("*." + fmt)):
        raise ValueError("Refusing pre-existing package artifacts")
    (ROOT / "target").mkdir(exist_ok=True)
    (ROOT / "packaging").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = Path(tmp) / "Dockerfile"
        dockerfile.write_text(render_builder(load_generator(ROOT / "scripts/gen_dockerfiles.py"), target))
        try:
            run("docker", "build", "--platform", "linux/amd64", "-t", image, "-f", dockerfile, ROOT, timeout=5400)
            run("docker", "run", "--rm", "--platform", "linux/amd64", "-v", str(ROOT) + ":/himmelblau", image, timeout=12600)
            if authentication:
                run("docker", "run", "--rm", "--platform", "linux/amd64", "-v", str(ROOT) + ":/himmelblau",
                    "-w", "/himmelblau", "--entrypoint", "python3", image,
                    "tests/blaud/build.py", timeout=2100)
                shutil.copyfile(ROOT / "target/blaud/client-source-inventory.json", artifacts / "client-source-inventory.json")
                shutil.copyfile(ROOT / "target/blaud/release/blaud", artifacts / "blaud")
                (artifacts / "blaud").chmod(0o755)
                shutil.copyfile(ROOT / "target/blaud/release/auth-client", artifacts / "auth-client")
                (artifacts / "auth-client").chmod(0o755)
            found = set()
            for path in sorted(output.glob("*." + fmt)):
                query = ["dpkg-deb", "--field", "/source/" + str(path.relative_to(ROOT)), "Package"] if fmt == "deb" else ["rpm", "-qp", "--qf", "%{NAME}", "/source/" + str(path.relative_to(ROOT))]
                name = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "-v", str(ROOT) + ":/source:ro", "--entrypoint", query[0], image, *query[1:]], text=True, timeout=30).strip()
                if name in wanted:
                    if name in found:
                        raise ValueError("Duplicate package: " + name)
                    found.add(name)
                    shutil.copyfile(path, artifacts / path.name)
            if found != wanted:
                raise ValueError("Missing candidate packages: " + repr(wanted - found))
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


def start_guest(name, image, artifacts, *, offline=False, prepared=False):
    # The suite's prepared image is local and never pulled from a registry.
    # Authentication instances never have external networking, even at boot.
    network = ["--network=none"] if offline else []
    run("podman", "run", "--detach", "--name", name, "--pull=never", *network,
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
    try:
        build_runtime(target, diagnostics, base_image, authentication=True)
        start_guest(name, base_image, artifacts)
        install_packages(target, name, packages)
        # Persist temporary masks in the snapshot, so clones cannot start
        # unconfigured daemons before their scenario is ready.
        run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "hold", timeout=150)
        # Stop systemd and all services before committing; never snapshot a live
        # database. This occurs before the basic probe or any fixture setup,
        # account lookup, TLS fixture CA, or login. Bind mounts and volatile
        # tmpfs contents are not included. Keep image-local machine identity
        # consistent with any credentials created by the native postinst.
        run("podman", "stop", "--time", "30", name, timeout=60)
        run("podman", "commit", "--include-volumes=false", name, prepared_image, timeout=900)
        (diagnostics / "passed").write_text("Native package installation and image preparation passed\n")
    except Exception:
        collect_diagnostics(name, diagnostics, authentication=False)
        raise
    finally:
        run("podman", "rm", "--force", "--time", "10", name, check=False, timeout=60)
    print(f"smoke-timing: preparation seconds={time.monotonic() - started:.1f}", flush=True)


def smoke(target, artifacts, diagnostics, authentication=False, authentication_scenario="fallback",
          *, prepared_image=None):
    if authentication_scenario not in SCENARIOS:
        raise ValueError("Unknown authentication scenario")
    packages = candidate_packages(target, artifacts, authentication)
    name = "himmelblau-smoke-" + target
    image = prepared_image or name + ":runtime"
    diagnostics.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    try:
        if prepared_image is None:
            build_runtime(target, diagnostics, image, authentication)
        start_guest(name, image, artifacts, offline=authentication and prepared_image is not None,
                    prepared=prepared_image is not None)
        if prepared_image is None:
            install_packages(target, name, packages)
        if authentication:
            if prepared_image is None:
                # Standalone smoke still needs the network for native installation.
                run("podman", "network", "disconnect", "podman", name)
            run("podman", "exec", name, "python3", "/smoke/auth_smoke_setup.py", authentication_scenario)
            run("podman", "exec", name, "python3", "/smoke/auth_smoke_guest.py", "test", authentication_scenario, timeout=660)
            message = "Authentication integration checks passed\n"
        else:
            run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "services", timeout=600)
            message = "Package installation, service lifecycle and basic NSS checks passed\n"
        (diagnostics / "passed").write_text(message)
    finally:
        try:
            collect_diagnostics(name, diagnostics, authentication)
        finally:
            run("podman", "rm", "--force", "--time", "10", name, check=False, timeout=60)
            print(f"smoke-timing: scenario={diagnostics.name} seconds={time.monotonic() - started:.1f}", flush=True)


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
            setup_complete = False
            try:
                if not active:
                    start_guest(name, prepared_image, artifacts, offline=True, prepared=True)
                    active = True
                run("podman", "exec", name, "python3", "/smoke/auth_smoke_setup.py", scenario, "--shared-sdk")
                setup_complete = True
                run("podman", "exec", name, "python3", "/smoke/auth_smoke_guest.py", "test", scenario, timeout=660)
                (case / "passed").write_text("SDK protocol checks passed\n")
            except Exception as error:
                print(f"{scenario}: SDK smoke test failed: {error}", flush=True)
                failed.append(scenario)
            finally:
                try:
                    # Never attribute the preceding case's logs to a failed reset.
                    collect_diagnostics(name, case, authentication=setup_complete)
                finally:
                    print(f"smoke-timing: scenario={scenario} seconds={time.monotonic() - started:.1f}", flush=True)
                    if scenario in failed:
                        # A timed-out exec or failed reset may leave a client
                        # running. Discard the entire guest before continuing.
                        active = False
                        discard_sdk_guest(name)
    finally:
        if active:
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
    finally:
        for image in (prepared, base):
            run("podman", "image", "rm", "-f", image, check=False, timeout=120)
        print(f"smoke-timing: suite seconds={time.monotonic() - started:.1f}", flush=True)
    if failed:
        raise RuntimeError("Failed smoke scenarios: " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "smoke", "smoke-all"])
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--authentication", action="store_true", help="Test installed authentication mechanisms and protocol edges with fake Entra")
    parser.add_argument("--authentication-scenario", choices=SCENARIOS, default="fallback")
    args = parser.parse_args()
    artifacts = (ROOT / "smoke-artifacts").resolve()
    if args.command == "build":
        build(args.target, artifacts, args.authentication)
    elif args.command == "smoke-all":
        smoke_all(args.target, artifacts, (ROOT / "smoke-diagnostics").resolve())
    else:
        diagnostics = (ROOT / "smoke-diagnostics").resolve()
        diagnostics /= args.authentication_scenario if args.authentication else "basic"
        smoke(args.target, artifacts, diagnostics, args.authentication, args.authentication_scenario)


if __name__ == "__main__":
    main()


