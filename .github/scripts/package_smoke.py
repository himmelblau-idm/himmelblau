#!/usr/bin/env python3
"""Build candidate packages and check their services in disposable systemd containers."""

import argparse
import copy
import importlib.util
import inspect
import os
import tomllib
from pathlib import Path
import shutil
import subprocess
import tempfile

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


def build(target, artifacts, with_policy=False, authentication=False):
    _, _, fmt = TARGETS[target]
    runtime_packages = AUTH_PACKAGES if authentication else PACKAGES
    selected = runtime_packages | ({"himmelblau-selinux" if fmt == "rpm" else "himmelblau-apparmor"} if with_policy else set())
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
                    "-w", "/himmelblau", "--entrypoint", "cargo", image, "build", "--locked", "--release",
                    "--manifest-path", "tests/blaud/Cargo.toml", "--target-dir", "target/blaud", timeout=1800)
                shutil.copyfile(ROOT / "target/blaud/release/blaud", artifacts / "blaud")
                (artifacts / "blaud").chmod(0o755)
            found = set()
            for path in sorted(output.glob("*." + fmt)):
                query = ["dpkg-deb", "--field", "/source/" + str(path.relative_to(ROOT)), "Package"] if fmt == "deb" else ["rpm", "-qp", "--qf", "%{NAME}", "/source/" + str(path.relative_to(ROOT))]
                name = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "-v", str(ROOT) + ":/source:ro", "--entrypoint", query[0], image, *query[1:]], text=True, timeout=30).strip()
                if name in selected:
                    if name in found:
                        raise ValueError("Duplicate package: " + name)
                    found.add(name)
                    destination = artifacts if name in runtime_packages else artifacts / "policy"
                    destination.mkdir(exist_ok=True)
                    shutil.copyfile(path, destination / path.name)
            if found != selected:
                raise ValueError("Missing required packages: " + repr(selected - found))
        finally:
            run("docker", "image", "rm", "-f", image, check=False, timeout=60)


def runtime_containerfile(target, authentication=False):
    _, image, fmt = TARGETS[target]
    install = ("apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates python3" if fmt == "deb" else "dnf -y install systemd dbus ca-certificates python3 && dnf clean all")
    if authentication:
        install += (" && apt-get install -y --no-install-recommends dbus-x11 util-linux" if fmt == "deb"
                    else " && dnf -y install dbus-x11 util-linux && dnf clean all")
    return (f"FROM {image}\nRUN {install}\n"
            "RUN rm -f /etc/machine-id /var/lib/dbus/machine-id /usr/sbin/policy-rc.d && touch /etc/machine-id\n"
            "STOPSIGNAL SIGRTMIN+3\nCMD [\"/usr/lib/systemd/systemd\"]\n")


def smoke(target, artifacts, diagnostics, previous=None, scenario="active",
          authentication=False, authentication_scenario="fallback"):
    if authentication_scenario not in ("normal", "fallback"):
        raise ValueError("Unknown authentication scenario")
    if previous and authentication:
        raise ValueError("Authentication and upgrade scenarios require separate guests")
    _, _, fmt = TARGETS[target]
    name = "himmelblau-smoke-" + target + ("-upgrade-" + scenario if previous else "")
    image = name + ":runtime"
    diagnostics.mkdir(parents=True, exist_ok=True)
    context = diagnostics / "image"
    context.mkdir()
    (context / "Containerfile").write_text(runtime_containerfile(target, authentication))
    packages = sorted(artifacts.glob("*." + fmt))
    if authentication and not (artifacts / "blaud").is_file():
        raise ValueError("Missing CI-only blaud executable")
    # The basic probe can reuse the five-package authentication build. Install
    # that same set in a fresh guest, without enrollment or fixture setup.
    allowed_counts = {len(AUTH_PACKAGES)} if authentication else {len(PACKAGES), len(AUTH_PACKAGES)}
    if len(packages) not in allowed_counts:
        if authentication:
            raise ValueError("Expected exactly the five authentication candidate packages")
        raise ValueError("Expected exactly the two candidate packages or the five authentication candidate packages")
    try:
        run("podman", "build", "-t", image, context)
        previous_mount = ["-v", str(previous.resolve()) + ":/previous:ro"] if previous else []
        run("podman", "run", "--detach", "--name", name, "--privileged", "--systemd=always", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/tmp", "--tmpfs", "/run/lock", "-v", str(artifacts) + ":/packages:ro", "-v", str(ROOT / '.github/scripts') + ":/smoke:ro", *previous_mount, image)
        run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "boot", timeout=150)
        if previous:
            old = sorted(previous.glob("*." + fmt))
            if len(old) != 2:
                raise ValueError("Expected exactly two previous-version packages")
            install(name, fmt, ["/previous/" + p.name for p in old])
            run("podman", "exec", name, "python3", "/smoke/package_upgrade_guest.py", "prepare", scenario, timeout=600)
        candidates = ([p for p in packages if package_name(name, fmt, p.name) in PACKAGES]
                      if previous else packages)
        if previous and len(candidates) != len(PACKAGES):
            raise ValueError("Upgrade requires exactly the daemon and NSS candidates")
        install(name, fmt, ["/packages/" + p.name for p in candidates])
        if previous:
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
        elif authentication:
            run("podman", "network", "disconnect", "podman", name)
            run("podman", "exec", name, "python3", "/smoke/auth_smoke_setup.py")
            run("podman", "exec", name, "python3", "/smoke/auth_smoke_guest.py", "test", authentication_scenario, timeout=660)
        else:
            run("podman", "exec", name, "python3", "/smoke/package_smoke_guest.py", "services", timeout=600)
        (diagnostics / "passed").write_text("Package installation, service lifecycle and basic NSS checks passed\n")
    finally:
        if authentication:
            try:
                run("podman", "cp", name + ":/run/fake-entra/events.json", diagnostics / "auth-events.json", check=False, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as error:
                print("Authentication diagnostic collection failed:", error)
        for label, args in [("container", ["inspect", name]), ("logs", ["logs", name]), ("journal", ["exec", name, "journalctl", "--no-pager", "-b", "-n", "2000"]), ("units", ["exec", name, "systemctl", "--no-pager", "status", "himmelblaud", "himmelblaud-tasks"])]:
            try:
                with (diagnostics / (label + ".log")).open("w") as log:
                    subprocess.run(["podman", *args], stdout=log, stderr=subprocess.STDOUT, timeout=30, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                print("Diagnostic collection failed:", error)
        run("podman", "rm", "--force", "--time", "10", name, check=False, timeout=60)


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "smoke", "fetch-previous", "upgrade"])
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--with-policy", action="store_true")
    parser.add_argument("--authentication", action="store_true", help="Test TAP, Hello and native SSO with fake Entra")
    parser.add_argument("--authentication-scenario", choices=("normal", "fallback"), default="fallback")
    args = parser.parse_args()
    artifacts = (ROOT / "smoke-artifacts").resolve()
    if args.command == "build":
        build(args.target, artifacts, args.with_policy, args.authentication)
    elif args.command == "fetch-previous":
        fetch_previous(args.target)
    elif args.command == "upgrade":
        failures = []
        for scenario in ("active", "disabled"):
            try:
                smoke(args.target, artifacts, (ROOT / "smoke-diagnostics" / scenario).resolve(),
                      ROOT / "previous-artifacts/packages", scenario)
            except (subprocess.SubprocessError, OSError, ValueError, RuntimeError) as error:
                print(f"Upgrade scenario {scenario} failed: {error}", flush=True)
                failures.append(scenario)
        if failures:
            raise RuntimeError("Upgrade scenarios failed: " + ", ".join(failures))
    else:
        diagnostics = (ROOT / "smoke-diagnostics").resolve()
        diagnostics /= args.authentication_scenario if args.authentication else "basic"
        smoke(args.target, artifacts, diagnostics, authentication=args.authentication,
              authentication_scenario=args.authentication_scenario)


if __name__ == "__main__":
    main()
