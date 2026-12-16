#!/usr/bin/env python3
"""Build the current working tree as a private Himmelblau Workspace Flatpak.

The host needs Python 3.11+, Git, Flatpak and flatpak-builder, but not Rust.
Cargo vendoring runs in the SDK with network access; the actual application
build is offline. Resolved downloads and their hashes are retained for review.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import urllib.parse
import zipfile


ROOT = Path(__file__).resolve().parents[1]
APP_ID = "org.himmelblau_idm.Workspace"
RUNTIME_VERSION = "51"
SDK_EXTENSION_VERSION = "26.08"
RUST_EXTENSION = "org.freedesktop.Sdk.Extension.rust-stable"
RUST_TOOLCHAIN_VERSION = "1.99.0"
RUST_TOOLCHAIN_PREFIX = "/app/lib/himmelblau-build-rust"
# Published alongside the official standalone installers at static.rust-lang.org.
RUST_TOOLCHAIN_SHA256 = {
    "x86_64": "891c6366d7100feda0bca4c03ce63f3c9ac827cbebbc283e7433061d42c6a376",
    "aarch64": "5a30ce742be0835d9b23fc862db5cbbbc71464e1c9b1fca22917e10e4ba32a92",
}
SSO_ID = "linux-entra-sso@example.com"
CALLBACK_ID = "workspace-auth@himmelblau-idm.org"
SSO_URL = (
    "https://github.com/siemens/linux-entra-sso/releases/download/"
    "v1.13.0/linux_entra_sso-1.13.0.xpi"
)
# The upstream release asset is AMO-signed (its internal version is 1.13.0.1).
SSO_SHA256 = "eed55f36050df53886c28c1e3bbea2274579094bf3af6a842f27bfbc4a37d6dc"
FIREFOX_VERSIONS = "https://product-details.mozilla.org/1.0/firefox_versions.json"
RUNTIME_REPO = "https://dl.flathub.org/repo/flathub.flatpakrepo"


def run(*args: str | Path, cwd: Path | None = None, capture: bool = False) -> str:
    command = [str(arg) for arg in args]
    print("+", shlex.join(command), file=sys.stderr, flush=True)
    result = subprocess.run(
        command, cwd=cwd, check=True, text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout if capture else ""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def download(url: str, destination: Path, expected: str | None = None) -> str:
    if not url.startswith("https://"):
        raise ValueError("Downloads must use HTTPS")
    if destination.is_file() and expected and sha256(destination) == expected:
        return expected
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Himmelblau-Flatpak-builder"})
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as output:
            if not response.url.startswith("https://"):
                raise ValueError("Download redirected away from HTTPS")
            shutil.copyfileobj(response, output)
        actual = sha256(temporary)
        if expected and actual != expected:
            raise ValueError(f"Checksum mismatch for {url}")
        temporary.replace(destination)
        return actual
    finally:
        temporary.unlink(missing_ok=True)


def firefox_checksum(sums: str, version: str, arch: str) -> tuple[str, str]:
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", version):
        raise ValueError("Firefox must be a stable release version, e.g. 162.0.1")
    platform = {"x86_64": "linux-x86_64", "aarch64": "linux-aarch64"}[arch]
    entries = {}
    for line in sums.splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r"[a-fA-F0-9]{64}", fields[0]):
            entries[fields[1].lstrip("*")] = fields[0].lower()
    for suffix in ("tar.xz", "tar.bz2"):
        filename = f"{platform}/en-US/firefox-{version}.{suffix}"
        if filename in entries:
            return filename, entries[filename]
    raise ValueError(f"Mozilla has no verified {arch} en-US archive for Firefox {version}")


def validate_xpi(path: Path, expected_id: str) -> None:
    # Firefox performs the cryptographic AMO signature verification on install.
    # Reject an accidental source ZIP or the wrong extension before packaging.
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        settings = manifest.get("browser_specific_settings", manifest.get("applications", {}))
        if settings.get("gecko", {}).get("id") != expected_id:
            raise ValueError(f"{path.name} has the wrong Firefox extension ID")
        names = {name.lower() for name in archive.namelist()}
        if "meta-inf/mozilla.rsa" not in names or "meta-inf/mozilla.sf" not in names:
            raise ValueError(f"{path.name} is not an AMO-signed XPI; unsigned source ZIPs are not accepted")


def rust_toolchain_source(arch: str) -> dict[str, str]:
    target = f"{arch}-unknown-linux-gnu"
    return {
        "version": RUST_TOOLCHAIN_VERSION,
        "target": target,
        "url": f"https://static.rust-lang.org/dist/rust-{RUST_TOOLCHAIN_VERSION}-{target}.tar.xz",
        "sha256": RUST_TOOLCHAIN_SHA256[arch],
    }


def resolve_sources(state: Path, arch: str, version: str | None, refresh: bool) -> dict:
    lock_path = state / "sources.lock.json"
    toolchain = rust_toolchain_source(arch)
    if lock_path.is_file() and not refresh:
        lock = json.loads(lock_path.read_text())
        sso = lock.get("sso", {})
        if (lock.get("arch") == arch and (not version or lock["firefox"]["version"] == version)
                and sso.get("url") == SSO_URL and sso.get("sha256") == SSO_SHA256
                and lock.get("rust_toolchain") == toolchain):
            return lock
    downloads = state / "downloads"
    if not version:
        feed = downloads / "firefox_versions.json"
        download(FIREFOX_VERSIONS, feed)
        version = json.loads(feed.read_text())["LATEST_FIREFOX_VERSION"]
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", version):
        raise ValueError("Invalid stable Firefox version")
    release = f"https://archive.mozilla.org/pub/firefox/releases/{version}/"
    sums = downloads / f"firefox-{version}-SHA256SUMS"
    download(release + "SHA256SUMS", sums)
    relative, checksum = firefox_checksum(sums.read_text(), version, arch)
    sso_file = downloads / "linux-entra-sso-1.13.0.xpi"
    sso_checksum = download(SSO_URL, sso_file, SSO_SHA256)
    validate_xpi(sso_file, SSO_ID)
    lock = {
        "schema": 2,
        "arch": arch,
        "runtime": f"org.gnome.Platform//{RUNTIME_VERSION}",
        "rust_toolchain": toolchain,
        "firefox": {"version": version, "url": release + relative, "sha256": checksum},
        "sso": {"version": "1.13.0", "url": SSO_URL, "sha256": sso_checksum},
    }
    write_json(lock_path, lock)
    return lock


def snapshot_worktree(source: Path, destination: Path) -> str:
    """Include tracked edits/deletions and new non-ignored files, never .git."""
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=source, check=True, stdout=subprocess.PIPE,
    )
    digest = hashlib.sha256()
    for raw in sorted(set(result.stdout.split(b"\0")) - {b""}):
        relative = Path(os.fsdecode(raw))
        if relative.parts[0] in {".git", "target", "packaging", ".flatpak-builder"}:
            continue
        origin = source / relative
        if not origin.exists() and not origin.is_symlink():
            continue  # A tracked file deleted in the working tree.
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        digest.update(raw + b"\0")
        if origin.is_symlink():
            link = os.readlink(origin)
            if not origin.resolve().is_relative_to(source.resolve()):
                raise ValueError(f"Source symlink escapes the working tree: {relative}")
            target.symlink_to(link)
            digest.update(b"symlink\0" + os.fsencode(link))
        elif origin.is_file():
            shutil.copy2(origin, target)
            digest.update(str(origin.stat().st_mode & 0o777).encode() + b"\0")
            digest.update(bytes.fromhex(sha256(target)))
        else:
            raise ValueError(f"Unsupported source entry: {relative}")
    return digest.hexdigest()


def require_runtimes(arch: str) -> dict[str, str]:
    refs = [
        f"org.gnome.Platform/{arch}/{RUNTIME_VERSION}",
        f"org.gnome.Sdk/{arch}/{RUNTIME_VERSION}",
        f"{RUST_EXTENSION}/{arch}/{SDK_EXTENSION_VERSION}",
    ]
    commits = {}
    for ref in refs:
        found = subprocess.run(["flatpak", "info", "--user", "--show-commit", ref], text=True, capture_output=True)
        if found.returncode:
            raise RuntimeError(
                "Install the build runtimes first (no application is installed):\n"
                f"  flatpak remote-add --user --if-not-exists flathub {RUNTIME_REPO}\n"
                "  flatpak install --user flathub " + " ".join(refs)
            )
        commits[ref] = found.stdout.strip()
    return commits


def prepare_sdk_network(sdk: Path, host_etc: Path = Path("/etc")) -> None:
    """Give only the disposable dependency-fetch SDK a resolver snapshot.

    Flatpak's writable SDK makes /etc a symlink to /usr/etc and skips its
    normal host resolver mounts (FLATPAK_RUN_FLAG_WRITABLE_ETC). Sharing the
    network namespace alone therefore does not provide DNS configuration.
    These files never enter the application's build sources or runtime.
    """
    sdk_etc = sdk / "usr/etc"
    sdk_etc.mkdir(parents=True, exist_ok=True)
    for name in ("resolv.conf", "hosts", "host.conf", "gai.conf"):
        try:
            contents = (host_etc / name).read_bytes()
        except FileNotFoundError:
            if name == "resolv.conf":
                raise RuntimeError("The host has no readable /etc/resolv.conf for SDK dependency downloads") from None
            continue
        destination = sdk_etc / name
        # Dereference host symlinks when reading, but replace SDK symlinks or
        # hardlinks before writing so no host/runtime file can be modified.
        destination.unlink(missing_ok=True)
        destination.write_bytes(contents)
        destination.chmod(0o644)


def vendor_dependencies(source: Path, state: Path, arch: str) -> Path:
    lock_digest = sha256(source / "Cargo.lock")
    vendor = state / "vendor" / lock_digest
    cargo_config = vendor.parent / f"{lock_digest}.toml"
    if not vendor.is_dir() or not cargo_config.is_file():
        if vendor.exists():
            shutil.rmtree(vendor)
        vendor.parent.mkdir(parents=True, exist_ok=True)
        sdk = state / "prefetch-sdk"
        init = ["flatpak", "build-init", f"--arch={arch}", "--writable-sdk",
                f"--sdk-extension={RUST_EXTENSION}"]
        if (sdk / "metadata").exists():
            init.append("--update")
        run(*init, sdk, APP_ID, "org.gnome.Sdk", "org.gnome.Platform", RUNTIME_VERSION)
        prepare_sdk_network(sdk)
        cargo_home = state / "cargo-home"
        cargo_home.mkdir(exist_ok=True)
        prefetch = [
            "flatpak", "build", "--die-with-parent", "--share=network",
            f"--filesystem={state}", f"--build-dir={source}",
            f"--env=CARGO_HOME={cargo_home}", "--env=CARGO_NET_OFFLINE=false",
            "--env=PATH=/usr/lib/sdk/rust-stable/bin:/usr/bin:/bin",
            sdk,
        ]
        # Check the same sandbox before Cargo retries once for every dependency.
        # urllib respects proxy settings as well as the copied host resolver.
        run(*prefetch, "python3", "-c", """import urllib.request
try:
    with urllib.request.urlopen('https://index.crates.io/config.json', timeout=20):
        pass
except OSError:
    raise SystemExit('The dependency-download SDK cannot reach crates.io; check DNS, proxy and TLS settings.') from None
""")
        config = run(
            *prefetch, "/usr/lib/sdk/rust-stable/bin/cargo", "vendor", "--locked",
            "--versioned-dirs", vendor, capture=True,
        )
        # cargo vendor also emits the exact git-source replacement, including
        # RustCrypto/RSA. Only its host destination changes in the final build.
        config = re.sub(r'^directory = .*$', 'directory = "vendor"', config, flags=re.MULTILINE)
        if "[source.vendored-sources]" not in config:
            raise RuntimeError("cargo vendor did not return a source replacement configuration")
        cargo_config.write_text(config, encoding="utf-8")
    (source / ".cargo").mkdir(exist_ok=True)
    original = source / ".cargo/config.toml"
    if original.exists():
        raise RuntimeError("A checked-in .cargo/config.toml needs an explicit vendor configuration merge")
    shutil.copy2(cargo_config, original)
    return vendor


def render_manifest(source: Path, vendor: Path, state: Path, lock: dict,
                    branch: str, callback: Path | None) -> dict:
    platform = source / "platform/flatpak"
    manifest = json.loads((platform / f"{APP_ID}.json").read_text())
    manifest["branch"] = branch
    firefox = lock["firefox"]
    toolchain = lock["rust_toolchain"]
    commands = [
        "pkg-config --exists openssl dbus-1 libudev sqlite3",
        "command -v cc && command -v msgfmt && command -v rustc && command -v cargo && rustc --version",
        f"python3 -c 'import subprocess; version = subprocess.check_output([\"rustc\", \"--version\"], text=True).split()[1]; assert version == \"{RUST_TOOLCHAIN_VERSION}\", \"Expected the packaged Rust {RUST_TOOLCHAIN_VERSION} build toolchain\"'",
        "cargo build --offline --locked --release -p himmelblaud --bin himmelblaud -p broker --bin broker -p sso --bin linux-entra-sso",
        "cargo build --offline --locked --release -p aad-tool --bin himmelblau-workspace-auth --no-default-features --features workspace-auth",
        "install -Dm755 target/release/himmelblaud /app/bin/himmelblaud",
        "install -Dm755 target/release/broker /app/bin/himmelblau_broker",
        "install -Dm755 target/release/linux-entra-sso /app/bin/linux-entra-sso",
        "install -Dm755 target/release/himmelblau-workspace-auth /app/bin/himmelblau-workspace-auth",
        "install -Dm755 platform/flatpak/himmelblau-workspace /app/bin/himmelblau-workspace",
        "install -Dm755 platform/flatpak/firefox /app/bin/firefox",
        "mkdir -p /app/lib/himmelblau-workspace /app/share/himmelblau-workspace",
        "cp -a src/workspace/himmelblau_workspace /app/lib/himmelblau-workspace/",
        "install -Dm755 platform/flatpak/browser-auth/native_host.py /app/bin/himmelblau-workspace-browser-host",
        "install -Dm644 platform/flatpak/linux_entra_sso.json /app/lib/mozilla/native-messaging-hosts/linux_entra_sso.json",
        "install -Dm644 platform/flatpak/browser-auth/himmelblau_workspace_auth.json /app/lib/mozilla/native-messaging-hosts/himmelblau_workspace_auth.json",
        "install -Dm644 platform/flatpak/policies.json /app/lib/firefox/distribution/policies.json",
        "cp -a platform/flatpak/dbus /app/share/himmelblau-workspace/",
        f"install -Dm644 platform/flatpak/{APP_ID}.desktop /app/share/applications/{APP_ID}.desktop",
        f"install -Dm644 platform/flatpak/{APP_ID}.metainfo.xml /app/share/metainfo/{APP_ID}.metainfo.xml",
        f"install -Dm644 platform/flatpak/{APP_ID}.svg /app/share/icons/hicolor/scalable/apps/{APP_ID}.svg",
        "if test -d target/release/locale; then cp -a target/release/locale /app/share/; fi",
    ]
    manifest["modules"] = [
        {"name": "rust-toolchain", "buildsystem": "simple",
         "build-options": {"no-debuginfo": True},
         "build-commands": [
             f"./install.sh --prefix={RUST_TOOLCHAIN_PREFIX} --components=rustc,cargo,rust-std-{toolchain['target']} --disable-ldconfig",
         ],
         "cleanup": [RUST_TOOLCHAIN_PREFIX.removeprefix("/app")],
         "sources": [{"type": "archive", "url": toolchain["url"], "sha256": toolchain["sha256"]}]},
        {"name": "firefox", "buildsystem": "simple",
         "build-commands": ["mkdir -p /app/lib/firefox", "cp -a . /app/lib/firefox/"],
         "sources": [{"type": "archive", "url": firefox["url"], "sha256": firefox["sha256"]}]},
        {"name": "himmelblau", "buildsystem": "simple", "build-commands": commands,
         "sources": [{"type": "dir", "path": str(source)},
                     {"type": "dir", "path": str(vendor), "dest": "vendor"}]},
        {"name": "firefox-sso", "buildsystem": "simple",
         "build-commands": ["install -Dm644 linux-entra-sso.xpi /app/share/himmelblau-workspace/linux-entra-sso.xpi"],
         "sources": [{"type": "file", "url": lock["sso"]["url"], "sha256": lock["sso"]["sha256"],
                      "dest-filename": "linux-entra-sso.xpi"}]},
    ]
    if callback:
        manifest["modules"].append({
            "name": "firefox-auth-callback", "buildsystem": "simple",
            "build-commands": ["install -Dm644 callback-extension.xpi /app/share/himmelblau-workspace/callback-extension.xpi"],
            "sources": [{"type": "file", "path": str(callback), "dest-filename": "callback-extension.xpi"}],
        })
    return manifest


def smoke(build_dir: Path) -> None:
    # Use the runtime, not the SDK, so missing runtime dependencies are detected.
    check = """import os, pathlib, subprocess
import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gtk
import sys
sys.path.insert(0, '/app/lib/himmelblau-workspace')
import himmelblau_workspace
paths = ['/app/bin/' + name for name in (
    'himmelblaud', 'himmelblau_broker', 'linux-entra-sso', 'himmelblau-workspace-auth')]
paths += ['/app/lib/firefox/firefox', '/app/lib/firefox/libxul.so']
for binary in paths:
    assert pathlib.Path(binary).is_file(), binary
    environment = dict(os.environ)
    if binary.startswith('/app/lib/firefox/'):
        # Mozilla's launcher loads its private libraries beside libxul. ldd
        # inspects libxul directly and otherwise selects the runtime's NSS.
        environment['LD_LIBRARY_PATH'] = '/app/lib/firefox:' + environment.get('LD_LIBRARY_PATH', '')
    result = subprocess.run(['ldd', binary], text=True, capture_output=True, env=environment)
    assert result.returncode == 0, result.stderr or result.stdout
    assert 'not found' not in result.stdout, result.stdout
assert not pathlib.Path('/app/bin/himmelblaud_tasks').exists()
assert not pathlib.Path('/app/lib/himmelblau-build-rust').exists(), 'Build toolchain was not cleaned up'
subprocess.run(['dbus-daemon', '--version'], check=True)
subprocess.run(['/app/bin/firefox', '--version'], check=True, timeout=30)
print('Packaged Python/GTK, native libraries, private broker and Firefox are present.')
"""
    run("flatpak", "build", "--runtime", "--unshare=network", "--nosocket=wayland",
        "--nosocket=session-bus", "--nosocket=system-bus", build_dir, "python3", "-c", check)


def build(args: argparse.Namespace, state: Path, output: Path) -> None:
    for tool in ("git", "flatpak", "flatpak-builder"):
        if not shutil.which(tool):
            raise RuntimeError(f"Build prerequisite missing: {tool}")
    runtime_commits = require_runtimes(args.arch)
    state.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    lock = resolve_sources(state, args.arch, args.firefox_version, args.refresh)
    source = state / "source"
    if source.exists():
        shutil.rmtree(source)
    source.mkdir()
    tree_digest = snapshot_worktree(ROOT, source)
    vendor = vendor_dependencies(source, state, args.arch)
    callback = None
    if args.signed_callback_xpi:
        requested = Path(args.signed_callback_xpi).resolve()
        validate_xpi(requested, CALLBACK_ID)
        callback = state / "callback-extension.xpi"
        shutil.copy2(requested, callback)
    manifest = render_manifest(source, vendor, state, lock, args.branch, callback)
    manifest_path = state / f"{APP_ID}.json"
    write_json(manifest_path, manifest)
    provenance = {
        **lock,
        "branch": args.branch,
        "himmelblau_channel": "working-tree" if args.branch == "test" else "nightly",
        "himmelblau_commit": run("git", "rev-parse", "HEAD", cwd=ROOT, capture=True).strip(),
        "working_tree_sha256": tree_digest,
        "working_tree_dirty": bool(run("git", "status", "--porcelain", cwd=ROOT, capture=True).strip()),
        "cargo_lock_sha256": sha256(source / "Cargo.lock"),
        "runtime_commits": runtime_commits,
        "callback_xpi_sha256": sha256(callback) if callback else None,
        "browser_auth": "signed-callback" if callback else "device-code",
    }
    write_json(output / "build-info.json", provenance)
    shutil.copy2(manifest_path, output / "resolved-manifest.json")
    build_dir = state / "build"
    run("flatpak-builder", "--user", f"--arch={args.arch}", "--force-clean",
        f"--state-dir={state / 'builder'}", f"--repo={output / 'repo'}", build_dir, manifest_path)
    smoke(build_dir)
    run("flatpak", "build-bundle", f"--arch={args.arch}", f"--runtime-repo={RUNTIME_REPO}",
        output / "repo", output / f"{APP_ID}.flatpak", APP_ID, args.branch)
    print(f"Built {output / (APP_ID + '.flatpak')} ({provenance['browser_auth']}).")


def publishing_destination(environment: dict[str, str]) -> tuple[str, str, str, str]:
    """Validate values that also cross the SSH remote-shell boundary."""
    target = environment.get("FLATPAK_PUBLISH_SSH_TARGET", "")
    directory = environment.get("FLATPAK_PUBLISH_PATH", "")
    url = environment.get("FLATPAK_REPOSITORY_URL", "").rstrip("/")
    key = environment.get("FLATPAK_GPG_KEY_ID", "")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*", target):
        raise ValueError("FLATPAK_PUBLISH_SSH_TARGET must be user@hostname")
    if (not re.fullmatch(r"/[a-zA-Z0-9_./-]+", directory)
            or any(part in {".", ".."} for part in directory.split("/"))
            or directory.rstrip("/") in {"", "/"}):
        raise ValueError("FLATPAK_PUBLISH_PATH must be a dedicated absolute repository directory")
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or any(char.isspace() for char in url)):
        raise ValueError("FLATPAK_REPOSITORY_URL must be a public HTTPS repository URL")
    if not re.fullmatch(r"[a-fA-F0-9]{40,64}", key):
        raise ValueError("FLATPAK_GPG_KEY_ID must be a full signing-key fingerprint")
    return target, directory.rstrip("/"), url, key


def publish(args: argparse.Namespace, output: Path) -> None:
    """Publish to a configured repository; only the trusted CI job calls this."""
    target, directory, url, key = publishing_destination(dict(os.environ))
    for name in ("FLATPAK_GPG_PRIVATE_KEY", "FLATPAK_SSH_PRIVATE_KEY", "FLATPAK_SSH_KNOWN_HOSTS"):
        if not os.environ.get(name):
            raise ValueError(f"Publishing credential missing: {name}")
    provenance = json.loads((output / "build-info.json").read_text())
    if provenance["branch"] != "nightly" or provenance["working_tree_dirty"]:
        raise ValueError("Only a clean nightly checkout can be published")
    expected_commit = os.environ.get("GITHUB_SHA")
    if expected_commit and provenance["himmelblau_commit"] != expected_commit:
        raise ValueError("Build provenance does not match the trusted workflow revision")
    if provenance["arch"] != args.arch:
        raise ValueError("Build provenance architecture does not match the requested publication")
    # This dedicated, unencrypted CI signing key is supplied by a protected
    # environment. Never pass secret contents as process arguments or log them.
    with tempfile.TemporaryDirectory(prefix="himmelblau-flatpak-publish-") as temporary:
        private = Path(temporary)
        private.chmod(0o700)
        gpg = private / "gnupg"
        gpg.mkdir(mode=0o700)
        subprocess.run(
            ["gpg", "--homedir", str(gpg), "--batch", "--import"],
            input=os.environ["FLATPAK_GPG_PRIVATE_KEY"], text=True, check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        public_key = subprocess.run(
            ["gpg", "--homedir", str(gpg), "--batch", "--export", key],
            check=True, stdout=subprocess.PIPE,
        ).stdout
        if not public_key:
            raise ValueError("The configured GPG fingerprint was not imported")
        key_file = private / "repository.gpg"
        key_file.write_bytes(public_key)
        identity = private / "id_publish"
        identity.write_text(os.environ["FLATPAK_SSH_PRIVATE_KEY"] + "\n")
        identity.chmod(0o600)
        known_hosts = private / "known_hosts"
        known_hosts.write_text(os.environ["FLATPAK_SSH_KNOWN_HOSTS"] + "\n")
        ssh = ["ssh", "-i", str(identity), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}"]
        remote = f"{target}:{directory}/"
        repository = private / "repo"
        repository.mkdir()
        run(*ssh, target, "mkdir", "-p", "--", directory)
        run("rsync", "-a", "--safe-links", "-e", shlex.join(ssh), remote, f"{repository}/")
        if not (repository / "config").is_file():
            run("ostree", f"--repo={repository}", "init", "--mode=archive-z2")
        run("flatpak", "build-commit-from", f"--src-repo={output / 'repo'}",
            f"--gpg-sign={key}", f"--gpg-homedir={gpg}", "--no-update-summary",
            "--update-appstream", repository, f"app/{APP_ID}/{args.arch}/nightly")
        run("flatpak", "build-update-repo", f"--gpg-sign={key}", f"--gpg-homedir={gpg}",
            "--title=Himmelblau Workspace Nightly", "--default-branch=nightly",
            f"--gpg-import={key_file}", repository)
        encoded_key = base64.b64encode(public_key).decode("ascii")
        (repository / "himmelblau-workspace.flatpakrepo").write_text(
            "[Flatpak Repo]\nTitle=Himmelblau Workspace Nightly\n"
            f"Url={url}\nDefaultBranch=nightly\nGPGKey={encoded_key}\n")
        (repository / "himmelblau-workspace.flatpakref").write_text(
            f"[Flatpak Ref]\nName={APP_ID}\nBranch=nightly\n"
            f"Title=Himmelblau Workspace\nUrl={url}\nIsRuntime=false\n"
            f"SuggestRemoteName=himmelblau-workspace\nRuntimeRepo={RUNTIME_REPO}\nGPGKey={encoded_key}\n")
        write_json(repository / "build-info" / f"{provenance['himmelblau_commit']}-{args.arch}.json", provenance)
        write_json(repository / "build-info" / f"latest-{args.arch}.json", provenance)
        # Publish immutable objects before refs and signed summary. Retain older
        # objects so clients with the previous summary can finish their update.
        run("rsync", "-a", "--delay-updates", "--exclude=/summary", "--exclude=/summary.sig",
            "--exclude=/refs/", "-e", shlex.join(ssh), f"{repository}/", remote)
        run("rsync", "-a", "--delay-updates", "-e", shlex.join(ssh),
            f"{repository / 'refs'}/", f"{remote}refs/")
        run("rsync", "-a", "--delay-updates", "-e", shlex.join(ssh),
            repository / "summary", repository / "summary.sig", remote)
    print(f"Published the signed nightly repository at {url}.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "install", "run", "clean", "check", "publish"))
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default=os.uname().machine)
    parser.add_argument("--branch", choices=("test", "nightly"), default="test")
    parser.add_argument("--refresh", action="store_true", help="Resolve the newest stable Firefox again")
    parser.add_argument("--firefox-version", help="Use an explicit stable Firefox release")
    parser.add_argument("--signed-callback-xpi", default=os.environ.get("FLATPAK_SIGNED_CALLBACK_XPI"),
                        help="Optional AMO-signed workspace authentication extension")
    args = parser.parse_args()
    state = ROOT / "target/flatpak" / args.arch
    output = ROOT / "packaging/flatpak" / args.arch
    try:
        if args.command == "build":
            build(args, state, output)
        elif args.command == "install":
            bundle = output / f"{APP_ID}.flatpak"
            if not bundle.is_file():
                raise RuntimeError("Build the bundle first with make flatpak")
            run("flatpak", "install", "--user", "--reinstall", bundle)
        elif args.command == "run":
            run("flatpak", "run", f"--arch={args.arch}", f"--branch={args.branch}", APP_ID)
        elif args.command == "check":
            smoke(state / "build")
        elif args.command == "publish":
            publish(args, output)
        elif args.command == "clean":
            for directory in (state, output):
                if directory.exists():
                    shutil.rmtree(directory)
            print("Removed build output; installed applications and their data are unchanged.")
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(f"Flatpak build: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
