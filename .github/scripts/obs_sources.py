"""Isolate OBS source services from the credentials used to submit their outputs."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API = "https://api.opensuse.org/public"
PACKAGE = API + "/source/network:idm/himmelblau"
RPM = API + "/build/devel:languages:rust/openSUSE_Tumbleweed/x86_64/obs-service-cargo"
BRANCH = "stable-3.x"
GIT_URL = "https://github.com/himmelblau-idm/himmelblau"
SOURCE = re.compile(r"himmelblau-[0-9][A-Za-z0-9.+_~-]*\.tar\.(?:gz|xz|bz2|zst)")
OUTPUTS = {"_servicedata", "himmelblau.spec", "himmelblau.changes", "vendor.tar.zst"}


def xml(url):
    with urllib.request.urlopen(url, timeout=120) as stream:
        return ET.parse(stream).getroot()


def download(url, destination):
    with urllib.request.urlopen(url, timeout=120) as stream, destination.open("xb") as output:
        shutil.copyfileobj(stream, output)


def inventory(revision=""):
    if revision and not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise ValueError("Invalid OBS revision")
    query = "?expand=1" + ("&rev=" + revision if revision else "")
    directory = xml(PACKAGE + query)
    actual = directory.attrib["srcmd5"]
    if not re.fullmatch(r"[a-f0-9]{32}", actual) or (revision and actual != revision):
        raise ValueError("Unexpected OBS source revision")
    files = {}
    for node in directory.findall("entry"):
        name = node.attrib["name"]
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+~-]*", name):
            raise ValueError(f"Unexpected package source name {name!r}")
        files[name] = node.attrib["md5"]
    return actual, files, "?expand=1&rev=" + actual


def source_ref(tree):
    refs = []
    for service in tree.findall("service"):
        if service.get("name") in ("tar_scm", "obs_scm"):
            urls = service.findall("param[@name='url']")
            if len(urls) != 1 or urls[0].text not in (GIT_URL, GIT_URL + ".git"):
                raise ValueError("Unexpected OBS SCM origin")
            refs.extend(service.findall("param[@name='revision']"))
    if len(refs) != 1:
        raise ValueError("Expected one explicit Himmelblau source revision in OBS")
    ref = (refs[0].text or "").strip()
    if ref != BRANCH and not re.fullmatch(r"v?3\.\d+\.\d+(?:[-+][\w.-]+)?", ref):
        raise ValueError(f"OBS network:idm/himmelblau tracks {ref!r}; SUSE must select a 3.x target for {BRANCH}")
    return refs[0]


def inspect():
    revision, _, query = inventory()
    source_ref(xml(PACKAGE + "/_service" + query))
    print(revision)


def prepare(revision, work):
    _, files, query = inventory(revision)
    work.mkdir()
    for name in files:
        if not SOURCE.fullmatch(name):
            download(PACKAGE + "/" + urllib.parse.quote(name) + query, work / name)
    if not re.fullmatch(r"[0-9a-f]{40}", os.environ["GITHUB_SHA"]):
        raise ValueError("Invalid GitHub source SHA")
    service = ET.parse(work / "_service")
    source_ref(service).text = os.environ["GITHUB_SHA"]
    service.write(work / "_service", encoding="utf-8")
    binaries = [node.attrib["filename"] for node in xml(RPM).findall("binary")
                if re.fullmatch(r"obs-service-cargo-[0-9][A-Za-z0-9.+_~-]*-[A-Za-z0-9.+_~-]+\.x86_64\.rpm",
                                node.attrib["filename"])]
    if len(binaries) != 1:
        raise ValueError("Expected one x86_64 cargo service RPM")
    download(RPM + "/" + urllib.parse.quote(binaries[0]), work.parent / "cargo-service.rpm")


def check_handoff(handoff):
    if handoff.is_symlink() or not handoff.is_dir():
        raise ValueError("Expected an OBS handoff directory")
    files = set()
    for path in handoff.iterdir():
        if (path.is_symlink() or not path.is_file()
                or (path.name not in OUTPUTS and not SOURCE.fullmatch(path.name))):
            raise ValueError(f"Unexpected OBS output {path.name!r}")
        files.add(path.name)
    manifest = Path(__file__).resolve().parents[2] / "Cargo.toml"
    version = tomllib.loads(manifest.read_text())["workspace"]["package"]["version"]
    tarballs = [name for name in files if SOURCE.fullmatch(name)]
    if (not re.fullmatch(r"3\.\d+\.\d+(?:[-+][\w.-]+)?", version)
            or not {"himmelblau.spec", "himmelblau.changes", "vendor.tar.zst"} <= files
            or len(tarballs) != 1 or not re.match(r"himmelblau-" + re.escape(version) + r"(?:\+|\.tar\.)", tarballs[0])):
        raise ValueError("Incomplete generated OBS package or unexpected source version")
    return version


def generate(work, globals_file, handoff):
    # Apply the same manual-mode rules as "osc service mr", with the project
    # services fetched separately so no authenticated osc config is present.
    from osc.core import Serviceinfo
    service = Serviceinfo()
    service.read(ET.parse(work / "_service").getroot())
    service.read(ET.parse(globals_file).getroot(), append=True)
    os.chdir(work)
    for mode in ("manual", "trylocal"):
        if service.execute(str(work), mode):
            raise RuntimeError(f"OBS source services failed in {mode} mode")
    handoff.mkdir()
    for path in work.iterdir():
        if path.name in OUTPUTS or SOURCE.fullmatch(path.name):
            if path.is_symlink() or not path.is_file():
                raise ValueError("Unexpected generated source type")
            shutil.copyfile(path, handoff / path.name)
    check_handoff(handoff)


def apply(work, handoff, revision):
    version = check_handoff(handoff)
    _, files, _ = inventory(revision)
    if {p.name for p in work.iterdir() if p.name != ".osc"} != files.keys():
        raise ValueError("OBS package file set changed during source preparation; retry")
    for name, expected in files.items():
        path = work / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected file in the fresh checkout")
        with path.open("rb") as stream:
            # MD5 is OBS's change identifier, supplied by its HTTPS API.
            if hashlib.file_digest(stream, "md5").hexdigest() != expected:
                raise ValueError("OBS package changed during source preparation; retry")
        if SOURCE.fullmatch(name):
            path.unlink()
    for path in handoff.iterdir():
        shutil.copyfile(path, work / path.name)
    service = ET.parse(work / "_service")
    ref = source_ref(service)
    if ref.text != BRANCH:
        ref.text = BRANCH
        service.write(work / "_service", encoding="utf-8")
    print(version)


def main():
    command, *args = sys.argv[1:]
    if command == "inspect":
        inspect()
    elif command == "prepare":
        prepare(args[0], Path(args[1]).resolve())
    elif command == "generate":
        generate(*(Path(arg).resolve() for arg in args))
    elif command == "check":
        print(check_handoff(Path(args[0])))
    elif command == "apply":
        apply(Path(args[0]), Path(args[1]), args[2])
    else:
        sys.exit("Unknown subcommand")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, ET.ParseError) as error:
        sys.exit(str(error))
