"""Build the one effective configuration used by the workspace processes."""

from __future__ import annotations

import configparser
import io
import json
import os
from pathlib import Path
import pwd
import re
import tempfile
from dataclasses import asdict, dataclass

from . import APP_ID


class ConfigurationError(ValueError):
    """A setting cannot be used by this package."""


# Only options which do not select another provider, execute programs, change
# paths or enable a privileged task are accepted in the additional INI text.
# All other settings remain controlled by the package, including future core
# options which this frontend has not reviewed.
ADDITIONAL_OPTIONS = {
    "request_timeout": (1, 600),
    "connection_timeout": (1, 600),
    "cache_timeout": (1, 86400),
    "hello_pin_min_length": (6, 64),
    "hello_pin_retry_count": (1, 10),
    "fido_timeout": (1, 600),
    "debug": None,
    "intune_auth_resource": None,
}

ENFORCED_OPTIONS = {
    "enable_hello": "true",
    "enable_experimental_mfa": "false",
    "allow_console_password_only": "false",
    "apply_policy": "false",
    "enable_kerberos_cache": "false",
    "fetch_profile_picture": "false",
    "local_groups_reconcile_interval": "0",
    "hsm_type": "soft",
    "local_groups": "",
    "sudo_groups": "",
}


def normalize_upn(value: str) -> str:
    if not isinstance(value, str):
        raise ConfigurationError("The work account must be text.")
    value = value.strip().lower()
    if value.count("@") != 1 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ConfigurationError("Enter a full work account such as name@example.com.")
    local, domain = value.split("@")
    if not local or not domain or any(c in value for c in "\x00\r\n,:;=[]\\/"):
        raise ConfigurationError("The work account contains an unsupported character.")
    if len(value) > 320 or len(local) > 64:
        raise ConfigurationError("The work account is too long.")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", domain):
        raise ConfigurationError("The account domain is invalid.")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in domain.split(".")):
        raise ConfigurationError("The account domain is invalid.")
    return value


@dataclass
class Settings:
    account: str
    join_type: str = "register"
    request_timeout: int = 30
    hello_pin_min_length: int = 6
    additional: str = ""

    def validate(self) -> "Settings":
        self.account = normalize_upn(self.account)
        if not isinstance(self.additional, str):
            raise ConfigurationError("Additional options must be text.")
        if self.join_type not in {"join", "register"}:
            raise ConfigurationError("Choose Entra registration or join.")
        if not 1 <= int(self.request_timeout) <= 600:
            raise ConfigurationError("The request timeout must be between 1 and 600 seconds.")
        if not 6 <= int(self.hello_pin_min_length) <= 64:
            raise ConfigurationError("The minimum PIN length must be between 6 and 64.")
        parse_additional(self.additional)
        return self


@dataclass(frozen=True)
class Paths:
    config: Path
    data: Path
    cache: Path
    control: Path

    @classmethod
    def from_environment(cls) -> "Paths":
        # Flatpak gives these variables private, persistent directories. Do not
        # grant xdg-config/data/cache permissions: those would expose host data.
        config = Path(os.environ.get("XDG_CONFIG_HOME", "/var/config")) / "himmelblau-workspace"
        data = Path(os.environ.get("XDG_DATA_HOME", "/var/data")) / "himmelblau-workspace"
        cache = Path(os.environ.get("XDG_CACHE_HOME", "/var/cache"))
        run = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
        return cls(config, data, cache, run / "app" / APP_ID / "workspace")

    @property
    def settings(self) -> Path:
        return self.config / "settings.json"

    @property
    def effective(self) -> Path:
        return self.config / "effective.conf"

    @property
    def user_map(self) -> Path:
        return self.config / "user-map"

    @property
    def profile(self) -> Path:
        return self.data / "firefox"

    @property
    def control_socket(self) -> Path:
        return self.control / "control.sock"

    def prepare(self) -> None:
        for directory in (self.config, self.data, self.control, self.cache / "himmelblaud"):
            private_directory(directory)


def private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        raise ConfigurationError(f"The application directory is not privately owned: {path}")
    path.chmod(0o700)


def atomic_write(path: Path, content: str) -> None:
    private_directory(path.parent)
    fd, temporary = tempfile.mkstemp(prefix=".workspace-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def parse_additional(text: str) -> dict[str, str]:
    if len(text.encode("utf-8")) > 16384:
        raise ConfigurationError("Additional options must be shorter than 16 KiB.")
    parser = configparser.ConfigParser(interpolation=None, strict=True, delimiters=("=",))
    try:
        has_section = re.search(r"(?m)^[ \t]*\[", text) is not None
        parser.read_string(text if has_section else "[global]\n" + text)
    except configparser.Error as error:
        raise ConfigurationError(f"Invalid additional configuration: {error}") from error
    if parser.defaults() or any(section != "global" for section in parser.sections()):
        raise ConfigurationError("Additional options may contain only a [global] section.")
    result: dict[str, str] = {}
    if not parser.has_section("global"):
        return result
    for key, value in parser.items("global"):
        if key not in ADDITIONAL_OPTIONS:
            allowed = ", ".join(sorted(ADDITIONAL_OPTIONS))
            raise ConfigurationError(f"{key} is reserved or unsupported. Supported options: {allowed}.")
        if "\n" in value or "\r" in value:
            raise ConfigurationError(f"{key} must be a single-line value.")
        limits = ADDITIONAL_OPTIONS[key]
        if limits is None:
            if value.lower() not in {"true", "false"}:
                raise ConfigurationError(f"{key} must be true or false.")
            value = value.lower()
        else:
            try:
                number = int(value)
            except ValueError as error:
                raise ConfigurationError(f"{key} must be an integer.") from error
            if not limits[0] <= number <= limits[1]:
                raise ConfigurationError(f"{key} must be between {limits[0]} and {limits[1]}.")
            value = str(number)
        result[key] = value
    return result


def render_configuration(settings: Settings, paths: Paths, runtime: Path) -> str:
    settings.validate()
    domain = settings.account.split("@")[1]
    values = {
        "domain": domain,
        "pam_allow_groups": settings.account,
        "join_type": settings.join_type,
        "request_timeout": str(settings.request_timeout),
        "hello_pin_min_length": str(settings.hello_pin_min_length),
    }
    values.update(parse_additional(settings.additional))
    values.update(ENFORCED_OPTIONS)
    values.update({
        "socket_path": str(runtime / "resolver.sock"),
        "broker_socket_path": str(runtime / "broker.sock"),
        "task_socket_path": str(runtime / "tasks.sock"),
        "db_path": str(paths.data / "identity.db"),
        "hsm_pin_path": str(paths.data / "hsm-pin"),
        "user_map_file": str(paths.user_map),
    })
    parser = configparser.ConfigParser(interpolation=None)
    parser["global"] = values
    output = io.StringIO()
    parser.write(output)
    return output.getvalue()


def save_configuration(settings: Settings, paths: Paths, runtime: Path) -> None:
    settings.validate()
    local = pwd.getpwuid(os.getuid()).pw_name
    if not local or any(c in local for c in ":\r\n\x00"):
        raise ConfigurationError("The sandbox's local account cannot be mapped safely.")
    paths.prepare()
    atomic_write(paths.effective, render_configuration(settings, paths, runtime))
    atomic_write(paths.user_map, f"{local}:{settings.account}\n")
    atomic_write(paths.settings, json.dumps(asdict(settings), indent=2) + "\n")


def load_settings(paths: Paths) -> Settings | None:
    if not paths.settings.exists():
        return None
    try:
        value = json.loads(paths.settings.read_text(encoding="utf-8"))
        return Settings(**value).validate()
    except (OSError, ValueError, TypeError) as error:
        raise ConfigurationError(f"Cannot load saved workspace settings: {error}") from error

