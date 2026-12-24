"""Editable Debian login configuration and its validated worker settings."""
from dataclasses import dataclass, replace
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import string
import tomllib

from setup_guidance import destination
from setup_i18n import tr

CONFIG = Path("/etc/hotstone-login/server.toml")
BANNER = CONFIG.with_name("banner.txt")
STATE = Path("/var/lib/hotstone-login")
ACTIVE = STATE / "active.toml"
SOCKET = "hotstone-login.socket"
UNITS = Path("/etc/systemd/system")

# The 1 GiB service budget reserves 256 MiB for the supervisor, libraries and
# bursts, plus a conservative 48 MiB per connection. Measured import-only anon
# RSS was about 20.4 MiB per broker/parser pair; 48 MiB is an engineering budget,
# not a proven worst-case bound. Kernel memory enforcement remains independent.
MAX_CONNECTIONS = 16
MAX_STARTUPS = 256
MAX_HANDSHAKES = 8
MAX_CHANNELS = 8


def effective_settings(settings):
    """Keep old TOML readable while enforcing this build's resource budget."""
    maximum = min(settings.max_connections, MAX_CONNECTIONS)
    startups = min(settings.max_startups, MAX_STARTUPS)
    return replace(settings, max_connections=maximum, max_startups=startups,
                   max_startups_per_source=min(settings.max_startups_per_source, startups),
                   max_handshakes=min(settings.max_handshakes, MAX_HANDSHAKES, maximum),
                   max_channels=min(settings.max_channels, MAX_CHANNELS))


def connection_limits(settings):
    return {key: getattr(settings, key) for key in
            ('max_connections', 'max_startups', 'max_startups_per_source', 'max_handshakes', 'max_channels')}


@dataclass(frozen=True)
class Settings:
    user: str
    address: str
    port: int
    authorized_key: Path
    sftp: bool = True
    banner: str = str(BANNER)
    autostart: bool = True

    terminal: str = "windows"
    destination: str = ""
    language: str = "en"
    ssh_policy: str = "keep-active"
    auth_timeout: int = 20
    max_startups: int = 64
    max_startups_per_source: int = 4
    max_connections: int = 16
    max_channels: int = 8
    max_handshakes: int = 8
    admin_networks: tuple[str, ...] = ()
    source_ipv6_prefix_length: int = 48
    require_fido2: bool = False

    def validate(self, require_account=True):
        """Validate settings; only the account lookup may be deferred by the wizard.

        Normal configuration loading always requires an existing login account.
        The explicit opt-out is solely for a planned account before creation.
        """
        if type(self.require_fido2) is not bool:
            raise ValueError("require_fido2 must be true or false")
        if type(require_account) is not bool:
            raise TypeError("require_account must be true or false")
        if self.terminal not in ("windows", "linux", "macos", "posix") or not isinstance(self.destination, str):
            raise ValueError(tr("In [client] windows, linux oder macos und ein vom PC erreichbares Ziel wählen.",
                                "Select windows, linux or macos and a reachable PC destination in [client]."))
        if self.language not in ("de", "en"):
            raise ValueError(tr("[installer] language muss de oder en sein.", "[installer] language must be de or en."))
        if self.ssh_policy not in ("keep-active", "deactivate"):
            raise ValueError(tr("[installer] ssh_policy muss keep-active oder deactivate sein.",
                                "[installer] ssh_policy must be keep-active or deactivate."))
        for value, lower, upper in ((self.auth_timeout, 10, 120), (self.max_startups, 1, 256),
                                    (self.max_startups_per_source, 1, 32), (self.max_connections, 1, 4096),
                                    (self.max_channels, 1, 64), (self.max_handshakes, 1, 64),
                                    (self.source_ipv6_prefix_length, 1, 128)):
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(tr("Ungültiger Wert in [security].", "Invalid value in [security]."))
        if self.max_startups_per_source > self.max_startups:
            raise ValueError(tr("Die Verbindungsgrenzen in [security] sind widersprüchlich.",
                                "The connection limits in [security] are inconsistent."))
        if not isinstance(self.admin_networks, tuple) or len(self.admin_networks) > 16:
            raise ValueError(tr("admin_networks benötigt höchstens 16 kanonische CIDR-Netze.",
                                "admin_networks requires at most 16 canonical CIDR networks."))
        seen_networks = set()
        parsed_networks = []
        for entry in self.admin_networks:
            if not isinstance(entry, str) or len(entry) > 64:
                raise ValueError('admin_networks entries must be canonical CIDR strings')
            try:
                network = ipaddress.ip_network(entry, strict=True)
            except ValueError:
                raise ValueError('Invalid canonical CIDR in admin_networks') from None
            if (network.prefixlen == 0 or str(network) != entry or entry in seen_networks
                    or isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped is not None):
                raise ValueError('Use unique canonical CIDRs in admin_networks; /0 and IPv4-mapped IPv6 are not allowed')
            seen_networks.add(entry)
            parsed_networks.append(network)
        for version in (4, 6):
            if any(network.prefixlen == 0 for network in ipaddress.collapse_addresses(
                    network for network in parsed_networks if network.version == version)):
                raise ValueError('admin_networks must not collectively cover an entire address family')
        if self.admin_networks and min(self.max_startups, self.max_handshakes, self.max_connections,
                                      MAX_STARTUPS, MAX_HANDSHAKES, MAX_CONNECTIONS) < 3:
            raise ValueError('Admin admission reservations require at least three preauth, handshake and connection slots')
        if self.destination:
            destination(self.destination)
        if not isinstance(self.user, str) or not isinstance(self.address, str) or not isinstance(self.banner, str):
            raise ValueError(tr("user, listen_address und banner_file müssen Text sein.",
                                "Use text for user, listen_address and banner_file."))
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*[$]?", self.user) or self.user == "root":
            raise ValueError(tr("Einen gültigen Linux-Benutzernamen außer root wählen.",
                                "Choose a valid Linux user name other than root."))
        try:
            account = pwd.getpwnam(self.user)
        except KeyError:
            if require_account:
                raise ValueError(tr("Das Linux-Konto existiert noch nicht.", "The Linux account does not exist yet.")) from None
            account = None
        if account is not None and (account.pw_uid == 0 or not Path(account.pw_shell).is_absolute()
                                    or Path(account.pw_shell).name in ("false", "nologin")):
            raise ValueError(tr("Ein Linux-Konto außer root mit gültiger Login-Shell wählen.",
                                "Choose a non-root Linux account with a login shell."))
        address = ipaddress.ip_address(self.address)
        if address.is_multicast or "%" in self.address or type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError(tr("Eine lokale Unicast-Adresse und einen TCP-Port von 1 bis 65535 wählen.",
                                "Choose a local unicast address and a TCP port from 1 to 65535."))
        if type(self.sftp) is not bool or type(self.autostart) is not bool:
            raise ValueError(tr("sftp und autostart müssen true oder false sein.", "Set sftp and autostart to true or false."))
        if not isinstance(self.authorized_key, (str, Path)):
            raise ValueError(tr("Einen absoluten Dateipfad für authorized_key_file angeben.",
                                "Enter an absolute file path for authorized_key_file."))
        for path in (str(self.authorized_key), self.banner):
            if path and (not Path(path).is_absolute() or not path.isprintable()):
                raise ValueError(tr("Einen absoluten Dateipfad angeben.", "Enter an absolute file path."))
        return account

    def dump(self):
        def quote(value):
            return json.dumps(str(value), ensure_ascii=False)
        return (f"[server]\nlisten_address = {quote(self.address)}\nport = {self.port}\nuser = {quote(self.user)}\n"
                f"autostart = {str(self.autostart).lower()}\n\n[authentication]\nmethod = \"publickey\"\n"
                f"require_fido2 = {str(self.require_fido2).lower()}\n"
                f"authorized_key_file = {quote(self.authorized_key)}\n\n[session]\nsftp = {str(self.sftp).lower()}\n"
                f"banner_file = {quote(self.banner)}\n\n[client]\nterminal = {quote(self.terminal)}\n"
                f"destination = {quote(self.destination)}\n\n[installer]\nlanguage = {quote(self.language)}\n"
                f"ssh_policy = {quote(self.ssh_policy)}\n\n[security]\n"
                f"auth_timeout = {self.auth_timeout}\nmax_startups = {self.max_startups}\n"
                f"max_startups_per_source = {self.max_startups_per_source}\n"
                f"max_connections = {self.max_connections}\nmax_channels = {self.max_channels}\n"
                f"max_handshakes = {self.max_handshakes}\n"
                f"source_ipv6_prefix_length = {self.source_ipv6_prefix_length}\n"
                f"admin_networks = {json.dumps(list(self.admin_networks))}\n").encode()

    @classmethod
    def load(cls, path):
        with Path(path).open("rb") as stream:
            return cls.from_bytes(stream.read())

    @classmethod
    def from_bytes(cls, value):
        """Parse one immutable snapshot; the supervisor passes sealed snapshots."""
        data = tomllib.loads(value.decode('utf-8'))
        schema = {"server": {"listen_address", "user", "port", "autostart"},
                  "authentication": {"method", "authorized_key_file", "require_fido2"}, "session": {"sftp", "banner_file"},
                  "client": {"terminal", "destination"}, "installer": {"language", "ssh_policy"},
                  "security": {"auth_timeout", "max_startups", "max_startups_per_source", "max_connections", "max_channels", "max_handshakes", "admin_networks", "source_ipv6_prefix_length"}}
        if set(data) - schema.keys() or any(not isinstance(data.get(section, {}), dict)
                or set(data.get(section, {})) - keys for section, keys in schema.items()):
            raise ValueError(tr("Unbekannter Konfigurationseintrag.", "Unknown configuration entry."))
        server, auth, session = data["server"], data["authentication"], data.get("session", {})
        if auth["method"] != "publickey":
            raise ValueError(tr("Authentifizierungsmethode auf publickey setzen und einen Ed25519-Schlüssel verwenden.",
                                "Set the authentication method to publickey and use an Ed25519 key."))
        security = dict(data.get("security", {}))
        networks = security.get('admin_networks', [])
        if not isinstance(networks, list):
            raise ValueError('admin_networks must be a TOML array of canonical CIDR strings')
        security['admin_networks'] = tuple(networks)
        settings = cls(server["user"], server["listen_address"], server["port"], Path(auth["authorized_key_file"]),
                       session.get("sftp", True), session.get("banner_file", str(BANNER)), server.get("autostart", True),
                       data.get("client", {}).get("terminal", "windows"), data.get("client", {}).get("destination", ""),
                       data.get("installer", {}).get("language", "en"),
                       data.get("installer", {}).get("ssh_policy", "keep-active"),
                       require_fido2=auth.get("require_fido2", False), **security)
        settings.validate()
        return settings


def banner_template(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="ascii") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(tr("Eine reguläre Datei als Bannervorlage wählen.", "Choose a regular file for the banner template."))
        template = stream.read(16385)
    if not template.strip() or len(template) > 16384:
        raise ValueError(tr("Der Banner muss ASCII-Text mit höchstens 16 KiB enthalten.", "The banner must contain ASCII text up to 16 KiB."))
    for _, field, spec, conversion in string.Formatter().parse(template):
        if field is not None and (field not in ("hostname", "user", "fingerprint") or spec or conversion):
            raise ValueError(tr("Erlaubte Bannerfelder sind {hostname}, {user} und {fingerprint}.",
                                "Allowed banner fields are {hostname}, {user} and {fingerprint}."))
    return template
