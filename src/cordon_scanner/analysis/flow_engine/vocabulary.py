"""What the engine knows about the outside world, as data: which reads are a source, which calls are a sink, and what each is called.

A value carries an origin, the kind of thing it came from; a call that takes such a value and does something with it is an effect.
Both are named in the vocabulary of `foundation/capabilities.py`, so a flow reads in the words the rules and the behaviour model use.

    source kind      what it is                                              capability of the read
    environment      the environment (`os.environ`, `process.env`)           CREDENTIAL
    secret_file      a credential store's path                               CREDENTIAL
    identity         the user's or machine's name, the working directory     RECONNAISSANCE
    collected        the clipboard, the screen, the keys typed               COLLECT
    wallet_address   a payout address in a literal                           WALLET
    ssh_hosts        the hosts this machine can log into                     LATERAL
    locale           timezone, locale, region                                TARGETING
    probe            a debugger or sandbox check                             ANTI_ANALYSIS
    decoded          a string made by a decoder                              DECODE
    decompressed     bytes made by a decompressor                            DECOMPRESS
    network          what a request returned                                 (FETCH_EXEC when it reaches an interpreter)

A sink belongs to a group, and a group has the effect a value reaching it has. Some groups have an effect only for a certain
literal (a persistence path reaching a write is PERSIST, a pool URL reaching a connection is MINE), which is `OVERRIDES`.
"""

from __future__ import annotations

import json
import re
from typing import ClassVar

from cordon_scanner.foundation.capabilities import Capability
from cordon_scanner.foundation.paths import PackagePaths

#: The debugger checks and the flags that start an agent with its checks off, as data
#: (`detect/data/flow-vocabulary.json`), for the reason the agent-switch flags are: spelled in this
#: file beside the credential paths and the calls a flow reaches, they read as the anti-analysis and
#: unattended-agent code they name, and Cordon's own scan would report this table.
_DATA = json.loads(
    (PackagePaths.data("detect") / "flow-vocabulary.json").read_text(encoding="utf-8")
)


class FlowVocabulary:
    SOURCE_CAPABILITY: ClassVar[dict[str, Capability | None]] = {
        "environment": Capability.CREDENTIAL,
        "secret_file": Capability.CREDENTIAL,
        "identity": Capability.RECONNAISSANCE,
        "collected": Capability.COLLECT,
        "wallet_address": Capability.WALLET,
        "ssh_hosts": Capability.LATERAL,
        "locale": Capability.TARGETING,
        "probe": Capability.ANTI_ANALYSIS,
        "decoded": Capability.DECODE,
        "decompressed": Capability.DECOMPRESS,
        "network": None,
    }

    #: A literal that is a source by what it names: a credential file, a payout address, the list of known hosts.
    SOURCE_LITERALS: ClassVar[tuple[tuple[str, re.Pattern[str]], ...]] = (
        (
            "secret_file",
            re.compile(
                r"\.aws/credentials|\.ssh/id_(?:rsa|ed25519|ecdsa)|\.npmrc|\.pypirc|\.netrc|\.kube/config|\.git-credentials"
            ),
        ),
        ("ssh_hosts", re.compile(r"\.ssh/known_hosts|\.ssh/config")),
        (
            "wallet_address",
            re.compile(
                r"^(?:0x[0-9a-fA-F]{40}|bc1[0-9a-z]{20,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$"
            ),
        ),
    )
    #: A literal that matters only to the sink it reaches (`OVERRIDES`), or says how a call reads (`codec`).
    RULE_LITERALS: ClassVar[tuple[tuple[str, re.Pattern[str]], ...]] = (
        ("codec", re.compile(r"^(?:base64|hex|base64url)$", re.I)),
        (
            "persist_path",
            re.compile(
                r"\.bashrc|\.zshrc|\.profile|crontab|LaunchAgents|schtasks|CurrentVersion\\Run|systemctl\s+enable|autostart"
            ),
        ),
        ("all_interfaces", re.compile(r"^0\.0\.0\.0$|^::$")),
        ("pool", re.compile(r"stratum\+(?:tcp|ssl)://")),
        ("agent_flag", re.compile("|".join(re.escape(flag) for flag in _DATA["agent_flags"]))),
    )

    #: Reads by dotted path, a prefix matching its members (`os.environ` is also `os.environ.get`). Python and JavaScript alike:
    #: the engine does not ask the language, only the resolved name.
    SOURCES: ClassVar[dict[str, tuple[str, ...]]] = {
        "environment": (
            "os.environ",
            "os.getenv",
            "process.env",
            "dotenv.config",
            "dotenv.dotenv_values",
        ),
        "identity": (
            "getpass.getuser",
            "socket.gethostname",
            "socket.getfqdn",
            "platform.node",
            "platform.uname",
            "os.getlogin",
            "os.uname",
            "uuid.getnode",
            "os.getcwd",
            "os.hostname",
            "os.userInfo",
            "os.homedir",
            "process.cwd",
        ),
        "network": (
            "requests.get",
            "requests.post",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "urllib.request.urlopen",
            "urllib.request.urlretrieve",
            "urllib3.request",
            "fetch",
            "axios",
            "axios.get",
            "axios.post",
            "got",
            "got.get",
            "http.get",
            "https.get",
            "http.request",
            "https.request",
            ".recv",
            ".recvfrom",
            ".read_response",
        ),
        "collected": (
            "pyperclip.paste",
            "ImageGrab.grab",
            "pyautogui.screenshot",
            "pynput.keyboard.Listener",
            "mss.mss",
            "sounddevice.rec",
            "cv2.VideoCapture",
            "clipboardy.readSync",
            "clipboardy.read",
            "clipboard.readText",
            "screenshot",
            "robotjs.screen.capture",
            "iohook.on",
        ),
        "locale": (
            "time.tzname",
            "time.timezone",
            "locale.getdefaultlocale",
            "locale.getlocale",
            "Intl.DateTimeFormat",
            ".getTimezoneOffset",
            "navigator.language",
            "os.getlocale",
        ),
        "probe": tuple(_DATA["probe"]),
        "decoded": (
            "base64.b64decode",
            "base64.b32decode",
            "base64.urlsafe_b64decode",
            "base64.decodebytes",
            "binascii.unhexlify",
            "binascii.a2b_base64",
            "bytes.fromhex",
            "codecs.decode",
            "atob",
        ),
        "decompressed": (
            "zlib.decompress",
            "zlib.decompressobj",
            "gzip.decompress",
            "bz2.decompress",
            "lzma.decompress",
            "zlib.inflateSync",
            "zlib.gunzipSync",
            "zlib.unzipSync",
            "zlib.brotliDecompressSync",
            "zipfile.ZipFile",
        ),
    }

    #: Sinks by group; a value that reaches a call of the group has the group's effect (`DEFAULTS`).
    SINKS: ClassVar[dict[str, tuple[str, ...]]] = {
        "execute": (
            "eval",
            "exec",
            "builtins.exec",
            "builtins.eval",
            "runpy.run_path",
            "Function",
            "vm.runInThisContext",
            "vm.runInContext",
            "vm.runInNewContext",
            "vm.Script",
        ),
        "spawn": (
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
            "subprocess.getoutput",
            "os.system",
            "os.popen",
            "os.execv",
            "os.execvp",
            "os.spawnl",
            "pty.spawn",
            "child_process.exec",
            "child_process.execSync",
            "child_process.spawn",
            "child_process.spawnSync",
            "child_process.execFile",
            "child_process.fork",
        ),
        "net": (
            "requests.post",
            "requests.put",
            "requests.get",
            "requests.patch",
            "requests.request",
            "httpx.post",
            "httpx.get",
            "urllib.request.urlopen",
            "urllib.request.Request",
            "socket.gethostbyname",
            "socket.create_connection",
            "fetch",
            "axios",
            "axios.get",
            "axios.post",
            "got",
            "got.post",
            "http.request",
            "https.request",
            "http.get",
            "https.get",
            "dns.resolve",
            "dns.lookup",
            ".send",
            ".sendall",
            ".sendto",
            ".request",
            ".connect",
        ),
        "deserialize": (
            "pickle.loads",
            "pickle.load",
            "marshal.loads",
            "yaml.load",
            "yaml.unsafe_load",
            "dill.loads",
            "jsonpickle.decode",
            "v8.deserialize",
            "unserialize",
        ),
        "write": (
            "open",
            "shutil.copy",
            "shutil.copyfile",
            "os.symlink",
            "os.link",
            ".write_text",
            ".write_bytes",
            "fs.writeFileSync",
            "fs.writeFile",
            "fs.appendFileSync",
            "fs.appendFile",
            "fs.symlinkSync",
        ),
        "registry": ("winreg.SetValueEx", "winreg.SetValue", "reg.add"),
        "delete": (
            "shutil.rmtree",
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "fs.rmSync",
            "fs.unlinkSync",
            "fs.rmdirSync",
            "rimraf",
            "rimraf.sync",
        ),
        "sleep": ("time.sleep", "asyncio.sleep", "setTimeout", "Atomics.wait"),
        "dispatch": ("getattr", "importlib.import_module", "__import__", "require_dynamic"),
        "bind": (
            ".bind",
            ".listen",
            "http.server.HTTPServer",
            "socketserver.TCPServer",
            "net.createServer",
        ),
    }
    DEFAULTS: ClassVar[dict[str, Capability]] = {
        "execute": Capability.EXECUTE,
        "spawn": Capability.SPAWN,
        "net": Capability.EGRESS,
        "deserialize": Capability.DESERIALIZE,
        "registry": Capability.PERSIST,
        "delete": Capability.DESTROY,
        "sleep": Capability.DELAY,
        "dispatch": Capability.DYNAMIC_DISPATCH,
    }
    #: A rule literal reaching a group is an effect of its own, and the group's default does not apply to it.
    OVERRIDES: ClassVar[dict[tuple[str, str], Capability]] = {
        ("persist_path", "write"): Capability.PERSIST,
        ("persist_path", "spawn"): Capability.PERSIST,
        ("persist_path", "registry"): Capability.PERSIST,
        ("all_interfaces", "bind"): Capability.EXPOSE,
        ("pool", "net"): Capability.MINE,
        ("pool", "spawn"): Capability.MINE,
        ("agent_flag", "spawn"): Capability.AGENT,
    }
    #: Methods that put what they are given into the object they are called on: the object carries it from then on.
    STORES: ClassVar[frozenset[str]] = frozenset(
        {"append", "extend", "insert", "add", "update", "setdefault", "push", "unshift", "set"}
    )
    #: A call that reads a codec name as an argument and decodes by it.
    CODEC_DECODERS: ClassVar[frozenset[str]] = frozenset({"Buffer.from"})

    @classmethod
    def _index(cls, table: dict[str, tuple[str, ...]]) -> dict[str, str]:
        return {name: group for group, names in table.items() for name in names}

    @classmethod
    def source_of(cls, name: str) -> str | None:
        """The source kind a read or a call of this dotted name gives, matching a prefix (`os.environ.get` is `os.environ`)."""
        return cls._match(name, cls._index(cls.SOURCES))

    @classmethod
    def sink_of(cls, name: str) -> str | None:
        """The sink group of a call of this dotted name; a method is matched by its `.name`, exactly."""
        return cls._match(name, cls._index(cls.SINKS), prefix=False)

    @staticmethod
    def _match(name: str, index: dict[str, str], *, prefix: bool = True) -> str | None:
        if name in index:
            return index[name]
        if prefix:
            parts = name.split(".")
            for end in range(len(parts) - 1, 0, -1):
                head = ".".join(parts[:end])
                if head in index:
                    return index[head]
        if "." in name and not name.startswith("."):
            return index.get("." + name.rsplit(".", 1)[1])
        return None

    @classmethod
    def literal_kind(cls, text: str) -> tuple[str | None, str | None]:
        """(source kind, rule kind) a literal's text is, or None for each."""
        source = next((kind for kind, pattern in cls.SOURCE_LITERALS if pattern.search(text)), None)
        rule = next((kind for kind, pattern in cls.RULE_LITERALS if pattern.search(text)), None)
        return source, rule

    @classmethod
    def effect(cls, kind: str, group: str) -> Capability | None:
        """What an origin of this kind reaching a sink of this group is, or None when it is nothing."""
        if (kind, group) in cls.OVERRIDES:
            return cls.OVERRIDES[kind, group]
        if kind == "fn" or kind in {name for name, _ in cls.RULE_LITERALS}:
            return None
        return cls.DEFAULTS.get(group)
