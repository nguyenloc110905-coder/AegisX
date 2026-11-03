import hashlib
import json
import os
import platform
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from aegisx_launcher.commands import CommandResult, CommandRunner

REQUIRED_CAPABILITIES = frozenset({"cap_bpf", "cap_perfmon"})


class InstallError(RuntimeError):
    """A realtime helper operation failed closed."""


class Runner(Protocol):
    def executable_exists(self, executable: str) -> bool: ...

    def run(
        self,
        argv: tuple[str, ...],
        *,
        cwd: Path,
        timeout: float | None = None,
    ) -> CommandResult: ...


@dataclass(frozen=True)
class InstallLayout:
    source: Path
    target: Path
    receipt: Path
    proof: Path
    provenance_receipt: Path = field(
        default_factory=lambda: (
            Path("/var/lib/aegisx/consent") / str(os.getuid()) / "exec-provenance-consent.json"
        )
    )

    @property
    def provenance_proof(self) -> Path:
        return self.proof.with_name("test-provenance-support.py")

    @property
    def credential_receipt(self) -> Path:
        return self.receipt.with_name("credentials-consent.json")

    @property
    def credential_proof(self) -> Path:
        return self.proof.with_name("test-credential-support.py")

    @property
    def staging(self) -> Path:
        return self.target.with_name(f".{self.target.name}.installing")

    @property
    def backup(self) -> Path:
        return self.target.with_name(f".{self.target.name}.previous")


def default_state_directory() -> Path:
    configured = os.environ.get("AEGISX_AGENT_STATE_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    state_home = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return (state_home.expanduser() / "aegisx").resolve()


def default_layout(root: Path) -> InstallLayout:
    return InstallLayout(
        source=(root / "components/ebpf-helper/target/release/aegisx-ebpf-helper").resolve(),
        target=Path("/usr/libexec/aegisx/aegisx-ebpf-helper"),
        receipt=default_state_directory() / "realtime-consent.json",
        proof=(root / "scripts/test-realtime-helper.sh").resolve(),
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_capabilities(output: str) -> frozenset[str]:
    fields = output.strip().lower().split()
    if len(fields) < 2 or "=" not in fields[-1]:
        return frozenset()
    names, flags = fields[-1].rsplit("=", 1)
    if flags != "ep":
        return frozenset()
    return frozenset(names.split(","))


def _valid_receipt(payload: object) -> bool:
    if not isinstance(payload, dict) or set(payload) != {
        "consented_at",
        "helper_path",
        "helper_sha256",
        "version",
    }:
        return False
    if payload["version"] != 1:
        return False
    if not isinstance(payload["helper_path"], str):
        return False
    digest = payload["helper_sha256"]
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        return False
    try:
        consented_at = datetime.fromisoformat(payload["consented_at"])
    except (TypeError, ValueError):
        return False
    return consented_at.tzinfo is not None and consented_at.utcoffset() is not None


def _unique_provenance_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous provenance consent")
        result[key] = value
    return result


class RealtimeInstaller:
    def __init__(
        self,
        root: Path,
        *,
        layout: InstallLayout | None = None,
        runner: Runner | None = None,
        elevated_prefix: tuple[str, ...] = ("sudo", "--"),
    ) -> None:
        self._root = root.resolve()
        self.layout = layout or default_layout(self._root)
        self._runner = runner or CommandRunner()
        self._elevated_prefix = elevated_prefix

    def _elevated(self, argv: tuple[str, ...]) -> tuple[str, ...]:
        return (*self._elevated_prefix, *argv)

    def _run(
        self,
        argv: tuple[str, ...],
        *,
        elevated: bool = False,
        timeout: float = 30,
        category: str,
    ) -> CommandResult:
        effective = self._elevated(argv) if elevated else argv
        result = self._runner.run(effective, cwd=self._root, timeout=timeout)
        if result.returncode != 0:
            raise InstallError(f"{category} failed: {result.diagnostic()}")
        return result

    def _validate_source(self) -> None:
        source = self.layout.source
        if not source.is_absolute():
            raise InstallError("helper source path must be absolute")
        try:
            details = source.lstat()
        except OSError as error:
            raise InstallError(f"helper artifact is unavailable: {source}") from error
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
            raise InstallError("helper artifact must be a regular non-symlink file")
        if details.st_uid != os.getuid():
            raise InstallError("helper artifact must be owned by the invoking user")
        if details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise InstallError("helper artifact must not be group/world-writable")
        if not os.access(source, os.X_OK):
            raise InstallError("helper artifact must be executable")

        proof = self.layout.proof
        if not proof.is_absolute() or proof.is_symlink() or not proof.is_file():
            raise InstallError("attach self-test must be an absolute regular non-symlink file")
        proof_details = proof.lstat()
        if proof_details.st_uid != os.getuid():
            raise InstallError("attach self-test must be owned by the invoking user")
        if proof_details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise InstallError("attach self-test must not be group/world-writable")
        if not os.access(proof, os.X_OK):
            raise InstallError("attach self-test must be executable")

        expected_owner = 0 if self._elevated_prefix else os.getuid()
        for path in (self.layout.target, self.layout.staging, self.layout.backup):
            if not path.is_absolute():
                raise InstallError("privileged install paths must be absolute")
            if path.is_symlink():
                raise InstallError(f"refusing symlink install path: {path}")
        if self.layout.target.exists():
            target_details = self.layout.target.lstat()
            if not stat.S_ISREG(target_details.st_mode):
                raise InstallError("existing helper target must be a regular file")
            if target_details.st_uid != expected_owner:
                raise InstallError("existing helper target has the wrong owner")
            if target_details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise InstallError("existing helper target is group/world-writable")
        ancestor = self.layout.target.parent
        while not ancestor.exists():
            if ancestor.parent == ancestor:
                raise InstallError("install target has no existing parent")
            ancestor = ancestor.parent
        ancestor_details = ancestor.lstat()
        if stat.S_ISLNK(ancestor_details.st_mode) or not stat.S_ISDIR(ancestor_details.st_mode):
            raise InstallError("install target parent must be a regular directory")
        if ancestor_details.st_uid != expected_owner:
            raise InstallError("install target parent has the wrong owner")
        if ancestor_details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise InstallError("install target parent is group/world-writable")
        if self.layout.backup.exists():
            raise InstallError(
                "previous install recovery file exists; inspect before retrying: "
                f"{self.layout.backup}"
            )

    def _validate_tools(self, *, installing: bool = True) -> None:
        tools = {"rm", "setcap"}
        if installing:
            tools.update({"getcap", "install", "mkdir", "mv", "sha256sum"})
        if self._elevated_prefix:
            tools.add(self._elevated_prefix[0])
        missing = sorted(tool for tool in tools if not self._runner.executable_exists(tool))
        if missing:
            raise InstallError(f"required capability/install tool is missing: {', '.join(missing)}")

    def check(self) -> tuple[bool, tuple[str, ...]]:
        messages: list[str] = []
        supported = True
        if platform.system() != "Linux":
            supported = False
            messages.append("unsupported OS: realtime process capture requires Linux")
        if platform.machine() not in {"x86_64", "aarch64"}:
            supported = False
            messages.append(f"unsupported architecture: {platform.machine()}")
        release = platform.release().split("-", 1)[0].split(".")
        try:
            kernel = (int(release[0]), int(release[1]))
        except (IndexError, ValueError):
            kernel = (0, 0)
        if kernel < (5, 8):
            supported = False
            messages.append(f"unsupported kernel: {platform.release()} (minimum 5.8)")
        if not Path("/sys/kernel/btf/vmlinux").is_file():
            supported = False
            messages.append("kernel BTF is unavailable at /sys/kernel/btf/vmlinux")
        try:
            self._validate_source()
            messages.append(f"helper artifact is safe: {self.layout.source}")
        except InstallError as error:
            supported = False
            messages.append(str(error))
        try:
            self._validate_tools()
            messages.append("required capability tools are available")
        except InstallError as error:
            supported = False
            messages.append(str(error))
        return supported, tuple(messages)

    def _validate_credential_proof(self) -> None:
        try:
            info = self.layout.credential_proof.lstat()
        except OSError as error:
            raise InstallError("credential support proof is unavailable") from error
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise InstallError("credential support proof must be a safe invoking-user-owned file")

    def _validate_provenance_proof(self) -> None:
        try:
            info = self.layout.provenance_proof.lstat()
        except OSError as error:
            raise InstallError("provenance support proof is unavailable") from error
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise InstallError("provenance proof must be a safe invoking-user-owned file")

    def _validate_provenance_path(self) -> None:
        path = self.layout.provenance_receipt
        if not path.is_absolute():
            raise InstallError("provenance receipt path must be absolute")
        expected_owner = 0 if self._elevated_prefix else os.getuid()
        ancestor = path.parent
        while True:
            try:
                info = ancestor.lstat()
            except FileNotFoundError:
                ancestor = ancestor.parent
                continue
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != expected_owner
                or info.st_mode & 0o022
            ):
                raise InstallError("provenance receipt parent is unsafe")
            # An unprivileged custom prefix makes no root-trust assertion.
            if not self._elevated_prefix or ancestor == ancestor.parent:
                break
            ancestor = ancestor.parent
        if path.is_symlink():
            raise InstallError("provenance receipt must not be a symlink")

    def _snapshot_provenance(self) -> tuple[bytes, int] | None:
        self._validate_provenance_path()
        try:
            descriptor = os.open(
                self.layout.provenance_receipt,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            owner = 0 if self._elevated_prefix else os.getuid()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o6022:
                raise InstallError("provenance receipt ownership/mode is unsafe")
            payload = stream.read(4097)
            if len(payload) > 4096:
                raise InstallError("provenance receipt exceeds size bound")
            return payload, info.st_mode & 0o777

    def _replace_provenance(self, payload: bytes, mode: int = 0o644) -> None:
        self._validate_provenance_path()
        owner = 0 if self._elevated_prefix else os.getuid()
        group = 0 if self._elevated_prefix else os.getgid()
        destination = self.layout.provenance_receipt
        staging = destination.with_name(".exec-provenance.consent-staging")
        # The source is never executed with privilege. Verify the copied bytes
        # in the protected directory before making them authoritative.
        descriptor, name = tempfile.mkstemp(
            prefix=".provenance-payload-", dir=self.layout.receipt.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            self._run(
                (
                    "install",
                    "-d",
                    f"--owner={owner}",
                    f"--group={group}",
                    "--mode=0755",
                    str(destination.parent),
                ),
                elevated=True,
                category="provenance directory creation",
            )
            self._validate_provenance_path()
            if staging.is_symlink() or (
                staging.exists() and (not staging.is_file() or staging.stat().st_uid != owner)
            ):
                raise InstallError("provenance staging path is unsafe")
            self._run(
                (
                    "install",
                    f"--owner={owner}",
                    f"--group={group}",
                    f"--mode={mode:04o}",
                    str(temporary),
                    str(staging),
                ),
                elevated=True,
                category="provenance receipt staging",
            )
            if self._privileged_hash(staging) != hashlib.sha256(payload).hexdigest():
                raise InstallError("provenance receipt changed across privilege boundary")
            self._run(
                ("sync", "-f", str(staging)), elevated=True, category="provenance receipt sync"
            )
            self._run(
                ("mv", "-T", str(staging), str(destination)),
                elevated=True,
                category="provenance receipt activation",
            )
            self._run(
                ("sync", "-f", str(destination.parent)),
                elevated=True,
                category="provenance directory sync",
            )
            if self._snapshot_provenance() != (payload, mode):
                raise InstallError("provenance receipt activation verification failed")
        finally:
            temporary.unlink(missing_ok=True)

    def disable_provenance(self) -> None:
        previous = self._snapshot_provenance()
        if previous is None:
            return
        if not self._runner.executable_exists("sync"):
            raise InstallError("sync is required before provenance receipt removal")
        try:
            self._run(
                ("rm", "-f", str(self.layout.provenance_receipt)),
                elevated=True,
                category="provenance consent removal",
            )
            self._run(
                ("sync", "-f", str(self.layout.provenance_receipt.parent)),
                elevated=True,
                category="provenance directory sync",
            )
        except Exception as error:
            try:
                self._replace_provenance(*previous)
            except (InstallError, OSError) as restore_error:
                raise InstallError(
                    f"provenance disable failed; rollback needs manual recovery: {restore_error}"
                ) from error
            raise

    def check_credentials(self) -> tuple[bool, tuple[str, ...]]:
        supported, messages = self.check()
        try:
            self._validate_credential_proof()
        except InstallError as error:
            return False, (*messages, str(error))
        return supported, (
            *messages,
            "Preliminary checks only; explicit install runs native credential proof.",
        )

    def check_provenance(self) -> tuple[bool, tuple[str, ...]]:
        supported, messages = self.check()
        try:
            self._validate_provenance_proof()
            self._validate_provenance_path()
            if not self._runner.executable_exists("sync"):
                raise InstallError("sync is required for provenance consent durability")
        except (InstallError, OSError) as error:
            return False, (*messages, str(error))
        return supported, (
            *messages,
            "Preliminary checks only; native and backend persistence proof are separate.",
        )

    def provenance_status(self) -> tuple[bool, tuple[str, ...]]:
        try:
            snapshot = self._snapshot_provenance()
            if snapshot is None:
                return False, ("No provenance-specific consent receipt",)
            raw = json.loads(snapshot[0], object_pairs_hook=_unique_provenance_fields)
            if (
                not isinstance(raw, dict)
                or raw.pop("feature", None) != "exec_file_provenance"
                or type(raw.get("version")) is not int
                or not _valid_receipt(raw)
            ):
                return False, ("No valid provenance-specific consent receipt",)
            if raw["helper_path"] != str(self.layout.target) or raw["helper_sha256"] != _sha256(
                self.layout.target
            ):
                return False, ("Provenance consent does not match installed helper",)
            details = self.layout.target.lstat()
            if details.st_mode & 0o6000:
                return False, ("Provenance helper has forbidden set-ID bits",)
        except (InstallError, OSError, ValueError, TypeError):
            return False, ("No safe matching provenance-specific consent receipt",)
        installed, messages = self.status()
        return installed, (
            *messages,
            "Provenance consent installed; this is not runtime or backend persistence proof.",
        )

    def credential_status(self) -> tuple[bool, tuple[str, ...]]:
        try:
            if self._elevated_prefix:
                for parent in self.layout.target.parents:
                    info = parent.lstat()
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                        return False, ("Credential helper parent path is unsafe",)
            raw = json.loads(self.layout.credential_receipt.read_text(encoding="utf-8"))
            if (
                not isinstance(raw, dict)
                or raw.pop("feature", None) != "credential_changes"
                or type(raw.get("version")) is not int
                or not _valid_receipt(raw)
            ):
                return False, ("No valid credential-specific consent receipt",)
            if raw["helper_path"] != str(self.layout.target) or raw["helper_sha256"] != _sha256(
                self.layout.target
            ):
                return False, ("Credential consent does not match installed helper",)
        except (OSError, ValueError, TypeError):
            return False, ("No valid credential-specific consent receipt",)
        installed, messages = self.status()
        return installed, (
            *messages,
            "Credential consent installed; this does not prove active runtime coverage.",
        )

    def status(self) -> tuple[bool, tuple[str, ...]]:
        messages: list[str] = []
        try:
            receipt = json.loads(self.layout.receipt.read_text(encoding="utf-8"))
            if not _valid_receipt(receipt):
                raise ValueError("invalid receipt")
            receipt_hash = receipt["helper_sha256"]
            receipt_target = receipt["helper_path"]
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            return False, ("Standard polling: no valid realtime consent receipt",)
        if receipt_target != str(self.layout.target):
            return False, ("Standard polling: consent receipt targets another helper",)
        try:
            details = self.layout.target.lstat()
            if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
                return False, ("Standard polling: installed helper path is unsafe",)
            expected_owner = 0 if self._elevated_prefix else os.getuid()
            if details.st_uid != expected_owner or details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False, ("Standard polling: installed helper ownership/mode is unsafe",)
            if _sha256(self.layout.target) != receipt_hash:
                return False, ("Standard polling: installed helper hash differs from consent",)
        except OSError:
            return False, ("Standard polling: installed helper is missing",)
        if not self._runner.executable_exists("getcap"):
            return False, ("Standard polling: getcap is unavailable for capability verification",)
        result = self._runner.run(
            ("getcap", "-n", str(self.layout.target)), cwd=self._root, timeout=10
        )
        capabilities = _parse_capabilities(result.stdout) if result.returncode == 0 else frozenset()
        if "cap_sys_admin" in capabilities or capabilities != REQUIRED_CAPABILITIES:
            return False, ("Standard polling: helper capabilities are not the approved set",)
        messages.append("Enhanced realtime is installed and consent receipt matches")
        messages.append(f"helper={self.layout.target}")
        messages.append("capabilities=cap_bpf,cap_perfmon")
        return True, tuple(messages)

    def _prepare_receipt(self, digest: str, *, credential: bool = False) -> Path:
        directory = self.layout.receipt.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        descriptor, name = tempfile.mkstemp(prefix=".realtime-consent-", dir=directory)
        temporary = Path(name)
        try:
            os.fchmod(descriptor, 0o600)
            payload = {
                "consented_at": datetime.now(UTC).isoformat(),
                "helper_path": str(self.layout.target),
                "helper_sha256": digest,
                "version": 1,
            }
            if credential:
                payload["feature"] = "credential_changes"
            encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            os.write(descriptor, encoded)
            os.fsync(descriptor)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        finally:
            os.close(descriptor)
        return temporary

    def _privileged_hash(self, path: Path) -> str:
        result = self._run(
            ("sha256sum", str(path)), elevated=True, category="privileged hash verification"
        )
        value = result.stdout.strip().split(maxsplit=1)[0] if result.stdout.strip() else ""
        if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
            raise InstallError("privileged hash verification returned invalid output")
        return value

    def _privileged_capabilities(self, path: Path) -> frozenset[str]:
        result = self._run(
            ("getcap", "-n", str(path)), elevated=True, category="capability verification"
        )
        capabilities = _parse_capabilities(result.stdout)
        if "cap_sys_admin" in capabilities:
            raise InstallError("CAP_SYS_ADMIN is forbidden for the realtime helper")
        if capabilities != REQUIRED_CAPABILITIES:
            raise InstallError(
                "capability verification did not return exactly CAP_BPF and CAP_PERFMON"
            )
        return capabilities

    def install(
        self, *, credential_consent: bool = False, provenance_consent: bool = False
    ) -> None:
        self._validate_source()
        self._validate_tools()
        if credential_consent:
            self._validate_credential_proof()
        previous_provenance = None
        if provenance_consent:
            self._validate_provenance_proof()
            if not self._runner.executable_exists("sync"):
                raise InstallError("sync is required for provenance consent durability")
            previous_provenance = self._snapshot_provenance()
        digest = _sha256(self.layout.source)
        receipt_temporary = self._prepare_receipt(digest)
        try:
            try:
                previous_credential = self.layout.credential_receipt.read_bytes()
                previous_credential_mode = self.layout.credential_receipt.stat().st_mode & 0o777
            except FileNotFoundError:
                previous_credential = None
                previous_credential_mode = 0o600
            previous_receipt = self.layout.receipt.read_bytes()
            previous_receipt_mode = self.layout.receipt.stat().st_mode & 0o777
        except FileNotFoundError:
            previous_receipt = None
            previous_receipt_mode = 0o600
        except OSError as error:
            receipt_temporary.unlink(missing_ok=True)
            raise InstallError(
                f"existing consent receipt could not be preserved: {error}"
            ) from error
        previous_exists = self.layout.target.exists()
        backed_up = False
        swapped = False
        receipt_replaced = False
        credential_replaced = False
        credential_temporary: Path | None = None
        provenance_attempted = False
        try:
            self._run(
                ("mkdir", "-p", str(self.layout.target.parent)),
                elevated=True,
                category="install directory creation",
            )
            self._run(
                ("rm", "-f", str(self.layout.staging)),
                elevated=True,
                category="staging cleanup",
            )
            self._run(
                (
                    "install",
                    f"--owner={0 if self._elevated_prefix else os.getuid()}",
                    f"--group={0 if self._elevated_prefix else os.getgid()}",
                    "--mode=0755",
                    str(self.layout.source),
                    str(self.layout.staging),
                ),
                elevated=True,
                category="helper staging",
            )
            if self._privileged_hash(self.layout.staging) != digest:
                raise InstallError("helper hash changed across the privilege boundary")
            self._run(
                ("setcap", "cap_bpf,cap_perfmon=ep", str(self.layout.staging)),
                elevated=True,
                category="capability grant",
            )
            self._privileged_capabilities(self.layout.staging)
            self._run(
                (str(self.layout.proof), str(self.layout.staging)),
                timeout=60,
                category="attach self-test",
            )
            if credential_consent:
                self._run(
                    (
                        sys.executable,
                        "-I",
                        "-B",
                        str(self.layout.credential_proof),
                        str(self.layout.staging),
                    ),
                    timeout=30,
                    category="credential self-test",
                )
                credential_temporary = self._prepare_receipt(digest, credential=True)
            if provenance_consent:
                self._run(
                    (
                        sys.executable,
                        "-I",
                        "-B",
                        str(self.layout.provenance_proof),
                        str(self.layout.staging),
                    ),
                    timeout=30,
                    category="provenance self-test",
                )
            if previous_exists:
                self._run(
                    ("mv", str(self.layout.target), str(self.layout.backup)),
                    elevated=True,
                    category="existing helper backup",
                )
                backed_up = True
            self._run(
                ("mv", str(self.layout.staging), str(self.layout.target)),
                elevated=True,
                category="helper activation",
            )
            swapped = True
            if self._privileged_hash(self.layout.target) != digest:
                raise InstallError("active helper hash changed during activation")
            self._privileged_capabilities(self.layout.target)
            os.replace(receipt_temporary, self.layout.receipt)
            receipt_temporary = Path()
            receipt_replaced = True
            if credential_temporary is not None:
                os.replace(credential_temporary, self.layout.credential_receipt)
                credential_temporary = None
                credential_replaced = True
            elif previous_credential is not None and not provenance_consent:
                # A lifecycle-only reinstall never silently renews credential consent.
                self.layout.credential_receipt.unlink()
                credential_replaced = True
            if provenance_consent:
                payload = json.dumps(
                    {
                        "version": 1,
                        "feature": "exec_file_provenance",
                        "consented_at": datetime.now(UTC).isoformat(),
                        "helper_path": str(self.layout.target),
                        "helper_sha256": digest,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
                provenance_attempted = True
                self._replace_provenance(payload)
            if previous_exists:
                self._run(
                    ("rm", "-f", str(self.layout.backup)),
                    elevated=True,
                    category="install backup cleanup",
                )
        except Exception as error:
            rollback_failures: list[str] = []
            try:
                result = self._runner.run(
                    self._elevated(("rm", "-f", str(self.layout.staging))),
                    cwd=self._root,
                    timeout=30,
                )
                if result.returncode != 0:
                    rollback_failures.append(f"staging cleanup: {result.diagnostic()}")
                if swapped or backed_up:
                    result = self._runner.run(
                        self._elevated(("rm", "-f", str(self.layout.target))),
                        cwd=self._root,
                        timeout=30,
                    )
                    if result.returncode != 0:
                        rollback_failures.append(f"new helper cleanup: {result.diagnostic()}")
                    if backed_up:
                        result = self._runner.run(
                            self._elevated(
                                ("mv", str(self.layout.backup), str(self.layout.target))
                            ),
                            cwd=self._root,
                            timeout=30,
                        )
                        if result.returncode != 0:
                            rollback_failures.append(
                                f"previous helper restore: {result.diagnostic()}"
                            )
                if receipt_replaced:
                    if previous_receipt is None:
                        self.layout.receipt.unlink(missing_ok=True)
                    else:
                        self._restore_receipt(previous_receipt, previous_receipt_mode)
                if credential_replaced:
                    if previous_credential is None:
                        self.layout.credential_receipt.unlink(missing_ok=True)
                    else:
                        self._restore_receipt(
                            previous_credential,
                            previous_credential_mode,
                            path=self.layout.credential_receipt,
                        )
            except OSError as rollback_error:
                rollback_failures.append(f"receipt restore: {rollback_error}")
            finally:
                if provenance_attempted:
                    try:
                        if previous_provenance is None:
                            self.disable_provenance()
                        else:
                            self._replace_provenance(*previous_provenance)
                    except (InstallError, OSError) as restore_error:
                        rollback_failures.append(f"provenance receipt restore: {restore_error}")
                if receipt_temporary != Path():
                    receipt_temporary.unlink(missing_ok=True)
                if credential_temporary is not None:
                    credential_temporary.unlink(missing_ok=True)
            if rollback_failures:
                raise InstallError(
                    "installation failed and rollback needs manual recovery: "
                    + "; ".join(rollback_failures)
                ) from error
            if isinstance(error, InstallError):
                raise
            raise InstallError(f"installation transaction failed: {error}") from error

    def _restore_receipt(self, payload: bytes, mode: int, *, path: Path | None = None) -> None:
        destination = path or self.layout.receipt
        descriptor, name = tempfile.mkstemp(
            prefix=".realtime-consent-restore-", dir=destination.parent
        )
        temporary = Path(name)
        try:
            os.fchmod(descriptor, mode)
            os.write(descriptor, payload)
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            os.replace(temporary, destination)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)

    def disable(self) -> None:
        privileged_paths = (self.layout.target, self.layout.staging, self.layout.backup)
        expected_owner = 0 if self._elevated_prefix else os.getuid()
        existing: list[Path] = []
        for path in privileged_paths:
            if path.is_symlink():
                raise InstallError(f"refusing symlink install target: {path}")
            if not path.exists():
                continue
            details = path.lstat()
            if not stat.S_ISREG(details.st_mode):
                raise InstallError(f"refusing non-regular install target: {path}")
            if details.st_uid != expected_owner:
                raise InstallError(f"refusing install target with wrong owner: {path}")
            existing.append(path)
        if not existing:
            self.layout.receipt.unlink(missing_ok=True)
            return
        self._validate_tools(installing=False)
        self._stop_running_helpers(self.layout.target)
        for path in existing:
            result = self._runner.run(
                self._elevated(("setcap", "-r", str(path))),
                cwd=self._root,
                timeout=30,
            )
            if result.returncode not in {0, 1}:
                raise InstallError(f"capability removal failed: {result.diagnostic()}")
        self._run(
            ("rm", "-f", *(str(path) for path in privileged_paths)),
            elevated=True,
            category="realtime helper removal",
        )
        self.layout.receipt.unlink(missing_ok=True)

    @staticmethod
    def _stop_running_helpers(target: Path) -> None:
        if not target.exists():
            return
        try:
            target_identity = (target.stat().st_dev, target.stat().st_ino)
        except OSError as error:
            raise InstallError(f"could not identify installed helper: {error}") from error
        matching: list[int] = []
        for process in Path("/proc").iterdir():
            if not process.name.isdigit() or int(process.name) == os.getpid():
                continue
            try:
                executable = (process / "exe").stat()
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            if (executable.st_dev, executable.st_ino) == target_identity:
                matching.append(int(process.name))
        for pid in matching:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            except PermissionError as error:
                raise InstallError(f"could not stop realtime helper PID {pid}") from error
        deadline = time.monotonic() + 5
        remaining = matching
        while remaining and time.monotonic() < deadline:
            remaining = [pid for pid in remaining if Path(f"/proc/{pid}").exists()]
            if remaining:
                time.sleep(0.05)
        for pid in remaining:
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                continue
            except PermissionError as error:
                raise InstallError(f"could not kill realtime helper PID {pid}") from error


__all__ = ["InstallError", "InstallLayout", "RealtimeInstaller", "default_layout"]
