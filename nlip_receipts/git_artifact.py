"""Immutable Git artifact resolution, isolated snapshot verification, and commit-pinned publication.

Builds on the content-addressed repository fingerprinting concepts from `hermes-receipts`,
extending them with:
- `--no-replace-objects`, `GIT_CONFIG_NOSYSTEM=1`, and `GIT_CONFIG_GLOBAL=/dev/null`
- Snapshot-isolated verification (`git archive --format=tar <tree_oid>`) with full
  manifest verification against `git ls-tree -r <tree_oid>` (blocking `.gitattributes`
  `export-ignore` / `export-subst` and submodule gitlink attacks)
- Optional policy-pinned test file digest verification before execution (not runtime immutability)
- Commit-pinned publication (`git push --no-verify --no-follow-tags -- <dest> <commit_oid>:refs/heads/<branch>`)
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from typing import Iterator, Literal, Sequence

_SAFE_REF_RE = re.compile(r"^(HEAD|[0-9a-fA-F]{7,64}|refs/[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+)$")


class ArtifactError(RuntimeError):
    """Raised when a Git repository or immutable artifact cannot be resolved, verified, or exported."""


class SandboxUnavailable(ArtifactError):
    """Raised when `verify` requires an OS sandbox and none is usable on this host."""


# ── Verification sandbox ──────────────────────────────────────────────────────
# `verify` executes code from the untrusted tree (the test command imports it). Without OS
# isolation that code runs with the SE's own privileges and can push to destinations or rewrite
# the ledger directly, bypassing the gate. The sandbox denies network and Unix-socket access,
# host filesystem writes outside the snapshot directory, reads of user and temporary directories
# other than the snapshot and the interpreter's install prefix, and (macOS) Mach service lookups
# and signals to processes outside the sandbox.
SANDBOX_MODES = ("required", "off")

# Mach services Python and git need at startup; every other lookup (launchd job submission,
# LaunchServices, XPC helpers that could run code outside the sandbox) is denied.
_DARWIN_MACH_ALLOW = (
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.system.opendirectoryd.libinfo",
)
_DARWIN_PRIVATE_ROOTS = ("/Users", "/private/var/folders", "/Volumes", "/private/tmp")

_DARWIN_PROFILE = """(version 1)
(allow default)
(deny network*)
(deny mach-lookup)
(allow mach-lookup {mach})
(deny signal)
(allow signal (target same-sandbox))
(deny process-info* (target others))
(deny file-write*)
(allow file-write*
  {write_allows}
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/tty")
  (literal "/dev/dtracehelper")
  (regex #"^/dev/fd/"))
(deny file-read* {private})
(allow file-read* {read_allows} {prefixes})
(allow file-read-metadata {ancestors})
"""


def _sbpl_string(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


# ── Linux seccomp-bpf AF_UNIX filter & exposed-mount socket discovery ────────
# Classic BPF (`struct sock_filter`: `<HBBI`) constants from `<linux/filter.h>` & `<linux/seccomp.h>`.
_BPF_LD_W_ABS = 0x20
_BPF_ALU_AND_K = 0x54
_BPF_JMP_JEQ_K = 0x15
_BPF_JMP_JGE_K = 0x35
_BPF_RET_K = 0x06

_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_ALLOW = 0x7FFF0000
_LINUX_EACCES = 13
_LINUX_AF_UNIX = 1
_LINUX_SOCK_STREAM = 1
# Strip SOCK_CLOEXEC (0o2000000 = 0x80000) | SOCK_NONBLOCK (0o4000 = 0x800) when checking socketpair type.
_LINUX_SOCK_TYPE_MASK = 0xFFF7F7FF
_X32_SYSCALL_BIT = 0x40000000

# `(AUDIT_ARCH_*, __NR_socket, __NR_socketpair)` for supported little-endian 64-bit Linux ABIs.
_LINUX_SECCOMP_ARCHES: dict[str, tuple[int, int, int]] = {
    "x86_64": (0xC000003E, 41, 53),
    "amd64": (0xC000003E, 41, 53),
    "aarch64": (0xC00000B7, 198, 199),
    "arm64": (0xC00000B7, 198, 199),
}


def build_linux_seccomp_bpf(machine: str | None = None) -> bytes:
    """Assemble a 16-instruction cBPF filter for `bwrap --seccomp` blocking pathname `AF_UNIX` IPC.

    Denies `socket(AF_UNIX, ...)` with `EACCES` (closing pathname `connect`/`sendto`/`bind` against
    any socket file inside mounted read-only directories such as `/usr` or `/etc`, while libc NSS
    cleanly falls back to files on `EACCES`). Permits anonymous `socketpair(AF_UNIX, SOCK_STREAM, ...)`
    used by Python's `asyncio` self-pipe (which the kernel marks connected at creation and refuses
    to re-connect or `sendto` a pathname), while denying `SOCK_DGRAM`/other `AF_UNIX` `socketpair`s.
    """
    mach = (machine or platform.machine()).lower()
    spec = _LINUX_SECCOMP_ARCHES.get(mach)
    if spec is None:
        raise SandboxUnavailable(
            f"Linux verify seccomp filter does not support architecture {mach!r}"
        )
    audit_arch, nr_socket, nr_socketpair = spec
    insns = (
        # 0: A = seccomp_data.arch (offset 4)
        (_BPF_LD_W_ABS, 0, 0, 4),
        # 1: arch == audit_arch ? -> 2 : -> 15 (KILL_PROCESS prevents ia32 int 0x80 socketcall bypass)
        (_BPF_JMP_JEQ_K, 0, 13, audit_arch),
        # 2: A = seccomp_data.nr (offset 0)
        (_BPF_LD_W_ABS, 0, 0, 0),
        # 3: nr >= 0x40000000 (x32 ABI / negative nr) ? -> 14 (ERRNO|EACCES) : -> 4
        (_BPF_JMP_JGE_K, 10, 0, _X32_SYSCALL_BIT),
        # 4: nr == __NR_socket ? -> 6 : -> 5
        (_BPF_JMP_JEQ_K, 1, 0, nr_socket),
        # 5: nr == __NR_socketpair ? -> 8 : -> 13 (ALLOW)
        (_BPF_JMP_JEQ_K, 2, 7, nr_socketpair),
        # 6: socket(): A = low 32 bits of args[0] (int domain, offset 16; matches kernel int truncation)
        (_BPF_LD_W_ABS, 0, 0, 16),
        # 7: domain == AF_UNIX ? -> 14 (ERRNO|EACCES) : -> 13 (ALLOW)
        (_BPF_JMP_JEQ_K, 6, 5, _LINUX_AF_UNIX),
        # 8: socketpair(): A = low 32 bits of args[0] (int domain, offset 16)
        (_BPF_LD_W_ABS, 0, 0, 16),
        # 9: domain == AF_UNIX ? -> 10 : -> 13 (ALLOW)
        (_BPF_JMP_JEQ_K, 0, 3, _LINUX_AF_UNIX),
        # 10: A = low 32 bits of args[1] (int type, offset 24)
        (_BPF_LD_W_ABS, 0, 0, 24),
        # 11: strip SOCK_CLOEXEC | SOCK_NONBLOCK
        (_BPF_ALU_AND_K, 0, 0, _LINUX_SOCK_TYPE_MASK),
        # 12: base_type == SOCK_STREAM ? -> 13 (ALLOW) : -> 14 (ERRNO|EACCES)
        (_BPF_JMP_JEQ_K, 0, 1, _LINUX_SOCK_STREAM),
        # 13: ALLOW
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW),
        # 14: ERRNO | EACCES
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | _LINUX_EACCES),
        # 15: KILL_PROCESS
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_KILL_PROCESS),
    )
    return b"".join(struct.pack("<HBBI", code, jt, jf, k) for code, jt, jf, k in insns)


@contextlib.contextmanager
def _open_linux_seccomp_fd() -> Iterator[int | None]:
    """Yield a readable pipe fd carrying the compiled cBPF filter on Linux, or None elsewhere."""
    if not sys.platform.startswith("linux"):
        yield None
        return
    bpf = build_linux_seccomp_bpf()
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, bpf)
    finally:
        os.close(w_fd)
    try:
        yield r_fd
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass


def _discover_unix_sockets(root: str) -> list[str]:
    """Return canonical paths of any `S_IFSOCK` entries inside `root` without following symlinks.

    Uses `os.scandir` `DirEntry` `d_type` fast paths so regular files and directories incur zero
    `lstat` syscalls on ext4/xfs/tmpfs/apfs. Raises `SandboxUnavailable` if a socket path contains
    control characters that should never appear in a mount target.
    """
    found: list[str] = []
    stack = [os.path.realpath(root)]
    seen_dirs: set[tuple[int, int]] = set()
    while stack:
        cur = stack.pop()
        try:
            st_dir = os.lstat(cur)
        except OSError:
            continue
        if not stat.S_ISDIR(st_dir.st_mode):
            if stat.S_ISSOCK(st_dir.st_mode):
                if any(ord(ch) < 32 for ch in cur):
                    raise SandboxUnavailable(f"exposed Unix socket path contains control characters: {cur!r}")
                found.append(cur)
            continue
        key = (st_dir.st_dev, st_dir.st_ino)
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            continue
                        if entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISSOCK(st.st_mode):
                        if any(ord(ch) < 32 for ch in entry.path):
                            raise SandboxUnavailable(
                                f"exposed Unix socket path contains control characters: {entry.path!r}"
                            )
                        found.append(entry.path)
        except OSError:
            continue
    return sorted(set(found))


def _sandbox_argv(
    command: list[str],
    snap_dir: str,
    protected_paths: Sequence[str] = (),
    *,
    scratch_dir: str | None = None,
    seccomp_fd: int | None = None,
) -> list[str] | None:
    """Wrap `command` in the host's OS sandbox, or return None if no backend is installed.

    When `scratch_dir` is provided, `snap_dir` is mounted read-only and writes go only to
    `scratch_dir` (`bwrap --ro-bind` / `sandbox-exec` omitting `snap` from `file-write*`).
    `protected_paths` (the ledger, source repositories, destinations) stay unreadable even when
    they sit inside an exposed interpreter prefix. Raises SandboxUnavailable if an interpreter
    prefix is too broad to expose (a home directory or a top-level directory), if a protected
    path overlaps the snapshot or scratch directory or contains the interpreter or the verify
    executable, or (Linux) if a protected path that must be masked does not exist.
    """
    snap = os.path.realpath(snap_dir)
    scratch = os.path.realpath(scratch_dir) if scratch_dir is not None else None
    mounts = _interpreter_mounts(command)
    protected = sorted({os.path.realpath(p) for p in protected_paths if p})
    # Hiding a protected path would also hide an interpreter or executable installed under it,
    # and the run would fail as if the tree were bad. Refuse to run instead.
    needed = {p for mount in mounts for p in mount}
    if command and os.path.isabs(command[0]):
        needed |= {os.path.abspath(command[0]), os.path.realpath(command[0])}
    elif command and "/" not in command[0]:
        resolved = shutil.which(command[0])
        if resolved:
            needed |= {os.path.abspath(resolved), os.path.realpath(resolved)}
    for path in protected:
        if _is_within(path, snap) or _is_within(snap, path):
            raise SandboxUnavailable("protected path overlaps the verification snapshot")
        if scratch is not None and (_is_within(path, scratch) or _is_within(scratch, path)):
            raise SandboxUnavailable("protected path overlaps the writable scratch directory")
        for prefix in sorted(needed):
            if _is_within(prefix, path):
                raise SandboxUnavailable(
                    f"interpreter or executable {prefix!r} lies inside a protected path; "
                    "move it or the ledger, repository or destination"
                )
    if sys.platform == "darwin":
        exe = shutil.which("sandbox-exec")
        if exe:
            write_target = scratch if scratch is not None else snap
            read_targets = [snap, scratch] if scratch is not None else [snap]
            profile = _DARWIN_PROFILE.format(
                write_allows=f"(subpath {_sbpl_string(write_target)})",
                read_allows=" ".join(f"(subpath {_sbpl_string(p)})" for p in read_targets),
                mach=" ".join(f"(global-name {_sbpl_string(n)})" for n in _DARWIN_MACH_ALLOW),
                private=" ".join(f"(subpath {_sbpl_string(p)})" for p in _DARWIN_PRIVATE_ROOTS),
                prefixes=" ".join(f"(subpath {_sbpl_string(src)})" for src, _ in mounts),
                # Only the directories on the way to allowed paths may be stat-ed, so sandboxed
                # code cannot probe whether other files under user directories exist.
                ancestors=" ".join(
                    f"(literal {_sbpl_string(a)})"
                    for a in _ancestors([*read_targets, *(src for src, _ in mounts), *(dest for _, dest in mounts)])
                ),
            )
            if protected:
                # Last matching rule wins in SBPL, so these override the prefix allows above.
                profile += "(deny file-read* file-write* {})\n".format(
                    " ".join(f"(subpath {_sbpl_string(p)})" for p in protected)
                )
            return [exe, "-p", profile, "--", *command]
        return None
    if sys.platform.startswith("linux"):
        exe = shutil.which("bwrap")
        if exe:
            # Expose only system and interpreter directories, read-only. Binding all of `/` would
            # leave filesystem Unix sockets (/run, $HOME, ...) connectable: --unshare-net isolates
            # network and abstract sockets, but connect() on a socket file needs no write access.
            argv = [
                exe,
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                *(["--seccomp", str(seccomp_fd)] if seccomp_fd is not None else []),
                "--dev", "/dev",
                "--proc", "/proc",
                "--tmpfs", "/tmp",
            ]
            exposed = []
            for path in _LINUX_SYSTEM_DIRS:
                if os.path.islink(path):
                    argv += ["--symlink", os.readlink(path), path]
                else:
                    argv += ["--ro-bind-try", path, path]
                    exposed.append((os.path.realpath(path), path))
            for src, dest in mounts:
                # Mount at the canonical path and at the path the command names, so a
                # symlinked prefix (e.g. /srv/current -> /opt/venv) still resolves inside.
                argv += ["--ro-bind", src, src]
                exposed.append((src, src))
                if dest != src:
                    argv += ["--ro-bind", src, dest]
                    exposed.append((src, dest))
            # Apply masks after *all* binds, including nested interpreter mounts.
            # Translate canonical protected paths into every alias of every exposed root.
            masks: dict[str, bool] = {}
            for path in protected:
                for src, dest in exposed:
                    if _is_within(path, src):
                        if not os.path.lexists(path):
                            # bwrap cannot create a mount point inside a read-only bind, so the
                            # launch would abort and look like a failed check.
                            raise SandboxUnavailable(
                                f"protected path {path!r} does not exist under exposed root {src!r}"
                            )
                        target = os.path.normpath(os.path.join(dest, os.path.relpath(path, src)))
                        masks[target] = os.path.isdir(path)
                    elif _is_within(src, path):
                        # A mount of a protected directory's child exposes that child too.
                        masks[dest] = True
            # Defense-in-depth alongside `--seccomp`: mask any `S_IFSOCK` files inside custom
            # interpreter mounts (and non-default system roots) with `/dev/null` across aliases.
            scan_roots = {src for src, _ in mounts} | {
                os.path.realpath(p)
                for p in _LINUX_SYSTEM_DIRS
                if p not in _DEFAULT_LINUX_SYSTEM_DIRS and not os.path.islink(p)
            }
            for scan_root in sorted(scan_roots):
                for sock_path in _discover_unix_sockets(scan_root):
                    for src, dest in exposed:
                        if _is_within(sock_path, src):
                            target = os.path.normpath(
                                os.path.join(dest, os.path.relpath(sock_path, src))
                            )
                            if any(ord(ch) < 32 for ch in target):
                                raise SandboxUnavailable(
                                    f"exposed Unix socket alias contains control characters: {target!r}"
                                )
                            masks.setdefault(target, False)
            hidden_dirs: list[str] = []
            for path in sorted(masks, key=lambda p: (p.count("/"), p)):
                if any(_is_within(path, parent) for parent in hidden_dirs):
                    continue
                if _is_within(snap, path) or (scratch is not None and _is_within(scratch, path)):
                    raise SandboxUnavailable("protected mount alias overlaps the sandbox paths")
                if masks[path]:
                    argv += ["--tmpfs", path]
                    hidden_dirs.append(path)
                else:
                    # An empty device replaces the file; no protected bytes are exposed.
                    argv += ["--ro-bind", "/dev/null", path]
            if scratch is not None:
                argv += ["--ro-bind", snap, snap, "--bind", scratch, scratch, "--chdir", snap, "--", *command]
            else:
                argv += ["--bind", snap, snap, "--chdir", snap, "--", *command]
            return argv
    return None


_DEFAULT_LINUX_SYSTEM_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt")
_LINUX_SYSTEM_DIRS = _DEFAULT_LINUX_SYSTEM_DIRS
_SYSTEM_PREFIXES = _LINUX_SYSTEM_DIRS + ("/System", "/Library", "/Applications")


def _is_within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _ancestors(paths: Sequence[str]) -> list[str]:
    out: set[str] = {"/"}
    for path in paths:
        current = path
        while current not in ("/", ""):
            current = os.path.dirname(current)
            out.add(current)
    return sorted(out)


def _under_system_prefix(path: str) -> bool:
    return any(path == d or path.startswith(d + "/") for d in _SYSTEM_PREFIXES)


def _too_broad(path: str) -> bool:
    home = os.path.realpath(os.path.expanduser("~"))
    parts = [p for p in path.split("/") if p]
    return (
        len(parts) < 2
        or path in (home, os.path.dirname(home), "/private/var", "/private/tmp", "/private/var/folders")
        or home.startswith(path + "/")
    )


def _interpreter_mounts(command: list[str]) -> list[tuple[str, str]]:
    """`(canonical_prefix, as_named_prefix)` for this interpreter and `command[0]`.

    System directories are mounted separately and skipped here. A prefix that would expose a
    home directory or a top-level directory raises SandboxUnavailable instead of widening the
    sandbox: give the verify command a dedicated interpreter or virtualenv in that case.
    """
    candidates = {sys.prefix, sys.base_prefix, sys.exec_prefix}
    resolved = shutil.which(command[0]) if command else None
    if resolved:
        for candidate in (os.path.abspath(resolved), os.path.realpath(resolved)):
            if not _under_system_prefix(candidate):
                candidates.add(os.path.dirname(os.path.dirname(candidate)))
    mounts: set[tuple[str, str]] = set()
    for cand in candidates:
        if not cand:
            continue
        dest = os.path.abspath(cand)
        src = os.path.realpath(cand)
        if _under_system_prefix(src) and dest == src:
            continue
        for path in {src, dest}:
            if _too_broad(path):
                raise SandboxUnavailable(
                    f"interpreter prefix {path!r} is too broad to expose to verify; "
                    "run the verify command from a dedicated interpreter or virtualenv"
                )
        mounts.add((src, dest))
    return sorted(mounts)


def sandbox_available() -> bool:
    """Return True if the host sandbox backend exists and can start a process right now.

    Not cached: if namespaces or the sandbox binary become unusable later, `verify` must report
    SANDBOX_UNAVAILABLE rather than record a spurious "failed" receipt that would supersede an
    earlier pass on the same tree.
    """
    with tempfile.TemporaryDirectory(prefix="nlip-se-probe-") as probe_dir:
        try:
            with _open_linux_seccomp_fd() as seccomp_fd:
                argv = _sandbox_argv(["/bin/sh", "-c", "exit 0"], probe_dir, seccomp_fd=seccomp_fd)
                if argv is None:
                    return False
                pass_fds = (seccomp_fd,) if seccomp_fd is not None else ()
                return (
                    subprocess.run(
                        argv,
                        cwd=os.path.realpath(probe_dir),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        pass_fds=pass_fds,
                        timeout=10.0,
                        check=False,
                    ).returncode
                    == 0
                )
        except (OSError, subprocess.TimeoutExpired, SandboxUnavailable):
            return False


@dataclass(frozen=True)
class ResolvedArtifact:
    repo_path: str
    commit_oid: str
    tree_oid: str


def _safe_git_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and k in ("PATH", "HOME", "USER", "TMPDIR")
    }
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
        GIT_NO_LAZY_FETCH="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ATTR_NOSYSTEM="1",
        LC_ALL="C",
    )
    return env


def run_git(repo_path: str, *args: str, timeout: float = 5.0) -> bytes:
    cmd = [
        "git",
        "--no-replace-objects",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        f"core.attributesFile={os.devnull}",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.file.allow=always",
        "-C",
        repo_path,
        *args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=_safe_git_env(),
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ArtifactError(f"git command timed out: {args[:2]}") from exc
    except OSError as exc:
        raise ArtifactError(f"git binary unavailable: {exc}") from exc

    if proc.returncode != 0:
        err = proc.stderr.decode(errors="replace").strip()
        raise ArtifactError(err or f"git {args[0]} failed with exit {proc.returncode}")
    return proc.stdout


def resolve_commit_and_tree(repo_path: str, ref: str, timeout: float = 5.0) -> ResolvedArtifact:
    """Resolve `ref` in `repo_path` to its exact immutable `(commit_oid, tree_oid)`.

    Rejects revision-search expressions (`:/...`), reflog syntax (`@{...}`), and range syntax (`..`).
    """
    if (
        not ref
        or not isinstance(ref, str)
        or ref.startswith("-")
        or ".." in ref
        or "@{" in ref
        or ":" in ref
        or "~" in ref
        or "^" in ref
        or not _SAFE_REF_RE.fullmatch(ref)
    ):
        raise ArtifactError(f"invalid or disallowed artifact reference syntax: {ref!r}")
    real_repo = os.path.realpath(repo_path)
    commit_oid = (
        run_git(
            real_repo,
            "rev-parse",
            "--verify",
            "-q",
            "--end-of-options",
            f"{ref}^{{commit}}",
            timeout=timeout,
        )
        .decode()
        .strip()
    )
    tree_oid = (
        run_git(
            real_repo,
            "rev-parse",
            "--verify",
            "-q",
            "--end-of-options",
            f"{commit_oid}^{{tree}}",
            timeout=timeout,
        )
        .decode()
        .strip()
    )
    return ResolvedArtifact(repo_path=real_repo, commit_oid=commit_oid, tree_oid=tree_oid)


def list_tree_manifest(repo_path: str, tree_oid: str, timeout: float = 5.0) -> dict[str, tuple[str, str]]:
    """Return `{rel_path: (mode, blob_oid)}` for every entry in `tree_oid`.
    Rejects trees containing submodule gitlinks (`160000`).
    """
    out = run_git(repo_path, "ls-tree", "-r", "-z", "--full-tree", tree_oid, timeout=timeout)
    manifest: dict[str, tuple[str, str]] = {}
    for entry in out.split(b"\0"):
        if not entry:
            continue
        meta, _, raw_path = entry.partition(b"\t")
        mode, kind, oid = meta.decode().split()
        rel_path = os.fsdecode(raw_path)
        if mode == "160000" or kind == "commit":
            raise ArtifactError(f"submodules/gitlinks are not permitted in verified trees: {rel_path}")
        if mode == "120000":
            raise ArtifactError(f"symlinks are not permitted in verified trees: {rel_path}")
        manifest[rel_path] = (mode, oid)
    return manifest


def _git_blob_oid(data: bytes, obj_format: str = "sha1") -> str:
    h = hashlib.sha256() if obj_format == "sha256" else hashlib.sha1()
    h.update(b"blob " + str(len(data)).encode("ascii") + b"\0" + data)
    return h.hexdigest()


def export_isolated_snapshot(
    repo_path: str,
    tree_oid: str,
    snapshot_dir: str,
    *,
    pinned_file_sha256: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> None:
    """Export the exact immutable `tree_oid` into `snapshot_dir` and verify 1-to-1 manifest
    equivalence against `git ls-tree -r <tree_oid>`.

    Blocks `.gitattributes` `export-ignore` / `export-subst` discrepancies and verifies any
    operator-pinned test file SHA-256 digests (`pinned_file_sha256`).
    """
    manifest = list_tree_manifest(repo_path, tree_oid, timeout=timeout)
    tar_bytes = run_git(
        repo_path, "archive", "--format=tar", tree_oid, timeout=timeout
    )
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            tf.extractall(path=snapshot_dir, filter="data")
    except (tarfile.TarError, OSError) as exc:
        raise ArtifactError(f"failed to extract archive snapshot: {exc}") from exc

    # Verify exact 1-to-1 file set (no extra or missing files) and blob OID + executable mode match
    extracted_files: set[str] = set()
    for root_dir, _dirs, files in os.walk(snapshot_dir):
        for fname in files:
            full = os.path.join(root_dir, fname)
            rel = os.path.relpath(full, snapshot_dir).replace(os.sep, "/")
            extracted_files.add(rel)

    if extracted_files != set(manifest.keys()):
        missing = sorted(set(manifest.keys()) - extracted_files)
        extra = sorted(extracted_files - set(manifest.keys()))
        raise ArtifactError(
            f"snapshot export 1-to-1 manifest mismatch: missing={missing[:5]}, extra={extra[:5]}"
        )

    for rel_path, (mode, expected_oid) in manifest.items():
        full_path = os.path.join(snapshot_dir, rel_path)
        st = os.lstat(full_path)
        is_exec = bool(st.st_mode & 0o100)
        if (mode == "100755" and not is_exec) or (mode == "100644" and is_exec):
            raise ArtifactError(f"snapshot file mode mismatch on {rel_path!r}: expected {mode}")
        with open(full_path, "rb") as f:
            content = f.read()
        obj_fmt = "sha256" if len(expected_oid) == 64 else "sha1"
        actual_oid = _git_blob_oid(content, obj_fmt)
        if actual_oid != expected_oid:
            raise ArtifactError(
                f"snapshot export integrity failure (possible export-subst/filter) on {rel_path!r}"
            )

    if pinned_file_sha256:
        for rel_path, expected_sha256 in pinned_file_sha256.items():
            if rel_path not in manifest:
                raise ArtifactError(f"protected test file missing from tree manifest: {rel_path!r}")
            full_path = os.path.join(snapshot_dir, rel_path)
            with open(full_path, "rb") as f:
                actual_sha256 = hashlib.sha256(f.read()).hexdigest()
            if actual_sha256 != expected_sha256:
                raise ArtifactError(
                    f"protected verification file {rel_path!r} was modified by untrusted commit"
                )


def compute_env_fingerprint(
    command: list[str],
    pinned_file_sha256: dict[str, str] | None = None,
    isolation: str = "required",
    post_verify_command: list[str] | None = None,
    expected_failure_exit_codes: Sequence[int] | None = None,
    expected_failure_output_substr: str | None = None,
) -> tuple[str, str]:
    """Return `(command_sha256, env_fingerprint)` using unambiguous length-prefixed encoding.

    `command_sha256` also binds the verify isolation mode and any policy failure-classification
    markers, so a receipt minted under weaker settings cannot satisfy a stricter gate.
    """
    parts = [f"{len(arg)}:{arg}" for arg in command]
    if pinned_file_sha256:
        for k, v in sorted(pinned_file_sha256.items()):
            parts.append(f"pin:{len(k)}:{k}={v}")
    parts.append(f"isolation:{len(isolation)}:{isolation}")
    if post_verify_command:
        for arg in post_verify_command:
            parts.append(f"post:{len(arg)}:{arg}")
    if expected_failure_exit_codes is not None:
        codes_canon = ",".join(str(int(c)) for c in sorted(set(expected_failure_exit_codes)))
        parts.append(f"fail_codes:{len(codes_canon)}:{codes_canon}")
    if expected_failure_output_substr is not None:
        parts.append(f"fail_substr:{len(expected_failure_output_substr)}:{expected_failure_output_substr}")
    cmd_canon = "|".join(parts).encode("utf-8")
    command_sha256 = hashlib.sha256(cmd_canon).hexdigest()
    env_meta = f"py={sys.version_info.major}.{sys.version_info.minor}|platform={sys.platform}".encode(
        "utf-8"
    )
    env_fingerprint = hashlib.sha256(env_meta).hexdigest()[:16]
    return command_sha256, env_fingerprint


_PROBE_SCRIPT = 'case "$1" in */*) test -x "$1" ;; *) command -v "$1" >/dev/null ;; esac'


def _probe_wrapped(
    sandbox_prefix: list[str],
    executable: str,
    cwd: str,
    env: dict[str, str],
    *,
    pass_fds: Sequence[int] = (),
) -> None:
    """Start this run's exact sandbox configuration with a no-op that only finds `executable`.

    The generic probe in `sandbox_available` does not use the run's mounts and masks. Without
    this check, a sandbox that cannot be set up for this run, or cannot see the executable, would
    exit non-zero and be recorded as a failed check that supersedes an earlier pass.
    """
    probe = [*sandbox_prefix, "/bin/sh", "-c", _PROBE_SCRIPT, "sh", executable]
    try:
        proc = subprocess.run(
            probe,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            pass_fds=tuple(pass_fds),
            timeout=10.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxUnavailable(f"sandbox setup probe failed: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
        raise SandboxUnavailable(
            "sandbox could not start the verify command for this run"
            + (f": {detail[0][:200]}" if detail else "")
        )


_PYTHON_COMPLETION_RUNNER = """import os, runpy, sys
token_path = sys.argv[1]
token_val = sys.argv[2]
target = sys.argv[3:]
exit_code = 0
cwd = os.getcwd()
try:
    if target[0] == "-m":
        if cwd not in sys.path:
            sys.path.insert(0, cwd)
        sys.argv = [target[1], *target[2:]]
        runpy.run_module(target[1], run_name="__main__", alter_sys=True)
    elif target[0] == "-c":
        if cwd not in sys.path:
            sys.path.insert(0, cwd)
        sys.argv = ["-c", *target[2:]]
        exec(compile(target[1], "<string>", "exec"), {"__name__": "__main__"})
    else:
        sys.argv = target
        script_dir = os.path.dirname(os.path.abspath(target[0]))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        runpy.run_path(target[0], run_name="__main__")
except SystemExit as exc:
    code = exc.code
    if code is None:
        exit_code = 0
    elif isinstance(code, int) and not isinstance(code, bool):
        exit_code = code
    else:
        if code:
            print(code, file=sys.stderr)
        exit_code = 1
if exit_code == 0:
    with open(token_path, "w", encoding="utf-8") as handle:
        handle.write(token_val)
sys.exit(exit_code)
"""


def _should_wrap_python_completion(command: list[str]) -> bool:
    if len(command) < 2:
        return False
    base = os.path.basename(command[0]).lower()
    if not base.startswith("python"):
        return False
    if command[1] == "-m":
        return len(command) >= 3 and not command[2].startswith("-")
    if command[1] == "-c":
        return len(command) >= 3
    return not command[1].startswith("-")


def _set_readonly_tree(root: str) -> None:
    for cur, _dirs, files in os.walk(root, followlinks=False):
        for fname in files:
            fpath = os.path.join(cur, fname)
            if os.path.islink(fpath):
                continue
            mode = os.lstat(fpath).st_mode
            os.chmod(fpath, 0o555 if (mode & 0o100) else 0o444)
    for cur, _dirs, _files in os.walk(root, topdown=False, followlinks=False):
        if not os.path.islink(cur):
            os.chmod(cur, 0o555)


def _restore_writable_tree(root: str) -> None:
    for cur, _dirs, files in os.walk(root, topdown=True, followlinks=False):
        if os.path.islink(cur):
            continue
        try:
            os.chmod(cur, 0o700)
        except OSError:
            pass
        for fname in files:
            fpath = os.path.join(cur, fname)
            if os.path.islink(fpath):
                continue
            try:
                os.chmod(fpath, 0o600)
            except OSError:
                pass


def _read_sentinel_bytes(path: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 256:
            return b""
        return os.read(fd, 256)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _make_scratch_tree_writable(root: str) -> None:
    """Restore owner write/exec bits on directories in `scratch` via O_NOFOLLOW fds."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    stack = [root]
    seen_fds: set[tuple[int, int]] = set()
    while stack:
        cur = stack.pop()
        try:
            fd = os.open(cur, os.O_RDONLY | o_dir | o_nofollow)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                continue
            key = (st.st_dev, st.st_ino)
            if key in seen_fds:
                continue
            seen_fds.add(key)
            if (st.st_mode & 0o700) != 0o700:
                try:
                    os.fchmod(fd, 0o700)
                except OSError:
                    pass
            try:
                with os.scandir(cur) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                        except OSError:
                            pass
            except OSError:
                pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


_SENTINEL_MISSING_MARKER = b"[nlip-se] verification exited 0 without runner completion proof"


def is_environmental_exit_code(exit_code: int) -> bool:
    """Return True when `exit_code` reflects post-start infrastructure or signal termination
    rather than a check assertion outcome.

    - `124`: verification timeout (`subprocess.TimeoutExpired`)
    - `< 0`: killed directly by an OS signal (`-signum`, e.g. `-9` SIGKILL / OOM)
    - `126`, `127`: POSIX exec permission / dynamic-linker / command-not-found inside sandbox
    - `>= 128`: shell / `bwrap` signal-death convention (`128 + signum`, e.g. `137` SIGKILL)

    Exit `86` from missing runner completion proof (`os._exit(0)` tampering) is deliberately NOT
    treated as environmental: attempting to spoof a passing exit is a check failure.
    """
    return exit_code == 124 or exit_code < 0 or exit_code >= 126


def classify_verification_outcome(
    exit_code: int,
    output_bytes: bytes = b"",
    *,
    expected_failure_exit_codes: Sequence[int] | None = None,
    expected_failure_output_substr: str | None = None,
) -> Literal["passed", "failed", "inconclusive"]:
    """Classify a completed verification run as `'passed'`, `'failed'`, or `'inconclusive'`."""
    if exit_code == 0:
        return "passed"
    if exit_code == 86 and _SENTINEL_MISSING_MARKER in output_bytes:
        return "failed"
    if is_environmental_exit_code(exit_code):
        if expected_failure_exit_codes is None or exit_code not in expected_failure_exit_codes:
            return "inconclusive"
    if expected_failure_exit_codes is not None and exit_code not in expected_failure_exit_codes:
        return "inconclusive"
    if expected_failure_output_substr is not None:
        decoded = output_bytes.decode("utf-8", errors="replace")
        if expected_failure_output_substr not in decoded:
            return "inconclusive"
    return "failed"


def run_verification_in_snapshot(
    repo_path: str,
    tree_oid: str,
    command: list[str],
    *,
    pinned_file_sha256: dict[str, str] | None = None,
    timeout: float = 15.0,
    sandbox: str = "required",
    protected_paths: Sequence[str] = (),
    post_verify_command: list[str] | None = None,
    expected_failure_exit_codes: Sequence[int] | None = None,
    expected_failure_output_substr: str | None = None,
    output_sink: list[bytes] | None = None,
) -> tuple[int, float, str, str, str]:
    """Run `command` inside a manifest-verified isolated temporary snapshot of `tree_oid`.

    With `sandbox="required"` (the default) the command runs under the host OS sandbox
    (`sandbox-exec` on macOS, `bwrap` on Linux) with no network, a read-only snapshot, and
    writes confined to an ephemeral scratch directory. If no working sandbox exists, or this
    run's sandbox cannot start the command, `SandboxUnavailable` is raised (fail closed) and
    no receipt is issued. `sandbox="off"` runs the untrusted tree with the SE's own privileges
    and is only safe when the caller provides equivalent isolation itself.

    Returns `(exit_code, duration_ms, output_sha256, command_sha256, env_fingerprint)`.
    """
    if not command or not all(isinstance(part, str) and part for part in command):
        raise ArtifactError("verification command must be a non-empty argument vector")
    if sandbox not in SANDBOX_MODES:
        raise ArtifactError(f"unknown sandbox mode: {sandbox!r}")
    if sandbox == "required" and not sandbox_available():
        raise SandboxUnavailable(
            "no working OS sandbox (sandbox-exec on macOS, bwrap on Linux); refusing to run "
            "untrusted verification code with Security Extension privileges"
        )

    command_sha256, env_fingerprint = compute_env_fingerprint(
        command,
        pinned_file_sha256,
        sandbox,
        post_verify_command,
        expected_failure_exit_codes=expected_failure_exit_codes,
        expected_failure_output_substr=expected_failure_output_substr,
    )
    with (
        tempfile.TemporaryDirectory(prefix="nlip-se-verify-") as snap_dir,
        tempfile.TemporaryDirectory(prefix="nlip-se-scratch-") as scratch_dir,
    ):
        export_isolated_snapshot(
            repo_path,
            tree_oid,
            snap_dir,
            pinned_file_sha256=pinned_file_sha256,
            timeout=min(5.0, timeout),
        )
        snap_real = os.path.realpath(snap_dir)
        scratch_real = os.path.realpath(scratch_dir)
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": scratch_real,
            "TMPDIR": scratch_real,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": os.path.join(scratch_real, "pycache"),
            "PYTEST_ADDOPTS": "-o " + shlex.quote("cache_dir=" + os.path.join(scratch_real, "pytest_cache")),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
        exec_command = list(command)
        sentinel_path: str | None = None
        expected_token: str | None = None
        if sandbox == "required" and _should_wrap_python_completion(command):
            runner_dir = os.path.join(scratch_real, ".nlip-runner")
            os.makedirs(runner_dir, mode=0o700, exist_ok=True)
            runner_path = os.path.join(runner_dir, "run.py")
            with open(runner_path, "w", encoding="utf-8") as rf:
                rf.write(_PYTHON_COMPLETION_RUNNER)
            sentinel_path = os.path.join(scratch_real, ".nlip-sentinel")
            expected_token = secrets.token_hex(32)
            exec_command = [command[0], runner_path, sentinel_path, expected_token, *command[1:]]

        try:
            _set_readonly_tree(snap_real)
            if sandbox == "required":
                with _open_linux_seccomp_fd() as probe_fd:
                    probe_wrapped = _sandbox_argv(
                        exec_command,
                        snap_dir,
                        protected_paths,
                        scratch_dir=scratch_dir,
                        seccomp_fd=probe_fd,
                    )
                    if probe_wrapped is None:
                        raise SandboxUnavailable("OS sandbox backend disappeared after probe")
                    _probe_wrapped(
                        probe_wrapped[: len(probe_wrapped) - len(exec_command)],
                        exec_command[0],
                        snap_real,
                        clean_env,
                        pass_fds=(probe_fd,) if probe_fd is not None else (),
                    )
            t0 = time.perf_counter()
            try:
                with _open_linux_seccomp_fd() as run_fd:
                    if sandbox == "required":
                        wrapped = _sandbox_argv(
                            exec_command,
                            snap_dir,
                            protected_paths,
                            scratch_dir=scratch_dir,
                            seccomp_fd=run_fd,
                        )
                        if wrapped is None:
                            raise SandboxUnavailable("OS sandbox backend disappeared after probe")
                        argv = wrapped
                        run_pass_fds: tuple[int, ...] = (run_fd,) if run_fd is not None else ()
                    else:
                        argv = exec_command
                        run_pass_fds = ()
                    proc = subprocess.Popen(
                        argv,
                        cwd=snap_real,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,
                        env=clean_env,
                        shell=False,
                        start_new_session=True,
                        pass_fds=run_pass_fds,
                    )
            except OSError as exc:
                raise ArtifactError(f"could not start verification command: {exc}") from exc
            try:
                out_bytes, _ = proc.communicate(timeout=timeout)
                exit_code = int(proc.returncode)
                output_bytes = out_bytes or b""
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait(timeout=2.0)
                exit_code = 124
                output_bytes = b"verification timed out"
            finally:
                # Reap anything the command left running in its session (backgrounded children).
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
            if exit_code == 0 and sentinel_path is not None and expected_token is not None:
                actual_bytes = _read_sentinel_bytes(sentinel_path)
                if not hmac.compare_digest(actual_bytes, expected_token.encode("ascii")):
                    exit_code = 86
                    output_bytes += b"\n" + _SENTINEL_MISSING_MARKER
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        finally:
            _restore_writable_tree(snap_real)
            _make_scratch_tree_writable(scratch_real)

    if output_sink is not None:
        output_sink.append(output_bytes)
    output_sha256 = hashlib.sha256(output_bytes).hexdigest()
    return exit_code, duration_ms, output_sha256, command_sha256, env_fingerprint


_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")


def is_valid_branch_name(branch: str) -> bool:
    """Single-component branch names only: no '/', '..', leading '-'/'.', or '.lock' suffix."""
    return bool(
        isinstance(branch, str)
        and _BRANCH_RE.fullmatch(branch)
        and ".." not in branch
        and not branch.endswith((".lock", "."))
    )


def push_immutable_commit(
    repo_path: str,
    commit_oid: str,
    dest_path: str,
    branch: str = "main",
    timeout: float = 10.0,
) -> str:
    """Push the exact verified `commit_oid` to `refs/heads/<branch>` in `dest_path`."""
    if not is_valid_branch_name(branch):
        raise ArtifactError(f"invalid target branch name: {branch!r}")
    if not re.fullmatch(r"[0-9a-fA-F]{40}([0-9a-fA-F]{24})?", commit_oid):
        raise ArtifactError(f"invalid commit_oid format: {commit_oid!r}")
    real_dest = os.path.realpath(dest_path)
    if not os.path.isabs(real_dest) or not os.path.isdir(real_dest):
        raise ArtifactError(f"destination repository does not exist: {dest_path!r}")
    refspec = f"{commit_oid}:refs/heads/{branch}"
    run_git(
        repo_path,
        "push",
        "--no-verify",
        "--no-follow-tags",
        "--porcelain",
        "--",
        real_dest,
        refspec,
        timeout=timeout,
    )
    pushed_head = (
        run_git(real_dest, "rev-parse", "--verify", f"refs/heads/{branch}", timeout=timeout)
        .decode()
        .strip()
    )
    if pushed_head != commit_oid:
        raise ArtifactError(f"destination ref mismatch: expected {commit_oid}, got {pushed_head}")
    return f"refs/heads/{branch}@{pushed_head}"
