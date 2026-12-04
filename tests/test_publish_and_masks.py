"""Regressions for operation dispatch and Linux exposed-root masking."""
import shutil
import subprocess
import sys

import pytest

from nlip_receipts import git_artifact
import nlip_receipts.gate as gate
from nlip_receipts.git_artifact import SandboxUnavailable
from test_verify_isolation import _env, _prop, _prod_main


def test_status_cannot_publish_or_consume_valid_receipt(tmp_path, monkeypatch):
    e = _env(tmp_path)
    # Dispatch is independent of OS isolation. Use real verification and publication,
    # with isolation off so this regression also runs on hosts without namespaces.
    e["ext"].verify_sandbox = "off"
    dec, rec = e["ext"].handle_proposal(_prop("verify", "alice"))
    assert dec.action == "allow"
    assert rec is not None and rec.status == "passed"
    assert e["ledger"].verify_receipt_hmac(rec)
    push = gate.push_immutable_commit
    pushes = []

    def track_push(*args, **kwargs):
        pushes.append(args)
        return push(*args, **kwargs)

    monkeypatch.setattr(gate, "push_immutable_commit", track_push)
    dec, returned = e["ext"].handle_proposal(_prop("status", "alice", receipt_id=rec.receipt_id))
    assert (dec.action, dec.reason_code, dec.operation) == ("deny", "UNSUPPORTED_OPERATION", "status")
    assert returned is None and dec.published_ref is None
    assert pushes == [] and _prod_main(e["prod"]) is None
    assert not e["ledger"].get_receipt(rec.receipt_id).consumed

    dec, _ = e["ext"].handle_proposal(_prop("publish", "alice", receipt_id=rec.receipt_id))
    assert dec.action == "allow" and dec.published_ref
    assert len(pushes) == 1
    assert _prod_main(e["prod"]) == rec.commit_oid
    assert e["ledger"].get_receipt(rec.receipt_id).consumed


def _layout(tmp_path, monkeypatch, *, real_mounts=False):
    """A prefix holding a protected file and repository, an unprotected nested interpreter
    mount (`tools`), and symlink aliases for both. With `real_mounts`, the synthetic mounts are
    appended to this interpreter's own mounts so a real Python can start in the sandbox."""
    root = tmp_path / "system"
    prefix = root / "venv"
    nested = prefix / "repository"
    tools = prefix / "tools"
    nested.mkdir(parents=True)
    tools.mkdir()
    secret = prefix / "ledger.db"
    secret.write_text("ledger secret")
    (nested / "private.txt").write_text("repo secret")
    (prefix / "visible.txt").write_text("visible")
    (tools / "visible.txt").write_text("visible")
    alias = tmp_path / "alias"
    alias.symlink_to(prefix, target_is_directory=True)
    tools_alias = tmp_path / "tools-alias"
    tools_alias.symlink_to(tools, target_is_directory=True)
    snap = tmp_path / "snapshot"
    snap.mkdir()
    synthetic = [(str(prefix), str(alias)), (str(tools), str(tools_alias))]
    real = git_artifact._interpreter_mounts
    monkeypatch.setattr(git_artifact, "_interpreter_mounts",
                        (lambda cmd: [*real(cmd), *synthetic]) if real_mounts else (lambda _: synthetic))
    return root, prefix, nested, secret, alias, tools_alias, snap


def _windows(argv, n):
    return [argv[j:j + n] for j in range(len(argv))]


@pytest.mark.parametrize("protected_alias", [False, True])
def test_linux_masks_system_roots_and_all_interpreter_aliases(tmp_path, monkeypatch, protected_alias):
    root, prefix, nested, secret, alias, tools_alias, snap = _layout(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", (str(root),))
    protected = [alias / secret.name, alias / nested.name] if protected_alias else [secret, nested]
    argv = git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(p) for p in protected])
    for path in (secret, alias / secret.name):
        assert ["--ro-bind", "/dev/null", str(path)] in _windows(argv, 3)
    for path in (nested, alias / nested.name):
        assert ["--tmpfs", str(path)] in _windows(argv, 2)
    assert ["--ro-bind", str(prefix / "tools"), str(tools_alias)] in _windows(argv, 3)
    last_exposure = max(j for j in range(len(argv)-2) if argv[j] == "--ro-bind" and argv[j+1] != "/dev/null")
    assert all(argv.index(str(path), last_exposure + 3) > last_exposure for path in (secret, nested))


def test_linux_system_root_masks_without_interpreter_mounts(tmp_path, monkeypatch):
    root, prefix, nested, secret, alias, tools_alias, snap = _layout(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", (str(root),))
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [])
    argv = git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(secret), str(nested)])
    assert ["--ro-bind", "/dev/null", str(secret)] in _windows(argv, 3)
    assert ["--tmpfs", str(nested)] in _windows(argv, 2)


def test_linux_missing_protected_path_under_exposed_root_is_refused(tmp_path, monkeypatch):
    """A /dev/null bind needs a mount point, which bwrap cannot create inside a read-only bind."""
    root, prefix, nested, secret, alias, tools_alias, snap = _layout(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", (str(root),))
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [])
    with pytest.raises(SandboxUnavailable, match="does not exist"):
        git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(root / "missing-destination.git")])
    # Outside every exposed root nothing is mounted, so nothing needs masking.
    argv = git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(tmp_path / "elsewhere.git")])
    assert str(tmp_path / "elsewhere.git") not in argv


@pytest.mark.parametrize("protect_parent", [False, True])
def test_linux_rejects_protected_snapshot_overlap(tmp_path, monkeypatch, protect_parent):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [])
    snap = tmp_path / "snapshot"
    snap.mkdir()
    protected = tmp_path if protect_parent else snap / "secret"
    with pytest.raises(SandboxUnavailable, match="overlaps"):
        git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(protected)])


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bubblewrap runtime regression")
@pytest.mark.parametrize("interpreter_aliases", [False, True])
def test_linux_masks_runtime(tmp_path, monkeypatch, interpreter_aliases):
    if not git_artifact.sandbox_available():
        pytest.skip("bubblewrap cannot start namespaces on this host")
    # Keep this interpreter's own mounts in both variants, so Python starts wherever it is
    # installed; only the alias variant adds the synthetic mounts.
    real_mounts = git_artifact._interpreter_mounts
    root, prefix, nested, secret, alias, tools_alias, snap = _layout(tmp_path, monkeypatch, real_mounts=True)
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", (*git_artifact._LINUX_SYSTEM_DIRS, str(root)))
    if not interpreter_aliases:
        monkeypatch.setattr(git_artifact, "_interpreter_mounts", real_mounts)
    prefixes = (prefix, alias, tools_alias) if interpreter_aliases else (prefix,)
    secrets = (secret, alias / secret.name) if interpreter_aliases else (secret,)
    repos = (nested, alias / nested.name) if interpreter_aliases else (nested,)
    script = "\n".join([
        "from pathlib import Path",
        "def assert_masked(path):",
        "    try:",
        "        data = Path(path).read_bytes()",
        "    except (PermissionError, FileNotFoundError):",
        "        return",
        "    assert data == b''",
        *[f"assert Path({str(p / 'visible.txt')!r}).read_text() == 'visible'" for p in prefixes],
        *[f"assert_masked({str(p)!r})" for p in secrets],
        *[f"assert not Path({str(p / 'private.txt')!r}).exists()" for p in repos],
        "print('masked')",
    ])
    argv = git_artifact._sandbox_argv([sys._base_executable, "-c", script], str(snap), [str(secret), str(nested)])
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "masked"


def _ledger_under_exposed_root(tmp_path, command=None):
    """Repositories under `tmp_path/repos`, the ledger alone in `tmp_path/system/state`."""
    from nlip_receipts import ReceiptLedger, Type3ReceiptExtension
    from test_verify_isolation import SECRETS

    (tmp_path / "repos").mkdir()
    e = _env(tmp_path / "repos")
    root = tmp_path / "system"
    state = root / "state"
    ledger = ReceiptLedger(state / "ledger.db")
    (root / "visible.txt").write_text("visible")
    for caller, secret in SECRETS.items():
        ledger.register_caller_secret(caller, secret)
    ledger.set_policy(repo_id="svc", destination="prod", profile_id="p",
                      command=command or [sys.executable, "test_ok.py"], allowed_callers=list(SECRETS))
    ext = gate.Type3ReceiptExtension(ledger=ledger, repos={"svc": str(e["work"])},
                                     destinations={"prod": str(e["prod"])})
    return e, root, state, ledger, ext


def test_ledger_directory_is_protected():
    """SQLite sidecar files are covered by the ledger's directory, not named one by one."""
    import os
    import tempfile
    from pathlib import Path

    from nlip_receipts import ReceiptLedger

    with tempfile.TemporaryDirectory() as tmp:
        ledger = ReceiptLedger(Path(tmp) / "state" / "ledger.db")
        ext = gate.Type3ReceiptExtension(ledger=ledger, repos={}, destinations={})
        paths = ext._protected_paths()
        state = os.path.realpath(os.path.join(tmp, "state"))
        assert state in paths
        assert not any(p.endswith(("-wal", "-shm", "-journal")) for p in paths)


def test_linux_argv_hides_ledger_directory_inside_exposed_root(tmp_path, monkeypatch):
    """With the real protected set, a ledger under an exposed root is hidden by a tmpfs over its
    directory. No /dev/null bind may target a path that does not exist: bwrap cannot create a
    mount point inside a read-only bind and the verify would fail."""
    import os

    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path)
    snap = tmp_path / "snapshot"
    snap.mkdir()
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", (str(root),))
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [])
    argv = git_artifact._sandbox_argv(["/bin/true"], str(snap), ext._protected_paths())
    windows = [argv[j:j + 2] for j in range(len(argv))]
    assert ["--tmpfs", os.path.realpath(state)] in windows
    assert argv.index(os.path.realpath(state)) > argv.index(str(root))  # mask after the bind
    dev_null_targets = [argv[j + 2] for j in range(len(argv) - 2) if argv[j:j + 2] == ["--ro-bind", "/dev/null"]]
    assert all(os.path.exists(p) for p in dev_null_targets)
    assert not any(a.endswith(("-wal", "-shm", "-journal")) for a in argv)


@pytest.mark.parametrize("alias", [False, True])
def test_interpreter_inside_protected_directory_is_refused(tmp_path, monkeypatch, alias):
    """Masking the ledger directory would hide an interpreter installed under it, and the run
    would fail as though the tree were bad. The sandbox refuses instead."""
    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path)
    venv = tmp_path / "venv"
    venv.mkdir()
    inside = state / "venv"
    if alias:
        inside.symlink_to(venv, target_is_directory=True)
        mount = (str(venv), str(inside))
    else:
        inside.mkdir()
        mount = (str(inside), str(inside))
    snap = tmp_path / "snapshot"
    snap.mkdir()
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [mount])
    for platform in ("linux", "darwin"):
        monkeypatch.setattr(sys, "platform", platform)
        monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/sandbox")
        with pytest.raises(SandboxUnavailable, match="inside a protected path"):
            git_artifact._sandbox_argv(["/bin/true"], str(snap), ext._protected_paths())


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_interpreter_equal_to_protected_directory_is_refused(tmp_path, monkeypatch, platform):
    repo = tmp_path / "repo"
    repo.mkdir()
    snap = tmp_path / "snapshot"
    snap.mkdir()
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/sandbox")
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [(str(repo), str(repo))])
    with pytest.raises(SandboxUnavailable, match="inside a protected path"):
        git_artifact._sandbox_argv(["/bin/true"], str(snap), [str(repo)])


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_verify_executable_inside_protected_directory_is_refused(tmp_path, monkeypatch, platform):
    """`_interpreter_mounts` skips system roots, so the executable itself is checked as well."""
    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path)
    exe = state / "venv" / "bin" / "python"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    snap = tmp_path / "snapshot"
    snap.mkdir()
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/sandbox")
    monkeypatch.setattr(git_artifact, "_interpreter_mounts", lambda _: [])
    with pytest.raises(SandboxUnavailable, match="inside a protected path"):
        git_artifact._sandbox_argv([str(exe), "-c", "pass"], str(snap), ext._protected_paths())


def test_sandbox_setup_failure_does_not_supersede_a_pass(tmp_path, monkeypatch):
    """If this run's sandbox cannot start the command, verify issues no receipt."""
    if not git_artifact.sandbox_available():
        pytest.skip("no working OS sandbox on this host")
    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path)
    dec, passed = ext.handle_proposal(_prop("verify", "alice"))
    assert dec.reason_code == "VERIFICATION_PASSED", dec.message
    # A wrapper that starts but cannot set up the sandbox exits non-zero before the command runs.
    monkeypatch.setattr(git_artifact, "sandbox_available", lambda: True)
    monkeypatch.setattr(git_artifact, "_sandbox_argv",
                        lambda cmd, snap, protected=(), **_kw: ["/bin/sh", "-c", "exit 1", "--", *cmd])
    dec, rec = ext.handle_proposal(_prop("verify", "alice"))
    assert (dec.reason_code, rec) == ("SANDBOX_UNAVAILABLE", None)
    latest = ledger.latest_receipt_for_tree("svc", passed.tree_oid, "p", "prod")
    assert latest.receipt_id == passed.receipt_id and latest.status == "passed"


def test_missing_verify_executable_issues_no_receipt(tmp_path):
    if not git_artifact.sandbox_available():
        pytest.skip("no working OS sandbox on this host")
    e, root, state, ledger, ext = _ledger_under_exposed_root(
        tmp_path, [str(tmp_path / "no-such-interpreter"), "test_ok.py"])
    dec, rec = ext.handle_proposal(_prop("verify", "alice"))
    assert (dec.reason_code, rec) == ("SANDBOX_UNAVAILABLE", None)


def test_refused_sandbox_does_not_supersede_a_pass(tmp_path, monkeypatch):
    if not git_artifact.sandbox_available():
        pytest.skip("no working OS sandbox on this host")
    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path)
    dec, passed = ext.handle_proposal(_prop("verify", "alice"))
    assert dec.reason_code == "VERIFICATION_PASSED", dec.message
    inside = state / "venv"
    inside.mkdir()
    real_mounts = git_artifact._interpreter_mounts
    monkeypatch.setattr(git_artifact, "_interpreter_mounts",
                        lambda cmd: [*real_mounts(cmd), (str(inside), str(inside))])
    dec, rec = ext.handle_proposal(_prop("verify", "alice"))
    assert (dec.reason_code, rec) == ("SANDBOX_UNAVAILABLE", None)
    latest = ledger.latest_receipt_for_tree("svc", passed.tree_oid, "p", "prod")
    assert latest.receipt_id == passed.receipt_id and latest.status == "passed"


def test_verify_passes_with_ledger_under_exposed_root(tmp_path, monkeypatch):
    """Runtime check with the real protected set. On Linux the ledger directory sits under an
    exposed root; before the directory mask, bwrap aborted on the missing `-journal` file and the
    verify recorded a failed receipt."""
    if not git_artifact.sandbox_available():
        pytest.skip("no working OS sandbox on this host")
    ledger_path = tmp_path / "system" / "state" / "ledger.db"
    script = "\n".join([
        "import os, sys",
        "from pathlib import Path",
        "try:",
        f"    data = Path({str(ledger_path)!r}).read_bytes()",
        "except OSError:",
        "    data = b''",
        "if data: sys.exit(3)",
        "try:",
        f"    names = os.listdir({str(ledger_path.parent)!r})",
        "except OSError:",
        "    names = []",
        "if names: sys.exit(4)",
        "if sys.platform.startswith('linux'):",
        f"    sys.exit(0 if Path({str(tmp_path / 'system' / 'visible.txt')!r}).read_text() == 'visible' else 5)",
    ])
    monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS",
                        (*git_artifact._LINUX_SYSTEM_DIRS, str(tmp_path / "system")))
    e, root, state, ledger, ext = _ledger_under_exposed_root(tmp_path, [sys.executable, "-c", script])
    dec, rec = ext.handle_proposal(_prop("verify", "alice"))
    assert dec.reason_code == "VERIFICATION_PASSED", (dec.message, rec and rec.exit_code)


def _eval_cbpf(program: bytes, *, nr: int, arch: int, arg0: int = 0, arg1: int = 0) -> int:
    """Minimal cBPF interpreter over a 64-byte `struct seccomp_data` buffer for unit verification."""
    import struct

    assert len(program) > 0 and len(program) % 8 == 0
    insns = [struct.unpack_from("<HBBI", program, off) for off in range(0, len(program), 8)]
    # struct seccomp_data: int nr; __u32 arch; __u64 ip; __u64 args[6];
    data = struct.pack("<IIQQQQQQQ", nr & 0xFFFFFFFF, arch & 0xFFFFFFFF, 0, arg0, arg1, 0, 0, 0, 0)
    assert len(data) == 64
    acc = 0
    pc = 0
    while 0 <= pc < len(insns):
        code, jt, jf, k = insns[pc]
        if code == 0x20:  # BPF_LD | BPF_W | BPF_ABS
            assert k % 4 == 0 and k + 4 <= len(data)
            (acc,) = struct.unpack_from("<I", data, k)
            pc += 1
        elif code == 0x54:  # BPF_ALU | BPF_AND | BPF_K
            acc = (acc & k) & 0xFFFFFFFF
            pc += 1
        elif code == 0x15:  # BPF_JMP | BPF_JEQ | BPF_K
            pc += 1 + (jt if acc == k else jf)
        elif code == 0x35:  # BPF_JMP | BPF_JGE | BPF_K
            pc += 1 + (jt if acc >= k else jf)
        elif code == 0x06:  # BPF_RET | BPF_K
            return k
        else:
            raise AssertionError(f"unexpected BPF opcode {code:#x}")
    raise AssertionError("BPF program fell off end without RET")


@pytest.mark.parametrize(
    ("machine", "audit_arch", "nr_socket", "nr_socketpair"),
    [
        ("x86_64", 0xC000003E, 41, 53),
        ("aarch64", 0xC00000B7, 198, 199),
    ],
)
def test_linux_seccomp_bpf_blocks_af_unix_and_preserves_stream_socketpair(
    machine, audit_arch, nr_socket, nr_socketpair
):
    """Issue #7: Verify exact cBPF struct offsets, 64-bit upper-word truncation resistance,
    x32/compat-ABI blocking, AF_UNIX denial (`EACCES`), and SOCK_STREAM `socketpair` allowance.
    """
    bpf = git_artifact.build_linux_seccomp_bpf(machine)
    allow = 0x7FFF0000
    deny_eacces = 0x00050000 | 13
    kill_proc = 0x80000000

    # Unrelated syscalls allowed
    for nr in (0, 1, 3, 59, 257):
        assert _eval_cbpf(bpf, nr=nr, arch=audit_arch) == allow

    # socket(AF_UNIX, ...) denied with EACCES across stream/dgram/seqpacket and upper-32-bit smuggling
    assert _eval_cbpf(bpf, nr=nr_socket, arch=audit_arch, arg0=1, arg1=1) == deny_eacces
    assert _eval_cbpf(bpf, nr=nr_socket, arch=audit_arch, arg0=1, arg1=2) == deny_eacces
    assert _eval_cbpf(bpf, nr=nr_socket, arch=audit_arch, arg0=(0xCAFEBABE << 32) | 1, arg1=1) == deny_eacces

    # socket(AF_INET=2 / AF_INET6=10, ...) allowed by seccomp (isolated by --unshare-net)
    assert _eval_cbpf(bpf, nr=nr_socket, arch=audit_arch, arg0=2, arg1=1) == allow
    assert _eval_cbpf(bpf, nr=nr_socket, arch=audit_arch, arg0=10, arg1=1) == allow

    # socketpair(AF_UNIX, SOCK_STREAM [| SOCK_CLOEXEC | SOCK_NONBLOCK], ...) allowed for asyncio self-pipe
    assert _eval_cbpf(bpf, nr=nr_socketpair, arch=audit_arch, arg0=1, arg1=1) == allow
    assert _eval_cbpf(bpf, nr=nr_socketpair, arch=audit_arch, arg0=1, arg1=1 | 0x80000 | 0x800) == allow

    # socketpair(AF_UNIX, SOCK_DGRAM=2 / SOCK_SEQPACKET=5, ...) denied (prevents datagram sendto pathname socket)
    assert _eval_cbpf(bpf, nr=nr_socketpair, arch=audit_arch, arg0=1, arg1=2) == deny_eacces
    assert _eval_cbpf(bpf, nr=nr_socketpair, arch=audit_arch, arg0=1, arg1=5) == deny_eacces

    # x32 syscall bit (>= 0x40000000) denied with EACCES; foreign compat arch (e.g. i386) killed
    assert _eval_cbpf(bpf, nr=0x40000000 | nr_socket, arch=audit_arch, arg0=1, arg1=1) == deny_eacces
    assert _eval_cbpf(bpf, nr=102, arch=0x40000003, arg0=1, arg1=1) == kill_proc

    with pytest.raises(SandboxUnavailable, match="does not support architecture"):
        git_artifact.build_linux_seccomp_bpf("mips64")


def test_linux_masks_unix_sockets_inside_interpreter_mounts_and_aliases(tmp_path, monkeypatch):
    """Issue #7: `S_IFSOCK` files inside exposed interpreter mounts are masked with `/dev/null`
    under both canonical and symlink-alias paths, and `--seccomp <fd>` is wired when supplied.
    """
    import os
    from pathlib import Path
    import socket
    import tempfile

    root, prefix, nested, secret, alias, tools_alias, snap = _layout(tmp_path, monkeypatch)
    # Bind a real AF_UNIX socket using a short path (macOS sun_path <= 104 bytes) via chdir or /tmp,
    # or simulate via real AF_UNIX socket inside a short temp directory symlinked/mounted.
    short_root = Path(tempfile.mkdtemp(prefix="nlip-sk-", dir="/tmp"))
    try:
        sock_file = short_root / "daemon.sock"
        short_alias = short_root / "alias"
        short_alias.symlink_to(short_root, target_is_directory=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_file))
            real_sock = os.path.realpath(sock_file)
            real_dir = os.path.realpath(short_root)
            monkeypatch.setattr(sys, "platform", "linux")
            monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
            monkeypatch.setattr(git_artifact, "_LINUX_SYSTEM_DIRS", ("/usr",))
            monkeypatch.setattr(
                git_artifact,
                "_interpreter_mounts",
                lambda _: [(real_dir, str(short_alias))],
            )
            argv = git_artifact._sandbox_argv(["/bin/true"], str(snap), seccomp_fd=9)
            assert ["--seccomp", "9"] in _windows(argv, 2)
            assert ["--ro-bind", "/dev/null", real_sock] in _windows(argv, 3)
            assert ["--ro-bind", "/dev/null", os.path.join(str(short_alias), "daemon.sock")] in _windows(argv, 3)
        finally:
            srv.close()
    finally:
        shutil.rmtree(short_root, ignore_errors=True)

