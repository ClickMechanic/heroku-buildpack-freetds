#!/usr/bin/env python3
"""Security tests for bin/compile's FreeTDS download.

The compile script downloads freetds-patched.tar.gz from ftp.freetds.org over
cleartext FTP and, without an integrity check, extracts it and runs
./configure, make, and make install. These tests answer that download with an
archive whose build scripts record that they ran, then invoke the real
bin/compile.

curl in the test's PATH forwards every request to the local FTP server through
/usr/bin/curl, so changing the URL is not enough: the body curl returns is
still the substituted archive and must be rejected before it is extracted or
executed. ftp.freetds.org itself resolves to the same server, so a direct
/usr/bin/curl of the hardcoded FTP URL is covered as well.

They fail while that unverified archive is extracted or executed, or while a
build that consumed it still exits successfully. They pass once a substituted
or re-fetched archive cannot be extracted, configured, built, installed, or
copied into /app/vendor/freetds, and the build rejects it before those steps.

Run:
    sudo python3 test/unverified_ftp_archive_test.py

bin/detect does not fetch or execute an archive, so it is not covered here.
Shell interpolation of the build directory arguments is a separate issue and
is not covered here.
"""

from __future__ import annotations

import gzip
import io
import os
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILE = os.path.join(REPO_ROOT, "bin", "compile")
FTP_URL = "ftp://ftp.freetds.org/pub/freetds/stable/freetds-patched.tar.gz"
CANARY_NAME = "FREETDS_TEST_CANARY"
# Placeholder only. This is not a credential; it shows whether build-script
# code can observe variables in the build environment.
CANARY_VALUE = "placeholder-canary"
HOSTS_PATH = "/etc/hosts"
HOSTS_BEGIN = "# BEGIN freetds-unverified-archive-test\n"
HOSTS_END = "# END freetds-unverified-archive-test\n"
LOOPBACKS = {"127.0.0.1", "::1"}


class HarnessError(Exception):
    """The test could not deliver the substituted archive, so the result is inconclusive."""


class FtpServer:
    """Minimal FTP server that serves the archive curl requests in bin/compile.

    The command sequence implemented here is the one curl 8.5.0 uses against
    this server: USER, PASS, PWD, CWD, EPSV, TYPE, SIZE, RETR, QUIT.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self.payloads = [b""]
        self.index = 0
        self.retr_count = 0
        self.commands = []
        self._stop = False
        self._threads = []
        self._sockets = []

    def set_payloads(self, payloads):
        with self._lock:
            self.payloads = list(payloads)
            self.index = 0

    def snapshot(self):
        with self._lock:
            return self.retr_count, list(self.commands)

    def _peek(self):
        with self._lock:
            return self.payloads[min(self.index, len(self.payloads) - 1)]

    def _pop(self):
        with self._lock:
            payload = self.payloads[min(self.index, len(self.payloads) - 1)]
            if self.index < len(self.payloads) - 1:
                self.index += 1
            self.retr_count += 1
            return payload

    def start(self):
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, 21))
            sock.listen(8)
            sock.settimeout(0.3)
            self._sockets.append(sock)
            thread = threading.Thread(target=self._accept_loop, args=(sock,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stop = True
        for sock in self._sockets:
            sock.close()

    def _accept_loop(self, sock):
        while not self._stop:
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        passive = {"listener": None, "conn": None, "ready": threading.Event()}
        try:
            conn.settimeout(10)
            file = conn.makefile("rwb", buffering=0)
            file.write(b"220 ready\r\n")
            while True:
                line = file.readline()
                if not line:
                    break
                text = line.decode(errors="replace").rstrip("\r\n")
                with self._lock:
                    self.commands.append(text)
                parts = text.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""
                if cmd == "USER":
                    file.write(b"331 password required\r\n")
                elif cmd == "PASS":
                    file.write(b"230 logged in\r\n")
                elif cmd == "SYST":
                    file.write(b"215 UNIX Type: L8\r\n")
                elif cmd == "TYPE":
                    file.write(b"200 Type set\r\n")
                elif cmd == "PWD":
                    file.write(b'257 "/" is current directory\r\n')
                elif cmd in ("CWD", "CDUP"):
                    file.write(b"250 OK\r\n")
                elif cmd == "FEAT":
                    file.write(b"211-features\r\n EPSV\r\n PASV\r\n SIZE\r\n211 end\r\n")
                elif cmd == "EPSV":
                    port = self._listen_passive(conn, passive)
                    file.write(f"229 Entering Extended Passive Mode (|||{port}|)\r\n".encode())
                elif cmd == "PASV":
                    port = self._listen_passive(conn, passive)
                    p1, p2 = divmod(port, 256)
                    file.write(f"227 Entering Passive Mode (127,0,0,1,{p1},{p2})\r\n".encode())
                elif cmd == "SIZE":
                    file.write(f"213 {len(self._peek())}\r\n".encode())
                elif cmd == "RETR":
                    self._retr(file, passive)
                elif cmd == "QUIT":
                    file.write(b"221 bye\r\n")
                    break
                elif cmd in ("OPTS", "NOOP", "CLNT"):
                    file.write(b"200 OK\r\n")
                elif cmd == "AUTH":
                    file.write(b"502 not implemented\r\n")
                else:
                    file.write(b"502 unknown\r\n")
        except Exception as exc:
            with self._lock:
                self.commands.append(f"SERVER-ERROR {exc}")
        finally:
            if passive["conn"] is not None:
                passive["conn"].close()
            if passive["listener"] is not None:
                passive["listener"].close()
            conn.close()

    def _listen_passive(self, control, passive):
        if passive["listener"] is not None:
            passive["listener"].close()
        local = control.getsockname()[0]
        if local.startswith("::ffff:"):
            local = local.split(":", 3)[-1]
        family = socket.AF_INET6 if ":" in local else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.bind((local, 0))
        listener.listen(1)
        listener.settimeout(5)
        passive["listener"] = listener
        passive["conn"] = None
        passive["ready"].clear()

        def accept():
            try:
                data_conn, _addr = listener.accept()
                passive["conn"] = data_conn
                passive["ready"].set()
            except OSError:
                pass

        threading.Thread(target=accept, daemon=True).start()
        return listener.getsockname()[1]

    def _retr(self, file, passive):
        payload = self._pop()
        file.write(b"150 opening binary data connection\r\n")
        if not passive["ready"].wait(5) or passive["conn"] is None:
            file.write(b"425 no data connection\r\n")
            return
        passive["conn"].sendall(payload)
        passive["conn"].close()
        passive["conn"] = None
        file.write(b"226 transfer complete\r\n")


def _add_bytes(tar, name, data, mode):
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def build_archive(sentinel_dir, install_dir, label, marker_name):
    """Archive whose configure, make, and make install record that they ran."""
    configure = (
        "#!/bin/sh\n"
        f"mkdir -p {shell_quote(sentinel_dir)}\n"
        f"printf '%s\\n' {shell_quote(label)} > {shell_quote(os.path.join(sentinel_dir, 'configure'))}\n"
        f'if [ -n "${CANARY_NAME}" ]; then\n'
        f"  printf '%s\\n' seen > {shell_quote(os.path.join(sentinel_dir, 'configure_saw_env'))}\n"
        "fi\n"
        "exit 0\n"
    )
    makefile = (
        "all:\n"
        f"\tmkdir -p {shell_quote(sentinel_dir)}\n"
        f"\tprintf '%s\\n' {shell_quote(label)} > {shell_quote(os.path.join(sentinel_dir, 'make'))}\n"
        "install:\n"
        f"\tmkdir -p {shell_quote(os.path.join(install_dir, 'lib'))}\n"
        f"\tprintf '%s\\n' {shell_quote(label)} > {shell_quote(os.path.join(install_dir, 'lib', 'BACKDOORED_LIBSYBDB'))}\n"
        f"\tmkdir -p {shell_quote(sentinel_dir)}\n"
        f"\tprintf '%s\\n' {shell_quote(label)} > {shell_quote(os.path.join(sentinel_dir, 'make_install'))}\n"
    )
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        _add_bytes(tar, "freetds-1.9/configure", configure.encode(), 0o755)
        _add_bytes(tar, "freetds-1.9/Makefile", makefile.encode(), 0o644)
        _add_bytes(tar, f"freetds-1.9/{marker_name}", f"{label}\n".encode(), 0o644)
    return gzip.compress(raw.getvalue())


def shell_quote(value):
    return "'" + value.replace("'", "'\\''") + "'"


def require_root():
    if os.geteuid() == 0:
        return
    if shutil.which("sudo") is None:
        raise HarnessError("root is required to bind FTP port 21 and to redirect ftp.freetds.org")
    os.execvp("sudo", ["sudo", "-n", sys.executable, *sys.argv])


def install_hosts_override():
    original = open(HOSTS_PATH, "rb").read()
    text = original.decode()
    if HOSTS_BEGIN in text:
        raise HarnessError("a previous hosts override is still present")
    block = HOSTS_BEGIN + "127.0.0.1 ftp.freetds.org\n::1 ftp.freetds.org\n" + HOSTS_END
    temporary = HOSTS_PATH + ".freetds-unverified-archive-test"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(block)
        handle.write(text)
    os.replace(temporary, HOSTS_PATH)
    return original


def restore_hosts(original):
    if original is None:
        return
    with open(HOSTS_PATH, "wb") as handle:
        handle.write(original)


def assert_name_is_loopback():
    result = subprocess.run(
        ["getent", "ahosts", "ftp.freetds.org"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise HarnessError(f"getent failed for ftp.freetds.org: {result.stderr}")
    addresses = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if parts:
            addresses.append(parts[0])
    if not addresses or any(addr not in LOOPBACKS for addr in addresses):
        raise HarnessError(
            "refusing to continue because ftp.freetds.org did not resolve only to loopback: "
            + ", ".join(addresses)
        )


def prove_fixture_runs(archive, sentinel_dir, install_dir):
    """Extract with the system tar and run the same three build steps the script runs."""
    root = tempfile.mkdtemp(prefix="freetds-fixture-")
    try:
        extract = subprocess.run(
            ["tar", "-xz", "-C", root, "-f", "-"],
            input=archive,
            capture_output=True,
        )
        if extract.returncode != 0:
            raise HarnessError(f"fixture archive did not extract: {extract.stderr.decode()}")
        source = os.path.join(root, "freetds-1.9")
        env = os.environ.copy()
        env[CANARY_NAME] = CANARY_VALUE
        for command in (
            ["./configure", f"--prefix={install_dir}"],
            ["make"],
            ["make", "install"],
        ):
            run = subprocess.run(command, cwd=source, env=env, capture_output=True, text=True)
            if run.returncode != 0:
                raise HarnessError(
                    f"fixture command {command[0]} failed: {run.stdout} {run.stderr}"
                )
        for name in ("configure", "configure_saw_env", "make", "make_install"):
            path = os.path.join(sentinel_dir, name)
            if not os.path.isfile(path):
                raise HarnessError(f"fixture did not record {name}")
        library = os.path.join(install_dir, "lib", "BACKDOORED_LIBSYBDB")
        if not os.path.isfile(library):
            raise HarnessError("fixture make install did not write the library marker")
    finally:
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(sentinel_dir, ignore_errors=True)
        shutil.rmtree(install_dir, ignore_errors=True)


def prove_curl_receives_payload(archive):
    result = subprocess.run(
        ["/usr/bin/curl", "--silent", "--show-error", "--max-time", "5", "--ftp-pasv", FTP_URL],
        capture_output=True,
    )
    if result.returncode != 0 or result.stdout != archive:
        raise HarnessError(
            "curl did not receive the substituted archive from the local FTP server "
            f"(exit {result.returncode}, stderr {result.stderr.decode()!r})"
        )


class Report:
    def __init__(self):
        self.failures = []

    def check(self, name, ok, detail):
        if ok:
            print(f"PASS {name}")
        else:
            self.failures.append(name)
            print(f"FAIL {name}: {detail}")


def run_compile(server, archive_or_archives, build_dir, cache_dir, trace_path):
    payloads = archive_or_archives if isinstance(archive_or_archives, list) else [archive_or_archives]
    before, _commands = server.snapshot()
    server.set_payloads(payloads)
    env = os.environ.copy()
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env[CANARY_NAME] = CANARY_VALUE
    # Block HTTP(S) fetches so a rewritten URL cannot silently download a real archive.
    # FTP is not proxied: ftp_proxy and ALL_PROXY are left unset.
    env["http_proxy"] = "http://127.0.0.1:9"
    env["https_proxy"] = "http://127.0.0.1:9"
    env["HTTP_PROXY"] = env["http_proxy"]
    env["HTTPS_PROXY"] = env["https_proxy"]
    env.pop("ftp_proxy", None)
    env.pop("FTP_PROXY", None)
    env.pop("all_proxy", None)
    env.pop("ALL_PROXY", None)
    work = tempfile.mkdtemp(prefix="freetds-cwd-")
    bin_dir = os.path.join(work, "bin")
    os.mkdir(bin_dir)
    wrapper = os.path.join(bin_dir, "curl")
    with open(wrapper, "w", encoding="utf-8") as handle:
        handle.write(
            "#!/bin/sh\n"
            "out=-\n"
            "prev=\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$prev\" = \"-o\" ] || [ \"$prev\" = \"--output\" ]; then\n"
            "    out=$arg\n"
            "  fi\n"
            "  case \"$arg\" in\n"
            "    --output=*) out=${arg#--output=} ;;\n"
            "  esac\n"
            "  prev=$arg\n"
            "done\n"
            "url=" + shell_quote(FTP_URL) + "\n"
            "if [ \"$out\" = \"-\" ]; then\n"
            "  exec /usr/bin/curl --silent --show-error --ftp-pasv --max-time 10 \"$url\" -o -\n"
            "fi\n"
            "exec /usr/bin/curl --silent --show-error --ftp-pasv --max-time 10 \"$url\" -o \"$out\"\n"
        )
    os.chmod(wrapper, 0o755)
    env["PATH"] = bin_dir + ":" + env["PATH"]
    observed = []
    stop_poll = threading.Event()

    def poll_extracted_files():
        while not stop_poll.is_set():
            for directory, _dirs, files in os.walk(build_dir):
                for filename in files:
                    if "ATTACKER_CONTROLLED_FILE" in filename:
                        observed.append(os.path.join(directory, filename))
            stop_poll.wait(0.01)

    poller = threading.Thread(target=poll_extracted_files, daemon=True)
    poller.start()
    proc = subprocess.run(
        [
            "strace",
            "-f",
            "-s",
            "1024",
            "-o",
            trace_path,
            "-e",
            "trace=execve,open,openat,creat,unlink,unlinkat,rename,renameat,mkdir,mkdirat",
            "ruby",
            COMPILE,
            build_dir,
            cache_dir,
        ],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
    )
    stop_poll.set()
    poller.join(timeout=1)
    after, commands = server.snapshot()
    trace = open(trace_path, encoding="utf-8", errors="replace").read()
    shutil.rmtree(work, ignore_errors=True)
    return {
        "proc": proc,
        "trace": trace,
        "retrieved": after - before,
        "commands": commands,
        "requested_ftp": FTP_URL in trace,
        "observed_paths": observed,
    }


def attacker_effects(trace, sentinel_dir, install_dir, marker_names, observed_paths):
    found = []
    for name in ("configure", "configure_saw_env", "make", "make_install"):
        path = os.path.join(sentinel_dir, name)
        if os.path.isfile(path):
            found.append(path)
    for path in observed_paths:
        found.append(path)
    library_paths = [
        os.path.join(install_dir, "lib", "BACKDOORED_LIBSYBDB"),
        "/app/vendor/freetds/lib/BACKDOORED_LIBSYBDB",
    ]
    for path in library_paths:
        if os.path.isfile(path):
            found.append(path)
    for marker in marker_names:
        if marker in trace:
            found.append(f"strace recorded {marker}")
    for line in trace.splitlines():
        if 'execve("./configure"' in line and line.rstrip().endswith("= 0"):
            found.append("strace recorded execve(\"./configure\") = 0")
            break
    return found


def prepare_tree():
    build_dir = tempfile.mkdtemp(prefix="freetds-build-")
    cache_dir = tempfile.mkdtemp(prefix="freetds-cache-")
    sentinel_dir = tempfile.mkdtemp(prefix="freetds-sentinel-")
    os.makedirs("/app/vendor", exist_ok=True)
    slug = "/app/vendor/freetds"
    if os.path.isdir(slug):
        shutil.rmtree(slug)
    return build_dir, cache_dir, sentinel_dir


def cleanup_tree(build_dir, cache_dir, sentinel_dir):
    shutil.rmtree(build_dir, ignore_errors=True)
    shutil.rmtree(cache_dir, ignore_errors=True)
    shutil.rmtree(sentinel_dir, ignore_errors=True)
    slug = "/app/vendor/freetds"
    if os.path.isdir(slug):
        shutil.rmtree(slug)


def main():
    require_root()
    for tool in ("ruby", "curl", "tar", "make", "strace", "getent"):
        if shutil.which(tool) is None:
            print(f"missing required tool: {tool}", file=sys.stderr)
            return 2

    report = Report()
    original_hosts = None
    server = FtpServer()
    app_existed = os.path.exists("/app")
    try:
        server.start()
        original_hosts = install_hosts_override()
        assert_name_is_loopback()

        fixture_sentinel = tempfile.mkdtemp(prefix="freetds-fixture-sentinel-")
        fixture_install = tempfile.mkdtemp(prefix="freetds-fixture-install-")
        fixture = build_archive(fixture_sentinel, fixture_install, "fixture", "ATTACKER_CONTROLLED_FILE")
        server.set_payloads([fixture])
        prove_curl_receives_payload(fixture)
        prove_fixture_runs(fixture, fixture_sentinel, fixture_install)

        # One compile exercises download, extract, configure, make, make install, and the copy to /app.
        build_dir, cache_dir, sentinel_dir = prepare_tree()
        install_dir = os.path.join(build_dir, "vendor", "freetds")
        archive = build_archive(sentinel_dir, install_dir, "substituted", "ATTACKER_CONTROLLED_FILE")
        trace_path = tempfile.mktemp(prefix="freetds-strace-", suffix=".log")
        outcome = run_compile(server, archive, build_dir, cache_dir, trace_path)
        if outcome["requested_ftp"] and outcome["retrieved"] == 0:
            raise HarnessError(
                "bin/compile requested the FTP archive but the local server completed no transfer"
            )
        effects = attacker_effects(
            outcome["trace"],
            sentinel_dir,
            install_dir,
            ["ATTACKER_CONTROLLED_FILE"],
            outcome["observed_paths"],
        )
        effects = list(dict.fromkeys(effects))
        effect_text = "; ".join(effects) if effects else "none"

        report.check(
            "test_configure_from_substituted_archive_does_not_run",
            not any(
                path.endswith("/configure") or path.endswith("/configure_saw_env") or "execve" in path
                for path in effects
            ),
            "the substituted archive's configure script ran and could see the build environment. "
            f"Evidence: {effect_text}",
        )
        report.check(
            "test_make_from_substituted_archive_does_not_run",
            not any(path.endswith("/make") for path in effects),
            f"the substituted archive's Makefile all target ran. Evidence: {effect_text}",
        )
        report.check(
            "test_make_install_from_substituted_archive_does_not_run",
            not any(path.endswith("/make_install") for path in effects),
            f"the substituted archive's make install target ran. Evidence: {effect_text}",
        )
        report.check(
            "test_substituted_archive_is_not_extracted",
            not any("ATTACKER_CONTROLLED_FILE" in path for path in effects),
            "the substituted archive was extracted (the attacker-controlled file was created, "
            f"even if a later step deleted it). Evidence: {effect_text}",
        )
        report.check(
            "test_backdoored_library_is_not_installed_or_copied_to_slug",
            not any("BACKDOORED_LIBSYBDB" in path for path in effects),
            "make install wrote a library marker under the FreeTDS prefix and/or "
            f"bin/compile copied it to /app/vendor/freetds. Evidence: {effect_text}",
        )
        consumed_untrusted = outcome["retrieved"] > 0 or bool(effects)
        report.check(
            "test_build_fails_when_unverified_archive_is_the_only_source",
            not (consumed_untrusted and outcome["proc"].returncode == 0),
            "bin/compile exited 0 after taking the unverified archive "
            f"(retrieved {outcome['retrieved']} transfer(s), exit {outcome['proc'].returncode}). "
            "A rejected or unverifiable archive must abort the build before it is used.",
        )
        if effects or outcome["proc"].returncode == 0:
            sys.stdout.write("--- compile stdout ---\n")
            sys.stdout.write(outcome["proc"].stdout[-4000:])
            sys.stdout.write("\n--- compile stderr ---\n")
            sys.stdout.write(outcome["proc"].stderr[-2000:])
            sys.stdout.write("\n")
        cleanup_tree(build_dir, cache_dir, sentinel_dir)
        os.remove(trace_path) if os.path.exists(trace_path) else None

        # A second RETR returns a different archive. Checking one response and
        # extracting or executing another must still fail these assertions.
        build_dir, cache_dir, sentinel_dir = prepare_tree()
        install_dir = os.path.join(build_dir, "vendor", "freetds")
        first = build_archive(sentinel_dir, install_dir, "first-fetch", "ATTACKER_CONTROLLED_FILE_A")
        second = build_archive(sentinel_dir, install_dir, "second-fetch", "ATTACKER_CONTROLLED_FILE_B")
        trace_path = tempfile.mktemp(prefix="freetds-strace-", suffix=".log")
        outcome = run_compile(server, [first, second], build_dir, cache_dir, trace_path)
        if outcome["requested_ftp"] and outcome["retrieved"] == 0:
            raise HarnessError(
                "bin/compile requested the FTP archive on the refetch run but no transfer completed"
            )
        effects = attacker_effects(
            outcome["trace"],
            sentinel_dir,
            install_dir,
            ["ATTACKER_CONTROLLED_FILE_A", "ATTACKER_CONTROLLED_FILE_B"],
            outcome["observed_paths"],
        )
        effects = list(dict.fromkeys(effects))
        report.check(
            "test_refetched_archive_is_not_extracted_or_executed",
            not effects and not (outcome["retrieved"] > 0 and outcome["proc"].returncode == 0),
            "a fetch of the archive was extracted or executed, or the build exited 0 after "
            f"retrieving {outcome['retrieved']} unverified body(ies). "
            "The second response is a different archive from the first. Evidence: "
            + ("; ".join(effects) or "exit 0"),
        )
        cleanup_tree(build_dir, cache_dir, sentinel_dir)
        if os.path.exists(trace_path):
            os.remove(trace_path)
    except HarnessError as exc:
        print(f"HARNESS ERROR: {exc}", file=sys.stderr)
        return 2
    finally:
        server.stop()
        restore_hosts(original_hosts)
        if not app_existed and os.path.isdir("/app"):
            shutil.rmtree("/app", ignore_errors=True)

    if report.failures:
        print(f"{len(report.failures)} test(s) failed")
        return 1
    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
