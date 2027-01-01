"""Exercise the native supervisor without touching a firewall or running root."""
import os
from pathlib import Path
import shutil
import signal
import sys
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/qnap-read-timeout.c"
FAULTS = Path(__file__).with_name("qnap_read_timeout_faults.c")


@unittest.skipUnless(shutil.which("cc") and sys.platform.startswith("linux"),
                     "Linux C compiler required for native watchdog tests")
class QNAPNativeWatchdogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.production = Path(cls.temp.name) / "production"
        cls.fixture = Path(cls.temp.name) / "fixture"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                        str(SOURCE), "-o", str(cls.production)], check=True)
        cls.coverage = shutil.which("gcc") and shutil.which("gcov")
        if cls.coverage:
            cls.addClassCleanup(cls.verify_coverage)
            wrappers = ["execve", "_exit", "memfd_create", "fork", "setpgid",
                        "setrlimit", "sigaction", "clock_gettime", "waitid", "pread", "fwrite"]
            subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-O0", "-g", "--coverage", "-DHOTPOT_WATCHDOG_TEST",
                            str(SOURCE), str(FAULTS), "-o", str(cls.fixture),
                            *["-Wl,--wrap=" + name for name in wrappers]], check=True)
        else:
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                            "-DHOTPOT_WATCHDOG_TEST", str(SOURCE), "-o", str(cls.fixture)],
                           check=True)

    @classmethod
    def verify_coverage(cls):
        notes = next(Path(cls.temp.name).glob("*qnap-read-timeout.gcno"))
        result = subprocess.run(["gcov", str(notes)], cwd=cls.temp.name,
                                text=True, capture_output=True, check=True)
        report = Path(cls.temp.name) / "qnap-read-timeout.c.gcov"
        lines = [text.split(":", 1)[0].strip() for text in report.read_text().splitlines()]
        executable = [count for count in lines if count not in ("-", "=")]
        covered = sum(count.rstrip("*").isdigit() for count in executable)
        print(result.stdout)
        print("Native watchdog coverage:", covered, "/", len(executable))
        if not executable or covered * 100 < 95 * len(executable):
            raise AssertionError("Native watchdog line coverage is below 95%")

    def run_fixture(self, script):
        return subprocess.run([str(self.fixture), "/bin/sh", "-c", script],
                              capture_output=True, timeout=3, check=False)

    def test_probe_and_production_reject_arbitrary_or_mutating_commands(self):
        probe = subprocess.run([str(self.production), "--probe"], capture_output=True,
                               timeout=3, check=False)
        self.assertEqual((probe.returncode, probe.stdout),
                         (0, b"hotpot-qnap-read-timeout-v1\n"))
        for args in ([], ["/bin/sh", "-c", "exit 0"],
                     ["/sbin/iptables-restore", "--test"],
                     ["/sbin/iptables", "-F"],
                     ["/sbin/iptables-save", "-c", "-t", "nat"],
                     ["/sbin/ip6tables", "-S", "unexpected"],
                     ["/sbin/iptables-restore", "--help", "unexpected"]):
            with self.subTest(args=args):
                result = subprocess.run([str(self.production), *args], capture_output=True,
                                        timeout=3, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (125, b"", b""))

    def test_exit_status_stdout_and_closed_stdin(self):
        result = self.run_fixture("printf hello; echo private >&2; exit 1")
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"hello", b""))
        result = self.run_fixture("if read ignored; then exit 7; fi; exit 0")
        self.assertEqual((result.returncode, result.stdout), (0, b""))

    def test_timeout_discards_output_and_stops_term_resistant_process(self):
        started = time.monotonic()
        result = self.run_fixture("printf partial; trap '' TERM; while :; do :; done")
        self.assertEqual((result.returncode, result.stdout), (124, b""))
        self.assertGreaterEqual(time.monotonic() - started, 0.60)
        self.assertLess(time.monotonic() - started, 2)

    def test_output_overflow_and_signal_failure_discard_partial(self):
        result = self.run_fixture("head -c 2200000 /dev/zero")
        self.assertGreaterEqual(result.returncode, 124)
        self.assertEqual(result.stdout, b"")
        result = self.run_fixture("printf partial; kill -KILL $$")
        self.assertEqual((result.returncode, result.stdout), (125, b""))

    def test_external_interruption_cleans_child_group(self):
        marker = Path(self.temp.name) / "child-ready"
        descendant = Path(self.temp.name) / "descendant-survived"
        # Child and its subshell ignore TERM. If left alive the subshell writes
        # a marker after the watchdog's grace period. No system commands mutate.
        script = (f"trap '' TERM; (trap '' TERM; sleep 1; touch '{descendant}') & "
                  f"touch '{marker}'; while :; do sleep 1; done")
        with subprocess.Popen([str(self.fixture), "/bin/sh", "-c", script],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 1
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(marker.exists())
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=3)
                self.assertEqual((process.returncode, stdout, stderr), (143, b"", b""))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        time.sleep(1)
        self.assertFalse(descendant.exists())

    def test_fault_injection_and_allowed_dispatch(self):
        if not self.coverage:
            self.skipTest("GCC fault-injection fixture required")
        for args in (["/sbin/iptables", "--version"], ["/sbin/ip6tables", "--version"],
                     ["/sbin/ip6tables", "-S"], ["/sbin/iptables-restore", "--help"],
                     ["/sbin/iptables-save", "-c", "-t", "filter"],
                     ["/sbin/ip6tables-save", "-c", "-t", "filter"]):
            result = subprocess.run([str(self.fixture), *args], capture_output=True,
                                    timeout=3, check=False)
            self.assertEqual((result.returncode, result.stdout), (0, b"synthetic"))
        for injected in ("memfd_create", "fork", "setpgid", "setrlimit", "sigaction",
                         "sigchld", "clock_gettime", "waitid", "pread", "fwrite", "execve"):
            with self.subTest(injected=injected):
                result = subprocess.run([str(self.fixture), "/bin/sh", "-c", "printf hello"],
                                        env={**os.environ, "HOTPOT_TEST_FAULT": injected},
                                        capture_output=True, timeout=3, check=False)
                self.assertGreaterEqual(result.returncode, 124)
                self.assertEqual(result.stdout, b"")
        probe = subprocess.run([str(self.fixture), "--probe"], capture_output=True,
                               timeout=3, check=False)
        self.assertEqual(probe.returncode, 0)
        closed = subprocess.run(["sh", "-c", 'exec "$1" --probe <&-', "sh",
                                 str(self.fixture)], capture_output=True, timeout=3, check=False)
        self.assertEqual((closed.returncode, closed.stdout), (125, b""))
