# SPDX-License-Identifier: GPL-2.0-only
#
# Start and stop tgtd for the end-to-end tests.
#
# tgtd runs as the current user. TGT_IPC_SOCKET puts the management
# socket in a temporary directory, so root is not needed and the tests
# do not touch a tgtd that is already running on the machine.

import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from initiator import Session

TOP = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
TGTD = os.environ.get("TGTD", os.path.join(TOP, "usr", "tgtd"))
TGTADM = os.environ.get("TGTADM", os.path.join(TOP, "usr", "tgtadm"))
TGTIMG = os.environ.get("TGTIMG", os.path.join(TOP, "usr", "tgtimg"))

HOST = "127.0.0.1"
CONTROL_PORT = 0


def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


class Tgtd:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="tgt-e2e-")
        self.port = free_port()
        self.env = dict(os.environ,
                        TGT_IPC_SOCKET=os.path.join(self.dir, "socket"))
        self.log = open(os.path.join(self.dir, "tgtd.log"), "w")
        self.proc = None
        self.tids = []

    def path(self, name):
        return os.path.join(self.dir, name)

    def start(self):
        self.proc = subprocess.Popen(
            [TGTD, "-f", "-C", str(CONTROL_PORT),
             "--iscsi", f"portal={HOST}:{self.port}"],
            # As a daemon, tgtd has /dev/null as its stdin.
            stdin=subprocess.DEVNULL,
            stdout=self.log, stderr=subprocess.STDOUT, env=self.env)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("tgtd exited:\n" + self.read_log())
            if self._ready():
                return
            time.sleep(0.05)
        raise RuntimeError("tgtd did not start:\n" + self.read_log())

    def _ready(self):
        try:
            with socket.create_connection((HOST, self.port), timeout=1):
                pass
        except OSError:
            return False
        r = subprocess.run([TGTADM, "-C", str(CONTROL_PORT), "--op", "show",
                            "--mode", "sys"], env=self.env,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        return r.returncode == 0

    def tgtadm(self, *args):
        cmd = [TGTADM, "-C", str(CONTROL_PORT), "--lld", "iscsi"]
        cmd += [str(a) for a in args]
        r = subprocess.run(cmd, env=self.env, capture_output=True, text=True,
                           timeout=10)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr}")
        return r.stdout

    def new_target(self, tid, name):
        self.tgtadm("--op", "new", "--mode", "target", "--tid", tid,
                    "-T", name)
        self.tgtadm("--op", "bind", "--mode", "target", "--tid", tid,
                    "-I", "ALL")
        self.tids.append(tid)

    def new_lun(self, tid, lun, backing, *extra):
        self.tgtadm("--op", "new", "--mode", "logicalunit", "--tid", tid,
                    "--lun", lun, "-b", backing, *extra)

    def read_log(self):
        # tgtd writes to the open file of self.log and shares its file
        # offset. Read the log through a new open file, so the offset of
        # tgtd stays at the end of the log. A seek here would make tgtd
        # write over the log.
        with open(os.path.join(self.dir, "tgtd.log")) as f:
            return f.read()

    def stop(self):
        """Stop tgtd.

        Return None if tgtd exited with status 0, or else a message
        with the reason and the log of tgtd.
        """
        error = None
        if self.proc and self.proc.poll() is None:
            try:
                for tid in self.tids:
                    self.tgtadm("--op", "delete", "--mode", "target",
                                "--tid", tid, "--force")
                subprocess.run([TGTADM, "-C", str(CONTROL_PORT), "--op",
                                "delete", "--mode", "system"], env=self.env,
                               capture_output=True, timeout=10)
                self.proc.wait(timeout=10)
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            # tgtd ignores SIGTERM.
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
                error = "tgtd did not exit"
        if self.proc and error is None:
            rc = self.proc.returncode
            if rc < 0:
                error = f"tgtd was killed by {signal.Signals(-rc).name}"
            elif rc > 0:
                error = f"tgtd exited with status {rc}"
        if error:
            error += ":\n" + self.read_log()
        self.log.close()
        if os.environ.get("TGT_E2E_KEEP"):
            print(f"kept {self.dir}")
        else:
            shutil.rmtree(self.dir, ignore_errors=True)
        return error


def make_image(path, size, pattern=None):
    """Make a backing file; fill it with a known pattern if asked."""
    with open(path, "wb") as f:
        if pattern is None:
            f.truncate(size)
        else:
            f.write(pattern(size))


def lba_pattern(size, block=512):
    """Each block starts with its LBA, so a misplaced read is visible."""
    out = bytearray()
    for lba in range(size // block):
        head = b"LBA%08d" % lba
        out += (head * (block // len(head) + 1))[:block]
    return bytes(out)


class TgtTestCase(unittest.TestCase):
    """One tgtd per test class.

    A subclass sets up its targets and LUs in setup_targets().
    """

    @classmethod
    def setUpClass(cls):
        cls.tgtd = Tgtd()
        try:
            cls.tgtd.start()
            cls.setup_targets(cls.tgtd)
        except BaseException:
            cls.tgtd.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        log = cls.tgtd.read_log()
        alive = cls.tgtd.proc.poll() is None
        error = cls.tgtd.stop()
        if not alive:
            raise AssertionError("tgtd died during the tests:\n" + log)
        # tgtd must also exit cleanly when it is stopped.
        if error:
            raise AssertionError(error)

    @classmethod
    def setup_targets(cls, tgtd):
        raise NotImplementedError

    def session(self, target, **kw):
        s = Session(HOST, self.tgtd.port)
        self.addCleanup(s.close)
        s.login(target, **kw)
        return s

    def assertGood(self, res):
        self.assertEqual(res.status, 0, res)

    def assertCheck(self, res, key, asc, ascq=None):
        self.assertEqual(res.status, 2, res)
        self.assertIsNotNone(res.sense, res)
        self.assertEqual(res.sense.key, key, res.sense)
        self.assertEqual(res.sense.asc, asc, res.sense)
        if ascq is not None:
            self.assertEqual(res.sense.ascq, ascq, res.sense)

    def assertNoResidual(self, res):
        self.assertFalse(res.flags & 0x06, res)

    def assertUnderflow(self, res, residual):
        self.assertTrue(res.underflow, res)
        self.assertFalse(res.overflow, res)
        self.assertEqual(res.residual, residual, res)

    def assertOverflow(self, res, residual):
        self.assertTrue(res.overflow, res)
        self.assertFalse(res.underflow, res)
        self.assertEqual(res.residual, residual, res)
