# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for scripts/tgt-admin with a running tgtd.
#
# tgt-admin refuses to run unless the effective uid is 0, so it runs
# under fakeroot. tgtd checks the real uid of tgtadm, which is the same
# user that runs tgtd. tgt-admin also needs the Config::General Perl
# module.

import os
import shutil
import subprocess
import unittest

from harness import TOP, CONTROL_PORT, TgtTestCase, make_image

TGT_ADMIN = os.path.join(TOP, "scripts", "tgt-admin")
TARGET = "iqn.2026-12.org.tgt.test:tgt-admin"


def missing_tools():
    if not shutil.which("fakeroot"):
        return "fakeroot is not installed"
    r = subprocess.run(["perl", "-MConfig::General", "-e", "1"],
                       capture_output=True)
    if r.returncode != 0:
        return "the Config::General Perl module is not installed"
    return None


MISSING = missing_tools()


@unittest.skipIf(MISSING, MISSING)
class TgtAdminTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        make_image(tgtd.path("disk.img"), 1 << 20)
        tgtd.new_target(1, TARGET)
        tgtd.new_lun(1, 1, tgtd.path("disk.img"))

    def tgt_admin(self, *args):
        env = dict(self.tgtd.env)
        # tgt-admin runs tgtadm from PATH.
        env["PATH"] = os.path.join(TOP, "usr") + os.pathsep + env["PATH"]
        # fakeroot preloads its library before the ASAN runtime, and a
        # tgtadm built with ASAN exits at once. tgt-admin does not see
        # that tgtadm failed when it reads the output of "--op show".
        asan = env.get("ASAN_OPTIONS")
        env["ASAN_OPTIONS"] = (asan + ":" if asan else "") + \
            "verify_asan_link_order=0"
        cmd = ["fakeroot", "perl", TGT_ADMIN, "-C", str(CONTROL_PORT)]
        return subprocess.run(cmd + list(args), env=env,
                              capture_output=True, text=True, timeout=30)

    def test_alias_is_not_run_by_the_shell(self):
        # tgtd shows the alias on the "Initiator:" line of the session.
        # An alias that holds "I_T nexus: " must not be taken as the
        # session id, which tgt-admin puts in a shell command line.
        marker = self.tgtd.path("marker")
        alias = f"x I_T nexus: $(touch {marker}; echo 1)"
        self.session(TARGET, alias=alias)

        # What the tgtd service runs when it stops.
        r = self.tgt_admin("--update", "ALL", "-c", "/dev/null", "-f")
        self.tgtd.tids.remove(1)

        self.assertFalse(os.path.exists(marker))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        self.assertNotIn(TARGET, out)


if __name__ == "__main__":
    unittest.main()
