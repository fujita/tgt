# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of the controller (SCC) LU in each state of the LU.
# tgtd makes this LU as LUN 0 of each target. See cmdtable.py for how
# the table is kept.

import unittest

import cmdtable
from cmdtable import GOOD, cdb12, cdb16
from scsi import *

COMMANDS = (
    ("TEST UNIT READY", tur(), 0, b""),
    ("REQUEST SENSE", request_sense(18), 18, b""),
    ("INQUIRY", inquiry(96), 96, b""),
    ("VERIFY(10)", verify10(0, 1), 0, b""),
    ("VERIFY(16)", cdb16(0x8f, 0, 1), 0, b""),
    ("REPORT LUNS", report_luns(32), 32, b""),
    ("REPORT SUPPORTED OPERATION CODES", report_opcodes(512), 512, b""),
    ("VERIFY(12)", cdb12(0xaf, 0, 1), 0, b""),
)

# NOT READY, LOGICAL UNIT IS IN PROCESS OF BECOMING READY
BECOMING_READY = "2/04/01"

# The columns are the states in ControllerCommandsTest.STATES.
#
# BUG: the ops table sends VERIFY(10), VERIFY(12) and VERIFY(16) to
# spc_test_unit(), and REPORT SUPPORTED OPERATION CODES lists them. They
# are not in table 12 of SCC-2, the commands for SCSI storage array
# devices. SPC-4 4.2: "If a device server receives a CDB containing an
# operation code that is invalid or not supported, the device server
# shall terminate the command with CHECK CONDITION status, with the
# sense key set to ILLEGAL REQUEST, and the additional sense code set to
# INVALID COMMAND OPERATION CODE."
EXPECTED = {
    "TEST UNIT READY":
        (GOOD, BECOMING_READY),
    "REQUEST SENSE":
        (GOOD, GOOD),
    "INQUIRY":
        (GOOD, GOOD),
    # BUG: all states
    "VERIFY(10)":
        (GOOD, BECOMING_READY),
    # BUG: all states
    "VERIFY(16)":
        (GOOD, BECOMING_READY),
    "REPORT LUNS":
        (GOOD, GOOD),
    "REPORT SUPPORTED OPERATION CODES":
        (GOOD, GOOD),
    # BUG: all states
    "VERIFY(12)":
        (GOOD, BECOMING_READY),
}


class ControllerCommandsTest(cmdtable.CommandTableTest):

    TARGET = "iqn.2026-12.org.tgt.test:controller-cmds"
    LUN = 0
    STATES = (
        # LUN 0 as tgtd makes it with the target.
        "ready",
        # The same, made offline with online=0.
        "offline",
    )
    COMMANDS = COMMANDS
    EXPECTED = EXPECTED

    @classmethod
    def setup_targets(cls, tgtd):
        # LUN 0 cannot be deleted alone, so each case makes a new target.
        pass

    def create_lu(self, state):
        self.tgtd.tgtadm("--op", "new", "--mode", "target",
                         "--tid", self.TID, "-T", self.TARGET)
        self.tgtd.tgtadm("--op", "bind", "--mode", "target",
                         "--tid", self.TID, "-I", "ALL")
        if state == "offline":
            self.update("online=0")

    def delete_lu(self, state):
        self.tgtd.tgtadm("--op", "delete", "--mode", "target",
                         "--tid", self.TID, "--force")


if __name__ == "__main__":
    unittest.main()
