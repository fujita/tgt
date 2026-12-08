# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of a media changer (SMC) LU in each state of the LU.
# See cmdtable.py for how the table is kept.

import os
import struct
import subprocess
import unittest

import cmdtable
from cmdtable import GOOD, cdb12
from harness import TGTIMG, make_image
from scsi import *

DRIVE_LUN = 2
TRANSPORT = 16
DRIVE = 1
SLOT = 1024
BARCODE = "TAPE01"

COMMANDS = (
    ("TEST UNIT READY", tur(), 0, b""),
    ("REQUEST SENSE", request_sense(18), 18, b""),
    ("INITIALIZE ELEMENT STATUS", bytes([0x07]) + bytes(5), 0, b""),
    ("INQUIRY", inquiry(96), 96, b""),
    ("MODE SENSE(6)", mode_sense6(0x3f, 255), 255, b""),
    ("INITIALIZE ELEMENT STATUS WITH RANGE",
     struct.pack(">BBHHHBB", 0x37, 0x01, SLOT, 0, 1, 0, 0), 0, b""),
    ("MODE SENSE(10)", mode_sense10(0x3f, 255), 255, b""),
    ("REPORT LUNS", report_luns(32), 32, b""),
    ("REPORT SUPPORTED OPERATION CODES", report_opcodes(512), 512, b""),
    ("MOVE MEDIUM slot to drive", move_medium(TRANSPORT, SLOT, DRIVE), 0,
     b""),
    ("MOVE MEDIUM drive to slot", move_medium(TRANSPORT, DRIVE, SLOT), 0,
     b""),
    ("VERIFY(12)", cdb12(0xaf), 0, b""),
    ("READ ELEMENT STATUS", read_element_status(0, 0, 1024), 1024, b""),
)

NM = cmdtable.NO_MEDIUM

# The columns are the states in ChangerCommandsTest.STATES.
#
# BUG: "offline" reports not ready to TEST UNIT READY only. The other
# commands still work, and MOVE MEDIUM still loads the drive. tgtadm(8)
# says: "All other device types will fail all I/O with a sense code of
# Not Ready."
#
# BUG: MOVE MEDIUM to or from an element address that is not assigned
# reports INVALID FIELD IN CDB. SMC-2 6.7: "If the address specified has
# not been assigned to a specific element of the media changer, the
# device server shall return CHECK CONDITION status. The sense key shall
# be ILLEGAL REQUEST and the additional sense code INVALID ELEMENT
# ADDRESS."
#
# The table does not show that READ ELEMENT STATUS reports a wrong FIRST
# ELEMENT ADDRESS REPORTED and ignores NUMBER OF ELEMENTS.
EXPECTED = {
    "TEST UNIT READY":
        (GOOD, NM, GOOD),
    "REQUEST SENSE":
        (GOOD, GOOD, GOOD),
    # BUG: "offline"
    "INITIALIZE ELEMENT STATUS":
        (GOOD, GOOD, GOOD),
    "INQUIRY":
        (GOOD, GOOD, GOOD),
    "MODE SENSE(6)":
        (GOOD, GOOD, GOOD),
    # BUG: "offline"
    "INITIALIZE ELEMENT STATUS WITH RANGE":
        (GOOD, GOOD, GOOD),
    "MODE SENSE(10)":
        (GOOD, GOOD, GOOD),
    "REPORT LUNS":
        (GOOD, GOOD, GOOD),
    "REPORT SUPPORTED OPERATION CODES":
        (GOOD, GOOD, GOOD),
    # BUG: "offline", "no elements"
    "MOVE MEDIUM slot to drive":
        (GOOD, GOOD, "5/24/00"),
    # BUG: "no elements"
    "MOVE MEDIUM drive to slot":
        ("5/3b/0e", "5/3b/0e", "5/24/00"),
    # The smc opcode table sends 0xaf to spc_test_unit(), but the backing
    # store rejects the opcode first.
    "VERIFY(12)":
        ("5/20/00", "5/20/00", "5/20/00"),
    # BUG: "offline"
    "READ ELEMENT STATUS":
        (GOOD, GOOD, GOOD),
}


class ChangerCommandsTest(cmdtable.CommandTableTest):

    TARGET = "iqn.2026-12.org.tgt.test:changer-cmds"
    STATES = (
        # A changer with a drive, a transport and a slot with a tape.
        "configured",
        # The same, made offline with online=0.
        "offline",
        # A changer without any element.
        "no elements",
    )
    COMMANDS = COMMANDS
    EXPECTED = EXPECTED

    @classmethod
    def setup_targets(cls, tgtd):
        super().setup_targets(tgtd)
        cls.home = tgtd.path("vtl")
        os.mkdir(cls.home)
        tape = os.path.join(cls.home, BARCODE)
        subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                        "--barcode", BARCODE, "--size", "1",
                        "--type", "data", "--file", tape],
                       check=True, capture_output=True)
        tgtd.new_lun(cls.TID, DRIVE_LUN, tape, "--device-type", "tape")

    def create_lu(self, state):
        # Empty the drive that an earlier case may have loaded.
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", self.TID, "--lun", DRIVE_LUN,
                         "--params", "online=0")
        path = self.tgtd.path("changer")
        make_image(path, 0)
        self.tgtd.tgtadm("--op", "new", "--mode", "logicalunit",
                         "--tid", self.TID, "--lun", self.LUN,
                         "-b", path, "--device-type", "changer")
        if state == "no elements":
            return
        for params in (
                "media_home=" + self.home,
                f"element_type=4,start_address={DRIVE},quantity=1",
                f"element_type=4,address={DRIVE},tid={self.TID},"
                f"lun={DRIVE_LUN}",
                f"element_type=1,start_address={TRANSPORT},quantity=1",
                f"element_type=2,start_address={SLOT},quantity=1",
                f"element_type=2,address={SLOT},barcode={BARCODE},"
                "sides=1"):
            self.update(params)
        if state == "offline":
            self.update("online=0")


if __name__ == "__main__":
    unittest.main()
