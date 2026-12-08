# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of a device type in each state of a logical unit,
# and compare the results with a table.
#
# The table holds what tgtd returns now, not what the standards say.
# A row that differs from the standards has a "BUG:" comment. A change
# that fixes a bug updates its row, so the diff of the table shows how
# the behavior changed. A change that must not change the behavior
# keeps the table as it is.

import struct

from harness import TgtTestCase, make_image
from scsi import UNIT_ATTENTION, reserve6, tur

GOOD = "GOOD"
CONFLICT = "RESERVATION CONFLICT"
# NOT READY, MEDIUM NOT PRESENT
NO_MEDIUM = "2/3a/00"

BLOCK = 512
BLOCKS = 64


def result_code(res):
    """GOOD, key/ASC/ASCQ of a CHECK CONDITION, or another status."""
    if res.status == 0:
        return GOOD
    if res.status == 0x18:
        return CONFLICT
    if res.status == 2 and res.sense is not None:
        s = res.sense
        return f"{s.key:x}/{s.asc:02x}/{s.ascq:02x}"
    return f"status {res.status:#04x}"


def cdb10(op, lba=0, length=0, byte1=0):
    return struct.pack(">BBIBHB", op, byte1, lba, 0, length, 0)


def cdb12(op, lba=0, length=0, byte1=0):
    return struct.pack(">BBIIBB", op, byte1, lba, length, 0, 0)


def cdb16(op, lba=0, length=0, byte1=0):
    return struct.pack(">BBQIBB", op, byte1, lba, length, 0, 0)


class CommandTableTest(TgtTestCase):
    """Base class. A subclass sets the class attributes below."""

    TID = 1
    TARGET = None
    LUN = 1
    # The names of the states, in the order of the columns of EXPECTED.
    STATES = ()
    # (name, cdb, read_len, data) of each command.
    COMMANDS = ()
    # name -> the result in each state.
    EXPECTED = {}

    @classmethod
    def setup_targets(cls, tgtd):
        tgtd.new_target(cls.TID, cls.TARGET)

    def create_lu(self, state):
        """Create the logical unit in the given state with tgtadm."""
        raise NotImplementedError

    def prepare(self, s, state):
        """Commands that the state needs after the login."""

    def delete_lu(self, state):
        """Delete the logical unit that create_lu() made."""
        self.tgtd.tgtadm("--op", "delete", "--mode", "logicalunit",
                         "--tid", self.TID, "--lun", self.LUN)

    def update(self, params):
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", self.TID, "--lun", self.LUN,
                         "--params", params)

    def clear_unit_attentions(self, s):
        """Clear the Unit Attentions of a new I_T nexus."""
        for _ in range(4):
            res = s.command(tur(), lun=self.LUN)
            if res.status != 2 or res.sense.key != UNIT_ATTENTION:
                break

    def reserve_from_other_nexus(self):
        """Reserve the logical unit with RESERVE(6) from another I_T
        nexus. The session stays open until the case ends."""
        other = self.session(self.TARGET)
        self.others.append(other)
        self.clear_unit_attentions(other)
        res = other.command(reserve6(), lun=self.LUN)
        self.assertEqual(result_code(res), GOOD)

    def new_image(self, size=BLOCKS * BLOCK):
        path = self.tgtd.path("image")
        make_image(path, size)
        return path

    def run_case(self, state, cdb, read_len, data):
        """Run one command on a new logical unit; return its result."""
        self.create_lu(state)
        self.others = []
        try:
            s = self.session(self.TARGET)
            self.clear_unit_attentions(s)
            self.prepare(s, state)
            res = s.command(cdb, lun=self.LUN, read_len=read_len,
                            data=data)
            s.close()
        finally:
            for other in self.others:
                other.close()
            self.delete_lu(state)
        return result_code(res)

    def test_commands(self):
        self.assertEqual(sorted(self.EXPECTED),
                         sorted(c[0] for c in self.COMMANDS))
        for name, cdb, read_len, data in self.COMMANDS:
            expected = self.EXPECTED[name]
            self.assertEqual(len(expected), len(self.STATES), name)
            for state, want in zip(self.STATES, expected):
                with self.subTest(command=name, state=state):
                    got = self.run_case(state, cdb, read_len, data)
                    self.assertEqual(got, want)
