# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for the iSCSI layer: digests.

import struct
import unittest

from harness import TgtTestCase, make_image, lba_pattern
from initiator import crc32c, digest_bytes
from scsi import *

TARGET = "iqn.2026-12.org.tgt.test:iscsi"

BLOCK = 512
BLOCKS = 2048                   # 1 MiB

DIGESTS = [("HeaderDigest", "CRC32C"), ("DataDigest", "CRC32C")]


class Crc32cTest(unittest.TestCase):
    """The CRC32C of the test initiator, checked with RFC 7143 A.4."""

    def test_rfc_examples(self):
        examples = [
            (bytes(32), "aa36918a"),
            (b"\xff" * 32, "43aba862"),
            (bytes(range(32)), "4e79dd46"),
            (bytes(range(31, -1, -1)), "5cdb3f11"),
        ]
        for data, wire in examples:
            self.assertEqual(digest_bytes(crc32c(data)).hex(), wire)


class DigestTest(TgtTestCase):
    """Header and data digests, with segments that need no padding."""

    @classmethod
    def setup_targets(cls, tgtd):
        img = tgtd.path("disk.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        tgtd.new_target(1, TARGET)
        tgtd.new_lun(1, 1, img)
        for key, _ in DIGESTS:
            tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 1,
                        "--name", key, "--value", "None,CRC32C")

    def digest_session(self):
        # A MaxRecvDataSegmentLength of 8192 splits a large read into
        # several Data-In PDUs.
        s = self.session(TARGET, params=DIGESTS + [
            ("MaxRecvDataSegmentLength", "8192")])
        self.assertTrue(s.header_digest)
        self.assertTrue(s.data_digest)
        # Sense data in the SCSI Response: 2 + 18 bytes.
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    def test_nop(self):
        s = self.digest_session()
        self.assertEqual(s.nop(), b"")
        for n in (4, 8, 512):
            data = bytes(i & 0xff for i in range(n))
            self.assertEqual(s.nop(data), data)

    def test_read_capacity(self):
        s = self.digest_session()
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, struct.pack(">II", BLOCKS - 1, BLOCK))

    def test_write_read(self):
        s = self.digest_session()
        # Larger than FirstBurstLength, so Data-Out PDUs follow an R2T.
        blocks = 256
        data = bytes((i * 7) & 0xff for i in range(blocks * BLOCK))
        res = s.command(write10(1024, blocks), data=data)
        self.assertGood(res)
        self.assertGreater(res.r2ts, 0)
        res = s.command(read10(1024, blocks), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)
        self.assertGreater(res.datain_pdus, 1)

    def test_read(self):
        s = self.digest_session()
        res = s.command(read10(0, 128), read_len=128 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, lba_pattern(128 * BLOCK))


if __name__ == "__main__":
    unittest.main()
