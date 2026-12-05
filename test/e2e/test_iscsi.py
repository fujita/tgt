# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for the iSCSI layer: digests and padding.

import struct
import unittest

from harness import TgtTestCase, make_image, lba_pattern
from initiator import *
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


class IscsiTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        img = tgtd.path("disk.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        tgtd.new_target(1, TARGET)
        tgtd.new_lun(1, 1, img)
        for key, _ in DIGESTS:
            tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 1,
                        "--name", key, "--value", "None,CRC32C")
        # Data-Out PDUs out of order are allowed only when both sides
        # say No.
        tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 1,
                    "--name", "DataPDUInOrder", "--value", "No")

    def disk(self, params=None):
        """A logged in session, with the power on Unit Attention cleared."""
        s = self.session(TARGET, params=params)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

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

    # Digests, with data segments that need no padding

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

    # Padding after a received data segment

    def write_out_of_order(self, s, lba, data, segments, pad=b"\xff" * 3,
                           data_digest=None):
        """WRITE data with Data-Out PDUs for the given segments.

        segments is a list of (offset, length), sent in that order after
        the R2T for the whole write. The padding bytes of each Data-Out
        PDU are taken from pad. data_digest, if given, is called with
        the data segment and its padding, and returns the data digest.
        """
        blocks = len(data) // BLOCK
        itt = s._next_itt()
        bhs = s._bhs(OP_SCSI_CMD, FLAG_F | FLAG_W | ATTR_SIMPLE, itt)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, len(data))
        cdb = write10(lba, blocks)
        bhs[32:32 + len(cdb)] = cdb
        s.send_pdu(bhs)

        r2t = s.recv_pdu()
        self.assertEqual(r2t.opcode, OP_R2T)
        self.assertEqual((r2t.u32(40), r2t.u32(44)), (0, len(data)))
        for datasn, (offset, length) in enumerate(segments):
            bhs = bytearray(48)
            bhs[0] = OP_DATA_OUT
            if datasn == len(segments) - 1:
                bhs[1] = FLAG_F
            bhs[8:16] = encode_lun(1)
            struct.pack_into(">I", bhs, 16, itt)
            struct.pack_into(">I", bhs, 20, r2t.u32(20))
            struct.pack_into(">I", bhs, 28, s.expstatsn)
            struct.pack_into(">I", bhs, 36, datasn)
            struct.pack_into(">I", bhs, 40, offset)
            seg = data[offset:offset + length]
            p = pad[:-length % 4]
            s.send_pdu(bhs, seg, pad=p,
                       data_digest=data_digest(seg, p) if data_digest
                       else None)
        return s._wait(itt, 1, data)

    def check_written(self, s, lba, data):
        res = s.command(read10(lba, len(data) // BLOCK), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)

    def test_pad_at_end_of_buffer(self):
        # The padding of the last Data-Out PDU is after the end of the
        # buffer for the write.
        s = self.disk()
        data = bytes((i * 3) & 0x7f for i in range(BLOCK))
        res = self.write_out_of_order(s, 1500, data, [(0, 511), (511, 1)])
        self.assertGood(res)
        self.check_written(s, 1500, data)

    def test_pad_out_of_order(self):
        # The padding of the second Data-Out PDU is where the first one
        # wrote byte 3.
        s = self.disk(params=[("DataPDUInOrder", "No")])
        self.assertEqual(s.params.get("DataPDUInOrder"), "No")
        data = bytes((i * 5) & 0x7f for i in range(BLOCK))
        res = self.write_out_of_order(s, 1501, data,
                                      [(3, BLOCK - 3), (0, 3)])
        self.assertGood(res)
        self.check_written(s, 1501, data)

    def test_pad_in_data_digest(self):
        # RFC 7143 13.1: "Padding bytes, when present in a segment
        # covered by a CRC, SHOULD be set to 0 and are included in the
        # CRC." The padding here is not 0.
        s = self.digest_session()
        data = bytes((i * 7) & 0x7f for i in range(BLOCK))
        res = self.write_out_of_order(
            s, 1502, data, [(0, 511), (511, 1)],
            data_digest=lambda seg, pad: crc32c(seg + pad))
        self.assertGood(res)
        self.check_written(s, 1502, data)

    def test_pad_left_out_of_data_digest(self):
        # A data digest that does not cover the padding is wrong, so
        # tgtd closes the connection.
        s = self.digest_session()
        data = bytes(BLOCK)
        with self.assertRaises(EOFError):
            self.write_out_of_order(
                s, 1503, data, [(0, 511), (511, 1)],
                data_digest=lambda seg, pad: crc32c(seg + bytes(len(pad))))

    # Padding after a sent data segment

    def test_nop_padding(self):
        # The data segment of the NOP-In has the size of the ping data,
        # so its padding does not fit in the buffer of the data.
        for params in (None, DIGESTS):
            s = self.session(TARGET, params=params)
            for n in (1, 2, 3, 5):
                data = bytes(0x80 | i for i in range(n))
                self.assertEqual(s.nop(data), data)

    def test_read_padding(self):
        # With a MaxRecvDataSegmentLength that is not a multiple of 4,
        # each Data-In PDU but the last one has padding, and the next
        # byte of the read data follows it in the buffer.
        for params in (None, DIGESTS):
            s = self.disk(params=(params or []) + [
                ("MaxRecvDataSegmentLength", "8191")])
            res = s.command(read10(0, 128), read_len=128 * BLOCK)
            self.assertGood(res)
            self.assertGreater(res.datain_pdus, 1)
            self.assertEqual(res.data, lba_pattern(128 * BLOCK))


if __name__ == "__main__":
    unittest.main()
