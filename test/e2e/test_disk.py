# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for a disk (SBC) LU over iSCSI.

import struct
import unittest

import initiator
from harness import TgtTestCase, Session, HOST, make_image, lba_pattern
from scsi import *

DISK = "iqn.2026-12.org.tgt.test:disk"
DISK_UNSOL = "iqn.2026-12.org.tgt.test:disk-unsol"
DISK_NOIMM = "iqn.2026-12.org.tgt.test:disk-noimm"
# A disk for tests that add mode pages
DISK_MP = "iqn.2026-12.org.tgt.test:disk-mp"
# A disk on the null backing store
DISK_NULL = "iqn.2026-12.org.tgt.test:disk-null"
# A thin provisioned disk on a sparse file
DISK_SPARSE = "iqn.2026-12.org.tgt.test:disk-sparse"
# The blocks with data in the sparse file; the rest are holes.
SPARSE_DATA = ((64, 8), (128, 8))
# A thin provisioned disk on a file with more extents (600) than one GET LBA
# STATUS reply can hold (255 descriptors): 8 blocks of data every 16
# blocks.
DISK_FRAG = "iqn.2026-12.org.tgt.test:disk-frag"
FRAG_DATA = tuple((16 * i, 8) for i in range(300))

BLOCK = 512
BLOCKS = 8192                   # 4 MiB
# Blocks below WRITE_AREA are only read, so they keep the LBA pattern.
WRITE_AREA = 4096


def block_of(lba):
    return lba_pattern((lba + 1) * BLOCK)[lba * BLOCK:]


def blocks_of(lba, count):
    return lba_pattern((lba + count) * BLOCK)[lba * BLOCK:]


def payload(count, seed):
    """Data for a write that differs from the LBA pattern."""
    unit = b"%02d-tgt-e2e-write-" % seed
    return (unit * (count * BLOCK // len(unit) + 1))[:count * BLOCK]


class DiskTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        for tid, name in ((1, DISK), (2, DISK_UNSOL), (3, DISK_NOIMM)):
            img = tgtd.path(f"disk{tid}.img")
            make_image(img, BLOCKS * BLOCK, lba_pattern)
            tgtd.new_target(tid, name)
            tgtd.new_lun(tid, 1, img)
        tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 2,
                    "--name", "InitialR2T", "--value", "No")
        tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 3,
                    "--name", "ImmediateData", "--value", "No")
        img = tgtd.path("disk4.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        tgtd.new_target(4, DISK_MP)
        tgtd.new_lun(4, 1, img)
        tgtd.new_target(5, DISK_NULL)
        tgtd.new_lun(5, 1, "null", "--bstype", "null")
        for tid, name, extents in ((6, DISK_SPARSE, SPARSE_DATA),
                                   (7, DISK_FRAG, FRAG_DATA)):
            img = tgtd.path(f"disk{tid}.img")
            with open(img, "wb") as f:
                f.truncate(BLOCKS * BLOCK)
                for lba, n in extents:
                    f.seek(lba * BLOCK)
                    f.write(blocks_of(lba, n))
            tgtd.new_target(tid, name)
            tgtd.new_lun(tid, 1, img)
            tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                        "--tid", tid, "--lun", 1, "--params",
                        "thin_provisioning=1")

    def disk(self, target=DISK, **kw):
        """A logged in session, with the power on Unit Attention cleared."""
        s = self.session(target, **kw)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    # Session level

    def test_login_logout(self):
        s = self.session(DISK)
        self.assertEqual(s.logout(), 0)

    def test_nop(self):
        s = self.disk()
        self.assertEqual(s.nop(), b"")
        self.assertEqual(s.nop(b"0123456789abcdef"), b"0123456789abcdef")

    def test_discovery(self):
        s = Session(HOST, self.tgtd.port)
        self.addCleanup(s.close)
        s.login(discovery=True)
        keys = s.text([("SendTargets", "All")]).split(b"\0")
        names = [k[len(b"TargetName="):] for k in keys
                 if k.startswith(b"TargetName=")]
        self.assertEqual(sorted(names), sorted(
            n.encode() for n in (DISK, DISK_UNSOL, DISK_NOIMM,
                                 DISK_MP, DISK_NULL, DISK_SPARSE,
                                 DISK_FRAG)))
        addr = f"TargetAddress={HOST}:{self.tgtd.port},1".encode()
        self.assertIn(addr, keys)
        self.assertEqual(s.logout(), 0)

    def test_negotiated_parameters(self):
        self.assertEqual(self.session(DISK).initial_r2t, True)
        self.assertEqual(self.session(DISK_UNSOL).initial_r2t, False)
        self.assertEqual(self.session(DISK_NOIMM).immediate_data, False)

    def test_unit_attention_after_login(self):
        s = self.session(DISK)
        self.assertCheck(s.command(tur()), UNIT_ATTENTION,
                         ASC_POWER_ON_RESET)
        self.assertGood(s.command(tur()))

    def test_lun_reset(self):
        s = self.disk()
        self.assertEqual(s.tmf(initiator.TMF_LUN_RESET, lun=1), 0)
        self.assertCheck(s.command(tur()), UNIT_ATTENTION,
                         ASC_POWER_ON_RESET)
        self.assertGood(s.command(tur()))

    def test_unsupported_lun(self):
        s = self.disk()
        res = s.command(tur(), lun=5)
        self.assertCheck(res, ILLEGAL_REQUEST, 0x25)
        res = s.command(inquiry(96), lun=5, read_len=96)
        self.assertGood(res)
        # Peripheral qualifier 3: no LU at this LUN.
        self.assertEqual(res.data[0], 0x7f)

    def test_no_stale_data_in_reply(self):
        # A command that returns no data, sent with a read buffer, must
        # not return data that an earlier command left in the buffer,
        # here data read from another target.
        reader = self.disk()
        other = self.disk(DISK_UNSOL)
        for _ in range(8):
            res = reader.command(read10(0, 128), read_len=128 * BLOCK)
            self.assertGood(res)
            res = other.command(tur(), read_len=128 * BLOCK)
            self.assertGood(res)
            self.assertEqual(res.data, bytes(len(res.data)))

    # SPC commands

    def test_inquiry(self):
        s = self.disk()
        res = s.command(inquiry(96), read_len=96)
        self.assertGood(res)
        data = res.data
        self.assertEqual(data[0] & 0x1f, TYPE_DISK)
        self.assertEqual(data[4] + 5, len(data))
        self.assertEqual(data[8:16], b"IET     ")
        self.assertEqual(data[16:32], b"VIRTUAL-DISK    ")
        self.assertUnderflow(res, 96 - len(data))

    def test_inquiry_short_allocation_length(self):
        s = self.disk()
        res = s.command(inquiry(8), read_len=8)
        self.assertGood(res)
        self.assertEqual(len(res.data), 8)
        self.assertNoResidual(res)
        # EDTL larger than the allocation length.
        res = s.command(inquiry(8), read_len=96)
        self.assertGood(res)
        self.assertEqual(len(res.data), 8)
        self.assertUnderflow(res, 88)

    def test_inquiry_short_edtl(self):
        # The allocation length (96) is larger than the EDTL.
        s = self.disk()
        full = s.command(inquiry(96), read_len=96).data
        n = len(full)
        # The reply does not fit in the EDTL: overflow.
        res = s.command(inquiry(96), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, full[:8])
        self.assertOverflow(res, n - 8)
        # The reply fits in the EDTL exactly.
        res = s.command(inquiry(96), read_len=n)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertNoResidual(res)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(inquiry(96), read_len=n + 14)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 14)

    def test_inquiry_vpd(self):
        s = self.disk()
        res = s.command(inquiry(255, evpd=True, page=0x00), read_len=255)
        self.assertGood(res)
        pages = res.data[4:4 + res.data[3]]
        self.assertIn(0x80, pages)
        self.assertIn(0x83, pages)
        for page in pages:
            res = s.command(inquiry(255, evpd=True, page=page), read_len=255)
            self.assertGood(res)
            self.assertEqual(res.data[1], page)
            plen = struct.unpack_from(">H", res.data, 2)[0]
            self.assertEqual(plen + 4, len(res.data))
            self.assertUnderflow(res, 255 - len(res.data))

    def test_inquiry_vpd_contents(self):
        tid = 9
        target = "iqn.2026-12.org.tgt.test:disk-vpd"
        img = self.tgtd.path(f"disk{tid}.img")
        make_image(img, BLOCKS * BLOCK)
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        self.tgtd.new_lun(tid, 1, img)

        def update(params):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", 1, "--params", params)

        s = self.disk(target)

        def page(code):
            res = s.command(inquiry(255, evpd=True, page=code),
                            read_len=255)
            self.assertGood(res)
            # PERIPHERAL DEVICE TYPE 00h (disk) and the PAGE CODE
            self.assertEqual(res.data[:2], bytes([0, code]))
            plen = struct.unpack_from(">H", res.data, 2)[0]
            self.assertEqual(plen + 4, len(res.data))
            return res.data

        res = s.command(inquiry(255, evpd=True, page=0x00), read_len=255)
        self.assertGood(res)
        self.assertEqual(res.data[4:4 + res.data[3]],
                         bytes([0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2]))

        # Unit Serial Number: right-aligned ASCII, padded with spaces.
        # The default is "beaf" + tid + lun.
        self.assertEqual(page(0x80)[4:], b"beaf91".rjust(36))
        update("scsi_sn=SN123")
        self.assertEqual(page(0x80)[4:], b"SN123".rjust(36))

        # Device Identification: three designation descriptors.
        def dev_id(scsi_id, naa_ext):
            return (
                # T10 vendor ID based, ASCII code set: the scsi_id
                bytes([0x02, 0x01, 0, 36]) + scsi_id.ljust(36, b"\0") +
                # NAA, binary code set: NAA local (3h), tid and lun
                bytes([0x01, 0x03, 0, 8]) +
                bytes.fromhex("3000000900000001") +
                # NAA, binary code set: NAA IEEE Registered Extended
                # (6h), the scsi_id read as hex digits
                bytes([0x01, 0x03, 0, 16]) + bytes.fromhex(naa_ext))

        # "IET     00090001": the digits are E, then 00090001.
        self.assertEqual(page(0x83)[4:],
                         dev_id(b"IET     00090001",
                                "60000000000000000e00000000090001"))
        update("scsi_id=0123456789abcdef0123")
        self.assertEqual(page(0x83)[4:],
                         dev_id(b"0123456789abcdef0123",
                                "60000000000001234567" "89abcdef0123"))

        # Block Limits: MAXIMUM COMPARE AND WRITE LENGTH is 128.
        def block_limits(gran=0, xfer=0, unmap=0):
            out = bytearray(60)
            out[1] = 128
            struct.pack_into(">H", out, 2, gran)
            struct.pack_into(">I", out, 8, xfer)
            # MAXIMUM UNMAP LBA COUNT, MAXIMUM UNMAP BLOCK DESCRIPTOR
            # COUNT
            struct.pack_into(">II", out, 16, unmap, unmap)
            return bytes(out)

        self.assertEqual(page(0xb0)[4:], block_limits())
        update("optimal_xfer_gran=8,optimal_xfer_len=256")
        self.assertEqual(page(0xb0)[4:], block_limits(8, 256))

        # Block Device Characteristics: MEDIUM ROTATION RATE. Only the
        # fields are checked, not the length of the page.
        data = page(0xb1)
        self.assertEqual(data[4:], bytes(len(data) - 4))
        update("rotation_rate=7200")
        data = page(0xb1)
        self.assertEqual(data[4:6], bytes.fromhex("1c20"))
        self.assertEqual(data[6:], bytes(len(data) - 6))

        # Logical Block Provisioning
        self.assertEqual(page(0xb2)[4:], bytes(4))

        update("thin_provisioning=1")
        self.assertEqual(page(0xb0)[4:], block_limits(8, 256, 0xffffffff))
        # LBPU, LBPWS, LBPWS10 and LBPRZ; PROVISIONING TYPE 2h (thin)
        self.assertEqual(page(0xb2)[4:], bytes([0, 0xe4, 0x02, 0]))
        update("thin_provisioning=0")
        self.assertEqual(page(0xb0)[4:], block_limits(8, 256))
        self.assertEqual(page(0xb2)[4:], bytes(4))

    def test_report_luns(self):
        s = self.disk()
        res = s.command(report_luns(4096), lun=0, read_len=4096)
        self.assertGood(res)
        llen = struct.unpack_from(">I", res.data)[0]
        self.assertEqual(llen + 8, len(res.data))
        luns = [res.data[i:i + 8] for i in range(8, len(res.data), 8)]
        self.assertEqual(luns, [initiator.encode_lun(0),
                                initiator.encode_lun(1)])
        self.assertUnderflow(res, 4096 - len(res.data))

    def test_report_luns_short_edtl(self):
        # The allocation length (4096) is larger than the EDTL.
        s = self.disk()
        full = s.command(report_luns(4096), lun=0, read_len=4096).data
        self.assertEqual(len(full), 24)           # LUN 0 and LUN 1
        # The reply does not fit in the EDTL: overflow.
        res = s.command(report_luns(4096), lun=0, read_len=16)
        self.assertGood(res)
        self.assertEqual(res.data, full[:16])
        self.assertOverflow(res, 8)
        # The reply fits in the EDTL exactly.
        res = s.command(report_luns(4096), lun=0, read_len=24)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertNoResidual(res)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(report_luns(4096), lun=0, read_len=38)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 14)
        # The allocation length has room for one of the two LUNs. The
        # LUN list length still says 16.
        res = s.command(report_luns(16), lun=0, read_len=4096)
        self.assertGood(res)
        self.assertEqual(res.data, full[:16])
        self.assertUnderflow(res, 4096 - 16)

    def test_report_luns_small_alloc(self):
        # An allocation length smaller than 16 is not an error. The
        # reply is truncated to the allocation length.
        s = self.disk()
        full = s.command(report_luns(4096), lun=0, read_len=4096).data
        for alloc in (0, 4, 8, 12, 15):
            res = s.command(report_luns(alloc), lun=0, read_len=4096)
            self.assertGood(res)
            self.assertEqual(res.data, full[:alloc])
            self.assertUnderflow(res, 4096 - alloc)

    def test_report_opcodes(self):
        s = self.disk()
        res = s.command(report_opcodes(4096), read_len=4096)
        self.assertGood(res)
        full = res.data
        self.assertEqual(struct.unpack_from(">I", full)[0] + 4, len(full))
        descs = [full[i:i + 8] for i in range(4, len(full), 8)]
        self.assertIn(bytes([0x28, 0, 0, 0, 0, 0, 0, 10]), descs)
        self.assertUnderflow(res, 4096 - len(full))
        # With the command timeouts descriptors, 20 bytes for each.
        res = s.command(report_opcodes(4096, rctd=True), read_len=4096)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">I", res.data)[0] + 4,
                         len(res.data))
        self.assertEqual(len(res.data) - 4, len(descs) * 20)
        # One command: READ(10) is supported.
        res = s.command(report_opcodes(64, options=1, opcode=0x28),
                        read_len=64)
        self.assertGood(res)
        self.assertEqual(res.data[1] & 0x07, 0x03)
        self.assertEqual(len(res.data), 4 + 10)
        self.assertUnderflow(res, 64 - 14)

    def test_report_opcodes_short_edtl(self):
        # The allocation length (4096) is larger than the EDTL.
        s = self.disk()
        full = s.command(report_opcodes(4096), read_len=4096).data
        n = len(full)
        # The reply does not fit in the EDTL: overflow.
        res = s.command(report_opcodes(4096), read_len=12)
        self.assertGood(res)
        self.assertEqual(res.data, full[:12])
        self.assertOverflow(res, n - 12)
        # The reply fits in the EDTL exactly.
        res = s.command(report_opcodes(4096), read_len=n)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertNoResidual(res)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(report_opcodes(4096), read_len=n + 14)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 14)

    def test_pr_in_short_edtl(self):
        s = self.disk()
        key = 0x1122334455667788
        params = pr_out_params(0, key)
        self.assertGood(s.command(persistent_reserve_out(0, len(params)),
                                  data=params))
        try:
            # READ KEYS: the 8-byte header and one key. The
            # allocation length (4096) is larger than the EDTL.
            full = s.command(persistent_reserve_in(0, 4096),
                             read_len=4096).data
            self.assertEqual(len(full), 16)
            self.assertEqual(full[8:], key.to_bytes(8, "big"))
            # The reply does not fit in the EDTL: overflow.
            res = s.command(persistent_reserve_in(0, 4096), read_len=12)
            self.assertGood(res)
            self.assertEqual(res.data, full[:12])
            self.assertOverflow(res, 4)
            # The reply fits in the EDTL exactly.
            res = s.command(persistent_reserve_in(0, 4096), read_len=16)
            self.assertGood(res)
            self.assertEqual(res.data, full)
            self.assertNoResidual(res)
            # The reply is shorter than the EDTL: underflow.
            res = s.command(persistent_reserve_in(0, 4096), read_len=30)
            self.assertGood(res)
            self.assertEqual(res.data, full)
            self.assertUnderflow(res, 14)
            # READ RESERVATION and REPORT CAPABILITIES: 8-byte replies
            for sa in (1, 2):
                full = s.command(persistent_reserve_in(sa, 4096),
                                 read_len=4096).data
                self.assertEqual(len(full), 8)
                res = s.command(persistent_reserve_in(sa, 4096), read_len=4)
                self.assertGood(res)
                self.assertEqual(res.data, full[:4])
                self.assertOverflow(res, 4)
        finally:
            params = pr_out_params(key, 0)
            self.assertGood(s.command(persistent_reserve_out(0, len(params)),
                                      data=params))

    def test_request_sense(self):
        s = self.disk()
        res = s.command(request_sense(252), read_len=252)
        self.assertGood(res)
        self.assertEqual(len(res.data), 18)
        self.assertEqual(res.data[0], 0x70)
        self.assertEqual(res.data[2] & 0x0f, NO_SENSE)
        self.assertUnderflow(res, 252 - 18)

    def test_request_sense_ua(self):
        # REQUEST SENSE returns the power on Unit Attention as parameter
        # data with GOOD status, and clears it.
        s = self.session(DISK)
        res = s.command(request_sense(252), read_len=252)
        self.assertGood(res)
        self.assertEqual(len(res.data), 18)
        self.assertEqual(res.data[2] & 0x0f, UNIT_ATTENTION)
        self.assertEqual(res.data[12], ASC_POWER_ON_RESET)
        res = s.command(request_sense(252), read_len=252)
        self.assertGood(res)
        self.assertEqual(res.data[2] & 0x0f, NO_SENSE)
        self.assertGood(s.command(tur()))

    def test_request_sense_short_edtl(self):
        # The allocation length (252) is larger than the EDTL.
        s = self.disk()
        full = s.command(request_sense(252), read_len=252).data
        self.assertEqual(len(full), 18)
        # The sense data does not fit in the EDTL: overflow.
        res = s.command(request_sense(252), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, full[:8])
        self.assertOverflow(res, 10)
        # The sense data fits in the EDTL exactly.
        res = s.command(request_sense(252), read_len=18)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertNoResidual(res)
        # The allocation length is smaller than the sense data.
        res = s.command(request_sense(8), read_len=252)
        self.assertGood(res)
        self.assertEqual(res.data, full[:8])
        self.assertUnderflow(res, 244)

    def test_mode_sense(self):
        s = self.disk()
        res = s.command(mode_sense6(0x3f, 255), read_len=255)
        self.assertGood(res)
        self.assertEqual(res.data[0] + 1, len(res.data))
        self.assertEqual(res.data[3], 8)          # one block descriptor
        self.assertUnderflow(res, 255 - len(res.data))

        res = s.command(mode_sense10(0x3f, 4096), read_len=4096)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2,
                         len(res.data))
        self.assertUnderflow(res, 4096 - len(res.data))

        res = s.command(mode_sense6(0x3f, 4), read_len=4)
        self.assertGood(res)
        self.assertEqual(len(res.data), 4)
        self.assertNoResidual(res)

    def test_mode_sense_short_edtl(self):
        # The allocation length (255) is larger than the EDTL.
        s = self.disk()
        full = s.command(mode_sense6(0x3f, 255), read_len=255).data
        n = len(full)
        self.assertEqual(full[2], 0x10)           # DPOFUA
        # The reply does not fit in the EDTL: overflow.
        res = s.command(mode_sense6(0x3f, 255), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, full[:8])
        self.assertOverflow(res, n - 8)
        # The reply fits in the EDTL exactly.
        res = s.command(mode_sense6(0x3f, 255), read_len=n)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertNoResidual(res)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(mode_sense6(0x3f, 255), read_len=n + 14)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 14)
        # MODE SENSE(10): the header is 4 bytes longer.
        res = s.command(mode_sense10(0x3f, 4096), read_len=8)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2, n + 4)
        self.assertEqual(res.data[3], 0x10)
        self.assertOverflow(res, n + 4 - 8)

    def new_disk(self, tid, *luns):
        """Make a target with a 4 MiB disk on each LUN; take a session.

        Each LUN is given as a list of extra tgtadm options.
        """
        target = f"iqn.2026-12.org.tgt.test:disk-{tid}"
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        for lun, extra in enumerate(luns, 1):
            img = self.tgtd.path(f"disk{tid}-{lun}.img")
            make_image(img, BLOCKS * BLOCK)
            self.tgtd.new_lun(tid, lun, img, *extra)
        s = self.session(target)
        for lun in range(1, len(luns) + 1):
            # Clear the power on Unit Attention.
            s.command(tur(), lun=lun)
        return s

    def block_descriptor(self, s, lun, ten=False, dbd=False):
        """The mode parameter block descriptor that MODE SENSE returns."""
        if ten:
            res = s.command(mode_sense10(0x3f, 4096, dbd), lun=lun,
                            read_len=4096)
            self.assertGood(res)
            hdr = 8
            bd_len = struct.unpack_from(">H", res.data, 6)[0]
        else:
            res = s.command(mode_sense6(0x3f, 255, dbd), lun=lun,
                            read_len=255)
            self.assertGood(res)
            hdr = 4
            bd_len = res.data[3]
        return res.data[hdr:hdr + bd_len]

    def test_mode_block_descriptor(self):
        s = self.new_disk(10, [], ["--blocksize", "4096"])
        for ten in (False, True):
            with self.subTest(ten=ten):
                # LOGICAL BLOCK LENGTH in bytes 5-7
                for lun, length in ((1, 512), (2, 4096)):
                    bd = self.block_descriptor(s, lun, ten)
                    self.assertEqual(len(bd), 8)
                    self.assertEqual(bd[4:], struct.pack(">I", length))
                # DBD: no block descriptor
                self.assertEqual(self.block_descriptor(s, 1, ten, True),
                                 b"")

        # MODE SENSE returns the block descriptor of the last MODE
        # SELECT.
        bd = mode_block_descriptor(520, blocks=1000)
        sel = bytes([0, 0, 0, 8]) + bd
        self.assertGood(s.command(mode_select6(len(sel)), data=sel))
        self.assertEqual(self.block_descriptor(s, 1), bd)
        self.assertEqual(self.block_descriptor(s, 1, True), bd)

    def test_mode_block_descriptor_truncated(self):
        s = self.new_disk(17, [])
        old = self.block_descriptor(s, 1)
        bd = mode_block_descriptor(520, blocks=1000)
        # The parameter list ends before the end of the block
        # descriptor that the header announces.
        for cut in (0, 5):
            for ten in (False, True):
                with self.subTest(cut=cut, ten=ten):
                    if ten:
                        sel = bytes([0, 0, 0, 0, 0, 0, 0, 8]) + bd[:cut]
                        cdb = mode_select10(len(sel))
                    else:
                        sel = bytes([0, 0, 0, 8]) + bd[:cut]
                        cdb = mode_select6(len(sel))
                    res = s.command(cdb, data=sel)
                    self.assertCheck(res, ILLEGAL_REQUEST,
                                     ASC_PARAMETER_LIST_LENGTH_ERROR, 0)
                    self.assertEqual(self.block_descriptor(s, 1), old)

    def test_mode_select_short_list(self):
        s = self.disk(DISK)
        for ten in (False, True):
            mode_select = mode_select10 if ten else mode_select6
            hdr = 8 if ten else 4
            with self.subTest(ten=ten):
                # A parameter list length of zero is not an error.
                self.assertGood(s.command(mode_select(0)))
                # A list shorter than the mode parameter header
                for n in (1, hdr - 1):
                    res = s.command(mode_select(n), data=bytes(n))
                    self.assertCheck(res, ILLEGAL_REQUEST,
                                     ASC_PARAMETER_LIST_LENGTH_ERROR, 0)
                # The CDB has a list, but no data is sent.
                res = s.command(mode_select(hdr))
                self.assertCheck(res, ILLEGAL_REQUEST,
                                 ASC_PARAMETER_LIST_LENGTH_ERROR, 0)

    def test_mode_block_descriptor_capacity(self):
        tid = 11
        s = self.new_disk(tid, [], ["--blocksize", "4096"])

        def blocks(lun):
            bd = self.block_descriptor(s, lun)
            return struct.unpack_from(">I", bd)[0]

        def change_path(lun, size):
            img = self.tgtd.path(f"disk{tid}-{lun}-new.img")
            make_image(img, size)
            for params in ("removable=1", "online=0", "path=" + img,
                           "online=1"):
                self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                                 "--tid", tid, "--lun", lun,
                                 "--params", params)

        # Without a MODE SELECT, NUMBER OF LOGICAL BLOCKS is the
        # current number of logical blocks.
        self.assertEqual(blocks(1), BLOCKS)
        self.assertEqual(blocks(2), BLOCKS * BLOCK // 4096)
        change_path(1, 2 * BLOCKS * BLOCK)
        self.assertEqual(blocks(1), 2 * BLOCKS)

        # The block descriptor of a MODE SELECT is kept until the path
        # changes.
        bd = mode_block_descriptor(BLOCK, blocks=1000)
        sel = bytes([0, 0, 0, 8]) + bd
        self.assertGood(s.command(mode_select6(len(sel)), data=sel))
        self.assertEqual(self.block_descriptor(s, 1), bd)
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", tid, "--lun", 1, "--params", "online=0")
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", tid, "--lun", 1, "--params", "online=1")
        self.assertEqual(self.block_descriptor(s, 1), bd)
        change_path(1, BLOCKS * BLOCK)
        self.assertEqual(blocks(1), BLOCKS)

    def test_mode_page_limit(self):
        def add_page(page):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", 4, "--lun", 1, "--params",
                             "mode_page=" + page)

        s = self.disk(DISK_MP)
        res = s.command(mode_sense6(0x3f, 255), read_len=255)
        self.assertGood(res)
        room = 255 - len(res.data)
        # All mode pages must fit in a MODE SENSE(6) reply of 255
        # bytes. A page has a 2-byte header.
        with self.assertRaises(RuntimeError):
            add_page(f"0x20:0:{room - 1}:7")
        add_page(f"0x20:0:{room - 2}:7")
        res = s.command(mode_sense6(0x3f, 255), read_len=255)
        self.assertGood(res)
        self.assertEqual(len(res.data), 255)
        self.assertEqual(res.data[0], 254)
        res = s.command(mode_sense6(0x20, 255), read_len=255)
        self.assertGood(res)
        self.assertEqual(res.data[12:15], bytes([0x20, room - 2, 7]))

    def test_thin_provisioning_backing_store(self):
        def set_thin(tid, value):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", 1, "--params",
                             f"thin_provisioning={value}")

        def lbp_bits(target):
            s = self.disk(target)
            res = s.command(read_capacity16(32), read_len=32)
            self.assertGood(res)
            return res.data[14] & 0xc0     # LBPME and LBPRZ

        # Only the rdwr backing store supports thin provisioning.
        with self.assertRaises(RuntimeError):
            set_thin(5, 1)
        self.assertEqual(lbp_bits(DISK_NULL), 0)
        set_thin(5, 0)
        set_thin(4, 1)
        try:
            self.assertEqual(lbp_bits(DISK_MP), 0xc0)
        finally:
            set_thin(4, 0)

    def test_unmap(self):
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", 4, "--lun", 1, "--params",
                         "thin_provisioning=1")
        try:
            s = self.disk(DISK_MP)
            params = unmap_params((8, 8))
            res = s.command(unmap(len(params)), data=params)
            self.assertGood(res)
            self.assertNoResidual(res)
            self.assertIsNone(res.sense)
            # LBPRZ is set, so the unmapped blocks read as zeros.
            res = s.command(read10(7, 10), read_len=10 * BLOCK)
            self.assertGood(res)
            self.assertEqual(res.data[:BLOCK], blocks_of(7, 1))
            self.assertEqual(res.data[BLOCK:9 * BLOCK], bytes(8 * BLOCK))
            self.assertEqual(res.data[9 * BLOCK:], blocks_of(16, 1))
        finally:
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", 4, "--lun", 1, "--params",
                             "thin_provisioning=0")

    def test_unmap_out_of_range(self):
        """An UNMAP that fails does not unmap any descriptor."""
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", 4, "--lun", 1, "--params",
                         "thin_provisioning=1")
        try:
            s = self.disk(DISK_MP)
            # The first descriptor is within the capacity, the second
            # is not.
            params = unmap_params((24, 8), (BLOCKS - 1, 2))
            res = s.command(unmap(len(params)), data=params)
            self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
            res = s.command(read10(24, 8), read_len=8 * BLOCK)
            self.assertGood(res)
            self.assertEqual(res.data, blocks_of(24, 8))
        finally:
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", 4, "--lun", 1, "--params",
                             "thin_provisioning=0")

    def test_get_lba_status_sparse(self):
        s = self.disk(DISK_SPARSE)
        cases = {
            # Start in a hole, end in a hole.
            0: [(0, 64, 1), (64, 8, 0), (72, 56, 1), (128, 8, 0),
                (136, BLOCKS - 136, 1)],
            # Start in the middle of data.
            66: [(66, 6, 0), (72, 56, 1), (128, 8, 0),
                 (136, BLOCKS - 136, 1)],
            # Start in the middle of a hole.
            100: [(100, 28, 1), (128, 8, 0), (136, BLOCKS - 136, 1)],
        }
        for lba, expect in cases.items():
            with self.subTest(lba=lba):
                res = s.command(get_lba_status(lba, 4096), read_len=4096)
                self.assertGood(res)
                self.assertEqual(struct.unpack_from(">I", res.data)[0],
                                 len(res.data) - 4)
                self.assertEqual(lba_status_descs(res.data), expect)

    def test_get_lba_status_alloc(self):
        s = self.disk(DISK_SPARSE)
        full = s.command(get_lba_status(0, 4096), read_len=4096).data
        self.assertEqual(len(full), 8 + 16 * 5)
        # An allocation length of 0 is not an error.
        res = s.command(get_lba_status(0, 0), read_len=64)
        self.assertGood(res)
        self.assertEqual(res.data, b"")
        self.assertUnderflow(res, 64)
        # Shorter than the header.
        res = s.command(get_lba_status(0, 2), read_len=64)
        self.assertGood(res)
        self.assertEqual(res.data, full[:2])
        # In the middle of a descriptor. The header is not changed.
        res = s.command(get_lba_status(0, 30), read_len=64)
        self.assertGood(res)
        self.assertEqual(res.data, full[:30])
        # The allocation length is larger than the EDTL: overflow.
        res = s.command(get_lba_status(0, 4096), read_len=40)
        self.assertGood(res)
        self.assertEqual(res.data, full[:40])
        self.assertOverflow(res, len(full) - 40)

    def test_get_lba_status_max_descriptors(self):
        s = self.disk(DISK_FRAG)
        lba = 0
        descs = []
        while lba < BLOCKS:
            res = s.command(get_lba_status(lba, 8192), read_len=8192)
            self.assertGood(res)
            d = lba_status_descs(res.data)
            # One reply holds at most 255 descriptors.
            self.assertLessEqual(len(d), 255)
            self.assertEqual(struct.unpack_from(">I", res.data)[0],
                             4 + 16 * len(d))
            self.assertEqual(d[0][0], lba)
            descs += d
            lba = d[-1][0] + d[-1][1]
        self.assertEqual(len(descs), 2 * len(FRAG_DATA))
        expect = []
        for lba, n in FRAG_DATA:
            expect += [(lba, n, 0), (lba + n, 8, 1)]
        last = FRAG_DATA[-1][0] + 8
        expect[-1] = (last, BLOCKS - last, 1)
        self.assertEqual(descs, expect)

    def test_get_lba_status_not_thin(self):
        def check(s, lba):
            res = s.command(get_lba_status(lba, 4096), read_len=4096)
            self.assertGood(res)
            self.assertEqual(struct.unpack_from(">I", res.data)[0], 20)
            self.assertEqual(lba_status_descs(res.data),
                             [(lba, nr_blocks - lba, 0)])

        # A fully provisioned logical unit reports all LBAs as mapped,
        # whatever the backing store.
        s = self.disk(DISK_NULL)
        res = s.command(read_capacity16(32), read_len=32)
        nr_blocks = struct.unpack_from(">Q", res.data)[0] + 1
        for lba in (0, 100):
            with self.subTest(target=DISK_NULL, lba=lba):
                check(s, lba)

        nr_blocks = BLOCKS
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", 6, "--lun", 1, "--params",
                         "thin_provisioning=0")
        try:
            s = self.disk(DISK_SPARSE)
            for lba in (0, 66, 100):
                with self.subTest(target=DISK_SPARSE, lba=lba):
                    check(s, lba)
        finally:
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", 6, "--lun", 1, "--params",
                             "thin_provisioning=1")

    def test_bstype_of_other_device_type(self):
        # These backing stores are only for cd, changer, tape and the
        # controller.
        self.tgtd.new_target(8, "iqn.2026-12.org.tgt.test:disk-bstype")
        self.addCleanup(self.delete_target, 8)
        img = self.tgtd.path("disk1.img")
        for lun, bstype in enumerate(("mmc", "smc", "ssc", "scc"), 1):
            with self.subTest(bstype=bstype):
                with self.assertRaises(RuntimeError):
                    self.tgtd.new_lun(8, lun, img, "--bstype", bstype)
        # LUN 0, the controller, uses its own backing store.
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        lun0 = out.split("Target 8: ", 1)[1].split("LUN: 0\n", 1)[1] \
            .split("LUN: ", 1)[0]
        self.assertIn("Backing store type: scc\n", lun0)
        self.assertIn("Size: 0 MB,", lun0)

    def test_path_needs_removable(self):
        """path= changes the medium, so a non-removable LU refuses it."""
        tid = 12
        self.tgtd.new_target(tid, "iqn.2026-12.org.tgt.test:disk-path")
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("disk12-1.img")
        new = self.tgtd.path("disk12-1-new.img")
        make_image(img, BLOCKS * BLOCK)
        make_image(new, 2 * BLOCKS * BLOCK)
        self.tgtd.new_lun(tid, 1, img)

        def update(params):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", 1, "--params", params)

        update("online=0")
        with self.assertRaises(RuntimeError):
            update("path=" + new)
        self.assertIn("Backing store path: " + img,
                      self.tgtd.tgtadm("--op", "show", "--mode", "target"))
        # A removable LU can change it.
        update("removable=1")
        update("path=" + new)
        update("online=1")
        self.assertIn("Backing store path: " + new,
                      self.tgtd.tgtadm("--op", "show", "--mode", "target"))

    def test_path_failure_keeps_medium(self):
        """When path= cannot open the new file, the LU keeps the old
        one."""
        tid = 15
        target = "iqn.2026-12.org.tgt.test:disk-path-fail"
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("disk15-1.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        self.tgtd.new_lun(tid, 1, img)

        def update(params):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", 1, "--params", params)

        update("removable=1")
        update("online=0")
        with self.assertRaises(RuntimeError):
            update("path=" + self.tgtd.path("no-such-file.img"))
        self.assertIn("Backing store path: " + img,
                      self.tgtd.tgtadm("--op", "show", "--mode", "target"))
        update("online=1")
        s = self.session(target)
        s.command(tur(), lun=1)
        res = s.command(read10(3, 2), lun=1, read_len=2 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(3, 2))

    def test_new_lun_seen_by_sessions(self):
        """A LU created while sessions are logged in is usable at once."""
        tid = 16
        target = "iqn.2026-12.org.tgt.test:disk-new-lun"
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("disk16-1.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        self.tgtd.new_lun(tid, 1, img)

        sessions = [self.session(target) for _ in range(2)]
        for s in sessions:
            for lun in (0, 1):
                self.assertCheck(s.command(tur(), lun=lun), UNIT_ATTENTION,
                                 ASC_POWER_ON_RESET)

        img2 = self.tgtd.path("disk16-2.img")
        make_image(img2, BLOCKS * BLOCK, lba_pattern)
        self.tgtd.new_lun(tid, 2, img2)

        for s in sessions:
            # The LUs that were there report the new LU.
            for lun in (0, 1):
                self.assertCheck(s.command(tur(), lun=lun), UNIT_ATTENTION,
                                 ASC_REPORTED_LUNS_CHANGED,
                                 ASCQ_REPORTED_LUNS_CHANGED)
                self.assertGood(s.command(tur(), lun=lun))
            # The new LU has no Unit Attention and serves I/O.
            res = s.command(read10(3, 2), lun=2, read_len=2 * BLOCK)
            self.assertGood(res)
            self.assertEqual(res.data, blocks_of(3, 2))

    def test_removable_off_needs_medium(self):
        """removable=0 fails while the LU has no medium."""
        tid = 13
        target = "iqn.2026-12.org.tgt.test:disk-no-medium"
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("disk13-1.img")
        make_image(img, BLOCKS * BLOCK)
        # Without a backing store, the LU is removable and has no medium.
        self.tgtd.tgtadm("--op", "new", "--mode", "logicalunit",
                         "--tid", tid, "--lun", 1, "--device-type", "disk")

        def update(lun, params):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", lun, "--params", params)

        with self.assertRaises(RuntimeError):
            update(1, "removable=0")
        with self.assertRaises(RuntimeError):
            update(1, "removable=0,path=" + img)
        s = self.session(target)
        s.command(tur(), lun=1)
        self.assertCheck(s.command(tur(), lun=1), NOT_READY,
                         ASC_MEDIUM_NOT_PRESENT)
        self.assertTrue(s.command(inquiry(96), lun=1,
                                  read_len=96).data[1] & 0x80)
        # With a medium, the LU can be made non-removable.
        update(1, "path=" + img + ",removable=0,online=1")
        self.assertGood(s.command(tur(), lun=1))
        self.assertFalse(s.command(inquiry(96), lun=1,
                                   read_len=96).data[1] & 0x80)
        # LUN 0 has no medium and is not removable. removable=0 does
        # not change it.
        update(0, "removable=0")

    def test_controller_is_not_removable(self):
        """LUN 0 is a controller, which has no medium, so it cannot be
        removable, and path= cannot give it one."""
        tid = 14
        target = "iqn.2026-12.org.tgt.test:disk-controller"
        self.tgtd.new_target(tid, target)
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("disk14-1.img")
        make_image(img, BLOCKS * BLOCK)

        def update(params):
            self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                             "--tid", tid, "--lun", 0, "--params", params)

        with self.assertRaises(RuntimeError):
            update("removable=1")
        with self.assertRaises(RuntimeError):
            update("removable=1,online=0,path=" + img)
        update("removable=0")
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        lun0 = out.split(f"Target {tid}: ", 1)[1].split("LUN: 0\n", 1)[1] \
            .split("LUN: ", 1)[0]
        self.assertIn("Removable media: No\n", lun0)
        self.assertIn("Online: Yes\n", lun0)
        self.assertIn("Backing store path: None\n", lun0)
        s = self.session(target)
        s.command(tur(), lun=0)
        self.assertFalse(s.command(inquiry(96), lun=0,
                                   read_len=96).data[1] & 0x80)

    def delete_target(self, tid):
        self.tgtd.tgtadm("--op", "delete", "--mode", "target", "--tid", tid,
                         "--force")
        self.tgtd.tids.remove(tid)

    def test_reservation(self):
        a = self.disk()
        b = self.disk()
        self.assertGood(a.command(reserve6()))
        self.assertEqual(b.command(tur()).status,
                         initiator.STATUS_RESERVATION_CONFLICT)
        res = b.command(write10(WRITE_AREA, 1), data=payload(1, 1))
        self.assertEqual(res.status, initiator.STATUS_RESERVATION_CONFLICT)
        self.assertGood(a.command(release6()))
        self.assertGood(b.command(write10(WRITE_AREA, 1), data=payload(1, 1)))

    # SBC commands

    def test_read_capacity(self):
        s = self.disk()
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(struct.unpack(">II", res.data), (BLOCKS - 1, BLOCK))
        self.assertNoResidual(res)

        res = s.command(read_capacity16(32), read_len=32)
        self.assertGood(res)
        lba, blen = struct.unpack_from(">QI", res.data)
        self.assertEqual((lba, blen), (BLOCKS - 1, BLOCK))
        self.assertEqual(len(res.data), 32)

    def test_read_capacity_short_edtl(self):
        s = self.disk()
        full = s.command(read_capacity10(), read_len=8).data
        self.assertEqual(len(full), 8)
        # The reply does not fit in the EDTL: overflow.
        res = s.command(read_capacity10(), read_len=4)
        self.assertGood(res)
        self.assertEqual(res.data, full[:4])
        self.assertOverflow(res, 4)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(read_capacity10(), read_len=20)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 12)

    def test_read_capacity16_short_edtl(self):
        s = self.disk()
        full = s.command(read_capacity16(32), read_len=32).data
        self.assertEqual(len(full), 32)
        # ALLOCATION LENGTH larger than the EDTL: overflow, not an error.
        res = s.command(read_capacity16(32), read_len=16)
        self.assertGood(res)
        self.assertEqual(res.data, full[:16])
        self.assertOverflow(res, 16)
        # The reply is shorter than the EDTL: underflow.
        res = s.command(read_capacity16(32), read_len=40)
        self.assertGood(res)
        self.assertEqual(res.data, full)
        self.assertUnderflow(res, 8)
        # ALLOCATION LENGTH smaller than the reply.
        res = s.command(read_capacity16(12), read_len=32)
        self.assertGood(res)
        self.assertEqual(res.data, full[:12])
        self.assertUnderflow(res, 20)

    def test_read(self):
        s = self.disk()
        for cdb in (read6(7, 3), read10(7, 3), read12(7, 3), read16(7, 3)):
            with self.subTest(opcode=cdb[0]):
                res = s.command(cdb, read_len=3 * BLOCK)
                self.assertGood(res)
                self.assertEqual(res.data, blocks_of(7, 3))
                self.assertNoResidual(res)

    def test_read6_zero_means_256_blocks(self):
        s = self.disk()
        res = s.command(read6(0, 0), read_len=256 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(0, 256))

    def test_read_last_block(self):
        s = self.disk()
        res = s.command(read16(BLOCKS - 1, 1), read_len=BLOCK)
        self.assertGood(res)
        self.assertEqual(len(res.data), BLOCK)

    def test_read_underflow(self):
        # EDTL larger than the CDB transfer length.
        s = self.disk()
        res = s.command(read10(10, 2), read_len=8 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(10, 2))
        self.assertUnderflow(res, 6 * BLOCK)

    def test_read_overflow(self):
        # EDTL smaller than the CDB transfer length.
        s = self.disk()
        res = s.command(read10(10, 2), read_len=BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, block_of(10))
        self.assertOverflow(res, BLOCK)

    def test_read_out_of_range(self):
        s = self.disk()
        res = s.command(read10(BLOCKS, 1), read_len=BLOCK)
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
        self.assertEqual(res.data, b"")
        res = s.command(read10(BLOCKS - 1, 2), read_len=2 * BLOCK)
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
        self.assertEqual(res.data, b"")

    def test_read_many_data_in_pdus(self):
        s = self.disk(params=[("MaxRecvDataSegmentLength", "8192")])
        res = s.command(read10(0, 64), read_len=64 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(0, 64))
        self.assertEqual(res.datain_pdus, 64 * BLOCK // 8192)

    def test_write_and_read_back(self):
        s = self.disk()
        lba = WRITE_AREA
        for seed, (w, r) in enumerate(((write6, read6), (write10, read10),
                                       (write12, read12),
                                       (write16, read16))):
            with self.subTest(opcode=w(0, 1)[0]):
                data = payload(4, seed)
                self.assertGood(s.command(w(lba, 4), data=data))
                res = s.command(r(lba, 4), read_len=len(data))
                self.assertGood(res)
                self.assertEqual(res.data, data)
                lba += 4

    def _large_write(self, target, lba, seed):
        s = self.disk(target)
        data = payload(512, seed)               # 256 KiB
        res = s.command(write10(lba, 512), data=data)
        self.assertGood(res)
        self.assertNoResidual(res)
        res = s.command(read10(lba, 512), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)
        return res, s

    def test_large_write_r2t(self):
        # InitialR2T=Yes, ImmediateData=Yes
        s = self.disk()
        data = payload(512, 10)
        res = s.command(write10(WRITE_AREA + 100, 512), data=data)
        self.assertGood(res)
        self.assertGreater(res.r2ts, 0)
        res = s.command(read10(WRITE_AREA + 100, 512), read_len=len(data))
        self.assertEqual(res.data, data)

    def test_large_write_unsolicited(self):
        # InitialR2T=No: unsolicited Data-Out, then R2T for the rest.
        self._large_write(DISK_UNSOL, WRITE_AREA + 1000, 11)

    def test_large_write_no_immediate_data(self):
        self._large_write(DISK_NOIMM, WRITE_AREA + 2000, 12)

    def test_write_underflow(self):
        # EDTL larger than the CDB transfer length: only the block in
        # the CDB is written.
        s = self.disk()
        lba = WRITE_AREA + 3000
        data = payload(2, 14)
        res = s.command(write10(lba, 1), data=data)
        self.assertGood(res)
        self.assertUnderflow(res, BLOCK)
        res = s.command(read10(lba, 2), read_len=2 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, data[:BLOCK] + block_of(lba + 1))

    def test_write_out_of_range(self):
        s = self.disk()
        res = s.command(write10(BLOCKS, 1), data=payload(1, 13))
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)

    def test_synchronize_cache(self):
        s = self.disk()
        self.assertGood(s.command(synchronize_cache10()))

    def test_verify(self):
        s = self.disk()
        self.assertGood(s.command(verify10(0, 8)))

    def test_many_commands(self):
        # Exercise the reuse of the receive buffers and tasks.
        s = self.disk()
        for i in range(200):
            lba = (i * 37) % WRITE_AREA
            res = s.command(read10(lba, 1), read_len=BLOCK)
            self.assertGood(res)
            self.assertEqual(res.data, block_of(lba))


if __name__ == "__main__":
    unittest.main()
