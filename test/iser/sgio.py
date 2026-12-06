# SPDX-License-Identifier: GPL-2.0-only
#
# Send SCSI commands through the Linux SG_IO ioctl.
#
# The kernel iSCSI initiator (here over iSER) builds the iSCSI PDUs. The
# test chooses the CDB, the data direction and the buffer length. The
# buffer length is the Expected Data Transfer Length that the initiator
# puts in the SCSI Command PDU.

import ctypes
import fcntl
import mmap
import os
from dataclasses import dataclass

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3
SG_FLAG_DIRECT_IO = 1
SG_INFO_DIRECT_IO_MASK = 0x6
SG_INFO_DIRECT_IO = 0x2

SENSE_LEN = 96


class SgIoHdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


@dataclass
class Sense:
    key: int
    asc: int
    ascq: int


def parse_sense(buf):
    if len(buf) < 2:
        return None
    code = buf[0] & 0x7f
    if code in (0x70, 0x71) and len(buf) >= 14:
        return Sense(buf[2] & 0xf, buf[12], buf[13])
    if code in (0x72, 0x73) and len(buf) >= 4:
        return Sense(buf[1] & 0xf, buf[2], buf[3])
    return None


@dataclass
class Result:
    status: int
    host_status: int
    driver_status: int
    resid: int
    # The first dxfer_len - resid bytes of the buffer, as the kernel
    # reports them.
    data: bytes
    # The whole buffer. With direct I/O this is what the target wrote
    # with RDMA, also past the reported length.
    buf: bytes
    sense: Sense
    direct: bool


class SgDevice:
    def __init__(self, path):
        self.path = path
        self.fd = os.open(path, os.O_RDWR)

    def close(self):
        os.close(self.fd)

    def command(self, cdb, read_len=0, data=None, fill=0xa5, direct=False,
                timeout_ms=20000):
        """Send cdb. read_len > 0 makes a data-in command, data a data-out
        command. The read buffer is filled with fill before the command,
        so bytes that the command did not write can be seen."""
        if read_len and data is not None:
            raise ValueError("bidi is not supported by Linux")
        if data is not None:
            length = len(data)
            direction = SG_DXFER_TO_DEV if length else SG_DXFER_NONE
        else:
            length = read_len
            direction = SG_DXFER_FROM_DEV if length else SG_DXFER_NONE

        # A page aligned buffer, so that direct I/O is possible.
        buf = mmap.mmap(-1, max(length, 1))
        if data is not None:
            buf[:length] = data
        else:
            buf[:] = bytes([fill]) * len(buf)
        cbuf = ctypes.c_char.from_buffer(buf)
        cdb_buf = ctypes.create_string_buffer(bytes(cdb), len(cdb))
        sense_buf = ctypes.create_string_buffer(SENSE_LEN)

        hdr = SgIoHdr()
        hdr.interface_id = ord("S")
        hdr.dxfer_direction = direction
        hdr.cmd_len = len(cdb)
        hdr.mx_sb_len = SENSE_LEN
        hdr.dxfer_len = length
        hdr.dxferp = ctypes.addressof(cbuf) if length else None
        hdr.cmdp = ctypes.addressof(cdb_buf)
        hdr.sbp = ctypes.addressof(sense_buf)
        hdr.timeout = timeout_ms
        hdr.flags = SG_FLAG_DIRECT_IO if direct else 0

        try:
            fcntl.ioctl(self.fd, SG_IO, hdr)
            whole = bytes(buf[:length])
        finally:
            del cbuf
            buf.close()

        got = length - hdr.resid if direction == SG_DXFER_FROM_DEV else 0
        return Result(
            status=hdr.status,
            host_status=hdr.host_status,
            driver_status=hdr.driver_status,
            resid=hdr.resid,
            data=whole[:max(got, 0)],
            buf=whole,
            sense=parse_sense(sense_buf.raw[:hdr.sb_len_wr]),
            direct=(hdr.info & SG_INFO_DIRECT_IO_MASK) == SG_INFO_DIRECT_IO,
        )
