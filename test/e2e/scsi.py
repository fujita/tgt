# SPDX-License-Identifier: GPL-2.0-only
#
# CDB builders and constants for the end-to-end tests.

import struct

# Sense keys
NO_SENSE = 0x0
NOT_READY = 0x2
MEDIUM_ERROR = 0x3
HARDWARE_ERROR = 0x4
ILLEGAL_REQUEST = 0x5
UNIT_ATTENTION = 0x6
DATA_PROTECT = 0x7
BLANK_CHECK = 0x8

# Additional sense codes
ASC_NONE = 0x00
ASC_PARAMETER_LIST_LENGTH_ERROR = 0x1a
ASC_LBA_OUT_OF_RANGE = 0x21
ASC_WRITE_PROTECT = 0x27
ASC_INVALID_OP_CODE = 0x20
ASC_INVALID_FIELD_IN_CDB = 0x24
ASC_POWER_ON_RESET = 0x29
ASC_MECHANICAL_POSITIONING_ERROR = 0x15
ASC_MEDIUM_FORMAT_CORRUPTED = 0x31
ASC_MEDIUM_NOT_PRESENT = 0x3a
ASC_MEDIUM_REMOVAL_PREVENTED = 0x53
# REPORTED LUNS DATA HAS CHANGED is 3Fh/0Eh.
ASC_REPORTED_LUNS_CHANGED = 0x3f
ASCQ_REPORTED_LUNS_CHANGED = 0x0e

# Device types
TYPE_DISK = 0x00
TYPE_TAPE = 0x01
TYPE_MMC = 0x05


def tur():
    """TEST UNIT READY"""
    return bytes(6)


def inquiry(alloc, evpd=False, page=0):
    return struct.pack(">BBBHB", 0x12, 1 if evpd else 0, page, alloc, 0)


def request_sense(alloc):
    return bytes([0x03, 0, 0, 0, alloc, 0])


def get_lba_status(lba, alloc):
    return struct.pack(">BBQIBB", 0x9e, 0x12, lba, alloc, 0, 0)


def lba_status_descs(data):
    """The (lba, blocks, provisioning status) of each descriptor."""
    return [struct.unpack_from(">QIB", data, i)
            for i in range(8, len(data) - 15, 16)]


def unmap(length):
    return struct.pack(">BB4xBHB", 0x42, 0, 0, length, 0)


def unmap_params(*extents):
    """UNMAP parameter list: a list of (lba, blocks)."""
    descs = b"".join(struct.pack(">QI4x", lba, n) for lba, n in extents)
    return struct.pack(">HH4x", 6 + len(descs), len(descs)) + descs


def report_luns(alloc):
    return struct.pack(">BBBBBBIBB", 0xa0, 0, 0, 0, 0, 0, alloc, 0, 0)


def report_opcodes(alloc, options=0, opcode=0, sa=0, rctd=False):
    """REPORT SUPPORTED OPERATION CODES"""
    return struct.pack(">BBBBHIBB", 0xa3, 0x0c,
                       (0x80 if rctd else 0) | options, opcode, sa, alloc,
                       0, 0)


def persistent_reserve_in(sa, alloc):
    return struct.pack(">BBBBBBBHB", 0x5e, sa, 0, 0, 0, 0, 0, alloc, 0)


def persistent_reserve_out(sa, length, prtype=0):
    return struct.pack(">BBBBBIB", 0x5f, sa, prtype, 0, 0, length, 0)


def pr_out_params(key, sa_key):
    """The basic PERSISTENT RESERVE OUT parameter list"""
    return struct.pack(">QQIBBH", key, sa_key, 0, 0, 0, 0)


def read_capacity10():
    return bytes([0x25]) + bytes(9)


def read_capacity16(alloc=32):
    return struct.pack(">BBQIBB", 0x9e, 0x10, 0, alloc, 0, 0)


def mode_sense6(page, alloc, dbd=False, subpage=0):
    return bytes([0x1a, 0x08 if dbd else 0, page, subpage, alloc, 0])


def mode_sense10(page, alloc, dbd=False, subpage=0):
    return struct.pack(">BBBBBBBHB", 0x5a, 0x08 if dbd else 0, page, subpage,
                       0, 0, 0, alloc, 0)


def mode_select6(length, pf=True):
    return bytes([0x15, 0x10 if pf else 0, 0, 0, length, 0])


def mode_select10(length, pf=True):
    return struct.pack(">BBBBBBBHB", 0x55, 0x10 if pf else 0, 0, 0, 0, 0, 0,
                       length, 0)


def read6(lba, blocks):
    return struct.pack(">BBHBB", 0x08, (lba >> 16) & 0x1f, lba & 0xffff,
                       blocks & 0xff, 0)


def write6(lba, blocks):
    return struct.pack(">BBHBB", 0x0a, (lba >> 16) & 0x1f, lba & 0xffff,
                       blocks & 0xff, 0)


def read10(lba, blocks):
    return struct.pack(">BBIBHB", 0x28, 0, lba, 0, blocks, 0)


def write10(lba, blocks):
    return struct.pack(">BBIBHB", 0x2a, 0, lba, 0, blocks, 0)


def read12(lba, blocks):
    return struct.pack(">BBIIBB", 0xa8, 0, lba, blocks, 0, 0)


def write12(lba, blocks):
    return struct.pack(">BBIIBB", 0xaa, 0, lba, blocks, 0, 0)


def read16(lba, blocks):
    return struct.pack(">BBQIBB", 0x88, 0, lba, blocks, 0, 0)


def write16(lba, blocks):
    return struct.pack(">BBQIBB", 0x8a, 0, lba, blocks, 0, 0)


def verify10(lba, blocks, bytchk=False):
    return struct.pack(">BBIBHB", 0x2f, 0x02 if bytchk else 0, lba, 0,
                       blocks, 0)


def synchronize_cache10():
    return bytes([0x35]) + bytes(9)


def start_stop_unit(loej=False, start=True):
    flags = (0x02 if loej else 0) | (0x01 if start else 0)
    return bytes([0x1b, 0, 0, 0, flags, 0])


def prevent_allow_medium_removal(prevent):
    return bytes([0x1e, 0, 0, 0, 0x01 if prevent else 0, 0])


def reserve6():
    return bytes([0x16]) + bytes(5)


def release6():
    return bytes([0x17]) + bytes(5)


# Tape (SSC)

def rewind():
    return bytes([0x01]) + bytes(5)


def read_block_limits():
    return bytes([0x05]) + bytes(5)


def tape_read6(length, fixed=False, sili=False):
    flags = (0x01 if fixed else 0) | (0x02 if sili else 0)
    return bytes([0x08, flags]) + length.to_bytes(3, "big") + b"\0"


def tape_write6(length, fixed=False):
    return bytes([0x0a, 0x01 if fixed else 0]) + length.to_bytes(3, "big") + \
        b"\0"


def write_filemarks6(count):
    return bytes([0x10, 0]) + count.to_bytes(3, "big") + b"\0"


SPACE_BLOCKS = 0
SPACE_FILEMARKS = 1
SPACE_EOD = 3


def space6(code, count):
    return bytes([0x11, code]) + (count & 0xffffff).to_bytes(3, "big") + b"\0"


def read_position(service_action=0, alloc=0):
    return struct.pack(">BB5xHB", 0x34, service_action, alloc, 0)


def load_unload(load=True):
    return bytes([0x1b, 0, 0, 0, 0x01 if load else 0, 0])


# Media changer (SMC)

def move_medium(transport, source, dest):
    return struct.pack(">BBHHHHBB", 0xa5, 0, transport, source, dest, 0, 0, 0)


def read_element_status(element_type, start, alloc, voltag=True,
                        dvcid=False):
    flags = (0x10 if voltag else 0) | element_type
    return (struct.pack(">BBHHB", 0xb8, flags, start, 1,
                        0x01 if dvcid else 0) +
            alloc.to_bytes(3, "big") + b"\0\0")


# MMC

def read_toc(alloc, msf=False, fmt=0, track=0):
    return struct.pack(">BBBBBBBHB", 0x43, 0x02 if msf else 0, fmt, 0, 0, 0,
                       track, alloc, 0)


def get_configuration(alloc, rt=0, start=0):
    return struct.pack(">BBHBBBHB", 0x46, rt, start, 0, 0, 0, alloc, 0)


def close_track(function=1, number=1):
    return struct.pack(">BBBBHBBBB", 0x5b, 0, function & 0x07, 0, number,
                       0, 0, 0, 0)


def mode_block_descriptor(block_length, density=0, blocks=0):
    return struct.pack(">BBHBBH", density, (blocks >> 16) & 0xff,
                       blocks & 0xffff, 0, (block_length >> 16) & 0xff,
                       block_length & 0xffff)
