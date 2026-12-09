/*
 * SCSI lib functions
 *
 * Copyright (C) 2005-2007 FUJITA Tomonori <tomof@acm.org>
 * Copyright (C) 2005-2007 Mike Christie <michaelc@cs.wisc.edu>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <syscall.h>
#include <unistd.h>
#include <linux/fs.h>
#include <assert.h>

#include "list.h"
#include "util.h"
#include "tgtd.h"
#include "target.h"
#include "driver.h"
#include "scsi.h"
#include "spc.h"

static unsigned char scsi_command_size[8] = {6, 10, 10, 12, 16, 12, 10, 10};

#define COMMAND_SIZE(opcode) scsi_command_size[((opcode) >> 5) & 7]
#define CDB_SIZE(cmd) (((((cmd)->scb[0] >> 5) & 7) < 6) ? \
				COMMAND_SIZE((cmd)->scb[0]) : (cmd)->scb_len)
#define CDB_CONTROL(cmd) (((cmd)->scb[0] == 0x7f) ? (cmd)->scb[1] \
			  : (cmd)->scb[CDB_SIZE((cmd))-1])

int get_scsi_command_size(unsigned char op)
{
	return COMMAND_SIZE(op);
}

int get_scsi_cdb_size(struct scsi_cmd *cmd)
{
	return CDB_SIZE(cmd);
}

const unsigned char *get_scsi_cdb_usage_data(unsigned char op, unsigned char sa)
{
	static const unsigned char usage[16];
	unsigned char *buf = NULL;

	static unsigned char allow_medium_removal[] = {
	       0xff, 0x00, 0x00, 0x00, 0x03, 0x07};
	static unsigned char send_diagnostics[] = {
	       0xff, 0xff, 0x00, 0xff, 0xff, 0x07};
	static unsigned char start_stop[] = {
	       0xff, 0x01, 0x00, 0x0f, 0xf7, 0x07};
	static unsigned char mode_sense[] = {
	       0xff, 0x08, 0xff, 0xff, 0xff, 0x07};
	static unsigned char mode_select[] = {
	       0xff, 0x11, 0x00, 0x00, 0xff, 0x07};
	static unsigned char reserve_release[] = {
	       0xff, 0x00, 0x00, 0x00, 0x00, 0x07};
	static unsigned char inquiry[] = {
	       0xff, 0x01, 0xff, 0xff, 0xff, 0x07};
	static unsigned char read_write_6[] = {
	       0xff, 0x1f, 0xff, 0xff, 0xff, 0x07};
	static unsigned char format_unit[] = {
	       0xff, 0xff, 0x00, 0x00, 0x00, 0x07};
	static unsigned char request_sense[] = {
	       0xff, 0x01, 0x00, 0x00, 0xff, 0x07};
	static unsigned char test_unit_ready[] = {
	       0xff, 0x00, 0x00, 0x00, 0x00, 0x07};
	static unsigned char persistent_reserve_in[] = {
	       0xff, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char persistent_reserve_out[] = {
	       0xff, 0x1f, 0xff, 0x00, 0x00, 0xff, 0xff, 0xff,
	       0xff, 0x07};
	static unsigned char mode_sense_10[] = {
	       0xff, 0x18, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char mode_select_10[] = {
	       0xff, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char unmap[] = {
	       0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char write_same_10[] = {
	       0xff, 0xf8, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char pre_fetch_10[] = {
	       0xff, 0x02, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char synchronize_cache_10[] = {
	       0xff, 0x06, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char verify_10[] = {
	       0xff, 0xf2, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char write_10[] = {
	       0xff, 0xfa, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char read_10[] = {
	       0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
	       0xff, 0x07};
	static unsigned char read_capacity[] = {
	       0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	       0x00, 0x07};
	static unsigned char verify_12[] = {
	       0xff, 0xf2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x07};
	static unsigned char write_12[] = {
	       0xff, 0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x07};
	static unsigned char read_12[] = {
	       0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x07};
	static unsigned char rep_sup_opcodes[] = {
	       0xff, 0x1f, 0x87, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x07};
	static unsigned char report_luns[] = {
	       0xff, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x07};
	static unsigned char get_lba_status[] = {
	       0xff, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char read_capacity_16[] = {
	       0xff, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	       0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char write_same_16[] = {
	       0xff, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char synchronize_cache_16[] = {
	       0xff, 0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char pre_fetch_16[] = {
	       0xff, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char verify_16[] = {
	       0xff, 0xf2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char orwrite_16[] = {
	       0xff, 0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};
	static unsigned char compare_and_write[] = {
	       0xff, 0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x07};
	static unsigned char read_16[] = {
	       0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x07};

	switch (op) {
	case TEST_UNIT_READY:
		buf = test_unit_ready;
		break;
	case REQUEST_SENSE:
		buf = request_sense;
		break;
	case FORMAT_UNIT:
		buf = format_unit;
		break;
	case READ_6:
	case WRITE_6:
		buf = read_write_6;
		break;
	case INQUIRY:
		buf = inquiry;
		break;
	case MODE_SELECT:
		buf = mode_select;
		break;
	case RELEASE:
	case RESERVE:
		buf = reserve_release;
		break;
	case MODE_SENSE:
		buf = mode_sense;
		break;
	case START_STOP:
		buf = start_stop;
		break;
	case SEND_DIAGNOSTIC:
		buf = send_diagnostics;
		break;
	case ALLOW_MEDIUM_REMOVAL:
		buf = allow_medium_removal;
		break;
	case READ_CAPACITY:
		buf = read_capacity;
		break;
	case READ_10:
		buf = read_10;
		break;
	case WRITE_10:
		buf = write_10;
		break;
	case WRITE_VERIFY:
	case VERIFY_10:
		buf = verify_10;
		break;
	case PRE_FETCH_10:
		buf = pre_fetch_10;
		break;
	case SYNCHRONIZE_CACHE:
		buf = synchronize_cache_10;
		break;
	case WRITE_SAME:
		buf = write_same_10;
		break;
	case UNMAP:
		buf = unmap;
		break;
	case MODE_SELECT_10:
		buf = mode_select_10;
		break;
	case MODE_SENSE_10:
		buf = mode_sense_10;
		break;
	case PERSISTENT_RESERVE_IN:
		switch (sa) {
		case PR_IN_READ_KEYS:
		case PR_IN_READ_RESERVATION:
		case PR_IN_REPORT_CAPABILITIES:
		case PR_IN_READ_FULL_STATUS:
			buf = persistent_reserve_in;
			break;
		}
		break;
	case PERSISTENT_RESERVE_OUT:
		switch (sa) {
		case PR_OUT_REGISTER:
		case PR_OUT_RESERVE:
		case PR_OUT_RELEASE:
		case PR_OUT_CLEAR:
		case PR_OUT_PREEMPT:
		case PR_OUT_PREEMPT_AND_ABORT:
		case PR_OUT_REGISTER_AND_IGNORE_EXISTING_KEY:
		case PR_OUT_REGISTER_AND_MOVE:
			buf = persistent_reserve_out;
			break;
		}
		break;
	case READ_16:
		buf = read_16;
		break;
	case COMPARE_AND_WRITE:
		buf = compare_and_write;
		break;
	case WRITE_16:
	case ORWRITE_16:
		buf = orwrite_16;
		break;
	case WRITE_VERIFY_16:
	case VERIFY_16:
		buf = verify_16;
		break;
	case PRE_FETCH_16:
		buf = pre_fetch_16;
		break;
	case SYNCHRONIZE_CACHE_16:
		buf = synchronize_cache_16;
		break;
	case WRITE_SAME_16:
		buf = write_same_16;
		break;
	case SERVICE_ACTION_IN:
		switch (sa) {
		case SAI_READ_CAPACITY_16:
			buf = read_capacity_16;
			break;
		case SAI_GET_LBA_STATUS:
			buf = get_lba_status;
			break;
		}
		break;
	case REPORT_LUNS:
		buf = report_luns;
		break;
	case MAINT_PROTOCOL_IN:
		switch (sa) {
		case MPI_REPORT_SUPPORTED_OPCODES:
			buf = rep_sup_opcodes;
			break;
		}
		break;
	case READ_12:
		buf = read_12;
		break;
	case VERIFY_12:
	case WRITE_VERIFY_12:
		buf = verify_12;
		break;
	case WRITE_12:
		buf = write_12;
		break;
	}

	if (buf) {
		buf[0] = op;
		return buf;
	}

	return usage;
}

void sense_data_build(struct scsi_cmd *cmd, uint8_t key, uint16_t asc)
{

	if (cmd->dev->attrs.sense_format) {
		/* descriptor format */
		cmd->sense_buffer[0] = 0x72;  /* current, not deferred */
		cmd->sense_buffer[1] = key;
		cmd->sense_buffer[2] = (asc >> 8) & 0xff;
		cmd->sense_buffer[3] = asc & 0xff;
		cmd->sense_len = 8;
	} else {
		/* fixed format */
		int len = 0xa;
		cmd->sense_buffer[0] = 0x70;  /* current, not deferred */
		cmd->sense_buffer[2] = key;
		cmd->sense_buffer[7] = len;
		cmd->sense_buffer[12] = (asc >> 8) & 0xff;
		cmd->sense_buffer[13] = asc & 0xff;
		cmd->sense_len = len + 8;
	}
}

void sense_data_build_with_info(struct scsi_cmd *cmd, uint8_t key, uint16_t asc,
				uint64_t info)
{
	sense_data_build(cmd, key, asc);

	if (cmd->dev->attrs.sense_format) {
		/* descriptor format, append as first sense data descriptor */
		assert(cmd->sense_buffer[7] == 0);
		cmd->sense_buffer[7] = 12;	/* ADDITIONAL SENSE LENGTH */
		uint8_t *sdd = &cmd->sense_buffer[8];
		sdd[0] = 0x00;				/* DESCRIPTOR TYPE */
		sdd[1] = 0x0a;				/* ADDITIONAL LENGTH */
		sdd[2] = 0x80;				/* VALID */
		put_unaligned_be64(info, &sdd[4]);	/* INFORMATION */
	} else if (info <= UINT32_MAX) {
		/* fixed format. info field is only 32-bit */
		cmd->sense_buffer[0] |= 0x80;		/* VALID */
		put_unaligned_be32((uint32_t)info,
				&cmd->sense_buffer[3]);	/* INFORMATION */
	}
}

#define        TGT_INVALID_DEV_ID      ~0ULL

static uint64_t __scsi_get_devid(uint8_t *p)
{
	uint64_t lun = TGT_INVALID_DEV_ID;

	switch (*p >> 6) {
	case 0:
		lun = p[1];
		break;
	case 1:
		lun = (0x3f & p[0]) << 8 | p[1];
		break;
	case 2:
	case 3:
	default:
		break;
	}

	return lun;
}

uint64_t scsi_get_devid(int lid, uint8_t *p)
{
	typeof(__scsi_get_devid) *fn;
	fn = tgt_drivers[lid]->scsi_get_lun ? : __scsi_get_devid;
	return fn(p);
}

/*
 * Return len bytes of data from buf for a command that reads. len is
 * the SCSI-Presented Data Transfer Length: the data that the command
 * returns, e.g. min(allocation length, response length). Only the
 * part that fits in the Expected Data Transfer Length is copied; a
 * transport reports the rest as a residual.
 */
void scsi_set_in_data(struct scsi_cmd *cmd, const void *buf, uint32_t len)
{
	uint32_t n = min_t(uint32_t, len, scsi_get_in_edtl(cmd));

	if (n)
		memcpy(scsi_get_in_buffer(cmd), buf, n);
	scsi_set_in_resid_by_actual(cmd, len);
}

uint64_t scsi_rw_offset(uint8_t *scb)
{
	uint64_t off;

	switch (scb[0]) {
	case READ_6:
	case WRITE_6:
		off = ((scb[1] & 0x1f) << 16) + (scb[2] << 8) + scb[3];
		break;
	case READ_10:
	case PRE_FETCH_10:
	case WRITE_10:
	case VERIFY_10:
	case WRITE_VERIFY:
	case WRITE_SAME:
	case SYNCHRONIZE_CACHE:
	case READ_12:
	case WRITE_12:
	case VERIFY_12:
	case WRITE_VERIFY_12:
		off = (uint32_t)scb[2] << 24 | (uint32_t)scb[3] << 16 |
			(uint32_t)scb[4] << 8 | (uint32_t)scb[5];
		break;
	case READ_16:
	case PRE_FETCH_16:
	case WRITE_16:
	case ORWRITE_16:
	case VERIFY_16:
	case WRITE_VERIFY_16:
	case WRITE_SAME_16:
	case SYNCHRONIZE_CACHE_16:
	case COMPARE_AND_WRITE:
		off = (uint64_t)scb[2] << 56 | (uint64_t)scb[3] << 48 |
			(uint64_t)scb[4] << 40 | (uint64_t)scb[5] << 32 |
			(uint64_t)scb[6] << 24 | (uint64_t)scb[7] << 16 |
			(uint64_t)scb[8] << 8 | (uint64_t)scb[9];
		break;
	default:
		off = 0;
		break;
	}

	return off;
}

uint32_t scsi_rw_count(uint8_t *scb)
{
	uint32_t cnt;

	switch (scb[0]) {
	case READ_6:
	case WRITE_6:
		cnt = scb[4];
		if (!cnt)
			cnt = 256;
		break;
	case READ_10:
	case PRE_FETCH_10:
	case WRITE_10:
	case VERIFY_10:
	case WRITE_VERIFY:
	case WRITE_SAME:
	case SYNCHRONIZE_CACHE:
		cnt = (uint16_t)scb[7] << 8 | (uint16_t)scb[8];
		break;
	case READ_12:
	case WRITE_12:
	case VERIFY_12:
	case WRITE_VERIFY_12:
		cnt = (uint32_t)scb[6] << 24 | (uint32_t)scb[7] << 16 |
			(uint32_t)scb[8] << 8 | (uint32_t)scb[9];
		break;
	case READ_16:
	case PRE_FETCH_16:
	case WRITE_16:
	case ORWRITE_16:
	case VERIFY_16:
	case WRITE_VERIFY_16:
	case WRITE_SAME_16:
	case SYNCHRONIZE_CACHE_16:
		cnt = (uint32_t)scb[10] << 24 | (uint32_t)scb[11] << 16 |
			(uint32_t)scb[12] << 8 | (uint32_t)scb[13];
		break;
	case COMPARE_AND_WRITE:
		cnt = (uint32_t)scb[13];
		break;
	default:
		cnt = 0;
		break;
	}

	return cnt;
}

/*
 * Whether a reservation that another I_T nexus made with RESERVE(6) or
 * RESERVE(10) allows the command. SPC-4 leaves these reservations to
 * SPC-2. SPC-2 table 10 column [A] lists the SPC commands, and the
 * command sets list their own commands (see SPC-2 annex B). A command
 * that no list allows conflicts.
 */
static bool spc2_reservation_allows(struct scsi_cmd *cmd)
{
	struct scsi_lu *lu = cmd->dev;

	switch (cmd->scb[0]) {
	case INQUIRY:
	case LOG_SENSE:
	case REPORT_LUNS:
	case REQUEST_SENSE:
	/* The reservation is not released (SPC-2 7.16 and 7.17). */
	case RELEASE:
	case RELEASE_10:
		return true;
	case ALLOW_MEDIUM_REMOVAL:
		/* "PREVENT/ALLOW (Prevent=0)" is allowed. */
		return !(cmd->scb[4] & PREVENT_MASK);
	default:
		return lu->dev_type_template.reservation_allows &&
			lu->dev_type_template.reservation_allows(cmd);
	}
}

static bool lu_needs_medium(struct scsi_cmd *cmd)
{
	struct device_type_template *t = &cmd->dev->dev_type_template;
	int i;

	for (i = 0; i < t->nr_no_medium_ops; i++)
		if (t->no_medium_ops[i] == cmd->scb[0])
			return false;
	return true;
}

int scsi_cmd_perform(int host_no, struct scsi_cmd *cmd)
{
	int ret;
	unsigned char op = cmd->scb[0];
	struct it_nexus_lu_info *itn_lu;

	if (scsi_get_data_dir(cmd) == DATA_WRITE) {
		cmd->itn_lu_info->stat.wr_subm_bytes += scsi_get_out_edtl(cmd);
		cmd->itn_lu_info->stat.wr_subm_cmds++;
	} else if (scsi_get_data_dir(cmd) == DATA_READ) {
		cmd->itn_lu_info->stat.rd_subm_bytes += scsi_get_in_edtl(cmd);
		cmd->itn_lu_info->stat.rd_subm_cmds++;
	} else if (scsi_get_data_dir(cmd) == DATA_BIDIRECTIONAL) {
		cmd->itn_lu_info->stat.wr_subm_bytes += scsi_get_out_edtl(cmd);
		cmd->itn_lu_info->stat.rd_subm_bytes += scsi_get_in_edtl(cmd);
		cmd->itn_lu_info->stat.bidir_subm_cmds++;
	}

	if (CDB_CONTROL(cmd) & ((1U << 0) | (1U << 2))) {
		/*
		 * We don't support a linked command. SAM-3 say that
		 * it's optional. It's obsolete in SAM-4.
		 */

		/*
		 * We don't support ACA. SAM-3 and SAM-4 say that a
		 * logical unit MAY support ACA.
		 */
		sense_data_build(cmd,
				 ILLEGAL_REQUEST, ASC_INVALID_FIELD_IN_CDB);
		return SAM_STAT_CHECK_CONDITION;
	}

	if (cmd->dev->lun != cmd->dev_id) {
		switch (op) {
		case INQUIRY:
			break;
		case REQUEST_SENSE:
			sense_data_build(cmd, ILLEGAL_REQUEST, ASC_LUN_NOT_SUPPORTED);
			return SAM_STAT_GOOD;
		default:
			sense_data_build(cmd, ILLEGAL_REQUEST, ASC_LUN_NOT_SUPPORTED);
			return SAM_STAT_CHECK_CONDITION;
		}
	}

	/* check out Unit Attention condition */
	switch (op) {
	case INQUIRY:
		break;
	case REPORT_LUNS:
		list_for_each_entry(itn_lu,
				    &cmd->it_nexus->itn_itl_info_list,
				    itn_itl_info_siblings)
			ua_sense_clear(itn_lu,
				       ASC_REPORTED_LUNS_DATA_HAS_CHANGED);
		break;
	case REQUEST_SENSE:
		/* spc_request_sense() returns a Unit Attention as data. */
		break;
	default:
		/* FIXME: use UA_INTLCK_CTRL field. */
		ret = ua_sense_del(cmd, 1);
		if (!ret)
			return SAM_STAT_CHECK_CONDITION;
	}

	/*
	 * SPC-2 5.5.1: "A command that does not explicitly write the
	 * medium shall be checked for reservation conflicts before the
	 * command enters the current task state for the first time."
	 * A command that writes the medium must be checked before it
	 * modifies the medium, which a check here also does.
	 */
	if (device_reserved(cmd) && !spc2_reservation_allows(cmd))
		return SAM_STAT_RESERVATION_CONFLICT;

	if (spc_access_check(cmd))
		return SAM_STAT_RESERVATION_CONFLICT;

	if (!is_bs_support_opcode(cmd->dev->bst, op)) {
		sense_data_build(cmd, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE);
		return SAM_STAT_CHECK_CONDITION;
	}

	/*
	 * A removable LU without a medium. SAM-4 5.3.3 puts this CHECK
	 * CONDITION after RESERVATION CONFLICT.
	 */
	if (cmd->dev->attrs.removable && !cmd->dev->attrs.online &&
	    lu_needs_medium(cmd)) {
		scsi_set_in_resid_by_actual(cmd, 0);
		sense_data_build(cmd, NOT_READY, ASC_MEDIUM_NOT_PRESENT);
		return SAM_STAT_CHECK_CONDITION;
	}

	return cmd->dev->dev_type_template.ops[op].cmd_perform(host_no, cmd);
}

int scsi_is_io_opcode(unsigned char op)
{
	int ret = 0;

	switch (op) {
	case READ_6:
	case WRITE_6:
	case READ_10:
	case WRITE_10:
	case VERIFY_10:
	case WRITE_VERIFY:
	case READ_12:
	case WRITE_12:
	case VERIFY_12:
	case WRITE_VERIFY_12:
	case READ_16:
	case WRITE_16:
	case ORWRITE_16:
	case VERIFY_16:
	case WRITE_VERIFY_16:
	case COMPARE_AND_WRITE:
		ret = 1;
		break;
	default:
		break;
	}
	return ret;
}

/* this isn't complete but good enough for what kernel drivers need */

enum data_direction scsi_data_dir_opcode(unsigned char op)
{
	enum data_direction dir;

	switch (op) {
	case WRITE_6:
	case WRITE_10:
	case WRITE_12:
	case WRITE_16:
	case ORWRITE_16:
	case WRITE_VERIFY:
	case WRITE_VERIFY_12:
	case WRITE_VERIFY_16:
	case COMPARE_AND_WRITE:
		dir = DATA_WRITE;
		break;
	default:
		dir = DATA_READ;
		break;
	}

	return dir;
}
