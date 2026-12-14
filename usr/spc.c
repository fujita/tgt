/*
 * SCSI primary command processing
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
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "list.h"
#include "util.h"
#include "tgtd.h"
#include "parser.h"
#include "target.h"
#include "driver.h"
#include "tgtadm_error.h"
#include "scsi.h"
#include "spc.h"

#define INQUIRY_EVPD	0x01

#define PRODUCT_REV	"0"

/*
 * Protocol Identifier Values
 *
 * 0 Fibre Channel (FCP-2)
 * 1 Parallel SCSI (SPI-5)
 * 2 SSA (SSA-S3P)
 * 3 IEEE 1394 (SBP-3)
 * 4 SCSI Remote Direct Memory Access (SRP)
 * 5 iSCSI
 * 6 SAS Serial SCSI Protocol (SAS)
 * 7 Automation/Drive Interface (ADT)
 * 8 AT Attachment Interface (ATA/ATAPI-7)
 */
#define PIV_FCP 0
#define PIV_SPI 1
#define PIV_S3P 2
#define PIV_SBP 3
#define PIV_SRP 4
#define PIV_ISCSI 5
#define PIV_SAS 6
#define PIV_ADT 7
#define PIV_ATA 8

#define PIV_VALID 0x80

/*
 * Code Set
 *
 *  1 - Designator fild contains binary values
 *  2 - Designator field contains ASCII printable chars
 *  3 - Designaotor field contains UTF-8
 */
#define INQ_CODE_BIN 1
#define INQ_CODE_ASCII 2
#define INQ_CODE_UTF8 3

/*
 * Association field
 *
 * 00b - Associated with Logical Unit
 * 01b - Associated with target port
 * 10b - Associated with SCSI Target device
 * 11b - Reserved
 */
#define ASS_LU	0
#define ASS_TGT_PORT 0x10
#define ASS_TGT_DEV 0x20

/*
 * Designator type - SPC-4 Reference
 *
 * 0 - Vendor specific - 7.6.3.3
 * 1 - T10 vendor ID - 7.6.3.4
 * 2 - EUI-64 - 7.6.3.5
 * 3 - NAA - 7.6.3.6
 * 4 - Relative Target port identifier - 7.6.3.7
 * 5 - Target Port group - 7.6.3.8
 * 6 - Logical Unit group - 7.6.3.9
 * 7 - MD5 logical unit identifier - 7.6.3.10
 * 8 - SCSI name string - 7.6.3.11
 */
#define DESG_VENDOR 0
#define DESG_T10 1
#define DESG_EUI64 2
#define DESG_NAA 3
#define DESG_REL_TGT_PORT 4
#define DESG_TGT_PORT_GRP 5
#define DESG_LU_GRP 6
#define DESG_MD5 7
#define DESG_SCSI 8

#define NAA_IEEE_EXTD		0x2
#define NAA_LOCAL		0x3
#define NAA_IEEE_REGD		0x5
#define NAA_IEEE_REGD_EXTD	0x6


static void update_vpd_80(struct scsi_lu *lu, void *sn)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0x80)];
	char *data = (char *)vpd_pg->data;

	memset(data, 0x20, vpd_pg->size);

	if (strlen(sn)) {
		int tmp = strlen(sn);
		char *p, *q;

		p = data + vpd_pg->size - 1;
		q = sn + tmp - 1;
		for (; tmp > 0; tmp--)
			*(p--) = *(q--);
	}
}

static void update_vpd_83(struct scsi_lu *lu, void *id)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0x83)];
	uint8_t	*data = vpd_pg->data;

	char *id_str = id;
	char substring[] = "0";
	uint64_t a = 0;
	uint64_t b = 0;
	uint64_t c;

	data[0] = INQ_CODE_ASCII;
	data[1] = DESG_T10;
	data[3] = SCSI_ID_LEN;
	data += DESG_HDR_LEN;

	strncpy((char *)data, id, SCSI_ID_LEN);
	data += SCSI_ID_LEN;

	data[0] = INQ_CODE_BIN;
	data[1] = DESG_NAA;
	data[3] = NAA_DESG_LEN;
	data += DESG_HDR_LEN;

	put_unaligned_be64(lu->attrs.numeric_id, data);
	data[0] |= NAA_LOCAL << 4;

	data += NAA_DESG_LEN;
	data[0] = INQ_CODE_BIN;
	data[1] = DESG_NAA;
	data[3] = NAA_DESG_LEN_EXTD;
	data += DESG_HDR_LEN;
	/*
	 * The NAA_DESG_LEN_EXTD field is a 128 bit field
	 * which contains a numeric value. This loop converts
	 * the string pointed to by 'id_str' into a right
	 * adjusted numeric value.
	 */
	while (*id_str) {
		substring[0] = *id_str++;
		c = a >> 60;
		a <<= 4;
		b <<= 4;
		b |= c;
		a |= strtoul(substring, NULL, 16);
	}
	put_unaligned_be64(b, data);
	put_unaligned_be64(a, data + 8);
	data[0] &= 0x0F;
	data[0] |= NAA_IEEE_REGD_EXTD << 4;
}

static void update_vpd_b1(struct scsi_lu *lu, void *id)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0xb1)];
	uint8_t	*data = vpd_pg->data;

	if (lu->attrs.rotation_rate) {
		data[0] = (lu->attrs.rotation_rate >> 8) & 0xff;
		data[1] = lu->attrs.rotation_rate & 0xff;
		data[2] = 0; /* PRODUCT TYPE */
		data[3] = 0; /* WABEREQ | WACEREQ | NOMINAL FORM FACTOR */
		data[4] = 0; /* VBULS */
	} else {
		data[0] = 0;
		data[1] = 0;
		data[2] = 0;
		data[3] = 0;
		data[4] = 0;
	}
}

static void update_vpd_b2(struct scsi_lu *lu, void *id)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0xb2)];
	uint8_t	*data = vpd_pg->data;

	if (lu->attrs.thinprovisioning) {
		data[0] = 0;		/* threshold exponent */
		data[1] = 0xe4;		/* LBPU LBPWS(10) LBPRZ */
		data[2] = 0x02;		/* provisioning type */
		data[3] = 0;
	} else {
		data[0] = 0;
		data[1] = 0;
		data[2] = 0;
		data[3] = 0;
	}
}

static void update_vpd_b0(struct scsi_lu *lu, void *id)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0xb0)];

	/* maximum compare and write length : 64kb */
	vpd_pg->data[1] = 128;

	if (lu->attrs.thinprovisioning) {
		/* maximum unmap lba count : maximum*/
		put_unaligned_be32(0xffffffff, vpd_pg->data + 16);

		/* maximum unmap block descriptor count : maximum*/
		put_unaligned_be32(0xffffffff, vpd_pg->data + 20);
	} else {
		put_unaligned_be32(0, vpd_pg->data + 16);
		put_unaligned_be32(0, vpd_pg->data + 20);
	}
}

static void update_b0_opt_xfer_gran(struct scsi_lu *lu, int opt_xfer_gran)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0xb0)];

	/* 4 byte VPD header omitted from data buff */
	put_unaligned_be16(opt_xfer_gran, vpd_pg->data + 2);
}

static void update_b0_opt_xfer_len(struct scsi_lu *lu, int opt_xfer_len)
{
	struct vpd *vpd_pg = lu->attrs.lu_vpd[PCODE_OFFSET(0xb0)];

	/* 4 byte VPD header omitted from data buff */
	put_unaligned_be32(opt_xfer_len, vpd_pg->data + 8);
}

int spc_inquiry(int host_no, struct scsi_cmd *cmd)
{
	int ret = SAM_STAT_CHECK_CONDITION;
	uint8_t *data;
	uint8_t *scb = cmd->scb;
	int evpd = (scb[1] & INQUIRY_EVPD) ? 1 : 0;
	int pcode = scb[2];
	uint32_t alloc_len, avail_len;
	unsigned char key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t devtype = 0;
	struct lu_phy_attr *attrs;
	struct vpd *vpd_pg;
	uint8_t buf[256];

	if (!evpd && pcode)
		goto sense;

	alloc_len = (uint32_t)get_unaligned_be16(&scb[3]);

	memset(buf, 0, sizeof(buf));
	data = buf;
	avail_len = 0;

	dprintf("%x %x\n", (int)scb[1], pcode);

	attrs = &cmd->dev->attrs;

	devtype = (attrs->qualifier & 0x7) << 5;
	devtype |= (attrs->device_type & 0x1f);

	if (!evpd) { /* no VPD, return standard Inquiry data */
		int i;
		uint16_t *desc;

		data[0] = devtype;
		data[1] = (attrs->removable) ? 0x80 : 0;
		data[2] = 5;	/* SPC-3 */
		data[3] = 0x12;
		data[7] = 0x02;

		memset(data + 8, 0x20, 28);
		scsi_sprintf((char *)data + 8, VENDOR_ID_LEN, "%-*s",
			     VENDOR_ID_LEN, attrs->vendor_id);
		scsi_sprintf((char *)data + 16, PRODUCT_ID_LEN, "%-*s",
			     PRODUCT_ID_LEN, attrs->product_id);
		scsi_sprintf((char *)data + 32, PRODUCT_REV_LEN, "%-*s",
			     PRODUCT_REV_LEN, attrs->product_rev);

		desc = (uint16_t *)(data + 58);
		for (i = 0; i < ARRAY_SIZE(attrs->version_desc); i++)
			*desc++ = __cpu_to_be16(attrs->version_desc[i]);

		avail_len = 66;
		data[4] = avail_len - 5; /* Additional Length */
		ret = SAM_STAT_GOOD;
	} else { /* return requested page of VPD */
		if (pcode == 0x0) {
			uint8_t *p;
			int i, cnt;

			data[0] = devtype;
			data[1] = 0;
			data[2] = 0;

			cnt = 1;
			p = data + 5;
			for (i = 0; i < ARRAY_SIZE(attrs->lu_vpd); i++) {
				if (attrs->lu_vpd[i]) {
					*p++ = i | 0x80;
					cnt++;
				}
			}
			data[3] = cnt;
			data[4] = 0x0;
			avail_len = cnt + 4;
			ret = SAM_STAT_GOOD;
		} else if (attrs->lu_vpd[PCODE_OFFSET(pcode)]) {
			vpd_pg = attrs->lu_vpd[PCODE_OFFSET(pcode)];

			data[0] = devtype;
			data[1] = (uint8_t)pcode;
			data[2] = (vpd_pg->size >> 8);
			data[3] = vpd_pg->size & 0xff;
			memcpy(&data[4], vpd_pg->data, vpd_pg->size);
			avail_len = vpd_pg->size + 4;
			ret = SAM_STAT_GOOD;
		}
	}

	if (ret != SAM_STAT_GOOD)
		goto sense;

	if (cmd->dev->lun != cmd->dev_id)
		data[0] = TYPE_NO_LUN;

	scsi_set_in_data(cmd, data, min_t(uint32_t, alloc_len, avail_len));

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

int spc_report_luns(int host_no, struct scsi_cmd *cmd)
{
	struct scsi_lu *lu;
	struct list_head *dev_list = &cmd->c_target->device_list;
	uint32_t alloc_len, avail_len;
	uint64_t lun;
	uint8_t *data, *p;
	unsigned char key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t *scb = cmd->scb;

	alloc_len = get_unaligned_be32(&scb[6]);

	/* The 8-byte header and 8 bytes for each LUN */
	avail_len = 8;
	list_for_each_entry(lu, dev_list, device_siblings)
		avail_len += 8;

	data = zalloc(avail_len);
	if (!data) {
		key = HARDWARE_ERROR;
		asc = ASC_INTERNAL_TGT_FAILURE;
		goto sense;
	}

	/* LUN LIST LENGTH */
	put_unaligned_be32(avail_len - 8, data);

	p = data + 8;
	list_for_each_entry(lu, dev_list, device_siblings) {
		lun = lu->lun;
		lun = ((lun > 0xff) ? (0x1 << 30) : 0) |
		      ((0x3fff & lun) << 16);
		put_unaligned_be64(lun << 32, p);
		p += 8;
	}

	scsi_set_in_data(cmd, data, min_t(uint32_t, alloc_len, avail_len));
	free(data);

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

/*
 * Close the tray of a removable LU. The LU becomes ready only when a
 * medium is in it. MMC-5 6.39 says about loading: "It is not an error
 * If no media is present."
 */
static tgtadm_err spc_lu_load(struct scsi_lu *lu)
{
	if (lu->attrs.removable && !lu->bs_data)
		return TGTADM_SUCCESS;

	return spc_lu_online(lu);
}

int spc_start_stop(int host_no, struct scsi_cmd *cmd)
{
	uint8_t *scb = cmd->scb;
	int start, loej, pwrcnd;

	scsi_set_in_resid_by_actual(cmd, 0);

	pwrcnd = scb[4] & 0xf0;
	if (pwrcnd)
		return SAM_STAT_GOOD;

	loej   = scb[4] & 0x02;
	start  = scb[4] & 0x01;

	if (loej && !start && cmd->dev->attrs.removable) {
		if (lu_prevent_removal(cmd->dev)) {
			if (cmd->dev->attrs.online) {
				/*  online == media is present */
				sense_data_build(cmd, ILLEGAL_REQUEST,
					ASC_MEDIUM_REMOVAL_PREVENTED);
			} else {
				/* !online == media is not present */
				sense_data_build(cmd, NOT_READY,
				ASC_MEDIUM_REMOVAL_PREVENTED);
			}
			return SAM_STAT_CHECK_CONDITION;
		}
		spc_lu_offline(cmd->dev);
	}
	if (loej && start && cmd->dev->attrs.removable)
		spc_lu_load(cmd->dev);

	return SAM_STAT_GOOD;
}

int spc_test_unit(int host_no, struct scsi_cmd *cmd)
{
	/* how should we test a backing-storage file? */

	if (cmd->dev->attrs.online)
		return SAM_STAT_GOOD;
	if (cmd->dev->attrs.removable)
		sense_data_build(cmd, NOT_READY, ASC_MEDIUM_NOT_PRESENT);
	else
		sense_data_build(cmd, NOT_READY, ASC_BECOMING_READY);

	return SAM_STAT_CHECK_CONDITION;
}

int spc_prevent_allow_media_removal(int host_no, struct scsi_cmd *cmd)
{
	uint8_t *scb = cmd->scb;
	struct it_nexus_lu_info *itn_lu_info = cmd->itn_lu_info;

	itn_lu_info->prevent = scb[4] & PREVENT_MASK;

	return SAM_STAT_GOOD;
}

int spc_mode_select(int host_no, struct scsi_cmd *cmd,
		    int (*update)(struct scsi_cmd *, uint8_t *, int *))
{
	uint8_t *scb = cmd->scb;
	uint8_t *data = NULL;
	uint8_t pf, sp, pcode;
	uint32_t in_len, param_list_len;
	unsigned char key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_PARMS;
	uint32_t offset = 0;
	uint8_t parameter_header_len;
	uint16_t block_descriptor_len;
	int add_ua = 0;

	pf = scb[1] & 0x10;
	sp = scb[1] & 0x01;

	if (!pf || sp) {
		asc = ASC_INVALID_FIELD_IN_CDB;
		goto sense;
	}

	in_len = scsi_get_out_edtl(cmd);
	data = scsi_get_out_buffer(cmd);

	if (scb[0] == MODE_SELECT) {
		param_list_len = scb[4];
		parameter_header_len = 4;
	} else if (scb[0] == MODE_SELECT_10) {
		param_list_len = (scb[7] << 8) + scb[8];
		parameter_header_len = 8;
	} else {
		eprintf("bug %u\n", scb[0]);
		exit(1);
	}

	/* SPC-4 6.11: an empty parameter list is not an error */
	if (!param_list_len)
		return SAM_STAT_GOOD;

	in_len = min_t(uint32_t, param_list_len, in_len);

	if (in_len < parameter_header_len) {
		asc = ASC_PARAMETER_LIST_LENGTH_ERR;
		goto sense;
	}

	offset = parameter_header_len;

	if (scb[0] == MODE_SELECT)
		block_descriptor_len = data[3];
	else
		block_descriptor_len = (data[6] << 8) + data[7];

	if (block_descriptor_len) {
		if (block_descriptor_len != BLOCK_DESCRIPTOR_LEN)
			goto sense;

		if (in_len < offset + BLOCK_DESCRIPTOR_LEN) {
			asc = ASC_PARAMETER_LIST_LENGTH_ERR;
			goto sense;
		}

		memcpy(cmd->dev->mode_block_descriptor, data + offset,
		       BLOCK_DESCRIPTOR_LEN);
		cmd->dev->mode_block_descriptor_set = true;

		offset += 8;
	}

	while (in_len > offset + 2) {
		struct mode_pg *pg;
		uint8_t *mask;
		int i, ret, changed;

		if (0x80 & data[offset])
			goto sense;

		pcode = data[offset] & 0x3f;

		pg = find_mode_page(cmd->dev, pcode, 0);
		if (!pg)
			goto sense;

		if (in_len - (offset + 2) < pg->pcode_size)
			goto sense;

		mask = pg->mode_data + pg->pcode_size;
		for (i = 0; i < pg->pcode_size; i++) {
			uint8_t *p, v;

			p = data + (offset + 2);

			v = p[i] ^ pg->mode_data[i];
			if (v && (v & ~mask[i]))
				goto sense;
		}

		changed = 0;
		ret = update(cmd, data + offset, &changed);
		if (ret)
			goto sense;

		if (changed)
			add_ua = 1;

		offset += (data[offset + 1] + 2);
	}

	if (add_ua)
		ua_sense_add_other_it_nexus(cmd->cmd_itn_id, cmd->dev,
					    ASC_MODE_PARAMETERS_CHANGED);

	if (in_len != offset) {
		asc = ASC_PARAMETER_LIST_LENGTH_ERR;
		goto sense;
	}

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

struct mode_pg *find_mode_page(struct scsi_lu *lu, uint8_t pcode,
			       uint8_t subpcode)
{
	struct mode_pg *pg;

	list_for_each_entry(pg, &lu->mode_pages, mode_pg_siblings) {
		if (pg->pcode == pcode && pg->subpcode == subpcode)
			return pg;
	}
	return NULL;
}

int set_mode_page_changeable_mask(struct scsi_lu *lu, uint8_t pcode,
				  uint8_t subpcode, uint8_t *mask)
{
	struct mode_pg *pg = find_mode_page(lu, pcode, subpcode);

	if (pg) {
		memcpy(pg->mode_data + pg->pcode_size, mask, pg->pcode_size);
		return 0;
	}
	return 1;
}

/* Return the length of a mode page, its header included. */
static uint32_t mode_page_len(struct mode_pg *pg)
{
	return (pg->subpcode ? 4 : 2) + pg->pcode_size;
}

/*
 * Write a mode page with its header to data. pc is the PC field of the
 * CDB. Return the number of bytes written.
 */
static uint32_t build_mode_page(uint8_t *data, struct mode_pg *pg,
				uint8_t pc)
{
	uint8_t *mode_data = pg->mode_data;
	uint32_t hdr_size;

	if (!pg->subpcode) {
		data[0] = pg->pcode;
		data[1] = pg->pcode_size;
		hdr_size = 2;
	} else {
		data[0] = pg->pcode | 0x40;
		data[1] = pg->subpcode;
		put_unaligned_be16(pg->pcode_size, data + 2);
		hdr_size = 4;
	}

	/* The changeable values are stored after the current values. */
	if (pc == 1)
		mode_data += pg->pcode_size;
	memcpy(data + hdr_size, mode_data, pg->pcode_size);

	return hdr_size + pg->pcode_size;
}

/**
 * spc_mode_sense_dev_spec - MODE SENSE(6) and MODE SENSE(10)
 * @cmd:	the command
 * @dev_spec:	the DEVICE-SPECIFIC PARAMETER field of the header
 * @blk_desc:	the mode parameter block descriptor to return
 *
 * The DEVICE-SPECIFIC PARAMETER field and the block descriptor are
 * defined by each device type.
 *
 * Reference : SPC4r11
 * 6.11 - MODE SENSE(6)
 * 6.12 - MODE SENSE(10)
 */
int spc_mode_sense_dev_spec(struct scsi_cmd *cmd, uint8_t dev_spec,
			    const uint8_t *blk_desc)
{
	uint8_t *data, *p, *scb = cmd->scb;
	uint8_t mode6, dbd, blk_desc_len, pcode, pctrl, subpcode;
	unsigned char key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint32_t alloc_len, avail_len, hdr_len, mod_data_len;
	struct mode_pg *pg = NULL;

	mode6 = (scb[0] == 0x1a);
	dbd = scb[1] & 0x8; /* Disable Block Descriptors */
	blk_desc_len = dbd ? 0 : BLOCK_DESCRIPTOR_LEN;
	pcode = scb[2] & 0x3f;
	pctrl = (scb[2] & 0xc0) >> 6;
	subpcode = scb[3];

	if (pctrl == 3) {
		asc = ASC_SAVING_PARMS_UNSUP;
		goto sense;
	}

	if (mode6) {
		alloc_len = (uint32_t)scb[4];
		hdr_len = 4;
	} else {
		alloc_len = (uint32_t)get_unaligned_be16(&scb[7]);
		hdr_len = 8;
	}

	avail_len = hdr_len + blk_desc_len;
	if (pcode == 0x3f) {
		list_for_each_entry(pg, &cmd->dev->mode_pages,
				    mode_pg_siblings)
			avail_len += mode_page_len(pg);
	} else {
		pg = find_mode_page(cmd->dev, pcode, subpcode);
		if (!pg)
			goto sense;
		avail_len += mode_page_len(pg);
	}

	data = zalloc(avail_len);
	if (!data) {
		key = HARDWARE_ERROR;
		asc = ASC_INTERNAL_TGT_FAILURE;
		goto sense;
	}

	p = data + hdr_len;
	if (!dbd) {
		memcpy(p, blk_desc, BLOCK_DESCRIPTOR_LEN);
		p += BLOCK_DESCRIPTOR_LEN;
	}

	if (pcode == 0x3f) {
		list_for_each_entry(pg, &cmd->dev->mode_pages,
				    mode_pg_siblings)
			p += build_mode_page(p, pg, pctrl);
	} else
		p += build_mode_page(p, pg, pctrl);

	if (mode6) {
		/* add_mode_page() makes sure that this fits in one byte */
		mod_data_len = avail_len - 1;
		data[0] = mod_data_len;
		data[2] = dev_spec;
		data[3] = blk_desc_len;
	} else {
		mod_data_len = avail_len - 2;
		put_unaligned_be16(mod_data_len, data);
		data[3] = dev_spec;
		put_unaligned_be16(blk_desc_len, data + 6);
	}

	scsi_set_in_data(cmd, data, min_t(uint32_t, alloc_len, avail_len));
	free(data);

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

int spc_mode_sense(int host_no, struct scsi_cmd *cmd)
{
	return spc_mode_sense_dev_spec(cmd, 0, cmd->dev->mode_block_descriptor);
}

/*
 * Write one command descriptor to p, if p is not NULL. Return its
 * length.
 */
static uint32_t put_command_desc(uint8_t *p, uint8_t opcode, int servactv,
				 uint16_t sa, int rctd)
{
	if (p) {
		p[0] = opcode;
		put_unaligned_be16(sa, p + 2);
		/* CTDP and SERVACTV */
		p[5] = (rctd ? 0x02 : 0) | (servactv ? 0x01 : 0);
		put_unaligned_be16(get_scsi_command_size(opcode), p + 6);
		/* command timeouts descriptor: DESCRIPTOR LENGTH is 0x0a */
		if (rctd)
			p[9] = 0x0a;
	}
	return rctd ? 20 : 8;
}

/*
 * Write the command descriptors of all the supported commands to p, if
 * p is not NULL. Return their length.
 */
static uint32_t put_all_command_descs(struct scsi_cmd *cmd, uint8_t *p,
				      int rctd)
{
	struct device_type_operations *ops;
	struct service_action *service_action;
	uint32_t len = 0;
	int i;

	ops = cmd->dev->dev_type_template.ops;
	for (i = 0; i < NR_SCSI_OPCODES; i++) {
		if (ops[i].cmd_perform == spc_illegal_op)
			continue;

		if (!is_bs_support_opcode(cmd->dev->bst, i))
			continue;

		/*
		 * this command does not take a service action, so just
		 * report the opcode
		 */
		if (!ops[i].service_actions) {
			len += put_command_desc(p ? p + len : NULL, i, 0, 0,
						rctd);
			continue;
		}

		for (service_action = ops[i].service_actions;
		     service_action->cmd_perform;
		     service_action++)
			len += put_command_desc(p ? p + len : NULL, i, 1,
						service_action->service_action,
						rctd);
	}

	return len;
}

static int report_opcodes_all(struct scsi_cmd *cmd, int rctd,
			      uint32_t alloc_len)
{
	uint32_t avail_len;
	uint8_t *buf;

	/* The 4-byte header and the command descriptors */
	avail_len = 4 + put_all_command_descs(cmd, NULL, rctd);

	buf = zalloc(avail_len);
	if (!buf) {
		sense_data_build(cmd, HARDWARE_ERROR, ASC_INTERNAL_TGT_FAILURE);
		scsi_set_in_resid_by_actual(cmd, 0);
		return SAM_STAT_CHECK_CONDITION;
	}

	/* COMMAND DATA LENGTH */
	put_unaligned_be32(avail_len - 4, buf);
	put_all_command_descs(cmd, buf + 4, rctd);

	scsi_set_in_data(cmd, buf, min_t(uint32_t, alloc_len, avail_len));
	free(buf);

	return SAM_STAT_GOOD;
}

static int report_opcode_one(struct scsi_cmd *cmd, int rctd, uint8_t opcode,
	uint16_t sa, int is_service_action, uint32_t alloc_len)
{
	struct device_type_operations *ops;
	uint8_t buf[256], *data;
	uint32_t avail_len;
	int cdb_length;

	ops = cmd->dev->dev_type_template.ops;

	if (!is_bs_support_opcode(cmd->dev->bst, opcode))
		return SAM_STAT_CHECK_CONDITION;

	if ((is_service_action && !ops[opcode].service_actions)
	||  (!is_service_action && ops[opcode].service_actions)) {
		return SAM_STAT_CHECK_CONDITION;
	}

	memset(buf, 0, sizeof(buf));
	data = &buf[0];

	/* reserved */
	data++;

	/* ctdp and support */
	*data++ = rctd ? 0x83 : 0x03;

	/* cdb length */
	cdb_length = get_scsi_command_size(opcode);
	*data++ = (cdb_length >> 8) & 0xff;
	*data++ = cdb_length & 0xff;

	/* cdb usage data */
	memcpy(data, get_scsi_cdb_usage_data(opcode, sa), cdb_length);
	data += cdb_length;

	/* timeout descriptor */
	if (rctd) {
		/* length == 0x0a */
		data[1] = 0x0a;
		data += 12;
	}


	avail_len = data - &buf[0];
	scsi_set_in_data(cmd, buf, min_t(uint32_t, alloc_len, avail_len));

	return SAM_STAT_GOOD;
}

int spc_report_supported_opcodes(int host_no, struct scsi_cmd *cmd)
{
	uint8_t reporting_options;
	uint8_t opcode;
	uint16_t requested_service_action;
	uint32_t alloc_len;
	int rctd;
	int ret;
	unsigned char key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;

	reporting_options = cmd->scb[2] & 0x07;
	opcode = cmd->scb[3];
	requested_service_action = get_unaligned_be16(&cmd->scb[4]);

	alloc_len = get_unaligned_be32(&cmd->scb[6]);

	rctd = cmd->scb[2] & 0x80;

	switch (reporting_options) {
	case 0x00: /* report all */
		ret = report_opcodes_all(cmd, rctd, alloc_len);
		break;
	case 0x01: /* report one no service action*/
		ret = report_opcode_one(cmd, rctd, opcode,
			requested_service_action, 0, alloc_len);
		if (ret)
			goto sense;
		break;
	case 0x02: /* report one service action */
		ret = report_opcode_one(cmd, rctd, opcode,
			requested_service_action, 1, alloc_len);
		if (ret)
			goto sense;
		break;
	default:
		goto sense;
	}
	return ret;

sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

struct service_action maint_in_service_actions[] = {
	{0x0c, spc_report_supported_opcodes},
	{0, NULL}
};

struct service_action *
find_service_action(struct service_action *service_action, uint32_t action)
{
	while (service_action->cmd_perform) {
		if (service_action->service_action == action)
			return service_action;
		service_action++;
	}
	return NULL;
}

int spc_send_diagnostics(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;

	/* we only support SELF-TEST==1 */
	if (!(cmd->scb[1] & 0x04))
		goto sense;

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

/*
 * This is useful for the various commands using the SERVICE ACTION
 * format.
 */
int spc_service_action(int host_no, struct scsi_cmd *cmd)
{
	uint8_t action;
	unsigned char op = cmd->scb[0];
	struct service_action *service_action, *actions;

	action = cmd->scb[1] & 0x1f;
	actions = cmd->dev->dev_type_template.ops[op].service_actions;

	service_action = find_service_action(actions, action);

	if (!service_action) {
		scsi_set_in_resid_by_actual(cmd, 0);
		sense_data_build(cmd, ILLEGAL_REQUEST,
				ASC_INVALID_FIELD_IN_CDB);
		return SAM_STAT_CHECK_CONDITION;
	}

	return service_action->cmd_perform(host_no, cmd);
}

static int is_pr_holder(struct scsi_lu *lu, struct registration *reg)
{
	if (lu->pr_holder->pr_type == PR_TYPE_WRITE_EXCLUSIVE_ALLREG ||
	    lu->pr_holder->pr_type == PR_TYPE_EXCLUSIVE_ACCESS_ALLREG)
		return 1;

	if (lu->pr_holder == reg)
		return 1;

	return 0;
}

static int spc_pr_read_keys(int host_no, struct scsi_cmd *cmd)
{
	uint32_t alloc_len, avail_len;
	uint8_t *buf, *p;
	struct registration *reg;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;

	alloc_len = (uint32_t)get_unaligned_be16(&cmd->scb[7]);
	if (alloc_len < 8)
		goto sense;

	/* The 8-byte header and 8 bytes for each reservation key */
	avail_len = 8;
	list_for_each_entry(reg, &cmd->dev->registration_list,
			    registration_siblings)
		avail_len += 8;

	buf = zalloc(avail_len);
	if (!buf) {
		key = HARDWARE_ERROR;
		asc = ASC_INTERNAL_TGT_FAILURE;
		goto sense;
	}

	put_unaligned_be32(cmd->dev->prgeneration, &buf[0]);
	put_unaligned_be32(avail_len - 8, &buf[4]); /* additional length */

	p = buf + 8;
	list_for_each_entry(reg, &cmd->dev->registration_list,
			    registration_siblings) {
		put_unaligned_be64(reg->key, p);
		p += 8;
	}

	scsi_set_in_data(cmd, buf, min_t(uint32_t, alloc_len, avail_len));
	free(buf);

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_read_reservation(int host_no, struct scsi_cmd *cmd)
{
	uint32_t alloc_len, add_len, avail_len;
	struct registration *reg;
	uint64_t res_key;
	uint8_t buf[32];
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;

	alloc_len = (uint32_t)get_unaligned_be16(&cmd->scb[7]);
	if (alloc_len < 8)
		goto sense;

	reg = cmd->dev->pr_holder;
	add_len = (reg ? 16 : 0);
	avail_len = 8 + add_len;

	memset(buf, 0, avail_len);

	put_unaligned_be32(cmd->dev->prgeneration, &buf[0]);
	put_unaligned_be32(add_len, &buf[4]); /* additional length */

	if (reg) {
		if (reg->pr_type == PR_TYPE_WRITE_EXCLUSIVE_ALLREG ||
		    reg->pr_type == PR_TYPE_EXCLUSIVE_ACCESS_ALLREG)
			res_key = 0;
		else
			res_key = reg->key;

		put_unaligned_be64(res_key, &buf[8]);

		buf[21] = (reg->pr_scope << 4) & 0xf0;
		buf[21] |= reg->pr_type & 0x0f;
	}

	scsi_set_in_data(cmd, buf, min_t(uint32_t, alloc_len, avail_len));

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_report_capabilities(int host_no, struct scsi_cmd *cmd)
{
	uint32_t alloc_len, avail_len;
	uint8_t buf[8];
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;

	alloc_len = (uint32_t)get_unaligned_be16(&cmd->scb[7]);
	if (alloc_len < 8)
		goto sense;

	memset(buf, 0, 8);
	avail_len = 8;

	put_unaligned_be16(avail_len, &buf[0]); /* length */

	/* we don't set any capability for now */

	/* Persistent Reservation Type Mask format */
	buf[3] |= 0x80; /* Type Mask Valid (TMV) */

	buf[4] |= 0x80; /* PR_TYPE_EXCLUSIVE_ACCESS_ALLREG */
	buf[4] |= 0x40; /* PR_TYPE_EXCLUSIVE_ACCESS_REGONLY */
	buf[4] |= 0x20; /* PR_TYPE_WRITE_EXCLUSIVE_REGONLY */
	buf[4] |= 0x08; /* PR_TYPE_EXCLUSIVE_ACCESS */
	buf[4] |= 0x02; /* PR_TYPE_WRITE_EXCLUSIVE */
	buf[5] |= 0x01; /* PR_TYPE_EXCLUSIVE_ACCESS_ALLREG */

	scsi_set_in_data(cmd, buf, min_t(uint32_t, alloc_len, avail_len));

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

struct service_action persistent_reserve_in_actions[] = {
	{PR_IN_READ_KEYS, spc_pr_read_keys},
	{PR_IN_READ_RESERVATION, spc_pr_read_reservation},
	{PR_IN_REPORT_CAPABILITIES, spc_pr_report_capabilities},
	{0, NULL},
};

static struct registration *lookup_registration_by_nexus(struct scsi_lu *lu,
							 struct it_nexus *itn)
{
	struct registration *reg;

	list_for_each_entry(reg, &lu->registration_list, registration_siblings) {
		if (reg->nexus_id == itn->itn_id &&
		    reg->ctime == itn->ctime)
			return reg;
	}

	return NULL;
}

static int check_registration_key_exists(struct scsi_lu *lu, uint64_t key)
{
	struct registration *reg;

	list_for_each_entry(reg, &lu->registration_list,
				registration_siblings) {
		if (reg->key == key)
			return 0;
	}

	return 1;
}

static void __unregister(struct scsi_lu *lu, struct registration *reg)
{
	list_del(&reg->registration_siblings);
	free(reg);
}

static void __unregister_and_clean(struct scsi_cmd *cmd,
				   struct registration *reg)
{
	struct registration *holder, *registrant;


	/* if reservation owner goes away then so does reservation */
	list_del(&reg->registration_siblings);

	holder = cmd->dev->pr_holder;
	if (!holder) {
		free(reg);
		return;
	}

	if (!is_pr_holder(cmd->dev, reg)) {
		free(reg);
		return;
	}

	if (((holder->pr_type != PR_TYPE_WRITE_EXCLUSIVE_ALLREG) &&
	     (holder->pr_type != PR_TYPE_EXCLUSIVE_ACCESS_ALLREG)) ||
	    list_empty(&cmd->dev->registration_list)) {

		/* not all-registrants or no more registrants */

		holder->pr_scope = 0;
		holder->pr_type = 0;
		cmd->dev->pr_holder = NULL;

		/* tell other registrants the reservation went away */
		list_for_each_entry(registrant,
		    &cmd->dev->registration_list,
		    registration_siblings) {
			/* do not send UA to self */
			if (registrant == reg)
				continue;
			ua_sense_add_other_it_nexus(registrant->nexus_id,
			    cmd->dev,
			    ASC_RESERVATIONS_RELEASED);
		}
		cmd->dev->prgeneration++;
	} else {

		/* all-registrants and there are more registrants */

		list_for_each_entry(registrant,
		    &cmd->dev->registration_list,
		    registration_siblings) {
			if (registrant != reg) {
				/* give resvn to any sibling */
				cmd->dev->pr_holder = registrant;
				registrant->pr_scope = holder->pr_scope;
				registrant->pr_type = holder->pr_type;
				break;
			}
		}
	}

	free(reg);
}

static int check_pr_out_basic_parameter(struct scsi_cmd *cmd)
{
	uint32_t param_list_len;
	uint8_t *buf;
	uint8_t spec_i_pt, all_tg_pt, aptpl;

	param_list_len = get_unaligned_be32(&cmd->scb[5]);
	if (param_list_len != 24)
		return 1;

	if (scsi_get_out_edtl(cmd) < 24)
		return 1;

	buf = scsi_get_out_buffer(cmd);

	spec_i_pt = buf[20] & (1U << 3);
	all_tg_pt = buf[20] & (1U << 2);
	aptpl = buf[20] & (1U << 0);

	if (spec_i_pt | all_tg_pt | aptpl) {
		/*
		 * for now, we say that we don't support these bits
		 * via REPORT CAPABILITIES.
		 */
		return 1;
	}

	return 0;
}

static int spc_pr_register(int host_no, struct scsi_cmd *cmd)
{
	uint8_t force, key = ILLEGAL_REQUEST;
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint64_t res_key, sa_res_key;
	int ret;
	uint8_t *buf;
	struct registration *reg;

	force = ((cmd->scb[1] & 0x1f) == PR_OUT_REGISTER_AND_IGNORE_EXISTING_KEY);

	ret = check_pr_out_basic_parameter(cmd);
	if (ret)
		goto sense;

	buf = scsi_get_out_buffer(cmd);

	res_key = get_unaligned_be64(buf);
	sa_res_key = get_unaligned_be64(buf + 8);

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (reg) {
		if (force || reg->key == res_key) {
			if (sa_res_key)
				reg->key = sa_res_key;
			else
				__unregister_and_clean(cmd, reg);
		} else
			return SAM_STAT_RESERVATION_CONFLICT;
	} else {
		if (force || !res_key) {
			if (sa_res_key) {
				reg = zalloc(sizeof(*reg));
				if (!reg) {
					key = ILLEGAL_REQUEST;
					asc = ASC_INSUFFICENT_REGISTRATION_RESOURCES;
					goto sense;
				}

				reg->key = sa_res_key;
				reg->nexus_id = cmd->cmd_itn_id;
				reg->ctime = cmd->it_nexus->ctime;
				list_add_tail(&reg->registration_siblings,
					      &cmd->dev->registration_list);
			} else
				; /* do nothing */
		} else
			return SAM_STAT_RESERVATION_CONFLICT;
	}

	cmd->dev->prgeneration++;

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_reserve(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;
	uint8_t pr_scope, pr_type;
	int ret;
	struct registration *reg, *holder;

	ret = check_pr_out_basic_parameter(cmd);
	if (ret)
		goto sense;

	pr_scope = (cmd->scb[2] & 0xf0) >> 4;
	pr_type = cmd->scb[2] & 0x0f;

	switch (pr_type) {
	case PR_TYPE_WRITE_EXCLUSIVE:
	case PR_TYPE_EXCLUSIVE_ACCESS:
	case PR_TYPE_WRITE_EXCLUSIVE_REGONLY:
	case PR_TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case PR_TYPE_WRITE_EXCLUSIVE_ALLREG:
	case PR_TYPE_EXCLUSIVE_ACCESS_ALLREG:
		break;
	default:
		goto sense;
	}

	if (pr_scope != PR_LU_SCOPE)
		goto sense;

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (!reg)
		return SAM_STAT_RESERVATION_CONFLICT;

	holder = cmd->dev->pr_holder;
	if (holder) {
		if (!is_pr_holder(cmd->dev, reg))
			return SAM_STAT_RESERVATION_CONFLICT;

		if (holder->pr_type != pr_type ||
		    holder->pr_scope != pr_scope)
			return SAM_STAT_RESERVATION_CONFLICT;

		return SAM_STAT_GOOD;
	}

	reg->pr_scope = pr_scope;
	reg->pr_type = pr_type;
	cmd->dev->pr_holder = reg;

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_release(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;
	uint8_t pr_scope, pr_type;
	uint8_t *buf;
	uint64_t res_key;
	int ret;
	struct registration *reg, *holder, *sibling;

	ret = check_pr_out_basic_parameter(cmd);
	if (ret)
		goto sense;

	pr_scope = (cmd->scb[2] & 0xf0) >> 4;
	pr_type = cmd->scb[2] & 0x0f;

	buf = scsi_get_out_buffer(cmd);

	res_key = get_unaligned_be64(buf);

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (!reg)
		return SAM_STAT_RESERVATION_CONFLICT;

	holder = cmd->dev->pr_holder;
	if (!holder)
		return SAM_STAT_GOOD;

	if (!is_pr_holder(cmd->dev, reg))
		return SAM_STAT_GOOD;

	if (res_key != reg->key)
		return SAM_STAT_RESERVATION_CONFLICT;

	if (holder->pr_scope != pr_scope || holder->pr_type != pr_type) {
		asc = ASC_INVALID_RELEASE_OF_PERSISTENT_RESERVATION;
		goto sense;
	}

	cmd->dev->pr_holder = NULL;
	reg->pr_scope = 0;
	reg->pr_type = 0;

	switch (pr_type) {
	case PR_TYPE_WRITE_EXCLUSIVE_REGONLY:
	case PR_TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case PR_TYPE_WRITE_EXCLUSIVE_ALLREG:
	case PR_TYPE_EXCLUSIVE_ACCESS_ALLREG:
		return SAM_STAT_GOOD;
	default:
		;
	}

	list_for_each_entry(sibling, &cmd->dev->registration_list,
			    registration_siblings) {
		/* we don't send myself */
		if (sibling == reg)
			continue;

		ua_sense_add_other_it_nexus(sibling->nexus_id,
					    cmd->dev, ASC_RESERVATIONS_RELEASED);
	}

	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_clear(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;
	uint8_t *buf;
	uint64_t res_key;
	int ret;
	struct registration *reg, *holder, *sibling, *n;

	ret = check_pr_out_basic_parameter(cmd);
	if (ret)
		goto sense;

	buf = scsi_get_out_buffer(cmd);

	res_key = get_unaligned_be64(buf);

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (!reg)
		return SAM_STAT_RESERVATION_CONFLICT;

	if (reg->key != res_key)
		return SAM_STAT_RESERVATION_CONFLICT;

	holder = cmd->dev->pr_holder;
	if (holder) {
		holder->pr_scope = 0;
		holder->pr_type = 0;
		cmd->dev->pr_holder = NULL;
	}

	list_for_each_entry_safe(sibling, n, &cmd->dev->registration_list,
				 registration_siblings) {
		/* we don't send myself */
		if (sibling != reg)
			ua_sense_add_it_nexus(sibling->nexus_id,
				cmd->dev, ASC_RESERVATIONS_PREEMPTED);
		list_del(&sibling->registration_siblings);
		free(sibling);
	}

	cmd->dev->prgeneration++;
	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_preempt(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;
	int ret;
	int res_released = 0, remove_all_reg = 0;
	uint64_t res_key, sa_res_key;
	uint8_t pr_scope, pr_type;
	uint8_t *buf;
	struct registration *holder, *reg, *sibling, *n;

	ret = check_pr_out_basic_parameter(cmd);
	if (ret)
		goto sense;

	pr_scope = (cmd->scb[2] & 0xf0) >> 4;
	pr_type = cmd->scb[2] & 0x0f;

	buf = scsi_get_out_buffer(cmd);

	res_key = get_unaligned_be64(buf);
	sa_res_key = get_unaligned_be64(buf + 8);

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (!reg)
		return SAM_STAT_RESERVATION_CONFLICT;

	if (reg->key != res_key)
		return SAM_STAT_RESERVATION_CONFLICT;

	if (sa_res_key) {
		ret = check_registration_key_exists(cmd->dev, sa_res_key);
		if (ret)
			return SAM_STAT_RESERVATION_CONFLICT;
	}

	holder = cmd->dev->pr_holder;

	if (holder) {
		if (holder->pr_type == PR_TYPE_WRITE_EXCLUSIVE_ALLREG ||
			holder->pr_type == PR_TYPE_EXCLUSIVE_ACCESS_ALLREG) {

			if (!sa_res_key) {
				if (pr_type != holder->pr_type ||
					pr_scope != holder->pr_scope)
					res_released = 1;
				reg->pr_type = pr_type;
				reg->pr_scope = pr_scope;
				cmd->dev->pr_holder = reg;
				remove_all_reg = 1;
			}
		} else {
			if (holder->key == sa_res_key) {
				if ((pr_type != holder->pr_type) ||
					(pr_scope != holder->pr_scope))
					res_released = 1;
				reg->pr_type = pr_type;
				reg->pr_scope = pr_scope;
				cmd->dev->pr_holder = reg;
			} else {
				if (!sa_res_key)
					goto sense;
			}
		}
	}

	list_for_each_entry_safe(sibling, n, &cmd->dev->registration_list,
					registration_siblings) {
		if (sibling == reg)
			continue;

		if (sibling->key == sa_res_key || remove_all_reg) {
			ua_sense_add_it_nexus(sibling->nexus_id,
				cmd->dev, ASC_RESERVATIONS_PREEMPTED);
			__unregister(cmd->dev, sibling);
		} else {
			if (res_released)
				ua_sense_add_it_nexus(sibling->nexus_id,
				cmd->dev, ASC_RESERVATIONS_RELEASED);
		}
	}

	cmd->dev->prgeneration++;
	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

static int spc_pr_register_and_move(int host_no, struct scsi_cmd *cmd)
{
	uint16_t asc = ASC_INVALID_FIELD_IN_CDB;
	uint8_t key = ILLEGAL_REQUEST;
	uint32_t param_list_len;
	char *buf;
	uint8_t unreg, aptpl;
	uint64_t res_key, sa_res_key;
	uint32_t tpid_data_len, idlen;
	struct registration *reg, *dst;
	int (*id)(int, uint64_t, char *, int);
	char tpid[300]; /* large enough? */

	param_list_len = get_unaligned_be32(&cmd->scb[5]);
	if (param_list_len < 24)
		goto sense;

	if (scsi_get_out_edtl(cmd) < param_list_len)
		goto sense;

	buf = scsi_get_out_buffer(cmd);

	aptpl = buf[17] & 0x01;
	if (aptpl) /* not reported in capabilities */
		goto sense;

	unreg = buf[17] & 0x02;

	res_key = get_unaligned_be64(buf);
	sa_res_key = get_unaligned_be64(buf + 8);

	tpid_data_len = get_unaligned_be32(&buf[20]);
	if (tpid_data_len < 24 || tpid_data_len % 4 != 0)
		goto sense;
	if (param_list_len - 24 < tpid_data_len)
		goto sense;

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);
	if (!reg) {
		if (cmd->dev->pr_holder)
			return SAM_STAT_RESERVATION_CONFLICT;
		else
			goto sense;
	}

	if (!is_pr_holder(cmd->dev, reg))
		return SAM_STAT_GOOD;

	if (reg->key != res_key)
		return SAM_STAT_RESERVATION_CONFLICT;

	if (!sa_res_key)
		return SAM_STAT_RESERVATION_CONFLICT;

	list_for_each_entry(dst, &cmd->dev->registration_list,
			    registration_siblings)
		if (dst->key == sa_res_key)
			goto found;

	/* we can't find the destination */
	goto sense;
found:
	id = tgt_drivers[cmd->c_target->lid]->transportid;
	if (id) {
		memset(tpid, 0, sizeof(tpid));
		idlen = id(cmd->dev->tgt->tid, dst->nexus_id, tpid, sizeof(tpid));
		if (tpid_data_len != idlen || memcmp(tpid, &buf[24], idlen))
			goto sense;
	}

	cmd->dev->pr_holder = dst;

	if (unreg)
		__unregister(cmd->dev, reg);

	cmd->dev->prgeneration++;
	return SAM_STAT_GOOD;
sense:
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, key, asc);
	return SAM_STAT_CHECK_CONDITION;
}

struct service_action persistent_reserve_out_actions[] = {
	{PR_OUT_REGISTER, spc_pr_register},
	{PR_OUT_RESERVE, spc_pr_reserve},
	{PR_OUT_RELEASE, spc_pr_release},
	{PR_OUT_CLEAR, spc_pr_clear},
	{PR_OUT_PREEMPT, spc_pr_preempt},
/* 	{PR_OUT_PREEMPT_AND_ABORT, spc_pr_preempt}, */
	{PR_OUT_REGISTER_AND_IGNORE_EXISTING_KEY, spc_pr_register},
	{PR_OUT_REGISTER_AND_MOVE, spc_pr_register_and_move},
	{0, NULL},
};

int spc_access_check(struct scsi_cmd *cmd)
{
	unsigned char op = cmd->scb[0];
	uint8_t bits;
	uint8_t pr_type;
	struct registration *reg;
	int conflict = 0;

	if (!cmd->dev->pr_holder)
		return 0;

	reg = lookup_registration_by_nexus(cmd->dev, cmd->it_nexus);

	if (reg && is_pr_holder(cmd->dev, reg))
		return 0;

	pr_type = cmd->dev->pr_holder->pr_type;
	bits = cmd->dev->dev_type_template.ops[op].pr_conflict_bits;

	if (pr_type == PR_TYPE_EXCLUSIVE_ACCESS)
		conflict = bits & PR_EA_FA;
	else if (pr_type == PR_TYPE_WRITE_EXCLUSIVE)
		conflict = bits & PR_WE_FA;
	else {
		if (reg)
			conflict = bits & PR_RR_FR;
		else {
			if (pr_type == PR_TYPE_WRITE_EXCLUSIVE_REGONLY ||
			    pr_type == PR_TYPE_WRITE_EXCLUSIVE_ALLREG)
				conflict = bits & PR_WE_FN;
			else
				conflict = bits & PR_EA_FN;
		}
	}

	return conflict;
}

/* Return the ASC and ASCQ of the sense data in the sense buffer. */
static uint16_t sense_buffer_asc(struct scsi_cmd *cmd)
{
	uint8_t *p = cmd->sense_buffer;

	if ((p[0] & 0x7f) == 0x72)
		return p[2] << 8 | p[3];
	return p[12] << 8 | p[13];
}

int spc_request_sense(int host_no, struct scsi_cmd *cmd)
{
	uint32_t alloc_len = cmd->scb[4];
	struct it_nexus_lu_info *itn_lu;

	/*
	 * Return a pending Unit Attention as parameter data with GOOD
	 * status, and clear it (SAM-4 5.14 e) B), SPC-4 6.39). If there is
	 * none, return NO SENSE.
	 */
	if (!ua_sense_del(cmd, 1)) {
		/*
		 * SAM-4 5.14 e) B): clear REPORTED LUNS DATA HAS CHANGED in
		 * all the LUs of the I_T nexus too.
		 */
		if (sense_buffer_asc(cmd) == ASC_REPORTED_LUNS_DATA_HAS_CHANGED)
			list_for_each_entry(itn_lu,
					    &cmd->it_nexus->itn_itl_info_list,
					    itn_itl_info_siblings)
				ua_sense_clear(itn_lu,
					ASC_REPORTED_LUNS_DATA_HAS_CHANGED);
	} else {
		sense_data_build(cmd, NO_SENSE, NO_ADDITIONAL_SENSE);
	}

	scsi_set_in_data(cmd, cmd->sense_buffer,
			 min_t(uint32_t, alloc_len, cmd->sense_len));

	/* reset sense buffer in cmnd */
	memset(cmd->sense_buffer, 0, sizeof(cmd->sense_buffer));
	cmd->sense_len = 0;

	return SAM_STAT_GOOD;
}

static struct mode_pg *alloc_mode_pg(uint8_t pcode, uint8_t subpcode,
				     uint16_t size)
{
	struct mode_pg *pg;

	pg = zalloc(sizeof(*pg) + size * 2);
	if (!pg)
		return NULL;

	pg->pcode = pcode;
	pg->subpcode = subpcode;
	pg->pcode_size = size;

	return pg;
}

/*
 * The MODE SENSE(6) header, one block descriptor and all mode pages
 * must fit in 255 bytes, the largest allocation length of MODE SENSE(6).
 * Then MODE SENSE can always return all mode pages.
 */
#define MODE_PAGES_MAX_LEN	(255 - 4 - BLOCK_DESCRIPTOR_LEN)

/*
 * Check a mode page before it is added. It replaces the page with the
 * same page code and subpage code, if there is one.
 */
static int check_mode_page(struct scsi_lu *lu, long pcode, long subpcode,
			   long size)
{
	struct mode_pg *pg, *old;
	long len;

	/* 3Fh and FFh mean all pages and all subpages in MODE SENSE. */
	if (pcode < 0 || pcode > 0x3e || subpcode < 0 || subpcode > 0xfe ||
	    size < 0 || size > MODE_PAGES_MAX_LEN)
		return -1;

	/* The PAGE LENGTH field of the page_0 format is one byte. */
	if (!subpcode && size > 0xff)
		return -1;

	old = find_mode_page(lu, pcode, subpcode);
	len = (subpcode ? 4 : 2) + size;
	list_for_each_entry(pg, &lu->mode_pages, mode_pg_siblings) {
		if (pg != old)
			len += mode_page_len(pg);
	}
	if (len > MODE_PAGES_MAX_LEN)
		return -1;

	return 0;
}

static tgtadm_err add_mode_page(struct scsi_lu *lu, char *p)
{
	tgtadm_err adm_err = TGTADM_SUCCESS;
	int i, tmp;
	long pcode, subpcode, size;
	uint8_t *data;
	struct mode_pg *pg;

	pcode = subpcode = i = size = 0;
	data = NULL;

	for (i = 0; p; i++) {
		switch (i) {
		case 0:
			pcode = strtol(p, NULL, 0);
			break;
		case 1:
			subpcode = strtol(p, NULL, 0);
			break;
		case 2:
			size = strtol(p, NULL, 0);

			if (check_mode_page(lu, pcode, subpcode, size)) {
				adm_err = TGTADM_INVALID_REQUEST;
				eprintf("Invalid mode page %ld (0x%02lx), "
					"size %ld\n", pcode, subpcode, size);
				goto exit;
			}

			pg = find_mode_page(lu, pcode, subpcode);
			if (pg) {
				list_del(&pg->mode_pg_siblings);
				free(pg);
			}

			pg = alloc_mode_pg(pcode, subpcode, size);
			if (!pg) {
				adm_err = TGTADM_NOMEM;
				goto exit;
			}

			list_add_tail(&pg->mode_pg_siblings, &lu->mode_pages);
			data = pg->mode_data;
			break;
		default:
			if (i < (size + 3)) {
				tmp = strtol(p, NULL, 0);
				if (tmp > UINT8_MAX)
					eprintf("Incorrect value %d "
						"Mode page %ld (0x%02lx), index: %d\n",
						tmp, pcode, subpcode, i - 3);
				data[i - 3] = (uint8_t)tmp;
			}
			break;
		}

		p = strchr(p, ':');
		if (p)
			p++;
	}

	if (i > size + 3) {
		adm_err = TGTADM_INVALID_REQUEST;
		eprintf("Mode Page %ld (0x%02lx): param_count %d > "
			"MODE PAGE size : %ld\n", pcode, subpcode, i, size + 3);
	}
exit:
	return adm_err;
}

void dump_cdb(struct scsi_cmd *cmd)
{
	uint8_t *cdb = cmd->scb;

	switch(cmd->scb_len) {
	case 6:
		dprintf("SCSI CMD: %02x %02x %02x %02x %02d %02x\n",
			cdb[0], cdb[1], cdb[2], cdb[3], cdb[4], cdb[5]);
		break;
	case 10:
		dprintf("SCSI CMD: %02x %02x %02x %02x %02d %02x\n"
				" %02x %02x %02x %02x",
			cdb[0], cdb[1], cdb[2], cdb[3], cdb[4], cdb[5],
			cdb[6], cdb[7], cdb[8], cdb[9]);
		break;
	case 12:
		dprintf("SCSI CMD: %02x %02x %02x %02x %02d %02x"
				" %02x %02x %02x %02x %02x %02x\n",
			cdb[0], cdb[1], cdb[2], cdb[3], cdb[4], cdb[5],
			cdb[6], cdb[7], cdb[8], cdb[9], cdb[10], cdb[11]);
		break;
	case 16:
		dprintf("SCSI CMD: %02x %02x %02x %02x %02d %02x"
				" %02x %02x %02x %02x %02x %02x"
				" %02x %02x %02x %02x\n",
			cdb[0], cdb[1], cdb[2], cdb[3], cdb[4], cdb[5],
			cdb[6], cdb[7], cdb[8], cdb[9], cdb[10], cdb[11],
			cdb[12], cdb[13], cdb[14], cdb[15]);
		break;
	}
}

int spc_illegal_op(int host_no, struct scsi_cmd *cmd)
{
	dump_cdb(cmd);
	scsi_set_in_resid_by_actual(cmd, 0);
	sense_data_build(cmd, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE);
	return SAM_STAT_CHECK_CONDITION;
}

enum {
	Opt_scsi_id, Opt_scsi_sn,
	Opt_vendor_id, Opt_product_id,
	Opt_product_rev, Opt_sense_format,
	Opt_lbppbe, Opt_la_lba,
	Opt_optimal_xfer_gran, Opt_optimal_xfer_len,
	Opt_removable, Opt_readonly, Opt_online,
	Opt_mode_page,
	Opt_path, Opt_bsopts,
	Opt_bsoflags, Opt_thinprovisioning,
	Opt_rotation_rate,
	Opt_err,
};

static match_table_t tokens = {
	{Opt_scsi_id, "scsi_id=%s"},
	{Opt_scsi_sn, "scsi_sn=%s"},
	{Opt_vendor_id, "vendor_id=%s"},
	{Opt_product_id, "product_id=%s"},
	{Opt_product_rev, "product_rev=%s"},
	{Opt_sense_format, "sense_format=%s"},
	{Opt_lbppbe, "lbppbe=%s"},
	{Opt_la_lba, "la_lba=%s"},
	{Opt_optimal_xfer_gran, "optimal_xfer_gran=%s"},
	{Opt_optimal_xfer_len, "optimal_xfer_len=%s"},
	{Opt_removable, "removable=%s"},
	{Opt_readonly, "readonly=%s"},
	{Opt_online, "online=%s"},
	{Opt_mode_page, "mode_page=%s"},
	{Opt_path, "path=%s"},
	{Opt_bsopts, "bsopts=%s"},
	{Opt_bsoflags, "bsoflags=%s"},
	{Opt_thinprovisioning, "thin_provisioning=%s"},
	{Opt_rotation_rate, "rotation_rate=%s"},
	{Opt_err, NULL},
};

tgtadm_err spc_lu_online(struct scsi_lu *lu)
{
	lu->attrs.online = 1;
	return TGTADM_SUCCESS;
}

tgtadm_err spc_lu_offline(struct scsi_lu *lu)
{
	if (lu_prevent_removal(lu))
		return TGTADM_PREVENT_REMOVAL;

	lu->attrs.online = 0;
	return TGTADM_SUCCESS;
}

tgtadm_err lu_config(struct scsi_lu *lu, char *params, match_fn_t *fn)
{
	tgtadm_err adm_err = TGTADM_SUCCESS;
	char *p;
	char buf[1024];
	struct lu_phy_attr *attrs;
	struct vpd **lu_vpd;

	attrs = &lu->attrs;
	lu_vpd = attrs->lu_vpd;

	if (params && !strncmp("targetOps", params, 9))
		params = params + 10;

	/* Stop at the first error, so later parameters cannot hide it. */
	while (!adm_err && (p = strsep(&params, ",")) != NULL) {
		substring_t args[MAX_OPT_ARGS];
		int token;

		if (!*p)
			continue;
		token = match_token(p, tokens, args);
		switch (token) {
		case Opt_scsi_id:
			match_strncpy(attrs->scsi_id, &args[0],
				      sizeof(attrs->scsi_id));
			lu_vpd[PCODE_OFFSET(0x83)]->vpd_update(lu, attrs->scsi_id);
			break;
		case Opt_scsi_sn:
			match_strncpy(attrs->scsi_sn, &args[0],
				      sizeof(attrs->scsi_sn));
			lu_vpd[PCODE_OFFSET(0x80)]->vpd_update(lu, attrs->scsi_sn);
			break;
		case Opt_vendor_id:
			match_strncpy(attrs->vendor_id, &args[0],
				      sizeof(attrs->vendor_id));
			break;
		case Opt_product_id:
			match_strncpy(attrs->product_id, &args[0],
				      sizeof(attrs->product_id));
			break;
		case Opt_product_rev:
			match_strncpy(attrs->product_rev, &args[0],
				      sizeof(attrs->product_rev));
			break;
		case Opt_sense_format:
			match_strncpy(buf, &args[0], sizeof(buf));
			attrs->sense_format = atoi(buf);
			break;
		case Opt_lbppbe:
			match_strncpy(buf, &args[0], sizeof(buf));
			attrs->lbppbe = atoi(buf);
			attrs->no_auto_lbppbe = 1;
			break;
		case Opt_la_lba:
			match_strncpy(buf, &args[0], sizeof(buf));
			attrs->la_lba = atoi(buf);
			break;
		case Opt_optimal_xfer_gran:
			match_strncpy(buf, &args[0], sizeof(buf));
			update_b0_opt_xfer_gran(lu, atoi(buf));
			break;
		case Opt_optimal_xfer_len:
			match_strncpy(buf, &args[0], sizeof(buf));
			update_b0_opt_xfer_len(lu, atoi(buf));
			break;
		case Opt_removable:
			match_strncpy(buf, &args[0], sizeof(buf));
			/*
			 * The medium of a non-removable LU cannot be taken
			 * out, so it must have one.
			 */
			if (!atoi(buf) && attrs->removable && !lu->bs_data) {
				eprintf("the LU has no medium\n");
				adm_err = TGTADM_INVALID_REQUEST;
				break;
			}
			if (atoi(buf) && lu->dev_type_template.not_removable) {
				eprintf("the LU cannot be removable\n");
				adm_err = TGTADM_INVALID_REQUEST;
				break;
			}
			attrs->removable = atoi(buf);
			break;
		case Opt_readonly:
			match_strncpy(buf, &args[0], sizeof(buf));
			/*
			 * The admin cannot make a logical unit writable
			 * when its backing store is open read-only.
			 */
			if (!atoi(buf) && !lu->backing_writable) {
				eprintf("the backing store is open read-only\n");
				adm_err = TGTADM_INVALID_REQUEST;
				break;
			}
			attrs->readonly = atoi(buf);
			break;
		case Opt_thinprovisioning:
			match_strncpy(buf, &args[0], sizeof(buf));
			if (atoi(buf) && !lu->bst->bs_thin_provisioning) {
				eprintf("%s backing store does not support"
					" thin provisioning\n",
					lu->bst->bs_name);
				adm_err = TGTADM_INVALID_REQUEST;
				break;
			}
			attrs->thinprovisioning = atoi(buf);
			/* update the provisioning vpd page */
			lu_vpd[PCODE_OFFSET(0xb0)]->vpd_update(lu, NULL);
			lu_vpd[PCODE_OFFSET(0xb2)]->vpd_update(lu, NULL);
			break;
		case Opt_rotation_rate:
			match_strncpy(buf, &args[0], sizeof(buf));
			attrs->rotation_rate = atoi(buf);
			/* update the characteristics vpd page */
			lu_vpd[PCODE_OFFSET(0xb1)]->vpd_update(lu, NULL);
			break;
		case Opt_online:
			match_strncpy(buf, &args[0], sizeof(buf));
			/*
			 * Open or close the tray. The disc stays the same,
			 * so do not call the device type operations, which
			 * set up a new disc.
			 */
			if (atoi(buf))
				adm_err = spc_lu_load(lu);
			else
				adm_err = spc_lu_offline(lu);
			break;
		case Opt_mode_page:
			match_strncpy(buf, &args[0], sizeof(buf));
			adm_err = add_mode_page(lu, buf);
			break;
		case Opt_path:
			match_strncpy(buf, &args[0], sizeof(buf));
			/*
			 * An initiator does not expect the medium of a
			 * non-removable LU to change.
			 */
			if (!attrs->removable) {
				eprintf("the medium of the LU is not removable\n");
				adm_err = TGTADM_INVALID_REQUEST;
				break;
			}
			adm_err = tgt_device_path_update(lu->tgt, lu, buf);
			break;
		default:
			adm_err = fn ? fn(lu, p) : TGTADM_INVALID_REQUEST;
		}
	}
	return adm_err;
}

tgtadm_err spc_lu_config(struct scsi_lu *lu, char *params)
{
	return lu_config(lu, params, NULL);
}

/* Set up a VPD page with the buffer data and register it in lu_vpd[]. */
static void init_vpd(struct scsi_lu *lu, uint8_t pcode, struct vpd *vpd,
		     uint8_t *data, uint16_t size,
		     void (*update)(struct scsi_lu *, void *))
{
	vpd->size = size;
	vpd->data = data;
	vpd->vpd_update = update;
	lu->attrs.lu_vpd[PCODE_OFFSET(pcode)] = vpd;
}

void spc_lu_init(struct scsi_lu *lu)
{
	struct vpd **lu_vpd = lu->attrs.lu_vpd;
	struct lu_vpd_pages *v = &lu->attrs.vpd_pages;
	struct target *tgt = lu->tgt;

	lu->attrs.device_type = lu->dev_type_template.type;
	lu->attrs.qualifier = 0x0;
	lu->attrs.thinprovisioning = 0;
	lu->attrs.removable = 0;
	lu->attrs.readonly = 0;
	lu->attrs.swp = 0;
	lu->attrs.sense_format = 0;

	snprintf(lu->attrs.vendor_id, sizeof(lu->attrs.vendor_id),
		 "%-s", VENDOR_ID);
	snprintf(lu->attrs.product_rev, sizeof(lu->attrs.product_rev),
		 "%s", "0001");
	snprintf(lu->attrs.scsi_id, sizeof(lu->attrs.scsi_id),
		 "IET     %04x%04" PRIx64, tgt->tid, lu->lun);
	snprintf(lu->attrs.scsi_sn, sizeof(lu->attrs.scsi_sn),
		 "beaf%d%" PRIu64, tgt->tid, lu->lun);
	lu->attrs.numeric_id = tgt->tid;
	lu->attrs.numeric_id <<= 32;
	lu->attrs.numeric_id |= lu->lun;

	init_vpd(lu, 0x80, &v->pg80, v->pg80_data, sizeof(v->pg80_data),
		 update_vpd_80);
	init_vpd(lu, 0x83, &v->pg83, v->pg83_data, sizeof(v->pg83_data),
		 update_vpd_83);
	init_vpd(lu, 0xb0, &v->pgb0, v->pgb0_data, sizeof(v->pgb0_data),
		 update_vpd_b0);
	/* BLOCK DEVICE CHARACTERISTICS */
	init_vpd(lu, 0xb1, &v->pgb1, v->pgb1_data, sizeof(v->pgb1_data),
		 update_vpd_b1);
	/* LOGICAL BLOCK PROVISIONING */
	init_vpd(lu, 0xb2, &v->pgb2, v->pgb2_data, sizeof(v->pgb2_data),
		 update_vpd_b2);

	lu_vpd[PCODE_OFFSET(0x80)]->vpd_update(lu, lu->attrs.scsi_sn);
	lu_vpd[PCODE_OFFSET(0x83)]->vpd_update(lu, lu->attrs.scsi_id);
	lu_vpd[PCODE_OFFSET(0xb0)]->vpd_update(lu, NULL);
	lu_vpd[PCODE_OFFSET(0xb1)]->vpd_update(lu, NULL);
	lu_vpd[PCODE_OFFSET(0xb2)]->vpd_update(lu, NULL);

	lu->dev_type_template.lu_offline(lu);
}

/*
 * Add the mode pages in order. On failure, free all mode pages of the
 * logical unit and return the error.
 */
tgtadm_err spc_add_mode_pages(struct scsi_lu *lu, char *const *pages, int nr)
{
	tgtadm_err adm_err;
	int i;

	for (i = 0; i < nr; i++) {
		adm_err = add_mode_page(lu, pages[i]);
		if (adm_err) {
			spc_lu_exit(lu);
			return adm_err;
		}
	}
	return TGTADM_SUCCESS;
}

void spc_lu_exit(struct scsi_lu *lu)
{
	while (!list_empty(&lu->mode_pages)) {
		struct mode_pg *pg;
		pg = list_first_entry(&lu->mode_pages,
				       struct mode_pg,
				       mode_pg_siblings);
		list_del(&pg->mode_pg_siblings);
		free(pg);
	}
}
