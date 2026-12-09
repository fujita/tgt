/*
 * Unit tests for the SCSI command handlers.
 *
 * Each test sends commands through target_cmd_queue() to an LU of one
 * device type and checks the status, the sense data, the data in the
 * read buffer, and the transfer length and residual that a transport
 * would use to build its reply.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#include "list.h"
#include "util.h"
#include "tgtd.h"
#include "scsi.h"
#include "harness.h"
#include "unit.h"

#define DISK_TID	1
#define TAPE_TID	2
#define MMC_TID		3
#define LUN		1

#define DISK_BLOCKS	2048
#define WRITE_LBA	1024

static char *disk_image, *tape_image, *mmc_image;

static uint32_t transfer_len(struct unit_cmd *cmd)
{
	return scsi_get_in_transfer_len(&cmd->scmd);
}

static int32_t resid(struct unit_cmd *cmd)
{
	return scsi_get_in_resid(&cmd->scmd);
}

static uint32_t out_transfer_len(struct unit_cmd *cmd)
{
	return scsi_get_out_transfer_len(&cmd->scmd);
}

static int32_t out_resid(struct unit_cmd *cmd)
{
	return scsi_get_out_resid(&cmd->scmd);
}

/*
 * Return 1 if the bytes [from, transfer length) of the reply are zero,
 * that is, the reply does not send data left in the buffer from before.
 */
static int zero_from(struct unit_cmd *cmd, uint32_t from)
{
	uint32_t i;

	for (i = from; i < transfer_len(cmd); i++)
		if (cmd->in[i])
			return 0;
	return 1;
}

static struct unit_cmd *run_read(int tid, const uint8_t *cdb, int len,
				 uint32_t in_len)
{
	return unit_cmd_run(tid, LUN, cdb, len, in_len, NULL, 0);
}

static struct unit_cmd *run_write(int tid, const uint8_t *cdb, int len,
				  const void *data, uint32_t data_len)
{
	return unit_cmd_run(tid, LUN, cdb, len, 0, data, data_len);
}

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static uint32_t get_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static void cdb_rw10(uint8_t *cdb, uint8_t op, uint32_t lba, uint16_t blocks)
{
	memset(cdb, 0, 10);
	cdb[0] = op;
	put_be32(cdb + 2, lba);
	put_be16(cdb + 7, blocks);
}

/* Helpers called directly, without a command queue */

/*
 * Call scsi_set_in_data() with 16 bytes of data and a read buffer of
 * edtl bytes. The buffer is allocated with its exact size, so that
 * AddressSanitizer catches a write past the EDTL.
 */
static void check_set_in_data(uint32_t edtl)
{
	struct scsi_cmd scmd;
	uint8_t data[16], *buf = NULL;
	uint32_t i, n = edtl < sizeof(data) ? edtl : sizeof(data);

	for (i = 0; i < sizeof(data); i++)
		data[i] = i + 1;

	memset(&scmd, 0, sizeof(scmd));
	if (edtl) {
		buf = malloc(edtl);
		memset(buf, UNIT_STALE_BYTE, edtl);
	}
	scsi_set_in_buffer(&scmd, buf);
	scsi_set_in_edtl(&scmd, edtl);

	scsi_set_in_data(&scmd, data, sizeof(data));

	CHECK_EQ(scsi_get_in_transfer_len(&scmd), n);
	CHECK_EQ(scsi_get_in_resid(&scmd), (int32_t)(edtl - sizeof(data)));
	if (n)
		CHECK(!memcmp(buf, data, n));
	for (i = n; i < edtl; i++)
		CHECK_EQ(buf[i], UNIT_STALE_BYTE);
	free(buf);
}

static void test_set_in_data(void)
{
	check_set_in_data(32);		/* underflow */
	check_set_in_data(16);
	check_set_in_data(8);		/* overflow */
	check_set_in_data(0);		/* no read buffer */
}

/* SPC commands on a disk LU */

static void test_unit_attention(void)
{
	uint8_t tur[6] = {0};
	struct unit_cmd *cmd;
	char params[256];

	/* A new I_T nexus gets a power on Unit Attention. */
	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(9));
	REQUIRE(!unit_lu_create(9, LUN, TYPE_DISK, params));
	REQUIRE(!unit_nexus_create(9));

	cmd = unit_cmd_run(9, LUN, tur, 6, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), UNIT_ATTENTION);
	CHECK_EQ(unit_sense_asc(cmd), 0x29);
	unit_cmd_free(cmd);

	cmd = unit_cmd_run(9, LUN, tur, 6, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	unit_target_destroy(9);
}

static void test_tur_with_read_buffer(void)
{
	uint8_t tur[6] = {0};
	struct unit_cmd *cmd;

	/* No data to return, but the initiator sent a read buffer. */
	cmd = run_read(DISK_TID, tur, 6, 4096);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(zero_from(cmd, 0));
	unit_cmd_free(cmd);
}

static void test_inquiry(void)
{
	uint8_t cdb[6] = {INQUIRY, 0, 0, 0, 96, 0};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 6, 96);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[0] & 0x1f, TYPE_DISK);
	CHECK_EQ(transfer_len(cmd), cmd->in[4] + 5);
	CHECK_EQ(resid(cmd), 96 - transfer_len(cmd));
	CHECK(!memcmp(cmd->in + 8, "IET     ", 8));
	unit_cmd_free(cmd);
}

static void test_inquiry_short_allocation_length(void)
{
	uint8_t cdb[6] = {INQUIRY, 0, 0, 0, 8, 0};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 6, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* buffer larger than the allocation length */
	cmd = run_read(DISK_TID, cdb, 6, 96);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), 88);
	unit_cmd_free(cmd);
}

static void test_inquiry_short_edtl(void)
{
	uint8_t cdb[6] = {INQUIRY, 0, 0, 0, 96, 0};
	struct unit_cmd *cmd;
	uint32_t len;

	cmd = run_read(DISK_TID, cdb, 6, 96);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	len = transfer_len(cmd);
	unit_cmd_free(cmd);

	/*
	 * The allocation length is larger than the EDTL. The reply does
	 * not fit in the EDTL: overflow.
	 */
	cmd = run_read(DISK_TID, cdb, 6, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), -(int32_t)(len - 8));
	CHECK_EQ(cmd->in[0] & 0x1f, TYPE_DISK);
	/* The additional length is not truncated. */
	CHECK_EQ(cmd->in[4] + 5, len);
	unit_cmd_free(cmd);

	/* The reply fits in the EDTL exactly. */
	cmd = run_read(DISK_TID, cdb, 6, len);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 6, len + 14);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 14);
	unit_cmd_free(cmd);
}

static void test_inquiry_vpd(void)
{
	uint8_t cdb[6] = {INQUIRY, 1, 0x80, 0, 255, 0};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 6, 255);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[1], 0x80);
	CHECK_EQ(transfer_len(cmd), (cmd->in[2] << 8 | cmd->in[3]) + 4);
	CHECK_EQ(resid(cmd), 255 - transfer_len(cmd));
	unit_cmd_free(cmd);
}

static void test_report_luns(void)
{
	uint8_t cdb[12] = {REPORT_LUNS};
	struct unit_cmd *cmd;

	put_be32(cdb + 6, 4096);
	cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 4096, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	/* LUN 0 and LUN 1 */
	CHECK_EQ(get_be32(cmd->in), 16);
	CHECK_EQ(transfer_len(cmd), 24);
	CHECK_EQ(resid(cmd), 4096 - 24);
	CHECK_EQ(cmd->in[17], LUN);
	unit_cmd_free(cmd);
}

static void test_report_luns_small_alloc(void)
{
	static const uint32_t allocs[] = {0, 4, 8, 12, 15};
	uint8_t cdb[12] = {REPORT_LUNS};
	struct unit_cmd *cmd;
	unsigned int i;

	/*
	 * An allocation length smaller than 16 is not an error. The reply
	 * is truncated to the allocation length.
	 */
	for (i = 0; i < ARRAY_SIZE(allocs); i++) {
		put_be32(cdb + 6, allocs[i]);
		cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 4096, NULL, 0);
		CHECK_EQ(cmd->result, SAM_STAT_GOOD);
		CHECK_EQ(transfer_len(cmd), allocs[i]);
		CHECK_EQ(resid(cmd), 4096 - allocs[i]);
		/* The LUN list length is not truncated. */
		if (allocs[i] >= 4)
			CHECK_EQ(get_be32(cmd->in), 16);
		unit_cmd_free(cmd);
	}
}

static void test_report_luns_short_edtl(void)
{
	uint8_t cdb[12] = {REPORT_LUNS};
	struct unit_cmd *cmd;

	/*
	 * The allocation length is larger than the EDTL. The 24 bytes of
	 * the reply (LUN 0 and LUN 1) do not fit in the EDTL: overflow.
	 */
	put_be32(cdb + 6, 4096);
	cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 16, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 16);
	CHECK_EQ(resid(cmd), -8);
	/* The LUN list length is not truncated. */
	CHECK_EQ(get_be32(cmd->in), 16);
	unit_cmd_free(cmd);

	/* The reply fits in the EDTL exactly. */
	cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 24, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 24);
	CHECK_EQ(resid(cmd), 0);
	CHECK_EQ(cmd->in[17], LUN);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 38, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 24);
	CHECK_EQ(resid(cmd), 14);
	unit_cmd_free(cmd);

	/* The allocation length has room for one of the two LUNs. */
	put_be32(cdb + 6, 16);
	cmd = unit_cmd_run(DISK_TID, 0, cdb, 12, 4096, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 16);
	CHECK_EQ(resid(cmd), 4096 - 16);
	CHECK_EQ(get_be32(cmd->in), 16);
	unit_cmd_free(cmd);
}

static void rsoc_cdb(uint8_t *cdb, uint8_t options, uint8_t opcode,
		     uint32_t alloc_len)
{
	memset(cdb, 0, 12);
	cdb[0] = MAINT_PROTOCOL_IN;
	cdb[1] = MPI_REPORT_SUPPORTED_OPCODES;
	cdb[2] = options;
	cdb[3] = opcode;
	put_be32(cdb + 6, alloc_len);
}

static void test_report_opcodes(void)
{
	uint8_t cdb[12];
	struct unit_cmd *cmd;
	uint32_t i, len;
	int found = 0;

	/* all commands */
	rsoc_cdb(cdb, 0, 0, 4096);
	cmd = run_read(DISK_TID, cdb, 12, 4096);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	len = transfer_len(cmd);
	CHECK_EQ(get_be32(cmd->in) + 4, len);
	CHECK_EQ(resid(cmd), 4096 - len);
	for (i = 4; i + 8 <= len; i += 8)
		if (cmd->in[i] == READ_10 && cmd->in[i + 7] == 10)
			found = 1;
	CHECK(found);
	unit_cmd_free(cmd);

	/* all commands with the command timeouts descriptors */
	rsoc_cdb(cdb, 0x80, 0, 4096);
	cmd = run_read(DISK_TID, cdb, 12, 4096);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(get_be32(cmd->in) + 4, transfer_len(cmd));
	CHECK_EQ((transfer_len(cmd) - 4) % 20, 0);
	CHECK_EQ(transfer_len(cmd) - 4, (len - 4) / 8 * 20);
	CHECK_EQ(cmd->in[4 + 5] & 0x02, 0x02);
	CHECK_EQ(cmd->in[4 + 9], 0x0a);
	unit_cmd_free(cmd);

	/* one command: READ(10) is supported, its CDB is 10 bytes */
	rsoc_cdb(cdb, 1, READ_10, 64);
	cmd = run_read(DISK_TID, cdb, 12, 64);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[1] & 0x07, 0x03);
	CHECK_EQ(cmd->in[3], 10);
	CHECK_EQ(transfer_len(cmd), 4 + 10);
	CHECK_EQ(cmd->in[4], READ_10);
	unit_cmd_free(cmd);
}

static void test_report_opcodes_short_edtl(void)
{
	uint8_t cdb[12];
	struct unit_cmd *cmd;
	uint32_t len;

	rsoc_cdb(cdb, 0, 0, 4096);
	cmd = run_read(DISK_TID, cdb, 12, 4096);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	len = transfer_len(cmd);
	unit_cmd_free(cmd);

	/*
	 * The allocation length is larger than the EDTL. The reply does
	 * not fit in the EDTL: overflow.
	 */
	cmd = run_read(DISK_TID, cdb, 12, 12);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 12);
	CHECK_EQ(resid(cmd), -(int32_t)(len - 12));
	/* The command data length is not truncated. */
	CHECK_EQ(get_be32(cmd->in) + 4, len);
	unit_cmd_free(cmd);

	/* The reply fits in the EDTL exactly. */
	cmd = run_read(DISK_TID, cdb, 12, len);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 12, len + 14);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 14);
	unit_cmd_free(cmd);

	/* one command, the allocation length larger than the EDTL */
	rsoc_cdb(cdb, 1, READ_10, 64);
	cmd = run_read(DISK_TID, cdb, 12, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), -10);
	unit_cmd_free(cmd);
}

static void pr_in_cdb(uint8_t *cdb, uint8_t sa, uint16_t alloc_len)
{
	memset(cdb, 0, 10);
	cdb[0] = PERSISTENT_RESERVE_IN;
	cdb[1] = sa;
	put_be16(cdb + 7, alloc_len);
}

/* Register or, with key 0, unregister the I_T nexus of the test. */
static void pr_register(uint64_t old_key, uint64_t new_key)
{
	uint8_t cdb[10] = {PERSISTENT_RESERVE_OUT, PR_OUT_REGISTER};
	uint8_t data[24] = {0};
	struct unit_cmd *cmd;
	int i;

	for (i = 0; i < 8; i++) {
		data[i] = old_key >> (56 - i * 8);
		data[8 + i] = new_key >> (56 - i * 8);
	}
	put_be32(cdb + 5, sizeof(data));
	cmd = run_write(DISK_TID, cdb, 10, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);
}

static void test_pr_in_short_edtl(void)
{
	uint8_t cdb[10];
	struct unit_cmd *cmd;

	pr_register(0, 0x1122334455667788ULL);

	/*
	 * READ KEYS: the 8-byte header and one key. The allocation
	 * length is larger than the EDTL. The reply does not fit in the
	 * EDTL: overflow.
	 */
	pr_in_cdb(cdb, PR_IN_READ_KEYS, 4096);
	cmd = run_read(DISK_TID, cdb, 10, 12);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 12);
	CHECK_EQ(resid(cmd), -4);
	/* The additional length is not truncated. */
	CHECK_EQ(get_be32(cmd->in + 4), 8);
	CHECK_EQ(get_be32(cmd->in + 8), 0x11223344);
	unit_cmd_free(cmd);

	/* The reply fits in the EDTL exactly. */
	cmd = run_read(DISK_TID, cdb, 10, 16);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 16);
	CHECK_EQ(resid(cmd), 0);
	CHECK_EQ(get_be32(cmd->in + 12), 0x55667788);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 10, 30);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 16);
	CHECK_EQ(resid(cmd), 14);
	unit_cmd_free(cmd);

	/* READ RESERVATION: no reservation, an 8-byte reply */
	pr_in_cdb(cdb, PR_IN_READ_RESERVATION, 4096);
	cmd = run_read(DISK_TID, cdb, 10, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), -4);
	unit_cmd_free(cmd);

	/* REPORT CAPABILITIES: an 8-byte reply */
	pr_in_cdb(cdb, PR_IN_REPORT_CAPABILITIES, 4096);
	cmd = run_read(DISK_TID, cdb, 10, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), -4);
	CHECK_EQ(cmd->in[1], 8);
	unit_cmd_free(cmd);

	pr_register(0x1122334455667788ULL, 0);
}

static void test_request_sense(void)
{
	uint8_t cdb[6] = {REQUEST_SENSE, 0, 0, 0, 252, 0};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 6, 252);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 18);
	CHECK_EQ(cmd->in[0], 0x70);
	CHECK_EQ(cmd->in[2] & 0x0f, NO_SENSE);
	unit_cmd_free(cmd);
}

static void test_request_sense_ua(void)
{
	uint8_t cdb[6] = {REQUEST_SENSE, 0, 0, 0, 252, 0};
	uint8_t tur[6] = {TEST_UNIT_READY};
	struct unit_cmd *cmd;
	char params[256];

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(12));
	REQUIRE(!unit_lu_create(12, LUN, TYPE_DISK, params));
	REQUIRE(!unit_nexus_create(12));

	/*
	 * REQUEST SENSE returns the power on Unit Attention as parameter
	 * data with GOOD status, and clears it.
	 */
	cmd = unit_cmd_run(12, LUN, cdb, 6, 252, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 18);
	CHECK_EQ(cmd->in[2] & 0x0f, UNIT_ATTENTION);
	CHECK_EQ(cmd->in[12], 0x29);
	unit_cmd_free(cmd);

	cmd = unit_cmd_run(12, LUN, cdb, 6, 252, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[2] & 0x0f, NO_SENSE);
	unit_cmd_free(cmd);

	cmd = unit_cmd_run(12, LUN, tur, 6, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	/* Clear the power on Unit Attention of LUN 0. */
	cmd = unit_cmd_run(12, 0, cdb, 6, 252, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[2] & 0x0f, UNIT_ATTENTION);
	unit_cmd_free(cmd);

	/*
	 * A new LU gives REPORTED LUNS DATA HAS CHANGED to all LUs of the
	 * I_T nexus. REQUEST SENSE to one LU clears it in all of them.
	 */
	REQUIRE(!unit_lu_create(12, LUN + 1, TYPE_DISK, params));
	cmd = unit_cmd_run(12, LUN, cdb, 6, 252, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[2] & 0x0f, UNIT_ATTENTION);
	CHECK_EQ(cmd->in[12], 0x3f);
	CHECK_EQ(cmd->in[13], 0x0e);
	unit_cmd_free(cmd);

	cmd = unit_cmd_run(12, 0, tur, 6, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	unit_target_destroy(12);
}

static void test_request_sense_short_edtl(void)
{
	uint8_t cdb[6] = {REQUEST_SENSE, 0, 0, 0, 252, 0};
	struct unit_cmd *cmd;

	/*
	 * The allocation length is larger than the EDTL. The 18 bytes of
	 * sense data do not fit in the EDTL: overflow.
	 */
	cmd = run_read(DISK_TID, cdb, 6, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), -10);
	/* The additional sense length is not truncated. */
	CHECK_EQ(cmd->in[7], 10);
	unit_cmd_free(cmd);

	/* The sense data fits in the EDTL exactly. */
	cmd = run_read(DISK_TID, cdb, 6, 18);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 18);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* The allocation length is smaller than the sense data. */
	cdb[4] = 8;
	cmd = run_read(DISK_TID, cdb, 6, 252);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), 244);
	unit_cmd_free(cmd);
}

static void test_mode_sense(void)
{
	uint8_t cdb[6] = {MODE_SENSE, 0, 0x3f, 0, 255, 0};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 6, 255);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), cmd->in[0] + 1);
	CHECK_EQ(resid(cmd), 255 - transfer_len(cmd));
	unit_cmd_free(cmd);

	cdb[4] = 4;
	cmd = run_read(DISK_TID, cdb, 6, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);
}

static void test_mode_page_limit(void)
{
	uint8_t cdb[6] = {MODE_SENSE, 0, 0x3f, 0, 255, 0};
	struct unit_cmd *cmd;
	char params[256];
	uint32_t len, room;

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(11));
	REQUIRE(!unit_lu_create(11, LUN, TYPE_DISK, params));
	REQUIRE(!unit_nexus_create(11));

	/* Clear the power on Unit Attention. */
	cmd = unit_cmd_run(11, LUN, cdb, 6, 255, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	unit_cmd_free(cmd);

	cmd = unit_cmd_run(11, LUN, cdb, 6, 255, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	len = transfer_len(cmd);
	unit_cmd_free(cmd);

	/*
	 * All mode pages must fit in a MODE SENSE(6) reply of 255 bytes. A
	 * page one byte too large is rejected. room - 2 is the size of a
	 * page that fits exactly (2 bytes for the page header).
	 */
	room = 255 - len;
	snprintf(params, sizeof(params), "mode_page=0x20:0:%u:7", room - 1);
	CHECK(unit_lu_update(11, LUN, params));
	snprintf(params, sizeof(params), "mode_page=0x20:0:%u:7", room - 2);
	CHECK(!unit_lu_update(11, LUN, params));

	cmd = unit_cmd_run(11, LUN, cdb, 6, 255, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 255);
	CHECK_EQ(cmd->in[0], 254);
	unit_cmd_free(cmd);

	/* Replace the page: the old page is not counted. */
	snprintf(params, sizeof(params), "mode_page=0x20:0:%u:8", room - 2);
	CHECK(!unit_lu_update(11, LUN, params));
	/* A rejected page does not remove the old one. */
	snprintf(params, sizeof(params), "mode_page=0x20:0:%u:9", room - 1);
	CHECK(unit_lu_update(11, LUN, params));
	cdb[2] = 0x20;
	cmd = unit_cmd_run(11, LUN, cdb, 6, 255, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(cmd->in[13], room - 2);
	CHECK_EQ(cmd->in[14], 8);
	unit_cmd_free(cmd);

	/*
	 * Page code 3Fh, subpage code FFh, a negative size, and a page_0
	 * page longer than its one-byte PAGE LENGTH field are rejected.
	 */
	CHECK(unit_lu_update(11, LUN, "mode_page=0x3f:0:2"));
	CHECK(unit_lu_update(11, LUN, "mode_page=0x21:0xff:2"));
	CHECK(unit_lu_update(11, LUN, "mode_page=0x21:0:256"));
	CHECK(unit_lu_update(11, LUN, "mode_page=0x21:0:-1"));

	unit_target_destroy(11);
}

static void test_mode_sense_short_edtl(void)
{
	uint8_t cdb[6] = {MODE_SENSE, 0, 0x3f, 0, 255, 0};
	uint8_t cdb10[10] = {MODE_SENSE_10, 0, 0x3f, 0, 0, 0, 0, 0x10, 0, 0};
	struct unit_cmd *cmd;
	uint32_t len;

	cmd = run_read(DISK_TID, cdb, 6, 255);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	len = transfer_len(cmd);
	unit_cmd_free(cmd);

	/*
	 * The allocation length is larger than the EDTL. The reply does
	 * not fit in the EDTL: overflow.
	 */
	cmd = run_read(DISK_TID, cdb, 6, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), -(int32_t)(len - 8));
	/* The mode data length is not truncated. */
	CHECK_EQ(cmd->in[0] + 1, len);
	/* DPOFUA in the device-specific parameter */
	CHECK_EQ(cmd->in[2], 0x10);
	CHECK_EQ(cmd->in[3], 8);
	unit_cmd_free(cmd);

	/* The reply fits in the EDTL exactly. */
	cmd = run_read(DISK_TID, cdb, 6, len);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 6, len + 14);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), len);
	CHECK_EQ(resid(cmd), 14);
	unit_cmd_free(cmd);

	/* MODE SENSE(10) with an allocation length of 4096 */
	cmd = run_read(DISK_TID, cdb10, 10, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), -(int32_t)(len + 4 - 8));
	CHECK_EQ((cmd->in[0] << 8 | cmd->in[1]) + 2, len + 4);
	CHECK_EQ(cmd->in[3], 0x10);
	unit_cmd_free(cmd);

	/* The allocation length ends before the device-specific parameter. */
	cdb[4] = 2;
	cmd = run_read(DISK_TID, cdb, 6, 255);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 2);
	CHECK_EQ(resid(cmd), 253);
	unit_cmd_free(cmd);
}

/* SBC commands */

static void test_read_capacity(void)
{
	uint8_t cdb[10] = {READ_CAPACITY};
	struct unit_cmd *cmd;

	cmd = run_read(DISK_TID, cdb, 10, 8);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(get_be32(cmd->in), DISK_BLOCKS - 1);
	CHECK_EQ(get_be32(cmd->in + 4), 512);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);
}

static int lu_lbpme(int tid, uint64_t lun)
{
	uint8_t cdb[16] = {SERVICE_ACTION_IN, SAI_READ_CAPACITY_16};
	struct unit_cmd *cmd;
	int lbpme;

	cdb[13] = 32;
	cmd = unit_cmd_run(tid, lun, cdb, 16, 32, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	lbpme = cmd->in[14] & 0x80;
	unit_cmd_free(cmd);
	return lbpme;
}

static void test_thin_provisioning_backing_store(void)
{
	char params[256];

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(13));
	REQUIRE(!unit_lu_create(13, LUN, TYPE_DISK, params));
	REQUIRE(!unit_lu_create(13, LUN + 1, TYPE_DISK,
				"path=/dev/null,bstype=null"));
	REQUIRE(!unit_nexus_create(13));
	unit_clear_ua(13, LUN);
	unit_clear_ua(13, LUN + 1);

	/* Only the rdwr backing store supports thin provisioning. */
	CHECK(unit_lu_update(13, LUN + 1, "thin_provisioning=1"));
	CHECK_EQ(lu_lbpme(13, LUN + 1), 0);
	CHECK(!unit_lu_update(13, LUN + 1, "thin_provisioning=0"));

	CHECK(!unit_lu_update(13, LUN, "thin_provisioning=1"));
	CHECK_EQ(lu_lbpme(13, LUN), 0x80);
}

/*
 * The backing store must not be closed while the logical unit has a
 * command in progress. Fake one with the active command count.
 */
static void test_close_with_active_cmd(void)
{
	struct scsi_lu *lu;
	char params[256];

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(17));
	REQUIRE(!unit_lu_create(17, LUN, TYPE_DISK, params));
	lu = container_of(lu_attr_lookup(17, LUN), struct scsi_lu, attrs);
	snprintf(params, sizeof(params), "path=%s", disk_image);

	/* Change the path. Only a removable LU can do it. */
	CHECK(!unit_lu_update(17, LUN, "removable=1"));
	CHECK(!unit_lu_update(17, LUN, "online=0"));
	lu->cmd_queue.active_cmd++;
	CHECK_EQ(unit_lu_update(17, LUN, params), TGTADM_LUN_ACTIVE);
	CHECK(lu->bs_data != NULL);
	lu->cmd_queue.active_cmd--;
	CHECK(!unit_lu_update(17, LUN, params));

	/* Unload the media. */
	lu->cmd_queue.active_cmd++;
	CHECK_EQ(dtd_check_removable(17, LUN), TGTADM_LUN_ACTIVE);
	CHECK_EQ(dtd_load_unload(17, LUN, 0, NULL), TGTADM_LUN_ACTIVE);
	CHECK(lu->bs_data != NULL);
	lu->cmd_queue.active_cmd--;
	CHECK(!dtd_check_removable(17, LUN));
	CHECK(!dtd_load_unload(17, LUN, 0, NULL));
	CHECK(lu->bs_data == NULL);
}

static void test_unmap(void)
{
	uint8_t cdb[10] = {UNMAP}, params[24] = {0}, expect[512], zero[512];
	struct unit_cmd *cmd;
	char *image, buf[256];
	int i;

	image = unit_make_disk_image(64 * 512);
	snprintf(buf, sizeof(buf), "path=%s,bstype=rdwr", image);
	REQUIRE(!unit_target_create(14));
	REQUIRE(!unit_lu_create(14, LUN, TYPE_DISK, buf));
	REQUIRE(!unit_lu_update(14, LUN, "thin_provisioning=1"));
	REQUIRE(!unit_nexus_create(14));
	unit_clear_ua(14, LUN);

	/* Unmap the blocks 8 to 15. */
	put_unaligned_be16(sizeof(params), &cdb[7]);
	put_unaligned_be16(22, &params[0]);
	put_unaligned_be16(16, &params[2]);
	put_unaligned_be64(8, &params[8]);
	put_unaligned_be32(8, &params[16]);
	cmd = unit_cmd_run(14, LUN, cdb, 10, 0, params, sizeof(params));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(out_transfer_len(cmd), sizeof(params));
	CHECK_EQ(out_resid(cmd), 0);
	CHECK_EQ(cmd->scmd.sense_len, 0);
	unit_cmd_free(cmd);

	/* LBPRZ is set, so the unmapped blocks read as zeros. */
	memset(zero, 0, sizeof(zero));
	for (i = 7; i <= 16; i++) {
		uint8_t rcdb[10];

		cdb_rw10(rcdb, READ_10, i, 1);
		cmd = unit_cmd_run(14, LUN, rcdb, 10, 512, NULL, 0);
		CHECK_EQ(cmd->result, SAM_STAT_GOOD);
		unit_lba_pattern(expect, i, 1);
		CHECK(!memcmp(cmd->in, (i == 7 || i == 16) ? expect : zero,
			      512));
		unit_cmd_free(cmd);
	}

	unit_target_destroy(14);
	unit_remove_image(image);
}

/*
 * A sparse image of size bytes. Only nr chunks of 8 blocks have data,
 * at the blocks first, first + step, first + 2 * step, ...; the rest
 * are holes.
 */
static char *make_sparse_image(uint64_t size, uint64_t first,
			       uint64_t step, int nr)
{
	char *path = strdup("/tmp/tgt-unit-sparse-XXXXXX");
	uint8_t buf[8 * 512];
	uint64_t lba;
	int fd, i;

	fd = mkstemp(path);
	if (fd < 0 || ftruncate(fd, size)) {
		perror("sparse image");
		exit(1);
	}
	for (i = 0; i < nr; i++) {
		lba = first + step * i;
		unit_lba_pattern(buf, lba, 8);
		if (pwrite(fd, buf, sizeof(buf), lba * 512) != sizeof(buf)) {
			perror("pwrite");
			exit(1);
		}
	}
	close(fd);
	return path;
}

/* Check the GET LBA STATUS reply against n (lba, blocks, status). */
static struct unit_cmd *run_lba_status(int tid, uint64_t lun, uint64_t lba,
				       uint32_t alloc_len, uint32_t edtl)
{
	uint8_t cdb[16] = {SERVICE_ACTION_IN, SAI_GET_LBA_STATUS};

	put_unaligned_be64(lba, &cdb[2]);
	put_unaligned_be32(alloc_len, &cdb[10]);
	return unit_cmd_run(tid, lun, cdb, 16, edtl, NULL, 0);
}

static void check_lba_status(int tid, uint64_t lun, uint64_t lba,
			     const uint64_t (*expect)[3], int n)
{
	struct unit_cmd *cmd;
	uint8_t *d;
	int i;

	cmd = run_lba_status(tid, lun, lba, 8192, 8192);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8 + 16 * n);
	CHECK_EQ(get_be32(cmd->in), 4 + 16 * n);
	for (i = 0; i < n; i++) {
		d = cmd->in + 8 + 16 * i;
		CHECK_EQ(get_unaligned_be64(d), expect[i][0]);
		CHECK_EQ(get_be32(d + 8), expect[i][1]);
		CHECK_EQ(d[12], expect[i][2]);
	}
	unit_cmd_free(cmd);
}

static void test_get_lba_status(void)
{
	const uint64_t nr = 8192, huge = (1ULL << 32) + 2048;
	const uint64_t thin[][3] = {
		{0, 64, 1}, {64, 8, 0}, {72, 56, 1}, {128, 8, 0},
		{136, nr - 136, 1},
	};
	const uint64_t full[][3] = {{100, nr - 100, 0}};
	const uint64_t capped[][3] = {{0, 0xffffffff, 0}};
	const uint64_t tail[][3] = {{huge - 10, 10, 0}};
	/* NUMBER OF LOGICAL BLOCKS is four bytes: the last hole is split. */
	const uint64_t split[][3] = {
		{0, 64, 1}, {64, 8, 0}, {72, 56, 1}, {128, 8, 0},
		{136, 0xffffffff, 1},
		{136 + 0xffffffffULL, huge - 136 - 0xffffffffULL, 1},
	};
	char *image, *huge_image, buf[256];
	struct unit_cmd *cmd;

	image = make_sparse_image(nr * 512, 64, 64, 2);
	huge_image = make_sparse_image(huge * 512, 64, 64, 2);
	REQUIRE(!unit_target_create(15));
	snprintf(buf, sizeof(buf), "path=%s,bstype=rdwr", image);
	REQUIRE(!unit_lu_create(15, LUN, TYPE_DISK, buf));
	snprintf(buf, sizeof(buf), "path=%s,bstype=rdwr", huge_image);
	REQUIRE(!unit_lu_create(15, LUN + 1, TYPE_DISK, buf));
	REQUIRE(!unit_nexus_create(15));
	unit_clear_ua(15, LUN);
	unit_clear_ua(15, LUN + 1);

	/* Thin provisioned: the holes are deallocated. */
	REQUIRE(!unit_lu_update(15, LUN, "thin_provisioning=1"));
	check_lba_status(15, LUN, 0, thin, 5);

	/* An allocation length of 0 is not an error. */
	cmd = run_lba_status(15, LUN, 0, 0, 64);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 0);
	unit_cmd_free(cmd);

	/* The header is not changed when the reply is cut. */
	cmd = run_lba_status(15, LUN, 0, 30, 64);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 30);
	CHECK_EQ(get_be32(cmd->in), 4 + 16 * 5);
	unit_cmd_free(cmd);

	/* The allocation length is larger than the EDTL: overflow. */
	cmd = run_lba_status(15, LUN, 0, 4096, 40);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 40);
	CHECK_EQ(resid(cmd), 40 - (8 + 16 * 5));
	unit_cmd_free(cmd);

	REQUIRE(!unit_lu_update(15, LUN + 1, "thin_provisioning=1"));
	check_lba_status(15, LUN + 1, 0, split, 6);
	REQUIRE(!unit_lu_update(15, LUN + 1, "thin_provisioning=0"));

	/* Fully provisioned: all LBAs are mapped. */
	REQUIRE(!unit_lu_update(15, LUN, "thin_provisioning=0"));
	check_lba_status(15, LUN, 100, full, 1);

	/* NUMBER OF LOGICAL BLOCKS is four bytes. */
	check_lba_status(15, LUN + 1, 0, capped, 1);
	check_lba_status(15, LUN + 1, huge - 10, tail, 1);

	unit_target_destroy(15);
	unit_remove_image(image);
	unit_remove_image(huge_image);
}

static void test_get_lba_status_max_descriptors(void)
{
	struct unit_cmd *cmd;
	char *image, buf[256];
	uint8_t *d;
	int i;

	/* 8 blocks of data every 16 blocks: 600 extents */
	image = make_sparse_image(8192 * 512, 0, 16, 300);
	snprintf(buf, sizeof(buf), "path=%s,bstype=rdwr", image);
	REQUIRE(!unit_target_create(16));
	REQUIRE(!unit_lu_create(16, LUN, TYPE_DISK, buf));
	REQUIRE(!unit_lu_update(16, LUN, "thin_provisioning=1"));
	REQUIRE(!unit_nexus_create(16));
	unit_clear_ua(16, LUN);

	/* One reply holds at most 255 descriptors. */
	cmd = run_lba_status(16, LUN, 0, 8192, 8192);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8 + 16 * 255);
	CHECK_EQ(get_be32(cmd->in), 4 + 16 * 255);
	for (i = 0; i < 255; i++) {
		d = cmd->in + 8 + 16 * i;
		CHECK_EQ(get_unaligned_be64(d), 8 * i);
		CHECK_EQ(get_be32(d + 8), 8);
		CHECK_EQ(d[12], i & 1);
	}
	unit_cmd_free(cmd);

	unit_target_destroy(16);
	unit_remove_image(image);
}

static void test_read_capacity_short_edtl(void)
{
	uint8_t cdb[10] = {READ_CAPACITY};
	struct unit_cmd *cmd;

	/* The 8 bytes of the reply do not fit in the EDTL: overflow. */
	cmd = run_read(DISK_TID, cdb, 10, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), -4);
	CHECK_EQ(get_be32(cmd->in), DISK_BLOCKS - 1);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 10, 20);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 8);
	CHECK_EQ(resid(cmd), 12);
	CHECK_EQ(get_be32(cmd->in + 4), 512);
	unit_cmd_free(cmd);
}

static void test_read_capacity16_short_edtl(void)
{
	uint8_t cdb[16] = {SERVICE_ACTION_IN, SAI_READ_CAPACITY_16};
	struct unit_cmd *cmd;

	cdb[13] = 32;

	/* ALLOCATION LENGTH larger than the EDTL: overflow, not an error. */
	cmd = run_read(DISK_TID, cdb, 16, 16);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 16);
	CHECK_EQ(resid(cmd), -16);
	CHECK_EQ(get_be32(cmd->in + 4), DISK_BLOCKS - 1);
	CHECK_EQ(get_be32(cmd->in + 8), 512);
	unit_cmd_free(cmd);

	/* The reply is shorter than the EDTL: underflow. */
	cmd = run_read(DISK_TID, cdb, 16, 40);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 32);
	CHECK_EQ(resid(cmd), 8);
	unit_cmd_free(cmd);

	/* ALLOCATION LENGTH smaller than the reply. */
	cdb[13] = 12;
	cmd = run_read(DISK_TID, cdb, 16, 32);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 12);
	CHECK_EQ(resid(cmd), 20);
	CHECK_EQ(get_be32(cmd->in + 8), 512);
	unit_cmd_free(cmd);
}

static void test_read(void)
{
	uint8_t cdb[10], expect[4 * 512];
	struct unit_cmd *cmd;

	cdb_rw10(cdb, READ_10, 100, 4);
	unit_lba_pattern(expect, 100, 4);
	cmd = run_read(DISK_TID, cdb, 10, sizeof(expect));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), sizeof(expect));
	CHECK_EQ(resid(cmd), 0);
	CHECK(!memcmp(cmd->in, expect, sizeof(expect)));
	unit_cmd_free(cmd);
}

static void test_read_underflow(void)
{
	uint8_t cdb[10], expect[2 * 512];
	struct unit_cmd *cmd;

	cdb_rw10(cdb, READ_10, 10, 2);
	unit_lba_pattern(expect, 10, 2);
	cmd = run_read(DISK_TID, cdb, 10, 8 * 512);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 2 * 512);
	CHECK_EQ(resid(cmd), 6 * 512);
	CHECK(!memcmp(cmd->in, expect, sizeof(expect)));
	unit_cmd_free(cmd);
}

static void test_read_overflow(void)
{
	uint8_t cdb[10], expect[512];
	struct unit_cmd *cmd;

	cdb_rw10(cdb, READ_10, 10, 2);
	unit_lba_pattern(expect, 10, 1);
	cmd = run_read(DISK_TID, cdb, 10, 512);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 512);
	CHECK_EQ(resid(cmd), -512);
	CHECK(!memcmp(cmd->in, expect, sizeof(expect)));
	unit_cmd_free(cmd);
}

static void test_read_out_of_range(void)
{
	uint8_t cdb[10];
	struct unit_cmd *cmd;

	cdb_rw10(cdb, READ_10, DISK_BLOCKS, 1);
	cmd = run_read(DISK_TID, cdb, 10, 512);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), ILLEGAL_REQUEST);
	CHECK_EQ(unit_sense_asc(cmd), 0x21);
	CHECK_EQ(transfer_len(cmd), 0);
	unit_cmd_free(cmd);
}

static void test_read_unit_attention(void)
{
	uint8_t cdb[10];
	struct unit_cmd *cmd;
	char params[256];

	/* The READ fails before it reads anything into the buffer. */
	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	REQUIRE(!unit_target_create(10));
	REQUIRE(!unit_lu_create(10, LUN, TYPE_DISK, params));
	REQUIRE(!unit_nexus_create(10));

	cdb_rw10(cdb, READ_10, 0, 8);
	cmd = unit_cmd_run(10, LUN, cdb, 10, 8 * 512, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), UNIT_ATTENTION);
	CHECK(zero_from(cmd, 0));
	unit_cmd_free(cmd);

	unit_target_destroy(10);
}

static void test_write_read_back(void)
{
	uint8_t cdb[10], data[8 * 512];
	struct unit_cmd *cmd;
	int i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i * 7 + 3;

	cdb_rw10(cdb, WRITE_10, WRITE_LBA, 8);
	cmd = run_write(DISK_TID, cdb, 10, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	cdb_rw10(cdb, READ_10, WRITE_LBA, 8);
	cmd = run_read(DISK_TID, cdb, 10, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), sizeof(data));
	CHECK(!memcmp(cmd->in, data, sizeof(data)));
	unit_cmd_free(cmd);
}

static void test_write_underflow(void)
{
	uint8_t cdb[10], data[2 * 512], expect[512];
	struct unit_cmd *cmd;
	uint32_t lba = WRITE_LBA + 16;
	int i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i * 5 + 1;

	/* EDTL larger than the CDB transfer length. */
	cdb_rw10(cdb, WRITE_10, lba, 1);
	cmd = run_write(DISK_TID, cdb, 10, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(out_transfer_len(cmd), 512);
	CHECK_EQ(out_resid(cmd), 512);
	unit_cmd_free(cmd);

	/* Only the block in the CDB is written. */
	cdb_rw10(cdb, READ_10, lba, 2);
	cmd = run_read(DISK_TID, cdb, 10, 2 * 512);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(!memcmp(cmd->in, data, 512));
	unit_lba_pattern(expect, lba + 1, 1);
	CHECK(!memcmp(cmd->in + 512, expect, 512));
	unit_cmd_free(cmd);
}

static void test_synchronize_cache(void)
{
	uint8_t cdb[10] = {SYNCHRONIZE_CACHE};
	struct unit_cmd *cmd;

	cmd = unit_cmd_run(DISK_TID, LUN, cdb, 10, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);
}

/* SSC commands */

static void tape_rewind(void)
{
	uint8_t cdb[6] = {REZERO_UNIT};
	struct unit_cmd *cmd;

	cmd = unit_cmd_run(TAPE_TID, LUN, cdb, 6, 0, NULL, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);
}

static void tape_cdb_rw(uint8_t *cdb, uint8_t op, uint32_t len)
{
	memset(cdb, 0, 6);
	cdb[0] = op;
	cdb[2] = len >> 16;
	cdb[3] = len >> 8;
	cdb[4] = len;
}

static void tape_set_block_length(uint32_t len)
{
	uint8_t cdb[6] = {MODE_SELECT, 0x10, 0, 0, 12, 0};
	uint8_t data[12] = {0, 0, 0, 8};
	struct unit_cmd *cmd;

	data[9] = len >> 16;
	data[10] = len >> 8;
	data[11] = len;
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);
}

static void test_tape_read_block_limits(void)
{
	uint8_t cdb[6] = {READ_BLOCK_LIMITS};
	struct unit_cmd *cmd;

	cmd = run_read(TAPE_TID, cdb, 6, 6);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 6);
	CHECK_EQ(resid(cmd), 0);
	unit_cmd_free(cmd);

	/* buffer larger than the 6 byte reply */
	cmd = run_read(TAPE_TID, cdb, 6, 512);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 6);
	CHECK_EQ(resid(cmd), 506);
	CHECK(zero_from(cmd, 6));
	unit_cmd_free(cmd);

	/* buffer smaller than the reply: no write past it, overflow */
	cmd = run_read(TAPE_TID, cdb, 6, 4);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 4);
	CHECK_EQ(resid(cmd), -2);
	unit_cmd_free(cmd);

	/* no buffer */
	cmd = run_read(TAPE_TID, cdb, 6, 0);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 0);
	unit_cmd_free(cmd);
}

static void test_tape_write_read(void)
{
	uint8_t cdb[6], data[1000];
	struct unit_cmd *cmd;
	int i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i;

	tape_rewind();
	tape_cdb_rw(cdb, WRITE_6, sizeof(data));
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	tape_rewind();
	tape_cdb_rw(cdb, READ_6, sizeof(data));
	cmd = run_read(TAPE_TID, cdb, 6, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), sizeof(data));
	CHECK_EQ(resid(cmd), 0);
	CHECK(!memcmp(cmd->in, data, sizeof(data)));
	unit_cmd_free(cmd);
}

static void test_tape_read_larger_buffer(void)
{
	uint8_t cdb[6], data[1000];
	struct unit_cmd *cmd;

	memset(data, 'A', sizeof(data));
	tape_rewind();
	tape_cdb_rw(cdb, WRITE_6, sizeof(data));
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	/* The CDB asks for the whole block; the buffer is larger. */
	tape_rewind();
	tape_cdb_rw(cdb, READ_6, sizeof(data));
	cmd = run_read(TAPE_TID, cdb, 6, 4096);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(!memcmp(cmd->in, data, sizeof(data)));
	CHECK(zero_from(cmd, sizeof(data)));
	unit_cmd_free(cmd);
}

static void test_tape_read_longer_than_block(void)
{
	uint8_t cdb[6], data[1200];
	struct unit_cmd *cmd;

	memset(data, 'B', sizeof(data));
	tape_rewind();
	tape_cdb_rw(cdb, WRITE_6, sizeof(data));
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	tape_rewind();
	tape_cdb_rw(cdb, READ_6, 2000);
	cmd = run_read(TAPE_TID, cdb, 6, 2000);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	/* ILI */
	CHECK(cmd->scmd.sense_buffer[2] & 0x20);
	CHECK_EQ(transfer_len(cmd), sizeof(data));
	CHECK_EQ(resid(cmd), 800);
	CHECK(!memcmp(cmd->in, data, sizeof(data)));
	unit_cmd_free(cmd);
}

static void test_tape_fixed_read_short_buffer(void)
{
	uint8_t cdb[6], data[1024];
	struct unit_cmd *cmd;
	int i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i;

	tape_set_block_length(512);
	tape_rewind();
	tape_cdb_rw(cdb, WRITE_6, 2);
	cdb[1] = 1;
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	unit_cmd_free(cmd);

	/* two blocks into a buffer for one: rejected, nothing is read */
	tape_rewind();
	tape_cdb_rw(cdb, READ_6, 2);
	cdb[1] = 1;
	cmd = run_read(TAPE_TID, cdb, 6, 512);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), ILLEGAL_REQUEST);
	CHECK_EQ(unit_sense_asc(cmd), 0x24);
	unit_cmd_free(cmd);

	/* no buffer */
	cmd = run_read(TAPE_TID, cdb, 6, 0);
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), ILLEGAL_REQUEST);
	unit_cmd_free(cmd);

	/* the position did not move */
	cmd = run_read(TAPE_TID, cdb, 6, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(!memcmp(cmd->in, data, sizeof(data)));
	unit_cmd_free(cmd);

	tape_set_block_length(0);
}

static void test_tape_fixed_write_short_buffer(void)
{
	uint8_t cdb[6], data[512];
	uint8_t rp[10] = {READ_POSITION};
	struct unit_cmd *cmd;

	memset(data, 'W', sizeof(data));
	tape_set_block_length(512);
	tape_rewind();

	/* two blocks from a buffer for one: rejected, nothing is written */
	tape_cdb_rw(cdb, WRITE_6, 2);
	cdb[1] = 1;
	cmd = run_write(TAPE_TID, cdb, 6, data, sizeof(data));
	CHECK_EQ(cmd->result, SAM_STAT_CHECK_CONDITION);
	CHECK_EQ(unit_sense_key(cmd), ILLEGAL_REQUEST);
	CHECK_EQ(unit_sense_asc(cmd), 0x24);
	unit_cmd_free(cmd);

	cmd = run_read(TAPE_TID, rp, 10, 20);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(get_be32(cmd->in + 4), 0);
	unit_cmd_free(cmd);

	tape_set_block_length(0);
}

static void test_tape_read_position(void)
{
	uint8_t cdb[10] = {READ_POSITION};
	struct unit_cmd *cmd;

	tape_rewind();
	cmd = run_read(TAPE_TID, cdb, 10, 20);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 20);
	CHECK_EQ(get_be32(cmd->in + 4), 0);
	unit_cmd_free(cmd);
}

/* MMC commands */

static void test_mmc_read(void)
{
	uint8_t cdb[10], expect[2048];
	struct unit_cmd *cmd;
	int i;

	/* The image has 512 byte LBA marks; one MMC block is four of them. */
	unit_lba_pattern(expect, 12, 4);
	cdb_rw10(cdb, READ_10, 3, 1);
	cmd = run_read(MMC_TID, cdb, 10, 2048);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK_EQ(transfer_len(cmd), 2048);
	for (i = 0; i < 2048; i++)
		if (cmd->in[i] != expect[i])
			break;
	CHECK_EQ(i, 2048);
	unit_cmd_free(cmd);
}

static void test_mmc_read_toc(void)
{
	uint8_t cdb[10] = {READ_TOC};
	struct unit_cmd *cmd;

	put_be16(cdb + 7, 1024);
	cmd = run_read(MMC_TID, cdb, 10, 1024);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	/* TOC Data Length does not count its own 2 bytes */
	CHECK_EQ(cmd->in[0] << 8 | cmd->in[1], 18);
	CHECK_EQ(transfer_len(cmd), 20);
	CHECK_EQ(resid(cmd), 1024 - 20);
	/* lead-out: track 0xaa, starts after the last block */
	CHECK_EQ(cmd->in[14], 0xaa);
	CHECK_EQ(get_be32(cmd->in + 16), 512);
	unit_cmd_free(cmd);
}

static void test_mmc_get_configuration(void)
{
	uint8_t cdb[10] = {GET_CONFIGURATION};
	struct unit_cmd *cmd;

	put_be16(cdb + 7, 512);
	cmd = run_read(MMC_TID, cdb, 10, 512);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(get_be32(cmd->in) + 4 <= 512);
	/* current profile: DVD-ROM */
	CHECK_EQ(cmd->in[6] << 8 | cmd->in[7], 0x0010);
	unit_cmd_free(cmd);

	/* buffer larger than the reply that the handler builds */
	put_be16(cdb + 7, 8192);
	cmd = run_read(MMC_TID, cdb, 10, 8192);
	CHECK_EQ(cmd->result, SAM_STAT_GOOD);
	CHECK(zero_from(cmd, get_be32(cmd->in) + 4));
	unit_cmd_free(cmd);
}

static void setup(void)
{
	char params[256];

	if (unit_init()) {
		fprintf(stderr, "unit_init failed\n");
		exit(1);
	}

	disk_image = unit_make_disk_image(DISK_BLOCKS * 512);
	tape_image = unit_make_tape_image();
	mmc_image = unit_make_disk_image(512 * 2048);

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", disk_image);
	if (unit_target_create(DISK_TID) ||
	    unit_lu_create(DISK_TID, LUN, TYPE_DISK, params))
		goto fail;
	if (unit_nexus_create(DISK_TID))
		goto fail;
	unit_clear_ua(DISK_TID, LUN);

	snprintf(params, sizeof(params), "path=%s,bstype=ssc", tape_image);
	if (unit_target_create(TAPE_TID) ||
	    unit_lu_create(TAPE_TID, LUN, TYPE_TAPE, params))
		goto fail;
	if (unit_nexus_create(TAPE_TID))
		goto fail;
	unit_clear_ua(TAPE_TID, LUN);

	snprintf(params, sizeof(params), "path=%s,bstype=rdwr", mmc_image);
	if (unit_target_create(MMC_TID) ||
	    unit_lu_create(MMC_TID, LUN, TYPE_MMC, params))
		goto fail;
	if (unit_nexus_create(MMC_TID))
		goto fail;
	unit_clear_ua(MMC_TID, LUN);
	return;
fail:
	fprintf(stderr, "failed to create the targets\n");
	exit(1);
}

static void teardown(void)
{
	unit_target_destroy(DISK_TID);
	unit_target_destroy(TAPE_TID);
	unit_target_destroy(MMC_TID);
	unit_remove_image(disk_image);
	unit_remove_image(tape_image);
	unit_remove_image(mmc_image);
}

int main(int argc, char **argv)
{
	setup();

	UNIT_RUN(test_set_in_data);

	UNIT_RUN(test_unit_attention);
	UNIT_RUN(test_tur_with_read_buffer);
	UNIT_RUN(test_inquiry);
	UNIT_RUN(test_inquiry_short_allocation_length);
	UNIT_RUN(test_inquiry_short_edtl);
	UNIT_RUN(test_inquiry_vpd);
	UNIT_RUN(test_report_luns);
	UNIT_RUN(test_report_luns_short_edtl);
	UNIT_RUN(test_report_luns_small_alloc);
	UNIT_RUN(test_report_opcodes);
	UNIT_RUN(test_report_opcodes_short_edtl);
	UNIT_RUN(test_pr_in_short_edtl);
	UNIT_RUN(test_request_sense);
	UNIT_RUN(test_request_sense_short_edtl);
	UNIT_RUN(test_request_sense_ua);
	UNIT_RUN(test_mode_sense);
	UNIT_RUN(test_mode_sense_short_edtl);
	UNIT_RUN(test_mode_page_limit);

	UNIT_RUN(test_read_capacity);
	UNIT_RUN(test_read_capacity_short_edtl);
	UNIT_RUN(test_read_capacity16_short_edtl);
	UNIT_RUN(test_thin_provisioning_backing_store);
	UNIT_RUN(test_close_with_active_cmd);
	UNIT_RUN(test_unmap);
	UNIT_RUN(test_get_lba_status);
	UNIT_RUN(test_get_lba_status_max_descriptors);
	UNIT_RUN(test_read);
	UNIT_RUN(test_read_underflow);
	UNIT_RUN(test_read_overflow);
	UNIT_RUN(test_read_out_of_range);
	UNIT_RUN(test_read_unit_attention);
	UNIT_RUN(test_write_read_back);
	UNIT_RUN(test_write_underflow);
	UNIT_RUN(test_synchronize_cache);

	UNIT_RUN(test_tape_read_block_limits);
	UNIT_RUN(test_tape_write_read);
	UNIT_RUN(test_tape_read_larger_buffer);
	UNIT_RUN(test_tape_read_longer_than_block);
	UNIT_RUN(test_tape_fixed_read_short_buffer);
	UNIT_RUN(test_tape_fixed_write_short_buffer);
	UNIT_RUN(test_tape_read_position);

	UNIT_RUN(test_mmc_read);
	UNIT_RUN(test_mmc_read_toc);
	UNIT_RUN(test_mmc_get_configuration);

	teardown();
	return unit_done();
}
