/*
 * Run SCSI commands through the tgtd SCSI layer without a transport.
 *
 * A fake driver ("unit") stands in for iSCSI. A command is queued with
 * target_cmd_queue() like a transport does, and its completion comes
 * back through the cmd_end_notify method of the driver.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "list.h"
#include "util.h"
#include "tgtd.h"
#include "driver.h"
#include "scsi.h"
#include "unit.h"
#include "harness.h"

#define UNIT_TIMEOUT_MS	10000

static int unit_cmd_end_notify(uint64_t nid, int result, struct scsi_cmd *scmd)
{
	struct unit_cmd *cmd = container_of(scmd, struct unit_cmd, scmd);

	cmd->result = result;
	cmd->done = 1;
	return 0;
}

static int unit_mgmt_end_notify(struct mgmt_req *mreq)
{
	return 0;
}

static struct tgt_driver unit_driver = {
	.name = "unit",
	.default_bst = "rdwr",
	.cmd_end_notify = unit_cmd_end_notify,
	.mgmt_end_notify = unit_mgmt_end_notify,
};

static int unit_lld;
static uint64_t unit_tag;

int unit_init(void)
{
	int err;

	err = register_driver(&unit_driver);
	if (err)
		return err;
	unit_lld = get_driver_index("unit");
	INIT_LIST_HEAD(&unit_driver.target_list);
	unit_driver.drv_state = DRIVER_INIT;

	return bs_init();
}

int unit_target_create(int tid)
{
	char args[64];
	int err;

	snprintf(args, sizeof(args), "targetname=iqn.2026-12.org.tgt.unit:%d",
		 tid);
	err = tgt_target_create(unit_lld, tid, args);
	return err ? -err : 0;
}

int unit_nexus_create(int tid)
{
	return it_nexus_create(tid, UNIT_ITN_ID, 0, NULL);
}

void unit_target_destroy(int tid)
{
	it_nexus_destroy(tid, UNIT_ITN_ID);
	tgt_target_destroy(unit_lld, tid, 1);
}

int unit_lu_create(int tid, uint64_t lun, int dev_type, const char *params)
{
	char *p = strdup(params);
	int err;

	if (!p)
		return -ENOMEM;
	err = tgt_device_create(tid, dev_type, lun, p, 1);
	free(p);
	return err;
}

int unit_lu_update(int tid, uint64_t lun, const char *params)
{
	char *p = strdup(params);
	int err;

	if (!p)
		return -ENOMEM;
	err = tgt_device_update(tid, lun, p);
	free(p);
	return err;
}

/*
 * Check that the transfer length and the residual of one direction
 * agree with the Expected Data Transfer Length. Use the EDTL that the
 * harness set, not the one in struct scsi_cmd: sbc_rw() changes the
 * out EDTL of some WRITE commands.
 */
static void check_lengths(struct unit_cmd *cmd, const char *dir,
			  uint32_t edtl, uint32_t transfer_len, int32_t resid)
{
	int ok;

	if (transfer_len > edtl)
		ok = 0;
	else if (resid >= 0)
		ok = (uint32_t)resid <= edtl && transfer_len == edtl - resid;
	else
		ok = transfer_len == edtl;

	if (!ok) {
		printf("# command %02x: %s transfer length %u and residual %d "
		       "do not match EDTL %u\n", cmd->cdb[0], dir,
		       transfer_len, resid, edtl);
		unit_failed = 1;
	}
}

struct unit_cmd *unit_cmd_run(int tid, uint64_t lun, const uint8_t *cdb,
			      int cdb_len, uint32_t in_len,
			      const void *out, uint32_t out_len)
{
	struct unit_cmd *cmd;
	struct scsi_cmd *scmd;
	int waited = 0;

	cmd = zalloc(sizeof(*cmd));
	if (!cmd)
		return NULL;
	scmd = &cmd->scmd;
	memcpy(cmd->cdb, cdb, cdb_len);

	if (in_len) {
		cmd->in = malloc(in_len);
		memset(cmd->in, UNIT_STALE_BYTE, in_len);
		cmd->in_len = in_len;
		scsi_set_in_buffer(scmd, cmd->in);
		scsi_set_in_edtl(scmd, in_len);
	}
	if (out_len) {
		cmd->out = malloc(out_len);
		memcpy(cmd->out, out, out_len);
		cmd->out_len = out_len;
		scsi_set_out_buffer(scmd, cmd->out);
		scsi_set_out_edtl(scmd, out_len);
	}
	if (in_len && out_len)
		scsi_set_data_dir(scmd, DATA_BIDIRECTIONAL);
	else if (in_len)
		scsi_set_data_dir(scmd, DATA_READ);
	else if (out_len)
		scsi_set_data_dir(scmd, DATA_WRITE);
	else
		scsi_set_data_dir(scmd, DATA_NONE);

	scmd->cmd_itn_id = UNIT_ITN_ID;
	scmd->scb = cmd->cdb;
	scmd->scb_len = sizeof(cmd->cdb);
	/* single level LUN, peripheral device addressing */
	scmd->lun[1] = lun;
	scmd->attribute = MSG_SIMPLE_TAG;
	scmd->tag = ++unit_tag;

	if (target_cmd_queue(tid, scmd)) {
		cmd->result = -1;
		return cmd;
	}

	while (!cmd->done && waited < UNIT_TIMEOUT_MS) {
		unit_poll_events(100);
		waited += 100;
	}
	if (!cmd->done) {
		fprintf(stderr, "command %x did not complete\n", cdb[0]);
		exit(1);
	}

	check_lengths(cmd, "in", cmd->in_len, scsi_get_in_transfer_len(scmd),
		      scsi_get_in_resid(scmd));
	check_lengths(cmd, "out", cmd->out_len,
		      scsi_get_out_transfer_len(scmd),
		      scsi_get_out_resid(scmd));
	return cmd;
}

void unit_cmd_free(struct unit_cmd *cmd)
{
	if (cmd->done)
		target_cmd_done(&cmd->scmd);
	free(cmd->in);
	free(cmd->out);
	free(cmd);
}

void unit_clear_ua(int tid, uint64_t lun)
{
	uint8_t tur[6] = {0};
	int i;

	for (i = 0; i < 4; i++) {
		struct unit_cmd *cmd = unit_cmd_run(tid, lun, tur, 6, 0,
						    NULL, 0);
		int result = cmd->result;

		unit_cmd_free(cmd);
		if (result == SAM_STAT_GOOD)
			return;
	}
}

uint8_t unit_sense_key(struct unit_cmd *cmd)
{
	uint8_t *s = cmd->scmd.sense_buffer;

	if (!cmd->scmd.sense_len)
		return 0xff;
	if ((s[0] & 0x7f) >= 0x72)
		return s[1] & 0x0f;
	return s[2] & 0x0f;
}

uint8_t unit_sense_asc(struct unit_cmd *cmd)
{
	uint8_t *s = cmd->scmd.sense_buffer;

	if (!cmd->scmd.sense_len)
		return 0xff;
	if ((s[0] & 0x7f) >= 0x72)
		return s[2];
	return s[12];
}

void unit_lba_pattern(uint8_t *buf, uint64_t lba, uint32_t blocks)
{
	uint32_t i, j;

	for (i = 0; i < blocks; i++) {
		char head[16];
		int n = snprintf(head, sizeof(head), "LBA%08llu",
				 (unsigned long long)(lba + i));

		for (j = 0; j < 512; j++)
			buf[i * 512 + j] = head[j % n];
	}
}

char *unit_make_disk_image(uint64_t size)
{
	char *path = strdup("/tmp/tgt-unit-disk-XXXXXX");
	uint8_t buf[512];
	uint64_t lba;
	int fd;

	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		exit(1);
	}
	for (lba = 0; lba < size / 512; lba++) {
		unit_lba_pattern(buf, lba, 1);
		if (write(fd, buf, sizeof(buf)) != sizeof(buf)) {
			perror("write");
			exit(1);
		}
	}
	close(fd);
	return path;
}

char *unit_make_tape_image(void)
{
	const char *tgtimg = getenv("TGTIMG") ? : "./tgtimg";
	char *path = strdup("/tmp/tgt-unit-tape-XXXXXX");
	char cmd[512];
	int fd;

	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		exit(1);
	}
	close(fd);
	/* tgtimg refuses to overwrite a file */
	unlink(path);
	snprintf(cmd, sizeof(cmd),
		 "%s --op new --device-type tape --barcode UNIT01 --size 10 "
		 "--type data --file %s >/dev/null", tgtimg, path);
	if (system(cmd)) {
		fprintf(stderr, "failed: %s\n", cmd);
		exit(1);
	}
	return path;
}

void unit_remove_image(char *path)
{
	unlink(path);
	free(path);
}
