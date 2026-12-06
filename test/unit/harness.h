/*
 * Run SCSI commands through the tgtd SCSI layer without a transport.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#ifndef __HARNESS_H__
#define __HARNESS_H__

#include <stdint.h>

#include "list.h"
#include "tgtd.h"

#define UNIT_ITN_ID	1

/*
 * unit_cmd_run() fills the read buffer with this byte before it queues
 * the command, as a stand-in for data left in the buffer by an earlier
 * user. A reply must never return it.
 */
#define UNIT_STALE_BYTE	0xa5

struct unit_cmd {
	struct scsi_cmd scmd;
	uint8_t cdb[16];
	int done;
	int result;
	uint8_t *in;
	uint32_t in_len;
	uint8_t *out;
	uint32_t out_len;
};

int unit_init(void);
int unit_poll_events(int timeout_ms);

int unit_target_create(int tid);
void unit_target_destroy(int tid);

/*
 * The I_T nexus that unit_cmd_run() uses. Create it after the LUs, as
 * a login does: then each LU has a power on Unit Attention for it.
 */
int unit_nexus_create(int tid);

/* params is a tgtadm style string, e.g. "path=/tmp/x,bstype=rdwr" */
int unit_lu_create(int tid, uint64_t lun, int dev_type, const char *params);

/* Change an LU as "tgtadm --op update --mode logicalunit" does. */
int unit_lu_update(int tid, uint64_t lun, const char *params);

/*
 * Run one command and wait for it to complete.
 *
 * in_len is the size of the read buffer (the Expected Data Transfer
 * Length); the buffer starts filled with UNIT_STALE_BYTE. out is the
 * data of a write, and out_len is its EDTL. When the command
 * completes, it checks that the transfer length and the residual of
 * each direction agree with the EDTL. The caller frees the result with
 * unit_cmd_free().
 */
struct unit_cmd *unit_cmd_run(int tid, uint64_t lun, const uint8_t *cdb,
			      int cdb_len, uint32_t in_len,
			      const void *out, uint32_t out_len);
void unit_cmd_free(struct unit_cmd *cmd);

/* Run TEST UNIT READY until the power on Unit Attention is gone. */
void unit_clear_ua(int tid, uint64_t lun);

uint8_t unit_sense_key(struct unit_cmd *cmd);
uint8_t unit_sense_asc(struct unit_cmd *cmd);

/* A temporary file of the given size; each 512 byte block holds its LBA. */
char *unit_make_disk_image(uint64_t size);
char *unit_make_tape_image(void);
void unit_remove_image(char *path);

void unit_lba_pattern(uint8_t *buf, uint64_t lba, uint32_t blocks);

#endif
