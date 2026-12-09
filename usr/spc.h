#ifndef __SPC_H
#define __SPC_H

/*
 * The SPC commands that a removable LU processes without a medium.
 * SPC-4 has no such list. These are the SPC commands of MMC-5
 * table 6, "Commands that should not report the Not Ready
 * Condition", and PERSISTENT RESERVE IN/OUT and MAINTENANCE IN,
 * which do not access the medium. START STOP UNIT is in MMC-5 table
 * 5, but it loads the medium, so it must be processed without one.
 * Each device type starts its no_medium_ops list with these.
 */
#define SPC_NO_MEDIUM_OPS						\
	REQUEST_SENSE, INQUIRY, MODE_SELECT, MODE_SELECT_10,		\
	MODE_SENSE, MODE_SENSE_10, RESERVE, RELEASE,			\
	RESERVE_10, RELEASE_10, START_STOP, SEND_DIAGNOSTIC,		\
	RECEIVE_DIAGNOSTIC, ALLOW_MEDIUM_REMOVAL, LOG_SELECT,		\
	LOG_SENSE, READ_BUFFER, WRITE_BUFFER,				\
	PERSISTENT_RESERVE_IN, PERSISTENT_RESERVE_OUT,			\
	REPORT_LUNS, MAINT_PROTOCOL_IN

extern struct service_action maint_in_service_actions[],
	persistent_reserve_in_actions[], persistent_reserve_out_actions[];

extern int spc_service_action(int host_no, struct scsi_cmd *cmd);
extern int spc_inquiry(int host_no, struct scsi_cmd *cmd);
extern int spc_report_luns(int host_no, struct scsi_cmd *cmd);
extern int spc_start_stop(int host_no, struct scsi_cmd *cmd);
extern int spc_test_unit(int host_no, struct scsi_cmd *cmd);
extern int spc_request_sense(int host_no, struct scsi_cmd *cmd);
extern int spc_prevent_allow_media_removal(int host_no, struct scsi_cmd *cmd);
extern int spc_illegal_op(int host_no, struct scsi_cmd *cmd);
extern void spc_lu_init(struct scsi_lu *lu);
extern int spc_send_diagnostics(int host_no, struct scsi_cmd *cmd);

typedef tgtadm_err (match_fn_t)(struct scsi_lu *lu, char *params);
extern tgtadm_err lu_config(struct scsi_lu *lu, char *params, match_fn_t *);
extern tgtadm_err spc_lu_config(struct scsi_lu *lu, char *params);
extern void spc_lu_exit(struct scsi_lu *lu);
extern void dump_cdb(struct scsi_cmd *cmd);
extern int spc_mode_sense(int host_no, struct scsi_cmd *cmd);
extern int spc_mode_sense_dev_spec(struct scsi_cmd *cmd, uint8_t dev_spec,
				   const uint8_t *blk_desc);
extern tgtadm_err spc_add_mode_pages(struct scsi_lu *lu, char *const *pages,
				     int nr);
extern int set_mode_page_changeable_mask(struct scsi_lu *lu, uint8_t pcode,
					 uint8_t subpcode, uint8_t *mask);
extern struct mode_pg *find_mode_page(struct scsi_lu *lu,
				      uint8_t pcode, uint8_t subpcode);
extern int spc_mode_select(int host_no, struct scsi_cmd *cmd,
			   int (*update)(struct scsi_cmd *, uint8_t *, int *));
extern tgtadm_err spc_lu_online(struct scsi_lu *lu);
extern tgtadm_err spc_lu_offline(struct scsi_lu *lu);

extern int spc_access_check(struct scsi_cmd *cmd);
#endif
