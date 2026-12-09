#ifndef __TARGET_DAEMON_H
#define __TARGET_DAEMON_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

#include "log.h"
#include "scsi_cmnd.h"
#include "tgtadm_error.h"
#include "util.h"

#ifdef USE_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

struct concat_buf;

#define NR_SCSI_OPCODES		256

#define SCSI_ID_LEN		36
#define SCSI_SN_LEN		36

#define VENDOR_ID_LEN		8
#define PRODUCT_ID_LEN		16
#define PRODUCT_REV_LEN		4
#define BLOCK_LIMITS_VPD_LEN	0x3C
#define BDC_VPD_LEN		0x40
#define LBP_VPD_LEN		4

/* Designation descriptors in the Device Identification VPD page (0x83) */
#define DESG_HDR_LEN		4
#define NAA_DESG_LEN		0x8
#define NAA_DESG_LEN_EXTD	0x10
/* A T10 vendor ID, an NAA and an extended NAA descriptor */
#define DEV_ID_VPD_LEN		(3 * DESG_HDR_LEN + SCSI_ID_LEN + \
				 NAA_DESG_LEN + NAA_DESG_LEN_EXTD)

#define PCODE_SHIFT		7
#define PCODE_OFFSET(x) (x & ((1 << PCODE_SHIFT) - 1))

#define BLOCK_DESCRIPTOR_LEN	8
#define VERSION_DESCRIPTOR_LEN	8

#define VENDOR_ID	"IET"

#define _TAB1 "    "
#define _TAB2 _TAB1 _TAB1
#define _TAB3 _TAB1 _TAB1 _TAB1
#define _TAB4 _TAB2 _TAB2

enum tgt_system_state {
	TGT_SYSTEM_OFFLINE = 1,
	TGT_SYSTEM_READY,
};

enum scsi_target_state {
	SCSI_TARGET_OFFLINE = 1,
	SCSI_TARGET_READY,
};

struct tgt_cmd_queue {
	int active_cmd;
	unsigned long state;
	struct list_head queue;
};

struct scsi_lu;
struct bs_data;

struct vpd {
	uint16_t size;
	void (*vpd_update)(struct scsi_lu *lu, void *data);
	uint8_t *data;
};

/*
 * The VPD pages that spc_lu_init() sets up for every logical unit,
 * with a buffer of the fixed size of each page.
 */
struct lu_vpd_pages {
	struct vpd pg80, pg83, pgb0, pgb1, pgb2;
	uint8_t pg80_data[SCSI_SN_LEN];
	uint8_t pg83_data[DEV_ID_VPD_LEN];
	uint8_t pgb0_data[BLOCK_LIMITS_VPD_LEN];
	uint8_t pgb1_data[BDC_VPD_LEN];
	uint8_t pgb2_data[LBP_VPD_LEN];
};

#define PREVENT_REMOVAL			0x01
#define PREVENT_REMOVAL_PERSISTENT	0x02
#define PREVENT_MASK			0x03

struct lu_phy_attr {
	char scsi_id[SCSI_ID_LEN + 1];
	char scsi_sn[SCSI_SN_LEN + 1];
	uint64_t numeric_id;

	char vendor_id[VENDOR_ID_LEN + 1];
	char product_id[PRODUCT_ID_LEN + 1];
	char product_rev[PRODUCT_REV_LEN + 1];

	uint16_t version_desc[VERSION_DESCRIPTOR_LEN];

	unsigned char device_type; /* Peripheral device type */
	char qualifier;		/* Peripheral Qualifier */
	char removable;		/* Removable media */
	char readonly;          /* Read-Only media */
	char swp;               /* Software Write Protect */
	char thinprovisioning;  /* Use thin-provisioning for this LUN */
	char online;		/* Logical Unit online */
	char sense_format;	/* Descrptor format sense data supported */
				/* For the following see READ CAPACITY (16) */
	unsigned char lbppbe;	/* Logical blocks per physical block exponent */
	char no_auto_lbppbe;    /* Do not update it automatically when the
				   backing file changes */
	uint16_t la_lba;	/* Lowest aligned LBA */
	uint16_t rotation_rate;	/* Block rotation rate */

	/* VPD pages 0x80 -> 0xff masked with 0x80*/
	struct vpd *lu_vpd[1 << PCODE_SHIFT];
	/* The storage of the pages in lu_vpd[] */
	struct lu_vpd_pages vpd_pages;
};

struct ua_sense {
	struct list_head ua_sense_siblings;
	unsigned char ua_sense_buffer[SCSI_SENSE_BUFFERSIZE];
	int ua_sense_len;
};

struct lu_stat {
	uint64_t rd_subm_bytes;
	uint64_t rd_done_bytes;

	uint64_t wr_subm_bytes;
	uint64_t wr_done_bytes;

	uint32_t rd_subm_cmds;
	uint32_t rd_done_cmds;

	uint32_t wr_subm_cmds;
	uint32_t wr_done_cmds;

	uint32_t bidir_subm_cmds;
	uint32_t bidir_done_cmds;

	uint32_t err_num;
};

struct it_nexus_lu_info {
	struct scsi_lu *lu;
	uint64_t itn_id;
	struct lu_stat stat;
	struct list_head itn_itl_info_siblings;
	struct list_head lu_itl_info_siblings;
	struct list_head pending_ua_sense_list;
	int prevent; /* prevent removal on this itl nexus ? */
};

struct service_action {
	uint32_t service_action;
	int (*cmd_perform)(int host_no, struct scsi_cmd *cmd);
};

struct device_type_operations {
	int (*cmd_perform)(int host_no, struct scsi_cmd *cmd);
	struct service_action *service_actions;
	uint8_t pr_conflict_bits;
};

#define PR_SPECIAL	(1U << 5)
#define PR_WE_FA	(1U << 4)
#define PR_EA_FA	(1U << 3)
#define PR_RR_FR	(1U << 2)
#define PR_WE_FN	(1U << 1)
#define PR_EA_FN	(1U << 0)

struct device_type_template {
	unsigned char type;
	/*
	 * If set, a logical unit of this type always uses the backing
	 * store of this name, and no other device type can use it.
	 * Otherwise the backing store is chosen with --bstype.
	 */
	const char *bs_name;
	/*
	 * The size of the private data of this device type. It is
	 * allocated with the logical unit; see dtype_priv().
	 */
	int lu_datasize;

	/*
	 * lu_init() sets up the defaults of the device type. When it
	 * fails, it releases what it has allocated and returns an
	 * error. lu_exit() is called only for a logical unit whose
	 * lu_init() succeeded.
	 */
	tgtadm_err (*lu_init)(struct scsi_lu *lu);
	void (*lu_exit)(struct scsi_lu *lu);
	tgtadm_err (*lu_config)(struct scsi_lu *lu, char *args);
	tgtadm_err (*lu_online)(struct scsi_lu *lu);
	tgtadm_err (*lu_offline)(struct scsi_lu *lu);
	/*
	 * Whether the command set allows the command when another I_T
	 * nexus reserved the logical unit with RESERVE(6) or RESERVE(10).
	 * scsi_cmd_perform() calls it only for a command that SPC-2
	 * itself does not allow. NULL allows none.
	 */
	bool (*reservation_allows)(struct scsi_cmd *cmd);
	/*
	 * The commands that a removable logical unit processes without
	 * a medium. scsi_cmd_perform() reports NOT READY for the others.
	 * The list starts with SPC_NO_MEDIUM_OPS.
	 */
	const uint8_t *no_medium_ops;
	int nr_no_medium_ops;
	/*
	 * A logical unit of this type cannot be removable, so lu_config()
	 * refuses removable=1. path= works only for a removable logical
	 * unit, so it cannot change the backing store either.
	 */
	bool not_removable;

	struct device_type_operations ops[NR_SCSI_OPCODES];

	struct list_head device_type_siblings;
};

/* What bs_create() found out about the backing store. */
struct bs_open_info {
	uint64_t size;
	/* false if the backing store could be opened only for reading. */
	bool writable;
	/* The physical block size, or 0 if unknown. */
	uint32_t physical_blk_size;
};

struct backingstore_template {
	const char *bs_name;
	int bs_datasize;
	/*
	 * bs_create() creates the backing store of one medium: it sets
	 * up bsd->priv and opens bsd->path. bs_destroy() closes the medium
	 * and releases what bs_create() acquired. They are called each
	 * time the medium changes: when the logical unit is created with a
	 * path, when its path is changed, when media is loaded and
	 * unloaded, and when the logical unit is deleted. bs_destroy() is
	 * called only when the logical unit has no command in progress.
	 *
	 * bsd is the instance for the medium. bsd->path can be NULL.
	 * bsd->priv has bs_datasize bytes and is filled with zeros before
	 * bs_create(). Both functions use bsd, not lu->bs_data:
	 * bs_create() runs before the new medium replaces the old one,
	 * and bs_destroy() after it is removed. bsopts is the --bsopts
	 * string given when the logical unit was created, or NULL. It
	 * belongs to the caller; copy it to keep it.
	 *
	 * bs_create() reports what it found out in *oinfo. The caller
	 * fills *oinfo with defaults (size 0, writable, block size
	 * unknown) before the call, so bs_create() sets only what it
	 * knows. bs_create() does not change the attributes of the
	 * logical unit; the caller applies *oinfo.
	 *
	 * When bs_create() fails, it releases what it has acquired and
	 * returns an error. The caller ignores *oinfo then.
	 *
	 * Both are optional. Without bs_create(), nothing is opened and
	 * *oinfo keeps the defaults.
	 */
	tgtadm_err (*bs_create)(struct scsi_lu *lu, struct bs_data *bsd,
				char *bsopts, struct bs_open_info *oinfo);
	void (*bs_destroy)(struct scsi_lu *lu, struct bs_data *bsd);
	int (*bs_cmd_submit)(struct scsi_cmd *cmd);
	int bs_oflags_supported;
	/* The backing store supports thin provisioning (UNMAP). */
	bool bs_thin_provisioning;
	unsigned long bs_supported_ops[NR_SCSI_OPCODES / LONG_BIT];

	struct list_head backingstore_siblings;
};

struct mode_pg {
	struct list_head mode_pg_siblings;
	uint8_t pcode;		/* Page code */
	uint8_t subpcode;	/* Sub page code */
	int16_t pcode_size;	/* Size of page code data. */
	uint8_t mode_data[0];	/* Rest of mode page info */
};

struct registration {
	uint64_t key;
	uint64_t nexus_id;
	long ctime;
	struct list_head registration_siblings;

	uint8_t pr_scope;
	uint8_t pr_type;
};

/*
 * The backing store of one medium. The core allocates it when the
 * medium is loaded and frees it when the medium is unloaded; see
 * lu_medium_load() and lu_medium_unload().
 */
struct bs_data {
	/* The path given to bs_create(), or NULL if none was given. */
	char *path;
	/*
	 * The private data of the backing store, bs_datasize bytes:
	 *
	 *   rdwr, mmc, smc  struct bs_rdwr_info (struct bs_thread_info,
	 *                   then the fd and the size of the open file)
	 *   ssc             struct bs_ssc_info (struct bs_thread_info,
	 *                   then the fd of the open file and struct
	 *                   ssc_info)
	 *   rbd             struct bs_thread_info, then struct active_rbd
	 *   glfs            struct bs_thread_info, then struct active_glfs
	 *   sheepdog        struct bs_thread_info, then
	 *                   struct sheepdog_access_info
	 *   aio             struct bs_aio_info
	 *   sg              struct bs_sg_info (the fd of the open device)
	 *   null, scc       none
	 *
	 * A backing store that uses worker threads puts struct
	 * bs_thread_info first, because bs_thread_cmd_submit() finds it
	 * with BS_THREAD_I().
	 */
	_Alignas(max_align_t) char priv[];
};

/*
 * tgt_device_create() allocates a logical unit and the private data of
 * its device type in one block. The private data of the device type
 * starts at lu + 1, a multiple of the alignment of struct scsi_lu, so
 * it is aligned for any type that struct scsi_lu itself contains
 * (pointers and uint64_t). It is struct mmc_info for mmc and struct
 * smc_info for smc. Other device types have none.
 *
 * The backing store is allocated separately for each medium; see
 * struct bs_data.
 */
struct scsi_lu {
	uint64_t size;
	uint64_t lun;
	/*
	 * The backing store of the medium, or NULL if the logical unit
	 * has no medium. A logical unit that is not removable always has
	 * one.
	 */
	struct bs_data *bs_data;
	/*
	 * The --bsopts string, given to bs_create() for each medium. It
	 * is not shown, because it can hold a key (rbd).
	 */
	char *bsopts;
	int bsoflags;
	unsigned int logical_blk_shift;

	/* the list of devices belonging to a target */
	struct list_head device_siblings;

	struct list_head lu_itl_info_list;

	struct tgt_cmd_queue cmd_queue;

	uint64_t reserve_id;

	/* we don't use a pointer because a lld could change this. */
	struct device_type_template dev_type_template;

	struct backingstore_template *bst;

	struct target *tgt;

	uint8_t	mode_block_descriptor[BLOCK_DESCRIPTOR_LEN];
	/* mode_block_descriptor holds the one a MODE SELECT sent */
	bool mode_block_descriptor_set;
	struct list_head mode_pages;

	struct lu_phy_attr attrs;

	/*
	 * Whether the OS allowed the backing store to be opened for
	 * writing. It is true when the logical unit is created, and it is
	 * set from bs_open_info after each successful bs_create(). This is
	 * not an admin setting; attrs.readonly is.
	 */
	bool backing_writable;

	struct list_head registration_list;
	uint32_t prgeneration;
	struct registration *pr_holder;
};

/* The private data of the device type of a logical unit. */
static inline void *dtype_priv(struct scsi_lu *lu)
{
	return lu + 1;
}

/* The private data of the backing store of the medium. */
static inline void *bs_priv(struct scsi_lu *lu)
{
	return lu->bs_data->priv;
}

/*
 * A logical unit is read-only when the admin set it read-only or when
 * the backing store could be opened only for reading.
 */
static inline bool lu_readonly(struct scsi_lu *lu)
{
	return lu->attrs.readonly || !lu->backing_writable;
}

struct mgmt_req {
	uint64_t mid;
	int busy;
	int function;
	int result;
};

enum mgmt_req_result {
	MGMT_REQ_FAILED = -1,
	MGMT_REQ_DONE,
	MGMT_REQ_QUEUED,
};

extern int system_active;
extern int is_debug;
extern int nr_iothreads;
extern struct list_head bst_list;

extern int ipc_init(void);
extern void ipc_exit(void);
extern tgtadm_err tgt_device_create(int tid, int dev_type, uint64_t lun, char *args, int backing);
extern tgtadm_err tgt_device_destroy(int tid, uint64_t lun, int force);
extern tgtadm_err tgt_device_update(int tid, uint64_t dev_id, char *name);
extern int device_reserve(struct scsi_cmd *cmd);
extern int device_release(int tid, uint64_t itn_id, uint64_t lun, int force);
extern int device_reserved(struct scsi_cmd *cmd);
extern tgtadm_err tgt_device_path_update(struct target *target, struct scsi_lu *lu, char *path);

extern tgtadm_err tgt_target_create(int lld, int tid, char *args);
extern tgtadm_err tgt_target_destroy(int lld, int tid, int force);
extern char *tgt_targetname(int tid);
extern tgtadm_err tgt_target_show_all(struct concat_buf *b);
tgtadm_err system_set_state(char *str);
tgtadm_err system_show(int mode, struct concat_buf *b);
tgtadm_err lld_show(struct concat_buf *b);
int is_system_available(void);
int is_system_inactive(void);

extern tgtadm_err tgt_portal_create(int lld, char *args);
extern tgtadm_err tgt_portal_destroy(int lld, char *args);

extern tgtadm_err tgt_bind_host_to_target(int tid, int host_no);
extern tgtadm_err tgt_unbind_host_to_target(int tid, int host_no);

struct event_data;
typedef void (*sched_event_handler_t)(struct event_data *tev);

extern void tgt_init_sched_event(struct event_data *evt,
			  sched_event_handler_t sched_handler, void *data);

typedef void (*event_handler_t)(int fd, int events, void *data);

extern int tgt_event_add(int fd, int events, event_handler_t handler, void *data);
extern void tgt_event_del(int fd);

extern void tgt_add_sched_event(struct event_data *evt);
extern void tgt_remove_sched_event(struct event_data *evt);

extern int tgt_event_modify(int fd, int events);
extern int target_cmd_queue(int tid, struct scsi_cmd *cmd);
extern void target_cmd_done(struct scsi_cmd *cmd);

extern enum mgmt_req_result target_mgmt_request(int tid, uint64_t itn_id,
						uint64_t req_id, int function,
						uint8_t *lun, uint64_t tag,
						int host_no);

extern struct it_nexus *it_nexus_lookup(int tid, uint64_t itn_id);
extern void target_cmd_io_done(struct scsi_cmd *cmd, int result);
extern int ua_sense_del(struct scsi_cmd *cmd, int del);
extern void ua_sense_clear(struct it_nexus_lu_info *itn_lu, uint16_t asc);
extern void ua_sense_add_other_it_nexus(uint64_t itn_id, struct scsi_lu *lu,
					uint16_t asc);
extern void ua_sense_add_it_nexus(uint64_t itn_id, struct scsi_lu *lu,
					uint16_t asc);

extern int lu_prevent_removal(struct scsi_lu *lu);

extern uint64_t scsi_get_devid(int lid, uint8_t *pdu);
extern int scsi_cmd_perform(int host_no, struct scsi_cmd *cmd);
extern void sense_data_build(struct scsi_cmd *cmd, uint8_t key, uint16_t asc);
extern void sense_data_build_with_info(struct scsi_cmd *cmd, uint8_t key,
				       uint16_t asc, uint64_t info);
extern void scsi_set_in_data(struct scsi_cmd *cmd, const void *buf,
			     uint32_t len);
extern uint64_t scsi_rw_offset(uint8_t *scb);
extern uint32_t scsi_rw_count(uint8_t *scb);
extern int scsi_is_io_opcode(unsigned char op);
extern enum data_direction scsi_data_dir_opcode(unsigned char op);
extern int get_scsi_cdb_size(struct scsi_cmd *cmd);
extern int get_scsi_command_size(unsigned char op);
extern const unsigned char *get_scsi_cdb_usage_data(unsigned char op,
						    unsigned char sa);

extern enum scsi_target_state tgt_get_target_state(int tid);
extern tgtadm_err tgt_set_target_state(int tid, char *str);

extern tgtadm_err acl_add(int tid, char *address);
extern tgtadm_err acl_del(int tid, char *address);
extern char *acl_get(int tid, int idx);

extern tgtadm_err iqn_acl_add(int tid, char *name);
extern tgtadm_err iqn_acl_del(int tid, char *name);
extern char *iqn_acl_get(int tid, int idx);

extern void tgt_stat_header(struct concat_buf *b);
extern void tgt_stat_line(int tid, uint64_t lun, uint64_t sid, struct lu_stat *stat, struct concat_buf *b);
extern void tgt_stat_device(struct target *target, struct scsi_lu *lu, struct concat_buf *b);

extern tgtadm_err tgt_stat_device_by_id(int tid, uint64_t dev_id, struct concat_buf *b);
extern tgtadm_err tgt_stat_target(struct target *target, struct concat_buf *b);
extern tgtadm_err tgt_stat_target_by_id(int tid, struct concat_buf *b);
extern tgtadm_err tgt_stat_system(struct concat_buf *b);

extern int account_lookup(int tid, int type, char *user, int ulen, char *password, int plen);
extern tgtadm_err account_add(char *user, char *password);
extern tgtadm_err account_del(char *user);
extern tgtadm_err account_ctl(int tid, int type, char *user, int bind);
extern tgtadm_err account_show(struct concat_buf *b);
extern int account_available(int tid, int dir);

extern int it_nexus_create(int tid, uint64_t itn_id, int host_no, char *info);
extern int it_nexus_destroy(int tid, uint64_t itn_id);

extern int device_type_register(struct device_type_template *);

extern struct lu_phy_attr *lu_attr_lookup(int tid, uint64_t lun);
extern tgtadm_err dtd_load_unload(int tid, uint64_t lun, int load, char *file);
extern tgtadm_err dtd_check_removable(int tid, uint64_t lun);

extern int register_backingstore_template(struct backingstore_template *bst);
extern struct backingstore_template *get_backingstore_template(const char *name);
extern void bs_create_opcode_map(struct backingstore_template *bst,
				 unsigned char *opcodes, int num);
extern int is_bs_support_opcode(struct backingstore_template *bst, int op);

extern int lld_init_one(int lld_index);

extern int setup_param(char *name, int (*parser)(char *));

extern int bs_init(void);

struct event_data {
	union {
		event_handler_t handler;
		sched_event_handler_t sched_handler;
	};
	union {
		int fd;
		int scheduled;
	};
	void *data;
	struct list_head e_list;
};

int call_program(const char *cmd,
		    void (*callback)(void *data, int result), void *data,
		    char *output, int op_len, int flags);

struct service_action *
find_service_action(struct service_action *service_action,
		    uint32_t action);

#endif
