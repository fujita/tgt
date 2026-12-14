// SPDX-License-Identifier: GPL-2.0-only
/*
 * A raw iSER connection for the tests, driven by iser_initiator.py.
 *
 *   iser_raw ADDR PORT [early]
 *
 * It opens one RDMA connection (RC QP) to ADDR:PORT and then reads
 * requests on stdin and writes the replies on stdout. The Python side
 * builds every iSER and iSCSI header itself, so a test can send PDUs
 * that a real initiator never sends.
 *
 * A request is one op byte, a 32-bit length and the payload. A reply is
 * a 32-bit status, a 32-bit length and the data. All numbers are in
 * host byte order.
 *
 *   'S' payload: one Send message.          reply: status
 *   'R' payload: u32 timeout in ms.         reply: status, the message
 *   'W' payload: u64 offset, the bytes.     reply: status
 *   'G' payload: u64 offset, u32 length.    reply: status, the bytes
 *   'I' no payload.                         reply: u64 addr, u32 rkey
 *   'E' no payload.                         reply: status
 *
 * With "early", the QP is not created on the rdma_cm_id, so the
 * connection is not completed when iser_raw replies at the start. The
 * QP can send, but the RTU is not sent and the target side of the
 * connection is not established yet. 'E' calls rdma_establish(), which
 * sends the RTU. This lets a test send a message before the target
 * gets RDMA_CM_EVENT_ESTABLISHED. rxe does not report
 * IB_EVENT_COMM_EST, so the target is not established by the message
 * itself.
 *
 * The bytes of 'W' and 'G' are in a buffer registered for remote read
 * and write. Its address and rkey ('I') go into the iSER header, so
 * the target can RDMA READ the data of a write from it and RDMA WRITE
 * the data of a read into it.
 *
 * Status: 0 ok, 1 timeout, 2 the connection is down, 3 a work
 * completion with an error (its status is in the length field).
 */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <rdma/rdma_cma.h>

#define NR_RECV		64
#define RECV_SIZE	(512 * 1024)
#define SEND_SIZE	(1024 * 1024)
#define DATA_SIZE	(16 * 1024 * 1024)

#define ST_OK		0
#define ST_TIMEOUT	1
#define ST_DOWN		2
#define ST_WC_ERROR	3

static struct rdma_event_channel *ech;
static struct rdma_cm_id *id;
static struct ibv_pd *pd;
static struct ibv_cq *cq;
static struct ibv_qp *qp;
static uint8_t *recv_buf, *send_buf, *data_buf;
static struct ibv_mr *recv_mr, *send_mr, *data_mr;
static int down;

/* Received messages that nobody asked for yet. */
struct msg {
	struct msg *next;
	uint32_t status;
	uint32_t len;
	uint8_t data[];
};
static struct msg *queue_head, **queue_tail = &queue_head;

static void die(const char *what)
{
	fprintf(stderr, "iser_raw: %s: %s\n", what, strerror(errno));
	exit(1);
}

static void read_all(void *buf, size_t len)
{
	uint8_t *p = buf;

	while (len) {
		ssize_t n = read(0, p, len);

		if (n <= 0)
			exit(0);
		p += n;
		len -= n;
	}
}

static void write_all(const void *buf, size_t len)
{
	const uint8_t *p = buf;

	while (len) {
		ssize_t n = write(1, p, len);

		if (n <= 0)
			exit(1);
		p += n;
		len -= n;
	}
}

static void reply(uint32_t status, const void *data, uint32_t len)
{
	write_all(&status, sizeof(status));
	write_all(&len, sizeof(len));
	if (data && len)
		write_all(data, len);
}

static void post_recv(int i)
{
	struct ibv_sge sge = {
		.addr = (uintptr_t)(recv_buf + (size_t)i * RECV_SIZE),
		.length = RECV_SIZE,
		.lkey = recv_mr->lkey,
	};
	struct ibv_recv_wr wr = {
		.wr_id = i,
		.sg_list = &sge,
		.num_sge = 1,
	}, *bad;

	if (ibv_post_recv(qp, &wr, &bad))
		die("ibv_post_recv");
}

static void queue_msg(uint32_t status, const void *data, uint32_t len)
{
	struct msg *m = malloc(sizeof(*m) + len);

	if (!m)
		die("malloc");
	m->next = NULL;
	m->status = status;
	m->len = len;
	if (len)
		memcpy(m->data, data, len);
	*queue_tail = m;
	queue_tail = &m->next;
}

static void check_cm_events(void)
{
	struct rdma_cm_event *ev;

	while (!rdma_get_cm_event(ech, &ev)) {
		if (ev->event == RDMA_CM_EVENT_DISCONNECTED ||
		    ev->event == RDMA_CM_EVENT_DEVICE_REMOVAL)
			down = 1;
		rdma_ack_cm_event(ev);
	}
}

/*
 * Poll the CQ once. Receives go to the queue. Returns 1 when the send
 * completed (*send_status is set), 0 otherwise.
 */
static int poll_once(uint32_t *send_status)
{
	struct ibv_wc wc;
	int sent = 0;

	while (ibv_poll_cq(cq, 1, &wc) > 0) {
		if (wc.opcode == IBV_WC_SEND ||
		    (wc.status != IBV_WC_SUCCESS && wc.wr_id == UINT64_MAX)) {
			*send_status = wc.status;
			sent = 1;
			continue;
		}
		if (wc.status != IBV_WC_SUCCESS) {
			/* A flushed receive: the QP is in the error state. */
			down = 1;
			continue;
		}
		queue_msg(ST_OK, recv_buf + wc.wr_id * RECV_SIZE,
			  wc.byte_len);
		post_recv(wc.wr_id);
	}
	check_cm_events();
	return sent;
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000;
}

static void do_send(uint32_t len)
{
	struct ibv_sge sge = {
		.addr = (uintptr_t)send_buf,
		.length = len,
		.lkey = send_mr->lkey,
	};
	struct ibv_send_wr wr = {
		.wr_id = UINT64_MAX,
		.sg_list = &sge,
		.num_sge = 1,
		.opcode = IBV_WR_SEND,
		.send_flags = IBV_SEND_SIGNALED,
	}, *bad;
	uint64_t deadline = now_ms() + 10000;
	uint32_t st = 0;

	if (down) {
		reply(ST_DOWN, NULL, 0);
		return;
	}
	if (ibv_post_send(qp, &wr, &bad)) {
		reply(ST_DOWN, NULL, 0);
		return;
	}
	while (!poll_once(&st)) {
		if (now_ms() > deadline) {
			reply(ST_TIMEOUT, NULL, 0);
			return;
		}
		usleep(100);
	}
	if (st != IBV_WC_SUCCESS)
		reply(ST_WC_ERROR, NULL, st);
	else
		reply(ST_OK, NULL, 0);
}

static void do_recv(uint32_t timeout)
{
	uint64_t deadline = now_ms() + timeout;
	uint32_t st;
	struct msg *m;

	for (;;) {
		poll_once(&st);
		if (queue_head)
			break;
		if (down) {
			reply(ST_DOWN, NULL, 0);
			return;
		}
		if (now_ms() > deadline) {
			reply(ST_TIMEOUT, NULL, 0);
			return;
		}
		usleep(100);
	}
	m = queue_head;
	queue_head = m->next;
	if (!queue_head)
		queue_tail = &queue_head;
	reply(m->status, m->data, m->len);
	free(m);
}

static void wait_event(enum rdma_cm_event_type want)
{
	struct rdma_cm_event *ev;
	struct pollfd pfd = { .fd = ech->fd, .events = POLLIN };

	if (poll(&pfd, 1, 10000) <= 0) {
		fprintf(stderr, "iser_raw: no rdma_cm event\n");
		exit(1);
	}
	if (rdma_get_cm_event(ech, &ev))
		die("rdma_get_cm_event");
	if (ev->event != want) {
		fprintf(stderr, "iser_raw: rdma_cm event %s, status %d\n",
			rdma_event_str(ev->event), ev->status);
		exit(1);
	}
	rdma_ack_cm_event(ev);
}

static void modify_qp(enum ibv_qp_state state)
{
	struct ibv_qp_attr attr = { .qp_state = state };
	int mask;

	if (rdma_init_qp_attr(id, &attr, &mask))
		die("rdma_init_qp_attr");
	if (ibv_modify_qp(qp, &attr, mask))
		die("ibv_modify_qp");
}

static void connect_to(const char *addr, const char *port, int early)
{
	struct addrinfo *ai;
	struct ibv_qp_init_attr qa = {
		.cap = {
			.max_send_wr = 64,
			.max_recv_wr = NR_RECV,
			.max_send_sge = 1,
			.max_recv_sge = 1,
		},
		.qp_type = IBV_QPT_RC,
	};
	struct rdma_conn_param cp = {
		.responder_resources = 16,
		.initiator_depth = 16,
		.retry_count = 7,
		.rnr_retry_count = 7,
	};
	int i;

	if (getaddrinfo(addr, port, NULL, &ai))
		die("getaddrinfo");
	ech = rdma_create_event_channel();
	if (!ech)
		die("rdma_create_event_channel");
	if (rdma_create_id(ech, &id, NULL, RDMA_PS_TCP))
		die("rdma_create_id");
	if (rdma_resolve_addr(id, NULL, ai->ai_addr, 5000))
		die("rdma_resolve_addr");
	wait_event(RDMA_CM_EVENT_ADDR_RESOLVED);
	if (rdma_resolve_route(id, 5000))
		die("rdma_resolve_route");
	wait_event(RDMA_CM_EVENT_ROUTE_RESOLVED);
	freeaddrinfo(ai);

	pd = ibv_alloc_pd(id->verbs);
	if (!pd)
		die("ibv_alloc_pd");
	cq = ibv_create_cq(id->verbs, 256, NULL, NULL, 0);
	if (!cq)
		die("ibv_create_cq");
	qa.send_cq = cq;
	qa.recv_cq = cq;
	if (early) {
		qp = ibv_create_qp(pd, &qa);
		if (!qp)
			die("ibv_create_qp");
		modify_qp(IBV_QPS_INIT);
		cp.qp_num = qp->qp_num;
	} else {
		if (rdma_create_qp(id, pd, &qa))
			die("rdma_create_qp");
		qp = id->qp;
	}

	recv_buf = calloc(NR_RECV, RECV_SIZE);
	send_buf = calloc(1, SEND_SIZE);
	data_buf = calloc(1, DATA_SIZE);
	if (!recv_buf || !send_buf || !data_buf)
		die("calloc");
	recv_mr = ibv_reg_mr(pd, recv_buf, (size_t)NR_RECV * RECV_SIZE,
			     IBV_ACCESS_LOCAL_WRITE);
	send_mr = ibv_reg_mr(pd, send_buf, SEND_SIZE, 0);
	data_mr = ibv_reg_mr(pd, data_buf, DATA_SIZE,
			     IBV_ACCESS_LOCAL_WRITE |
			     IBV_ACCESS_REMOTE_READ |
			     IBV_ACCESS_REMOTE_WRITE);
	if (!recv_mr || !send_mr || !data_mr)
		die("ibv_reg_mr");
	for (i = 0; i < NR_RECV; i++)
		post_recv(i);

	if (rdma_connect(id, &cp))
		die("rdma_connect");
	if (early) {
		wait_event(RDMA_CM_EVENT_CONNECT_RESPONSE);
		modify_qp(IBV_QPS_RTR);
		modify_qp(IBV_QPS_RTS);
	} else {
		wait_event(RDMA_CM_EVENT_ESTABLISHED);
	}

	/* From here on, CM events are polled without blocking. */
	if (fcntl(ech->fd, F_SETFL, fcntl(ech->fd, F_GETFL) | O_NONBLOCK))
		die("fcntl");
}

int main(int argc, char **argv)
{
	static uint8_t req[SEND_SIZE + 16];

	if (argc != 3 && !(argc == 4 && !strcmp(argv[3], "early"))) {
		fprintf(stderr, "usage: iser_raw ADDR PORT [early]\n");
		return 2;
	}
	connect_to(argv[1], argv[2], argc == 4);
	reply(ST_OK, NULL, 0);

	for (;;) {
		uint8_t op;
		uint32_t len;
		uint64_t off;

		read_all(&op, 1);
		read_all(&len, sizeof(len));
		if (len > sizeof(req)) {
			fprintf(stderr, "iser_raw: request too long\n");
			return 1;
		}
		read_all(req, len);

		switch (op) {
		case 'S':
			if (len > SEND_SIZE)
				return 1;
			memcpy(send_buf, req, len);
			do_send(len);
			break;
		case 'R':
			do_recv(*(uint32_t *)req);
			break;
		case 'W':
			memcpy(&off, req, 8);
			if (off + len - 8 > DATA_SIZE)
				return 1;
			memcpy(data_buf + off, req + 8, len - 8);
			reply(ST_OK, NULL, 0);
			break;
		case 'G': {
			uint32_t n;

			memcpy(&off, req, 8);
			memcpy(&n, req + 8, 4);
			if (off + n > DATA_SIZE)
				return 1;
			reply(ST_OK, data_buf + off, n);
			break;
		}
		case 'I': {
			uint8_t info[12];
			uint64_t addr = (uintptr_t)data_buf;

			memcpy(info, &addr, 8);
			memcpy(info + 8, &data_mr->rkey, 4);
			reply(ST_OK, info, sizeof(info));
			break;
		}
		case 'E':
			if (rdma_establish(id))
				die("rdma_establish");
			reply(ST_OK, NULL, 0);
			break;
		default:
			fprintf(stderr, "iser_raw: unknown op %c\n", op);
			return 1;
		}
	}
}
