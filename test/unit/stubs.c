/*
 * Replacements for the symbols of tgtd.c, so that the rest of tgtd can
 * be linked into a unit test program.
 *
 * The event functions keep a list of file descriptors. A test calls
 * unit_poll_events() to run the handlers, in place of the epoll loop
 * of tgtd.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#include <errno.h>
#include <poll.h>
#include <stdlib.h>

#include "list.h"
#include "util.h"
#include "tgtd.h"
#include "harness.h"

int system_active = 1;
short int control_port;

struct unit_event {
	int fd;
	int events;
	event_handler_t handler;
	void *data;
	struct list_head list;
};

static LIST_HEAD(unit_events);

int tgt_event_add(int fd, int events, event_handler_t handler, void *data)
{
	struct unit_event *ev;

	ev = zalloc(sizeof(*ev));
	if (!ev)
		return -ENOMEM;
	ev->fd = fd;
	ev->events = events;
	ev->handler = handler;
	ev->data = data;
	list_add_tail(&ev->list, &unit_events);
	return 0;
}

static struct unit_event *unit_event_lookup(int fd)
{
	struct unit_event *ev;

	list_for_each_entry(ev, &unit_events, list)
		if (ev->fd == fd)
			return ev;
	return NULL;
}

void tgt_event_del(int fd)
{
	struct unit_event *ev = unit_event_lookup(fd);

	if (ev) {
		list_del(&ev->list);
		free(ev);
	}
}

int tgt_event_modify(int fd, int events)
{
	struct unit_event *ev = unit_event_lookup(fd);

	if (!ev)
		return -EINVAL;
	ev->events = events;
	return 0;
}

int unit_poll_events(int timeout_ms)
{
	struct pollfd pfd[16];
	struct unit_event *ev, *evs[16];
	int i, n = 0, ret;

	list_for_each_entry(ev, &unit_events, list) {
		if (n == ARRAY_SIZE(pfd))
			break;
		pfd[n].fd = ev->fd;
		pfd[n].events = ev->events;
		pfd[n].revents = 0;
		evs[n++] = ev;
	}

	ret = poll(pfd, n, timeout_ms);
	if (ret <= 0)
		return ret;

	for (i = 0; i < n; i++)
		if (pfd[i].revents)
			evs[i]->handler(evs[i]->fd, pfd[i].revents,
					evs[i]->data);
	return ret;
}

int call_program(const char *cmd, void (*callback)(void *data, int result),
		 void *data, char *output, int op_len, int flags)
{
	return -EINVAL;
}

int setup_param(char *name, int (*parser)(char *))
{
	return 0;
}

int lld_init_one(int lld_index)
{
	return 0;
}
