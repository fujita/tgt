/*
 * Minimal unit test helpers with TAP output.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#ifndef __UNIT_H__
#define __UNIT_H__

#include <stdio.h>

extern int unit_failed;

/* Run one test function and print one TAP line for it. */
void unit_run(const char *name, void (*fn)(void));
int unit_done(void);

#define UNIT_RUN(fn) unit_run(#fn, fn)

#define CHECK(cond)							\
do {									\
	if (!(cond)) {							\
		printf("# %s:%d: CHECK(%s) failed\n",			\
		       __FILE__, __LINE__, #cond);			\
		unit_failed = 1;					\
	}								\
} while (0)

#define CHECK_EQ(a, b)							\
do {									\
	long long __a = (long long)(a), __b = (long long)(b);		\
	if (__a != __b) {						\
		printf("# %s:%d: %s == %s failed: %lld != %lld\n",	\
		       __FILE__, __LINE__, #a, #b, __a, __b);		\
		unit_failed = 1;					\
	}								\
} while (0)

/* Stop the current test if a check failed. */
#define REQUIRE(cond)							\
do {									\
	CHECK(cond);							\
	if (unit_failed)						\
		return;							\
} while (0)

#endif
