/*
 * Minimal unit test helpers with TAP output.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, version 2 of the
 * License.
 */
#include <stdio.h>

#include "unit.h"

int unit_failed;
static int unit_count, unit_failures;

void unit_run(const char *name, void (*fn)(void))
{
	unit_failed = 0;
	fn();
	unit_count++;
	if (unit_failed)
		unit_failures++;
	printf("%sok %d - %s\n", unit_failed ? "not " : "", unit_count, name);
	fflush(stdout);
}

int unit_done(void)
{
	printf("1..%d\n", unit_count);
	if (unit_failures)
		printf("# %d of %d tests failed\n", unit_failures, unit_count);
	return unit_failures ? 1 : 0;
}
