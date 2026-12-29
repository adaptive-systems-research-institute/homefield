// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * CVE-2026-31431 (Copy Fail): refuse every new AF_ALG socket. This takes the
 * faulty code out of reach, and with it all use of the kernel's crypto
 * algorithms through sockets. It is for kernels before 6.5, where a splice
 * does not pass a hook that copy-fail-splice could use.
 *
 * Adapted from cve-2026-31431-af-alg-block.bpf.c in
 * https://github.com/shirudo-dev/shirudo at 0cb42984a342.
 */

#define AF_ALG 38
#define EPERM 1

#define SEC(name) __attribute__((section(name), used))

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/socket_create")
int copy_fail_sockets(unsigned long long *ctx)
{
	int ret = (int)ctx[4];

	if (ret != 0)
		return ret;
	return (int)ctx[0] == AF_ALG ? -EPERM : 0;
}
