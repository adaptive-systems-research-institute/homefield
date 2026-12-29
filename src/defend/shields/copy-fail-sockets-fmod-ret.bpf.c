// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * CVE-2026-31431 (Copy Fail): refuse every new AF_ALG socket through fmod_ret
 * on security_socket_create. Substitute for lsm/socket_create where BPF LSM is
 * built in but not enabled in /sys/kernel/security/lsm.
 *
 * Adapted from cve-2026-31431-af-alg-block.bpf.c in
 * https://github.com/shirudo-dev/shirudo at 0cb42984a342.
 */

#define AF_ALG 38
#define EPERM 1

#define SEC(name) __attribute__((section(name), used))

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fmod_ret/security_socket_create")
int copy_fail_sockets_fmod_ret(unsigned long long *ctx)
{
	int ret = (int)ctx[4];

	if (ret != 0)
		return ret;
	return (int)ctx[0] == AF_ALG ? -EPERM : 0;
}
