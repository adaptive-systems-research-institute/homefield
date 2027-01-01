// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * CVE-2026-31431 (Copy Fail): refuse a zero-copy splice into an AF_ALG
 * socket. The bug needs page cache pages that a splice places in the socket.
 * A send that copies its data cannot reach it, so ordinary use of the
 * kernel's crypto sockets keeps working.
 *
 * Adapted from cve-2026-31431-alg-splice-block.bpf.c in
 * https://github.com/shirudo-dev/shirudo at 0cb42984a342. The condition is
 * the same. The types are declared here, and the fields are read directly so
 * that the program also loads where lockdown forbids bpf_probe_read_kernel().
 */

#define AF_ALG 38
#define EACCES 13
/* include/linux/socket.h, kernel-internal, since Linux 6.5. */
#define MSG_SPLICE_PAGES 0x8000000

#define SEC(name) __attribute__((section(name), used))
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct sock_common {
	unsigned short skc_family;
};
struct sock {
	struct sock_common __sk_common;
};
struct socket {
	struct sock *sk;
};
struct msghdr {
	unsigned int msg_flags;
};
#pragma clang attribute pop

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/socket_sendmsg")
int copy_fail_splice(unsigned long long *ctx)
{
	int ret = (int)ctx[3];
	struct socket *sock = (void *)ctx[0];
	struct msghdr *msg = (void *)ctx[1];
	struct sock *sk;

	if (ret != 0)
		return ret;
	/* Newer kernels refuse to load a read through a pointer that may be null. */
	sk = sock->sk;
	if (!sk || sk->__sk_common.skc_family != AF_ALG)
		return 0;
	return msg->msg_flags & MSG_SPLICE_PAGES ? -EACCES : 0;
}
