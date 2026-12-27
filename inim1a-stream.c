// SPDX-License-Identifier: MPL-2.0
/*
 *	inim1a-stream - Decode the video stream sent by BambuLab A1 mini.
 *	Copyright (C) 2026 Yao Zi <me@ziyao.cc>
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 202405L

#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <endian.h>
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define check_msg(cond, ...) do { \
	if (!(cond)) {							\
		fprintf(stderr, __VA_ARGS__);				\
		exit(EXIT_FAILURE);					\
	}								\
} while (0)

#define check_perror(cond, msg) check_msg(cond, msg ": %s\n", strerror(errno))

#pragma pack(push, 1)

typedef struct {
	uint32_t size;
	uint32_t type;
	uint32_t flags;
	uint32_t zero;
	uint8_t username[32];
	uint8_t password[32];
} Packet_Auth;

typedef struct {
	uint32_t payloadSize;
	uint32_t itrack;
	uint32_t flags;
	uint32_t zero;
} Packet_Frame;

#pragma pack(pop)

static void
usage(const char *progname)
{
	fprintf(stderr, "Decode frames sent by BambuLab A1 mini to stdout\n\n");
	fprintf(stderr, "Usage:\n");
	fprintf(stderr, "	%s <hostname> <port>\n\n", progname);
	fprintf(stderr, "TLS is expected to be handled by a tunnel.\n");
	fprintf(stderr,	"The printer's access code should be specified by "
			"environment variable \"ACCESS_CODE\".\n");
}

static void
write_bytes(int fd, const void *buf, size_t size)
{
	const uint8_t *p = buf;

	while (size) {
		ssize_t t = write(fd, p, size);
		check_perror(t > 0, "failed to write to the peer");

		p += t;
		size -= t;
	}
}

static void
read_bytes(int fd, void *buf, size_t size)
{
	uint8_t *p = buf;

	while (size) {
		ssize_t t = read(fd, p, size);
		check_msg(t, "read EOF from the peer\n");
		check_perror(t > 0, "failed to read from the peer");

		p += t;
		size -= t;
	}
}

static size_t
s_min(size_t a, size_t b)
{
	return a < b ? a : b;
}

static void
copy_bytes(int out, int in, size_t size)
{
	uint8_t buf[4096];

	while (size) {
		ssize_t t = read(in, buf, s_min(sizeof(buf), size));
		check_msg(t, "read EOF from the peer\n");
		check_perror(t > 0, "failed to read from the peer");

		size -= t;

		const uint8_t *p = buf;
		while (t) {
			ssize_t ret = write(out, p, t);
			if (ret < 0 && errno == EPIPE)
				exit(EXIT_SUCCESS);
			check_perror(ret > 0, "failed to write the data");

			p += ret;
			t -= ret;
		}
	}
}

int
main(int argc, char const *argv[])
{
	if (argc != 3) {
		usage(argv[0]);
		return EXIT_FAILURE;
	}

	const char *accessCode = getenv("ACCESS_CODE");
	check_msg(accessCode, "ACCESS_CODE environment variable is missing\n");

	struct addrinfo hints = {
		.ai_family	= AF_UNSPEC,
		.ai_socktype	= SOCK_STREAM,
	};
	struct addrinfo *res;
	int ret = getaddrinfo(argv[1], argv[2], &hints, &res);
	check_msg(!ret, "failed to resolve the host: %s\n",
		  ret == EAI_SYSTEM ? strerror(errno) : gai_strerror(ret));

	int sock = -1;
	for (ret = -1; ret < 0 && res; res = res->ai_next) {
		close(sock);

		sock = socket(res->ai_family, res->ai_socktype, 0);
		check_perror(sock >= 0, "failed to create the socket");

		ret = connect(sock, res->ai_addr, res->ai_addrlen);
	}

	check_perror(!ret, "failed to connect to the host");

	struct sigaction act = {
		.sa_handler	= SIG_IGN,
	};
	ret = sigaction(SIGPIPE, &act, NULL);
	check_perror(!ret, "failed to setup signal handler");

	Packet_Auth auth = {
		.size		= htole32(sizeof(auth.username) +
					  sizeof(auth.password)),
		.type		= htole32(0x3000),
		.flags		= htole32(0),
		.zero		= htole32(0),
	};

	strncpy((char *)&auth.username, "bblp", sizeof(auth.username));
	strncpy((char *)&auth.password, accessCode, sizeof(auth.password));

	write_bytes(sock, &auth, sizeof(auth));

	while (1) {
		Packet_Frame frame;
		read_bytes(sock, &frame, sizeof(frame));

		frame.payloadSize	= le32toh(frame.payloadSize);
		frame.itrack		= le32toh(frame.itrack);
		frame.flags		= le32toh(frame.flags);
		check_msg(frame.itrack == 0,
			  "invalid itrack field in frame header, "
			  "expect 0x%x, got 0x%x\n",
			  0, frame.itrack);
		check_msg(frame.flags == 1,
			  "invalid flags field in frame header, "
			  "expect 0x%x, got 0x%x\n",
			  1, frame.flags);

		copy_bytes(STDOUT_FILENO, sock, frame.payloadSize);
	}

	return 0;
}
