// SPDX-License-Identifier: GPL-2.0-or-later
/* Check a connection over a path with a long round-trip time.
 *
 * The path delay is added by the caller (see rtt_tests() in runtest.sh).
 * Each endpoint sets initial_smoothed_rtt to the RTT of the path, then the
 * client sends requests one at a time and waits for each response.
 */

#include <sys/socket.h>
#include <arpa/inet.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <netdb.h>
#include <time.h>
#include <netinet/quic.h>

#define MSG_LEN	64

static double start;

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9 - start;
}

static int parse_address(const char *address, const char *port,
			 struct sockaddr_storage *sas)
{
	struct addrinfo hints = {}, *res;

	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;

	if (getaddrinfo(address, port, &hints, &res)) {
		printf("parse address failed\n");
		return -1;
	}
	memcpy(sas, res->ai_addr, res->ai_addrlen);
	freeaddrinfo(res);
	return 0;
}

/* Set the initial RTT, and an idle timeout that outlasts a handshake over the
 * path.  Nagle's algorithm would hold a message until the previous one is
 * acknowledged, one RTT later.
 */
static int set_rtt(int sockfd, unsigned int rtt_ms, unsigned int idle_ms)
{
	struct quic_transport_param param = {};
	struct quic_config config = {};
	unsigned int len;

	if (idle_ms) {
		param.max_idle_timeout = idle_ms * 1000;
		if (setsockopt(sockfd, SOL_QUIC, QUIC_SOCKOPT_TRANSPORT_PARAM,
			       &param, sizeof(param))) {
			printf("set max_idle_timeout %u ms failed: %d\n",
			       idle_ms, errno);
			return -1;
		}
	}

	config.stream_data_nodelay = 1;
	config.initial_smoothed_rtt = rtt_ms * 1000;
	if (setsockopt(sockfd, SOL_QUIC, QUIC_SOCKOPT_CONFIG, &config,
		       sizeof(config))) {
		printf("set initial_smoothed_rtt %u ms failed: %d\n",
		       rtt_ms, errno);
		return -1;
	}
	len = sizeof(config);
	memset(&config, 0, sizeof(config));
	if (getsockopt(sockfd, SOL_QUIC, QUIC_SOCKOPT_CONFIG, &config, &len) ||
	    (rtt_ms && config.initial_smoothed_rtt != rtt_ms * 1000)) {
		printf("get initial_smoothed_rtt failed: %u\n",
		       config.initial_smoothed_rtt);
		return -1;
	}
	return 0;
}

static int do_client(int argc, char *argv[])
{
	unsigned int flags, rtt_ms, idle_ms, rounds, i;
	struct sockaddr_storage ra = {};
	char msg[MSG_LEN];
	int ret, sockfd;
	int64_t sid;

	if (argc < 8) {
		printf("%s client <PEER ADDR> <PEER PORT> <PSK_FILE> "
		       "<INITIAL RTT ms | 0> <IDLE TIMEOUT ms | 0> <ROUNDS>\n",
		       argv[0]);
		return 0;
	}
	rtt_ms = (unsigned int)atoi(argv[5]);
	idle_ms = (unsigned int)atoi(argv[6]);
	rounds = (unsigned int)atoi(argv[7]);

	if (parse_address(argv[2], argv[3], &ra))
		return -1;
	sockfd = socket(ra.ss_family, SOCK_DGRAM, IPPROTO_QUIC);
	if (sockfd < 0) {
		printf("socket create failed\n");
		return -1;
	}
	if (set_rtt(sockfd, rtt_ms, idle_ms))
		return -1;
	if (connect(sockfd, (struct sockaddr *)&ra, sizeof(ra))) {
		printf("socket connect failed\n");
		return -1;
	}

	if (quic_client_handshake(sockfd, argv[4], NULL, NULL)) {
		printf("handshake failed: %d\n", errno);
		return -1;
	}
	printf("%8.3f handshake done\n", now());

	for (i = 0; i < rounds; i++) {
		snprintf(msg, sizeof(msg), "request %u", i);
		sid = (int64_t)i << 2; /* Client-initiated bidi stream */
		flags = MSG_QUIC_STREAM_NEW | MSG_QUIC_STREAM_FIN;
		ret = quic_sendmsg(sockfd, msg, strlen(msg), sid, flags);
		if (ret == -1) {
			printf("send error %d\n", errno);
			return -1;
		}

		flags = 0;
		memset(msg, 0, sizeof(msg));
		ret = quic_recvmsg(sockfd, msg, sizeof(msg) - 1, &sid, &flags);
		if (ret == -1) {
			printf("recv error %d\n", errno);
			return -1;
		}
		printf("%8.3f recv '%s'\n", now(), msg);
	}
	close(sockfd);
	return 0;
}

static int do_server(int argc, char *argv[])
{
	unsigned int addrlen, flags, rtt_ms, idle_ms;
	struct sockaddr_storage sa = {};
	int ret, sockfd, listenfd;
	char msg[MSG_LEN];
	int64_t sid;

	if (argc < 7) {
		printf("%s server <LOCAL ADDR> <LOCAL PORT> <PSK_FILE> "
		       "<INITIAL RTT ms | 0> <IDLE TIMEOUT ms | 0>\n", argv[0]);
		return 0;
	}
	rtt_ms = (unsigned int)atoi(argv[5]);
	idle_ms = (unsigned int)atoi(argv[6]);

	if (parse_address(argv[2], argv[3], &sa))
		return -1;
	listenfd = socket(sa.ss_family, SOCK_DGRAM, IPPROTO_QUIC);
	if (listenfd < 0) {
		printf("socket create failed\n");
		return -1;
	}
	if (bind(listenfd, (struct sockaddr *)&sa, sizeof(sa))) {
		printf("socket bind failed\n");
		return -1;
	}
	/* The accepted socket inherits these settings. */
	if (set_rtt(listenfd, rtt_ms, idle_ms))
		return -1;
	if (listen(listenfd, 1)) {
		printf("socket listen failed\n");
		return -1;
	}
	addrlen = sizeof(sa);
	sockfd = accept(listenfd, (struct sockaddr *)&sa, &addrlen);
	if (sockfd < 0) {
		printf("socket accept failed %d\n", errno);
		return -1;
	}
	if (quic_server_handshake(sockfd, argv[4], NULL, NULL)) {
		printf("handshake failed: %d\n", errno);
		return -1;
	}
	printf("%8.3f handshake done\n", now());

	while (1) {
		flags = 0;
		memset(msg, 0, sizeof(msg));
		ret = quic_recvmsg(sockfd, msg, sizeof(msg) - 1, &sid, &flags);
		if (ret <= 0)
			break;
		printf("%8.3f recv '%s'\n", now(), msg);

		memcpy(msg, "response", 8); /* Same length as "request " */
		flags = MSG_QUIC_STREAM_FIN;
		ret = quic_sendmsg(sockfd, msg, strlen(msg), sid, flags);
		if (ret == -1) {
			printf("send error %d\n", errno);
			return -1;
		}
	}
	close(sockfd);
	close(listenfd);
	return 0;
}

int main(int argc, char *argv[])
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	start = now();

	if (argc < 2 || (strcmp(argv[1], "server") && strcmp(argv[1], "client"))) {
		printf("%s server|client ...\n", argv[0]);
		return 0;
	}
	if (!strcmp(argv[1], "client"))
		return do_client(argc, argv);
	return do_server(argc, argv);
}
