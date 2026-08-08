// SPDX-License-Identifier: GPL-2.0
/*
 * memx_bench.cpp - MemX closed-loop UDP benchmark client (C++20).
 *
 * Each worker owns a connected UDP socket and runs one request in flight:
 * send { READ, page_id } -> block in recvfrom -> stamp the round trip.
 * Latency lands in a per-thread microsecond histogram (bounded memory,
 * exact percentiles), which is merged at the end.
 *
 *   ./bin/memx_bench -s 10.10.1.2 -t 8 -d 10 -n 10000
 *
 * By default requests are zero-padded to the response size so the XDP
 * program never has to call bpf_xdp_adjust_tail; -N disables the padding
 * and exercises the grow path instead.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <barrier>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "memx_common.h"

namespace {

using Clock = std::chrono::steady_clock;

/* 1 us buckets up to 100 ms, plus one overflow bucket. */
constexpr std::size_t kBuckets = 100'000;

struct Histogram {
	std::vector<std::uint64_t> bucket{std::vector<std::uint64_t>(kBuckets + 1, 0)};
	std::uint64_t count = 0;
	std::uint64_t sum_us = 0;
	std::uint64_t max_us = 0;
	std::uint64_t min_us = ~0ULL;

	void add(std::uint64_t us)
	{
		bucket[std::min<std::size_t>(us, kBuckets)]++;
		count++;
		sum_us += us;
		max_us = std::max(max_us, us);
		min_us = std::min(min_us, us);
	}
	void merge(const Histogram &o)
	{
		for (std::size_t i = 0; i <= kBuckets; ++i)
			bucket[i] += o.bucket[i];
		count += o.count;
		sum_us += o.sum_us;
		max_us = std::max(max_us, o.max_us);
		min_us = std::min(min_us, o.min_us);
	}
	/* p in (0,1]; returns microseconds. */
	std::uint64_t percentile(double p) const
	{
		if (count == 0)
			return 0;
		auto target = static_cast<std::uint64_t>(static_cast<double>(count) * p);
		std::uint64_t seen = 0;
		for (std::size_t i = 0; i <= kBuckets; ++i) {
			seen += bucket[i];
			if (seen >= target)
				return i;
		}
		return kBuckets;
	}
};

struct Result {
	Histogram hist;
	std::uint64_t sent = 0;
	std::uint64_t ok = 0;
	std::uint64_t timeouts = 0;  /* recv hit SO_RCVTIMEO: datagram lost   */
	std::uint64_t errs = 0;      /* ICMP unreachable, ENOBUFS, ...        */
	std::uint64_t bad = 0;       /* short / mismatched / corrupt replies  */
};

struct Options {
	std::string server = "10.10.1.2";
	std::uint16_t port = MEMX_PORT;
	unsigned threads = 4;
	unsigned duration_s = 10;
	unsigned warmup_s = 1;
	std::uint32_t pages = MEMX_MAX_PAGES;
	bool pad = true;
	bool verify = false;
};

/* xorshift64*: cheap, so the generator never shows up in the latency. */
struct Rng {
	std::uint64_t s;
	explicit Rng(std::uint64_t seed) : s(seed ? seed : 0x9E3779B97F4A7C15ULL) {}
	std::uint32_t next(std::uint32_t bound)
	{
		s ^= s >> 12;
		s ^= s << 25;
		s ^= s >> 27;
		return static_cast<std::uint32_t>((s * 0x2545F4914F6CDD1DULL) >> 33) % bound;
	}
};

std::atomic<bool> g_run{true};

void worker(unsigned id, const Options &opt, Result &out, std::barrier<> &start,
	    Clock::time_point warmup_end, Clock::time_point deadline)
{
	int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		std::perror("socket");
		start.arrive_and_drop();
		return;
	}

	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_port = ::htons(opt.port);
	if (::inet_pton(AF_INET, opt.server.c_str(), &addr.sin_addr) != 1) {
		std::fprintf(stderr, "bad server address '%s'\n", opt.server.c_str());
		::close(fd);
		start.arrive_and_drop();
		return;
	}
	/* connect() a datagram socket: lets us use send/recv and makes the
	 * kernel drop replies from anyone else. */
	if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
		std::perror("connect");
		::close(fd);
		start.arrive_and_drop();
		return;
	}

	timeval tv{};
	tv.tv_sec = 0;
	tv.tv_usec = 200'000;   /* 200 ms - a lost UDP datagram must not stall */
	::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	const std::size_t req_len = opt.pad ? static_cast<std::size_t>(MEMX_RESP_SIZE)
					    : sizeof(memx_req);
	std::vector<std::uint8_t> tx(req_len, 0);
	std::vector<std::uint8_t> rx(MEMX_RESP_SIZE + 64);
	auto *req = reinterpret_cast<memx_req *>(tx.data());
	req->cmd = ::htonl(MEMX_CMD_READ);

	Rng rng(0x5DEECE66DULL + id * 7919ULL);

	start.arrive_and_wait();

	bool warm = false;
	while (g_run.load(std::memory_order_relaxed)) {
		auto now = Clock::now();
		if (now >= deadline)
			break;
		if (!warm && now >= warmup_end) {
			warm = true;   /* discard everything measured so far */
			out.hist = Histogram{};
			out.sent = out.ok = out.timeouts = out.errs = out.bad = 0;
		}

		const std::uint32_t page_id = rng.next(opt.pages);
		req->page_id = ::htonl(page_id);

		const auto t0 = Clock::now();
		if (::send(fd, tx.data(), tx.size(), 0) < 0) {
			out.errs++;
			continue;
		}
		out.sent++;

		const ssize_t n = ::recv(fd, rx.data(), rx.size(), 0);
		const auto t1 = Clock::now();

		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				out.timeouts++;
			else
				out.errs++;   /* e.g. ECONNREFUSED: nothing listening */
			continue;
		}
		if (n < static_cast<ssize_t>(MEMX_RESP_SIZE)) {
			out.bad++;
			continue;
		}

		const auto *hdr = reinterpret_cast<const memx_resp_hdr *>(rx.data());
		if (::ntohl(hdr->page_id) != page_id || ::ntohl(hdr->status) != MEMX_OK) {
			out.bad++;
			continue;
		}
		if (opt.verify) {
			const std::uint8_t *p = rx.data() + sizeof(memx_resp_hdr);
			bool good = true;
			for (int off = 0; off < MEMX_PAGE_SIZE && good; off += 97)
				good = (p[off] == memx_mock_byte(page_id, off));
			if (!good) {
				out.bad++;
				continue;
			}
		}

		out.ok++;
		out.hist.add(static_cast<std::uint64_t>(
			std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));
	}

	::close(fd);
}

void usage(const char *argv0)
{
	std::fprintf(stderr,
		     "MemX benchmark client\n\n"
		     "usage: %s [options]\n"
		     "  -s <ip>      server IPv4 (default 10.10.1.2)\n"
		     "  -p <port>    server UDP port (default %d)\n"
		     "  -t <n>       worker threads (default 4)\n"
		     "  -d <sec>     measurement duration (default 10)\n"
		     "  -w <sec>     warmup, discarded (default 1)\n"
		     "  -n <pages>   page_id space to sample (default %d)\n"
		     "  -N           do NOT pad requests (exercises xdp_adjust_tail)\n"
		     "  -V           verify returned page contents\n"
		     "  -h           this help\n",
		     argv0, MEMX_PORT, MEMX_MAX_PAGES);
}

} // namespace

int main(int argc, char **argv)
{
	Options opt;
	int c;

	while ((c = ::getopt(argc, argv, "s:p:t:d:w:n:NVh")) != -1) {
		switch (c) {
		case 's': opt.server = optarg; break;
		case 'p': opt.port = static_cast<std::uint16_t>(std::stoul(optarg)); break;
		case 't': opt.threads = static_cast<unsigned>(std::stoul(optarg)); break;
		case 'd': opt.duration_s = static_cast<unsigned>(std::stoul(optarg)); break;
		case 'w': opt.warmup_s = static_cast<unsigned>(std::stoul(optarg)); break;
		case 'n': opt.pages = static_cast<std::uint32_t>(std::stoul(optarg)); break;
		case 'N': opt.pad = false; break;
		case 'V': opt.verify = true; break;
		case 'h': usage(argv[0]); return 0;
		default:  usage(argv[0]); return 1;
		}
	}
	if (opt.threads == 0 || opt.pages == 0 || opt.pages > MEMX_MAX_PAGES) {
		usage(argv[0]);
		return 1;
	}

	std::printf("[bench] %s:%u  threads=%u  duration=%us (+%us warmup)  pages=%u  "
		    "req=%zuB resp=%dB\n",
		    opt.server.c_str(), opt.port, opt.threads, opt.duration_s, opt.warmup_s,
		    opt.pages, opt.pad ? static_cast<std::size_t>(MEMX_RESP_SIZE)
				       : sizeof(memx_req),
		    MEMX_RESP_SIZE);

	struct sigaction sa {};
	sa.sa_handler = [](int) { g_run.store(false, std::memory_order_relaxed); };
	::sigemptyset(&sa.sa_mask);
	::sigaction(SIGINT, &sa, nullptr);
	::sigaction(SIGTERM, &sa, nullptr);

	std::vector<Result> results(opt.threads);
	std::barrier start(static_cast<std::ptrdiff_t>(opt.threads) + 1);

	const auto t_launch = Clock::now() + std::chrono::milliseconds(50);
	const auto t_warm = t_launch + std::chrono::seconds(opt.warmup_s);
	const auto t_end = t_warm + std::chrono::seconds(opt.duration_s);

	std::vector<std::jthread> pool;
	pool.reserve(opt.threads);
	for (unsigned i = 0; i < opt.threads; ++i)
		pool.emplace_back(worker, i, std::cref(opt), std::ref(results[i]),
				  std::ref(start), t_warm, t_end);

	start.arrive_and_wait();
	const auto measured_start = Clock::now();
	pool.clear();   /* jthread joins on destruction */
	const auto measured_end = Clock::now();

	Histogram all;
	std::uint64_t sent = 0, ok = 0, timeouts = 0, errs = 0, bad = 0;
	for (const auto &r : results) {
		all.merge(r.hist);
		sent += r.sent;
		ok += r.ok;
		timeouts += r.timeouts;
		errs += r.errs;
		bad += r.bad;
	}

	const double secs =
		std::chrono::duration<double>(measured_end - measured_start).count() -
		static_cast<double>(opt.warmup_s);
	const double eff = secs > 0.0 ? secs : 1.0;
	const double rps = static_cast<double>(ok) / eff;

	std::printf("\n--- MemX results -----------------------------------------\n");
	std::printf("  duration          %.2f s\n", eff);
	std::printf("  requests sent     %llu\n", static_cast<unsigned long long>(sent));
	std::printf("  responses ok      %llu\n", static_cast<unsigned long long>(ok));
	std::printf("  timeouts          %llu\n", static_cast<unsigned long long>(timeouts));
	std::printf("  socket errors     %llu\n", static_cast<unsigned long long>(errs));
	std::printf("  bad replies       %llu\n", static_cast<unsigned long long>(bad));
	std::printf("  throughput        %.0f req/s\n", rps);
	std::printf("  goodput           %.1f MiB/s (%.2f Gbps wire)\n",
		    rps * MEMX_PAGE_SIZE / (1024.0 * 1024.0),
		    rps * MEMX_RESP_FRAME * 8.0 / 1e9);
	if (all.count) {
		std::printf("  latency min/mean  %llu / %.1f us\n",
			    static_cast<unsigned long long>(all.min_us),
			    static_cast<double>(all.sum_us) / static_cast<double>(all.count));
		std::printf("  latency P50       %llu us\n",
			    static_cast<unsigned long long>(all.percentile(0.50)));
		std::printf("  latency P90       %llu us\n",
			    static_cast<unsigned long long>(all.percentile(0.90)));
		std::printf("  latency P99       %llu us\n",
			    static_cast<unsigned long long>(all.percentile(0.99)));
		std::printf("  latency P99.9     %llu us\n",
			    static_cast<unsigned long long>(all.percentile(0.999)));
		std::printf("  latency max       %llu us\n",
			    static_cast<unsigned long long>(all.max_us));
	} else {
		std::printf("  no successful responses - is memx_user attached?\n");
	}
	std::printf("----------------------------------------------------------\n");

	return (ok == 0) ? 2 : 0;
}
