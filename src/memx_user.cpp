// SPDX-License-Identifier: GPL-2.0
/*
 * memx_user.cpp - MemX control plane (C++20).
 *
 * Owns the eBPF lifecycle with RAII: load the skeleton, seed the KV cache
 * map with mock tensor pages, attach the XDP program to a NIC, then sit in
 * a stats loop until SIGINT/SIGTERM, at which point every resource unwinds
 * in destructor order and the NIC is left clean.
 *
 *   sudo ./bin/memx_user -i veth_server -n 10000
 *   sudo ./bin/memx_user -i eth0 -S          # generic/SKB mode fallback
 */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>

#include <net/if.h>
#include <sys/resource.h>
#include <unistd.h>
#include <csignal>
#include <cerrno>
#include <cstdarg>
#include <cstring>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "memx_common.h"
#include "memx_kern.skel.h"

namespace {

std::atomic<bool> g_stop{false};

void on_signal(int) { g_stop.store(true, std::memory_order_relaxed); }

int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return std::vfprintf(stderr, fmt, args);
}

std::string errstr(int err) { return std::strerror(err < 0 ? -err : err); }

/* ---------------- RAII wrappers around libbpf resources -------------- */

struct SkelDeleter {
	void operator()(memx_kern_bpf *s) const noexcept { memx_kern_bpf__destroy(s); }
};
using SkelPtr = std::unique_ptr<memx_kern_bpf, SkelDeleter>;

/* Detaches the XDP program from the interface when it goes out of scope. */
class XdpLink {
public:
	XdpLink() = default;
	XdpLink(int ifindex, int prog_fd, __u32 flags) : ifindex_(ifindex), flags_(flags)
	{
		int err = bpf_xdp_attach(ifindex_, prog_fd, flags_, nullptr);
		if (err) {
			ifindex_ = -1;
			throw std::runtime_error("bpf_xdp_attach: " + errstr(err));
		}
	}
	XdpLink(const XdpLink &) = delete;
	XdpLink &operator=(const XdpLink &) = delete;
	XdpLink(XdpLink &&o) noexcept { swap(o); }
	XdpLink &operator=(XdpLink &&o) noexcept
	{
		if (this != &o) {
			reset();
			swap(o);
		}
		return *this;
	}
	~XdpLink() { reset(); }

	void reset() noexcept
	{
		if (ifindex_ >= 0) {
			bpf_xdp_detach(ifindex_, flags_, nullptr);
			ifindex_ = -1;
		}
	}

private:
	void swap(XdpLink &o) noexcept
	{
		std::swap(ifindex_, o.ifindex_);
		std::swap(flags_, o.flags_);
	}
	int ifindex_ = -1;
	__u32 flags_ = 0;
};

/* --------------------------- the server ----------------------------- */

struct Options {
	std::string ifname = "veth_server";
	std::uint32_t pages = MEMX_MAX_PAGES;
	bool skb_mode = false;
	bool verbose = false;
	unsigned interval_s = 1;
};

class MemXServer {
public:
	explicit MemXServer(const Options &opt) : opt_(opt)
	{
		ifindex_ = static_cast<int>(::if_nametoindex(opt_.ifname.c_str()));
		if (ifindex_ == 0)
			throw std::runtime_error("unknown interface '" + opt_.ifname + "'");

		skel_.reset(memx_kern_bpf__open_and_load());
		if (!skel_)
			throw std::runtime_error("open_and_load failed: " + errstr(errno) +
						 " (need root / CAP_BPF?)");

		ncpu_ = ::libbpf_num_possible_cpus();
		if (ncpu_ <= 0)
			ncpu_ = 1;
	}

	/* Fill the BPF array map with deterministic mock KV tensor pages. */
	void seed_mock_data()
	{
		if (opt_.pages > MEMX_MAX_PAGES)
			throw std::runtime_error("pages exceeds MEMX_MAX_PAGES");

		memx_page page{};
		auto *map = skel_->maps.kv_store;

		for (std::uint32_t id = 0; id < opt_.pages; ++id) {
			for (int off = 0; off < MEMX_PAGE_SIZE; ++off)
				page.data[off] = memx_mock_byte(id, off);

			int err = ::bpf_map__update_elem(map, &id, sizeof(id), &page,
							 sizeof(page), BPF_ANY);
			if (err)
				throw std::runtime_error("map update (page " +
							 std::to_string(id) +
							 "): " + errstr(err));
		}
		std::printf("[memx] seeded %u pages x %d B = %.1f MiB into kv_store\n",
			    opt_.pages, MEMX_PAGE_SIZE,
			    static_cast<double>(opt_.pages) * MEMX_PAGE_SIZE / (1024.0 * 1024.0));
	}

	void attach()
	{
		const __u32 flags = opt_.skb_mode ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
		try {
			link_ = XdpLink(ifindex_, ::bpf_program__fd(skel_->progs.memx_tx_bounce),
					flags);
		} catch (const std::runtime_error &e) {
			if (opt_.skb_mode)
				throw;
			std::fprintf(stderr, "[memx] native XDP failed (%s), retrying in SKB mode\n",
				     e.what());
			link_ = XdpLink(ifindex_,
					::bpf_program__fd(skel_->progs.memx_tx_bounce),
					XDP_FLAGS_SKB_MODE);
		}
		std::printf("[memx] XDP attached to %s (ifindex %d), serving UDP/%d\n",
			    opt_.ifname.c_str(), ifindex_, MEMX_PORT);
	}

	/* Blocks until SIGINT/SIGTERM. */
	void run()
	{
		std::uint64_t prev[MEMX_STAT_N] = {};
		bool first = true;

		std::printf("[memx] ctrl-c to detach\n");
		while (!g_stop.load(std::memory_order_relaxed)) {
			std::this_thread::sleep_for(std::chrono::seconds(opt_.interval_s));
			if (g_stop.load(std::memory_order_relaxed))
				break;

			std::uint64_t now[MEMX_STAT_N] = {};
			for (std::uint32_t s = 0; s < MEMX_STAT_N; ++s)
				now[s] = read_stat(s);

			if (!first) {
				double d = opt_.interval_s;
				std::printf("[memx] hit %10llu (%9.0f/s)  miss %8llu  drop %6llu\n",
					    static_cast<unsigned long long>(now[MEMX_STAT_HIT]),
					    (now[MEMX_STAT_HIT] - prev[MEMX_STAT_HIT]) / d,
					    static_cast<unsigned long long>(now[MEMX_STAT_MISS]),
					    static_cast<unsigned long long>(now[MEMX_STAT_DROP]));
				std::fflush(stdout);
			}
			for (std::uint32_t s = 0; s < MEMX_STAT_N; ++s)
				prev[s] = now[s];
			first = false;
		}
		std::printf("\n[memx] signal received, detaching XDP from %s\n",
			    opt_.ifname.c_str());
	}

private:
	std::uint64_t read_stat(std::uint32_t key) const
	{
		std::vector<std::uint64_t> per_cpu(static_cast<std::size_t>(ncpu_), 0);
		int err = ::bpf_map__lookup_elem(skel_->maps.stats, &key, sizeof(key),
						 per_cpu.data(),
						 per_cpu.size() * sizeof(std::uint64_t), 0);
		if (err)
			return 0;

		std::uint64_t total = 0;
		for (auto v : per_cpu)
			total += v;
		return total;
	}

	Options opt_;
	SkelPtr skel_;
	XdpLink link_;          /* destroyed before skel_: detach then unload */
	int ifindex_ = -1;
	int ncpu_ = 1;
};

void usage(const char *argv0)
{
	std::fprintf(stderr,
		     "MemX - eBPF/XDP disaggregated KV cache server\n\n"
		     "usage: sudo %s [options]\n"
		     "  -i <iface>   interface to attach XDP to (default veth_server)\n"
		     "  -n <pages>   pages to seed, max %d (default %d)\n"
		     "  -S           force generic/SKB XDP mode\n"
		     "  -t <sec>     stats interval (default 1)\n"
		     "  -v           verbose libbpf output\n"
		     "  -h           this help\n",
		     argv0, MEMX_MAX_PAGES, MEMX_MAX_PAGES);
}

} // namespace

int main(int argc, char **argv)
{
	Options opt;
	int c;

	while ((c = ::getopt(argc, argv, "i:n:t:Svh")) != -1) {
		switch (c) {
		case 'i': opt.ifname = optarg; break;
		case 'n': opt.pages = static_cast<std::uint32_t>(std::stoul(optarg)); break;
		case 't': opt.interval_s = static_cast<unsigned>(std::stoul(optarg)); break;
		case 'S': opt.skb_mode = true; break;
		case 'v': opt.verbose = true; break;
		case 'h': usage(argv[0]); return 0;
		default:  usage(argv[0]); return 1;
		}
	}

	if (opt.verbose)
		::libbpf_set_print(libbpf_print);

	/* Harmless on modern kernels (memcg-accounted BPF memory), required
	 * on pre-5.11 ones. */
	struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
	::setrlimit(RLIMIT_MEMLOCK, &r);

	struct sigaction sa {};
	sa.sa_handler = on_signal;
	::sigemptyset(&sa.sa_mask);
	::sigaction(SIGINT, &sa, nullptr);
	::sigaction(SIGTERM, &sa, nullptr);

	try {
		MemXServer server(opt);
		server.seed_mock_data();
		server.attach();
		server.run();
	} catch (const std::exception &e) {
		std::fprintf(stderr, "[memx] fatal: %s\n", e.what());
		return 1;
	}

	std::printf("[memx] clean exit\n");
	return 0;
}
