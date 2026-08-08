# MemX: High-Performance eBPF/XDP Disaggregated Memory Cache

MemX is a high-performance, ultra-low-latency disaggregated key-value storage engine implemented using **eBPF and XDP (eXpress Data Path)**. It intercepts UDP requests directly at the network driver layer, performs lock-free lookups, rewrites packet headers, and bounces responses using `XDP_TX`, completely bypassing the Linux network stack and userspace context switches.

---

## Repository File Structure

```text
memx/
├── src/
│   ├── memx_kern.c          # eBPF XDP kernel-space fast-path program
│   └── memx_common.h        # Shared definitions, command codes, and structures
├── setup_veth.sh            # Network namespace, virtual link, and test harness manager
├── baseline_server.py       # Traditional userspace UDP socket baseline server
└── README.md                # Project documentation and guide
```

---

## Step-by-Step Testing Instructions

### Prerequisites

Ensure your environment has the required toolchain installed:

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev iproute2 ethtool make python3
```

---

### Part 1: Testing the eBPF / XDP Implementation

Set up the virtual network namespaces and attach the required peer XDP pass program:

```bash
sudo ./setup_veth.sh down
sudo ./setup_veth.sh up
```

Start the eBPF server loader in the background:

```bash
sudo ./setup_veth.sh server -n 10000 &
```

Run the benchmark client (with payload verification enabled via `-V`):

```bash
sudo ./setup_veth.sh bench -t 8 -d 10 -V
```

---

### Part 2: Testing the Traditional Userspace Baseline

Tear down and re-initialize the network namespaces:

```bash
sudo ./setup_veth.sh down
sudo ./setup_veth.sh up
```

Explicitly detach the XDP program from the server interface so packets route through the standard Linux kernel stack:

```bash
sudo ip netns exec server_ns ip link set dev veth_server xdp off
```

Start the Python userspace UDP server inside the server namespace:

```bash
sudo ip netns exec server_ns python3 ./baseline_server.py &
```

Run the benchmark client against the userspace baseline:

```bash
sudo ./setup_veth.sh bench -t 8 -d 10
```

---

## Results Comparison

| Metric | eBPF / XDP Data Plane (memx_user) | Traditional Userspace Baseline (baseline_server.py) | Performance Delta |
|---|---|---|---|
| Throughput | 374,917 req/s | 239,296 req/s | +56.6% higher throughput |
| Wire Bandwidth | 3.22 Gbps | 2.06 Gbps | +1.16 Gbps wire efficiency |
| Median Latency (P50) | 1 µs | 30 µs | 30x lower median latency |
| Mean Latency | 20.1 µs | 32.7 µs | ~38% lower mean latency |
| Tail Latency (P99) | 38 µs | 60 µs | Tighter tail latency stability |