# SPDX-License-Identifier: GPL-2.0
#
# MemX - eBPF/XDP accelerated disaggregated KV cache
#
#   make            build everything into bin/
#   make deps       print the packages you need
#   make check      verify the toolchain is present
#   make clean      remove build/ bin/ and the generated skeleton
#
# Required packages (Debian/Ubuntu):
#   clang llvm libbpf-dev libelf-dev zlib1g-dev linux-tools-common \
#   linux-tools-$(uname -r) build-essential iproute2 ethtool
# Fedora/RHEL:
#   clang llvm libbpf-devel elfutils-libelf-devel zlib-devel bpftool \
#   gcc-c++ iproute ethtool

CLANG      ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL    ?= bpftool
CXX        ?= g++

SRC_DIR := src
INC_DIR := include
BIN_DIR := bin
OBJ_DIR := build

# uname -m -> clang __TARGET_ARCH_* suffix
ARCH := $(shell uname -m | sed 's/x86_64/x86/' \
                         | sed 's/i.86/x86/' \
                         | sed 's/aarch64/arm64/' \
                         | sed 's/ppc64le/powerpc/' \
                         | sed 's/mips.*/mips/' \
                         | sed 's/riscv64/riscv/' \
                         | sed 's/loongarch64/loongarch/')

# Debian/Ubuntu keep <asm/types.h> under a multiarch dir; clang -target bpf
# does not find it on its own.
ARCH_INC := $(firstword $(wildcard /usr/include/$(shell uname -m)-linux-gnu))

BPF_CFLAGS := -g -O2 -Wall -target bpf \
              -D__TARGET_ARCH_$(ARCH) \
              -I$(INC_DIR) $(if $(ARCH_INC),-I$(ARCH_INC))

CXXFLAGS ?= -std=c++20 -O2 -g -Wall -Wextra -Wpedantic
CXXFLAGS += -I$(INC_DIR)
LDLIBS   := -lbpf -lelf -lz
BENCH_LDLIBS := -lpthread

BPF_SRC  := $(SRC_DIR)/memx_kern.c
BPF_OBJ  := $(OBJ_DIR)/memx_kern.bpf.o
SKEL_H   := $(INC_DIR)/memx_kern.skel.h

BINS := $(BIN_DIR)/memx_user $(BIN_DIR)/memx_bench

.PHONY: all clean deps check dirs
.DELETE_ON_ERROR:

all: $(BINS)

dirs:
	@mkdir -p $(BIN_DIR) $(OBJ_DIR)

# ---------------------------------------------------------------------
# 1. eBPF bytecode
# ---------------------------------------------------------------------
$(BPF_OBJ): $(BPF_SRC) $(INC_DIR)/memx_common.h | dirs
	@echo "  BPF     $@"
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@# strip DWARF, keep BTF (needed by the skeleton loader)
	-@$(LLVM_STRIP) -g $@ 2>/dev/null || true

# ---------------------------------------------------------------------
# 2. libbpf skeleton header
#    build/memx_kern.bpf.o  ->  struct memx_kern_bpf / memx_kern_bpf__*()
# ---------------------------------------------------------------------
$(SKEL_H): $(BPF_OBJ)
	@echo "  SKEL    $@"
	$(BPFTOOL) gen skeleton $< > $@

# ---------------------------------------------------------------------
# 3. C++20 control plane (needs the skeleton) and benchmark client
# ---------------------------------------------------------------------
$(BIN_DIR)/memx_user: $(SRC_DIR)/memx_user.cpp $(SKEL_H) $(INC_DIR)/memx_common.h | dirs
	@echo "  CXX     $@"
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDLIBS)

$(BIN_DIR)/memx_bench: $(SRC_DIR)/memx_bench.cpp $(INC_DIR)/memx_common.h | dirs
	@echo "  CXX     $@"
	$(CXX) $(CXXFLAGS) $< -o $@ $(BENCH_LDLIBS)

# The benchmark client is pure POSIX - handy when you only want a client.
.PHONY: bench user skel
bench: $(BIN_DIR)/memx_bench
user:  $(BIN_DIR)/memx_user
skel:  $(SKEL_H)

# ---------------------------------------------------------------------
check:
	@fail=0; \
	for t in $(CLANG) $(BPFTOOL) $(CXX); do \
	  if command -v $$t >/dev/null 2>&1; then \
	    echo "  ok      $$t -> $$(command -v $$t)"; \
	  else echo "  MISSING $$t"; fail=1; fi; \
	done; \
	if [ -f /usr/include/bpf/libbpf.h ] || [ -f /usr/local/include/bpf/libbpf.h ]; then \
	  echo "  ok      libbpf headers"; \
	else echo "  MISSING libbpf headers (install libbpf-dev)"; fail=1; fi; \
	echo "  arch    $(ARCH)  (arch include: $(ARCH_INC))"; \
	exit $$fail

deps:
	@echo "Debian/Ubuntu:"
	@echo "  sudo apt install -y clang llvm libbpf-dev libelf-dev zlib1g-dev \\"
	@echo "       linux-tools-common linux-tools-\$$(uname -r) build-essential \\"
	@echo "       iproute2 ethtool"
	@echo "Fedora/RHEL:"
	@echo "  sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel \\"
	@echo "       zlib-devel bpftool gcc-c++ iproute ethtool"

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR) $(SKEL_H)
