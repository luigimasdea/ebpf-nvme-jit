# eBPF-to-RISC-V Bare-Metal JIT & Computational Storage Firmware

A high-performance, bare-metal **eBPF Just-In-Time (JIT) compiler** and **Computational Storage Device (CSD)** runtime targeting **64-bit RISC-V (RV64IMA)** architectures. 

The project evaluates hardware-assisted in-storage data processing by implementing an Asymmetric Multiprocessing (AMP) model on the **StarFive JH7110 SoC (VisionFive 2)**. A dedicated hardware core runs without an operating system, emulating next-generation **NVMe Computational Programs (TP4091)** and **Subsystem Local Memory (SLM)** command sets with microsecond-level latency.

---

## Highlights & Results

- **Ultra-Fast JIT Activation**: Two-pass compiler translating eBPF bytecode directly into native RV64IMA machine code with an activation overhead of only **~33.7 µs** (sub-microsecond control-plane response).
- **Zero OS Overhead**: 100% bare-metal firmware execution (no Linux kernel, libc, or scheduling interrupts on the worker core), delivering deterministic execution with **±0.18% jitter**.
- **High Throughput & Bandwidth Savings**:
  - **99.7% PCIe bus reduction** by filtering unstructured records in-storage before data transfer.
  - Up to **6.50x end-to-end speedup** over host CPU storage pipelines when paired with an internal high-speed flash bus.
  - **Pipelined Double Buffering**: Overlaps I/O fetch with JIT compute execution, maximizing storage channel utilization.
- **Standards Compliant**: Implements the concepts of NVMe Base Specification (TP4091 Computational Programs) and SLM memory model using zero-copy shared memory queues.

---

## Architecture Overview

```
                      HOST (Linux CPU 0-2)
  +---------------------------------------------------------+
  |  Host Application / Benchmark / Loader                  |
  |  - Reads NVMe Storage / Prepares eBPF Program           |
  |  - Shared Memory Ring Buffers (/dev/mem mapping)        |
  +---------------------------+-----------------------------+
                              |
                     Physical DRAM (AMP Partition)
  +---------------------------v-----------------------------+
  |  Base: 0x222000000 (16 MB Reserved)                     |
  |  - 0x222000000: Firmware (.text, .rodata, .data, .bss)  |
  |  - 0x222100000: Bare-metal Stack (1 MB)                 |
  |  - 0x222200000: JIT Executable Buffer (2 MB, RWX)       |
  |  - 0x222400000: NVMe Submission & Completion Queues     |
  |  - 0x222500000: SLM Double Buffers (Buffer A & B)       |
  +---------------------------+-----------------------------+
                              |
                 CSD WORKER (Bare-Metal Core 3)
  +---------------------------v-----------------------------+
  |  Boot via OpenSBI HSM -> boot.S -> main()               |
  |  - Polling Submission Queue (SQ)                        |
  |  - JIT Compilation & fence.i Cache Invalidation         |
  |  - Parallel In-Storage Filtering                        |
  |  - Post Result to Completion Queue (CQ)                 |
  +---------------------------------------------------------+
```

### JIT Compiler Characteristics
- **Two-Pass Engine**: Pass 1 calculates binary size and resolves branch target labels; Pass 2 emits machine code directly into the executable buffer followed by an instruction-cache flush (`fence.i`).
- **ALU32 & ALU64 Support**: Implements arithmetic and logical operations, ensuring strict eBPF standard compliance (e.g., zero-extension of 32-bit registers to 64-bit and safe division-by-zero handling).
- **Register Mapping**: Maps eBPF virtual registers (`r0`-`r10`) directly to native RISC-V registers (`a0`-`a5`, `s1`-`s5`) to eliminate register spilling overhead for standard compute kernels.
- **Memory & Branches**: Full support for LDX/STX operations (byte, half-word, word, double-word) and conditional relative jumps.

---

## Repository Structure

```
├── apps/               # Example eBPF applications (analytics_simple, analytics_advanced)
├── firmware/           # Bare-metal CSD runtime
│   ├── arch/           # Low-level bootstrap (boot.S) and memory map (linker.ld)
│   ├── include/        # eBPF, RISC-V ISA, and NVMe queue headers
│   └── src/            # JIT engine (jit.c), queue logic, and firmware main loop
├── host/               # Host-side utilities (host_loader, host_benchmark)
├── tools/              # Benchmarking suite, datasets, and kick_core kernel module
│   ├── kick_core/      # Kernel module triggering OpenSBI HSM to start Hart 4
│   └── *.py            # Automated evaluation and plotting scripts
├── Makefile            # Top-level build orchestration
└── README.md
```

---

## Getting Started

### Prerequisites

- **RISC-V Toolchain**: `riscv64-linux-gnu-gcc` (or native GCC if building directly on the target)
- **Clang/LLVM**: `clang` with BPF backend support and `llvm-objcopy`
- **Linux Kernel Headers**: Required to build the core-kicker module (`tools/kick_core`) on VisionFive 2
- **Python 3**: For running benchmark scripts and generating plots (`matplotlib`, `numpy`)

### Building the Project

From the project root:

```bash
# Build all components (firmware, host tools, eBPF programs, kick_core module)
make all
```

Individual targets:
- `make firmware`: Builds `firmware/build/firmware.bin`
- `make host`: Compiles `host/host_loader` and `host/host_benchmark`
- `make app`: Compiles C analytics programs into standalone eBPF binaries (`apps/*.bin`)
- `make kick`: Compiles `tools/kick_core/vf2_kick.ko` (target platform only)

---

## Running on Hardware (VisionFive 2)

### 1. Memory Isolation Setup
Ensure Linux boots with reserved physical memory for AMP (e.g., via `mem=2500M` in U-Boot kernel parameters) so that the physical range `0x222000000 - 0x223000000` (16 MB) is untouched by the kernel page allocator.

### 2. Autonomous Bootstrapping
You do **not** need to manually offline CPU cores or insert kernel modules prior to running.
The host loaders (`host_loader` and `host_benchmark`) automatically manage the lifecycle of Hart 4:
1. They map physical memory at `0x222000000` via `/dev/mem` and inject `firmware/build/firmware.bin`.
2. They offline CPU 3 from Linux (`echo 0 > /sys/devices/system/cpu/cpu3/online`).
3. They insert `tools/kick_core/vf2_kick.ko` to trigger `sbi_hart_start` via OpenSBI HSM.
4. If Hart 4 is already initialized and in `READY` state, subsequent runs immediately reuse the active controller without rebooting.

### 3. Running Data Streaming & Benchmarks
The unified host utility `host/host_loader` supports both in-memory flash emulation and real physical NVMe storage:

```bash
# A. In-RAM Architectural Model (calibrated ONFI 5.0 flash emulation ~80 µs / 256KB)
# Syntax: sudo ./host/host_loader --stream [SIZE_MB] [CHUNK_KB] [SELECTIVITY_%]
sudo ./host/host_loader --stream 100 256 3

# B. Physical NVMe Storage Model (ext4 file I/O via pread on an M.2 SSD)
# Syntax: sudo ./host/host_loader --disk <path_to_dataset> [CHUNK_KB] [SELECTIVITY_%]
sudo ./host/host_loader --disk /mnt/nvme/dataset.bin 256 3

# C. Standalone Micro-Benchmark (JIT activation, single-chunk latency, instruction throughput)
sudo ./host/host_benchmark apps/analytics_simple.bin

# Optional: To park Hart 4 cleanly via OpenSBI HSM when finished, append --shutdown
sudo ./host/host_loader --stream 1 256 3 --shutdown
```

### 4. Running the Automated Evaluation Suite
Automated Python test harnesses in `tools/` reproduce the experimental results and generate plots:

```bash
# Run micro-benchmarks (JIT load & activation latency)
python3 tools/run_micro_benchmark.py

# Run I/O chunking matrix benchmarks (Host vs CSD Sequential vs CSD Pipelined)
python3 tools/run_matrix_benchmark.py

# Run selectivity sensitivity sweep (Break-even analysis from 3% to 100%)
python3 tools/run_selectivity_sweep.py

# Run heavy multi-run streaming suite (1 GB / 2 GB streaming datasets)
python3 tools/run_heavy_streaming_benchmark.py
```

---

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE) for details.
