# eBPF-to-RISC-V Bare-Metal JIT & Computational Storage Firmware

A high-performance, bare-metal **eBPF Just-In-Time (JIT) compiler** and **Computational Storage Device (CSD)** runtime targeting **64-bit RISC-V (RV64IMA)** architectures.

The project evaluates hardware-assisted in-storage data processing by implementing an Asymmetric Multiprocessing (AMP) model on the **StarFive JH7110 SoC (VisionFive 2)**. A dedicated hardware core runs without an operating system, emulating next-generation **NVMe Computational Programs (TP4091)** and **Subsystem Local Memory (SLM)** command sets with microsecond-level latency.

---

## Highlights & Results

- **Ultra-Fast Control Plane & JIT Activation**: Two-pass compiler translating eBPF bytecode directly into fixed 32-bit RV64IMA machine code with **3.2 µs** NVMe command dispatch and **33.7 µs** full activation overhead.
- **Microarchitectural Register Caching**: Exploits RISC-V's 32 physical registers via static escape analysis to promote up to **13 spilled eBPF stack slots** into dedicated hardware registers (`s5`–`s11`, `t3`–`t6`, `a6`–`a7`), increasing filtering throughput by **+11%**.
- **Zero OS Overhead & Determinism**: 100% bare-metal firmware execution on Hart 4 (no Linux kernel, libc, interrupts, or virtual memory translation), delivering deterministic execution with **±0.18%** variance.
- **High Throughput & Bandwidth Savings**:
  - **61%–64% of static GCC `-O2`** host compute efficiency (**2.1 GB/s** peak in L1 cache, **1.6 GB/s** steady-state in DRAM).
  - **970 MB/s** sustained in-storage filtering on simulated internal ONFI 5.0 flash channels (256 KiB chunks).
  - Up to **8.70x end-to-end speedup** and **96.6% PCIe bus traffic reduction** on a 1 GiB dataset (3% selectivity), combining pipelined double buffering with in-place stream compaction.
- **Standards Compliant**: Implements the NVMe TP4091 Computational Programs lifecycle (`LOAD`, `ACTIVATE`, `EXECUTE`, `UNLOAD`) and the SLM memory model over lock-free shared-memory SQ/CQ ring buffers.

![End-to-End Speedup and PCIe Traffic Reduction](docs/selectivity_speedup_256.png)

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph HOST["Host (Linux SMP: Harts 1-3)"]
        H["host_loader / host_benchmark (/dev/mem)"]
    end

    subgraph DRAM["Shared DRAM (0x222000000, 16 MB)"]
        M1["Compute NS (4 MB): Firmware, Stack, JIT RWX"]
        M2["Transport (1 MB): VCON & NVMe SQ/CQ"]
        M3["SLM (11 MB): Double Buffers A / B"]
    end

    subgraph CSD["CSD Worker (Bare-Metal: Hart 4)"]
        C1["OpenSBI HSM -> Polling Loop (satp = 0)"]
        C2["2-Pass RV64IMA JIT + fence.i & Filtering"]
        C1 --> C2
    end

    H <--> M2
    H <--> M3
    M1 <--> C2
    M2 <--> C1
    M3 <--> C2
```

### JIT Compiler Characteristics
- **Two-Pass Engine**: Operates with zero dynamic memory allocation targeting fixed 32-bit RV64IMA instructions. Pass 1 computes instruction offsets and resolves branch targets; Pass 2 emits native machine code into the executable buffer followed by an instruction-cache synchronization barrier (`fence.i`).
- **ALU32 & ALU64 Support**: Implements arithmetic and logical operations with strict eBPF compliance, including explicit zero-extension for 32-bit operations and branch-guarded division-by-zero handling.
- **Register Mapping & Register Caching**: Maps eBPF virtual registers (`r0`–`r10`) directly to native RISC-V registers (`a0`–`a5`, `s1`–`s4`, `fp`). When static escape analysis confirms `r10` does not escape, up to **13 stack spill slots** are cached directly in unused physical registers (`s5`–`s11`, `t3`–`t6`, `a6`–`a7`).
- **Memory & Branches**: Full support for `LDX`/`STX` operations (byte, half-word, word, double-word) and conditional relative jumps.

---

## Repository Structure

```
├── apps/               # Example eBPF applications (analytics_simple.c, analytics_advanced.c)
├── docs/               # Evaluation plots for documentation
├── firmware/           # Bare-metal CSD runtime
│   ├── arch/           # Low-level bootstrap (boot.S) and memory map (linker.ld)
│   ├── include/        # eBPF, RISC-V ISA and NVMe queue headers
│   └── src/            # JIT engine (jit.c), queue logic and firmware main loop
├── host/               # Host-side utilities (host_loader.c, host_benchmark.c)
├── tools/              # Benchmarking suite, utilities and kick_core kernel module
│   ├── kick_core/      # Kernel module triggering OpenSBI HSM to start Hart 4 (vf2_kick.c)
│   ├── generate_dataset.c  # Synthetic binary dataset generator
│   ├── test_jit_caching.c  # Unit/validation harness for JIT register caching
│   └── *.py            # Automated evaluation harnesses and plotting scripts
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
# Build all components (firmware, host tools, eBPF programs; also builds kick_core on riscv64)
make all
```

Individual targets:
- `make firmware`: Builds `firmware/build/firmware.bin`
- `make host`: Compiles `host/host_loader` and `host/host_benchmark`
- `make app`: Compiles C analytics programs into standalone eBPF binaries (`apps/*.bin`)
- `make tools`: Compiles `tools/generate_dataset`
- `make kick`: Compiles `tools/kick_core/vf2_kick.ko` (target `riscv64` platform only)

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
