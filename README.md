# `libqnx-cbor-rt`

**Zero-Allocation Canonical RFC 8949 CBOR & RFC 9052 COSE-MAC0 (HMAC-SHA256) Wire-Protocol Library + Zero-Copy `MsgSendv` IPC Bridge Ported for QNX Neutrino 8.0**

[![License: MIT](https://img.shields.io/badge/License-MIT-4F46E5.svg)](./LICENSE)
[![Standard: C99/C11](https://img.shields.io/badge/C-C99%2FC11%20Strict%200%20Warnings-059669.svg)](#building--testing)
[![QNX SDP 8.0](https://img.shields.io/badge/QNX%20Neutrino-8.0%20x86__64%20%7C%20aarch64le-0F172A.svg)](./qnx-port/README.md)
[![Heap Allocations: 0](https://img.shields.io/badge/Heap%20Allocs-0%20Bytes-059669.svg)](#safety--determinism-guarantees)

> **Live Interactive Conformance & Benchmark Lab (GitHub Pages):**
> **https://ngominhtam1998.github.io/libqnx-cbor-rt/**

---

## Why `libqnx-cbor-rt`?

Safety-critical QNX Neutrino 8.0 systems (automotive CAN-FD brake-by-wire ECUs, 6-DoF surgical robotics, industrial adaptive-partitioned controllers) need compact, self-describing, cryptographically authenticated inter-process and wire telemetry — **without `malloc()`, without recursive stack-overflow DoS vulnerabilities, and without copying payloads across IPC buffers**.

`libqnx-cbor-rt` is a **100% standalone, zero-dependency, MIT-licensed C99 library and QNX SDP 8.0 port** delivering:

1. **Deterministic Canonical RFC 8949 CBOR (`qnx_cbor_rt.h`)**:
   - Shortest-form integer encoding (`uint64_t`, `int64_t`, full RFC 8949 negative range down to `-2^64`).
   - Exact RFC 8949 §4.2.1 preferred IEEE-754 float serialization (`float16` 3B → `float32` 5B → `float64` 9B) using pure bit manipulation (no `-lm` math library dependency!).
   - Strict iterative O(1)-stack validator (`qnx_cbor_validate`) blocking **CBOR-bombs**: nesting depth strictly capped at `<= 16`, O(1) array/map length-bomb rejection, indefinite-length (`0x1F`) rejection, overlong integer rejection, stray `0xFF` break-code rejection, reserved AI `28..30` rejection, strict RFC 3629 UTF-8 validation, and trailing-byte rejection.
2. **Pure C99 FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 & RFC 9052 `COSE_Mac0` (`qnx_cose_mac0.h`)**:
   - Streams RFC 9052 §6.3 `MAC_structure` (`["MAC0", protected, external_aad, payload]`) directly into HMAC-SHA256 with **zero temporary payload copies** and **O(1) stack footprint**.
   - Tag-17 (`0xD1`) canonical `COSE_Mac0` envelopes supporting `HMAC 256/256` (`alg = 5`), optional `kid`, and `external_aad`.
   - Constant-time 32-byte tag comparison (`qnx_ct_memeq`) + volatile stack scrubbing (`qnx_secure_zero`).
3. **Zero-Copy QNX Neutrino 8.0 Scatter-Gather `MsgSendv` / `MsgReceivev` Bridge (`qnx_ipc_bridge.h`)**:
   - Assembles a 4-part `iov_t` scatter-gather vector (`QCB8` 16B header + COSE prefix + **caller payload direct pointer (0 copies!)** + 34B HMAC-SHA256 tail) transmitted in a single `MsgSendv(coid, siov, 4, riov, 2)` kernel trap with monotonic `seq_no` replay protection.
4. **Drop-In QNX SDP 8.0 Port Packaging (`qnx-port/`)**:
   - CMake cross-toolchains (`qnx8_x86_64.cmake`, `qnx8_aarch64.cmake`), `qnx-ports`-style `build.sh`, `libqnx-cbor-rt.pc` (`pkg-config`), and `qnx_port_manifest.yaml`.

---

## Real Native C11 Benchmark Results (50,000 Iterations / Workload)

Measured natively with MSVC `cl /W4 /WX /O2 /std:c11` (`0` warnings, `0` heap bytes allocated across 150,000 telemetry iterations — exported directly to [`benchmarks/native_c11_bench.json`](./benchmarks/native_c11_bench.json)):

| QNX 8.0 Telemetry Workload | Minified JSON | Canonical CBOR | Wire Savings | Authenticated COSE-MAC0 | JSON `snprintf` | CBOR Encode | Speedup | CBOR Throughput | COSE-MAC0 + IPC SG |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **CAN-FD 4-Wheel Brake Frame** | 138 B | **81 B** | **-41.3%** | **124 B** *(14 B smaller than JSON!)* | 2,749.4 ns | **260.7 ns** | **10.5×** | **310.8 MB/s** | 2,163.6 ns |
| **Surgical Arm 6-DoF Pose** | 142 B | **77 B** | **-45.8%** | **120 B** *(22 B smaller than JSON!)* | 4,729.8 ns | **159.2 ns** | **29.7×** | **483.6 MB/s** | 2,044.0 ns |
| **QNX APS 4-Partition Window** | 124 B | **67 B** | **-46.0%** | **110 B** *(14 B smaller than JSON!)* | 1,421.7 ns | **215.5 ns** | **6.6×** | **310.8 MB/s** | 2,215.8 ns |

> **Key Takeaway:** A full **cryptographically authenticated RFC 9052 COSE-MAC0 (HMAC-SHA256) envelope** (`110–124 B`) is **smaller on the wire than unauthenticated minified JSON (`124–142 B`)**, while canonical CBOR encodes up to **29.7× faster** (`159.2 ns/op`, `483.6 MB/s`) with **0 heap bytes allocated**.

---

## Standards Conformance & Security Verification

- **166 / 166 Native C11 Checks PASS** (`0` failures, `0` warnings under `/W4 /WX /std:c11`):
  - Official **RFC 8949 Appendix A** canonical vectors (uint64, negint64, float16/32/64 preferred, subnormals, `-0.0`, `±Inf`, canonical `NaN`, simple values, bstr/tstr, nested arrays/maps, Tag 0).
  - Official **NIST FIPS 180-4** SHA-256 vectors + **RFC 4231** HMAC-SHA256 Test Cases 1, 2, 3, 4, 6, 7.
  - Official **COSE WG RFC 9052 / RFC 8152 `mac0-01`** vector (exact tag `a1a848d3471f9d61ee49018d244c824772f223ad4f935293f1789fc3a08d8c58`).
  - **Exhaustive 1-bit wire tamper verification** across every bit of a sealed COSE-MAC0 frame (100% rejected) + wrong-key + spoofed-AAD + replay `seq_no` rejection.
  - **17 Adversarial CBOR-Bomb & Malformed Fuzz Vectors**: overlong 1/2/4/8-byte integers, indefinite-length DoS (`0x9F`, `0xBF`, `0x5F`), stray `0xFF`, reserved AI `28`, `0x9AFFFFFFFF` 4GB array-length DoS, invalid overlong UTF-8 & surrogates, Depth-16 valid boundary PASS vs Depth-17 recursion bomb `QNX_CBOR_ERR_MAX_DEPTH`.
- **100% Bit-Exact C11 ↔ Browser JS Wire Parity** verified automatically by [`tests/verify.mjs`](./tests/verify.mjs).

---

## Quick Start (QNX SDP 8.0)

```bash
source ~/qnx800/qnxsdp-env.sh
chmod +x qnx-port/build.sh
./qnx-port/build.sh all   # builds & stages x86_64 (gcc_ntox86_64) & aarch64le (gcc_ntoaarch64le)
```

See [`qnx-port/README.md`](./qnx-port/README.md) for direct `qcc`, `CMake`, `pkg-config`, and QNX `MsgSendv`/`MsgReceivev` (`iov_t`) C99 server/client integration guides.

## Building & Testing Locally (Windows MSVC / POSIX)

```powershell
# Run complete automated verification (MSVC /W4 /WX compile, C11 166-check suite,
# 50,000-packet benchmark, C11 <-> JS bit-exact parity, qnx-port lint, Headless Chrome QA)
node tests/verify.mjs
```

## License

MIT © 2026 Ngo Minh Tam — see [`LICENSE`](./LICENSE).
