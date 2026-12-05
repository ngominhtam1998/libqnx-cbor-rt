# Devpost Submission Copy — `libqnx-cbor-rt` (Track 5: Best Open-Source Contribution & Ports)

> **Target Hackathon:** QNX Global Hackathon 2026 ($50,000 USD cash across 16 winners)
> **Target Track:** Track 5 — Best Open-Source Contribution & Ports (+ Grand Prize eligible)
> **License:** MIT (100% original standalone open-source C99 library & QNX Neutrino 8.0 port)

---

## Project Title
`libqnx-cbor-rt`

## Tagline (≤ 140 chars)
Zero-allocation C99 RFC 8949 CBOR & RFC 9052 COSE-MAC0 (HMAC-SHA256) library + zero-copy `MsgSendv` IPC bridge ported for QNX Neutrino 8.0.

## Links
- **GitHub Repository (MIT):** https://github.com/ngominhtam1998/libqnx-cbor-rt
- **Live Interactive Conformance & Benchmark Lab (GitHub Pages):** https://ngominhtam1998.github.io/libqnx-cbor-rt/
- **GitHub Release (`v1.0.0` + 1080p Demo Video):** https://github.com/ngominhtam1998/libqnx-cbor-rt/releases/tag/v1.0.0
- **Demo Video (YouTube):** *(Manager to paste `@tamngo-b1s` YouTube URL after upload)*

## Built With (Tags)
`c`, `c99`, `qnx`, `qnx-8.0`, `qnx-neutrino`, `cbor`, `rfc-8949`, `cose`, `rfc-9052`, `hmac-sha256`, `ipc`, `cmake`, `embedded`, `real-time`, `open-source`

---

## Full Project Story (Markdown — Ready to Paste)

### Inspiration
Safety-critical QNX Neutrino 8.0 systems — automotive CAN-FD brake-by-wire ECUs, 6-DoF surgical robotic arms, and Adaptive Partitioned (APS) industrial controllers — constantly exchange structured telemetry across microkernel IPC channels and field buses. Developers today face an uncomfortable trade-off:
- **Plain JSON** wastes 40%+ wire bandwidth on ASCII delimiters/decimal digits, lacks cryptographic authenticity, and relies on slow `snprintf`/heap-allocating parsers.
- **General-purpose CBOR/COSE libraries** call `malloc()`, use recursive parsing vulnerable to stack-smashing CBOR-bombs on small real-time thread stacks, pull in heavy TLS/OpenSSL dependencies, and force extra staging copies before QNX `MsgSendv()`.

We built **`libqnx-cbor-rt`** from the ground up as a reusable, drop-in, MIT-licensed C99 open-source library and official `qnx-ports`-style QNX SDP 8.0 port that eliminates every one of those compromises.

### What It Does
`libqnx-cbor-rt` delivers four cohesive, zero-dependency modules:

1. **Deterministic RFC 8949 Canonical CBOR (`qnx_cbor_rt.h`, `qnx_cbor_enc.c`, `qnx_cbor_dec.c`):**
   - Shortest-form integer encoding (`uint64_t`, `int64_t`, plus raw RFC 8949 negative integers down to `-2^64`).
   - Exact **RFC 8949 §4.2.1 preferred floating-point serialization** (`float16` 3B → `float32` 5B → `float64` 9B) implemented with pure IEEE-754 bit operations (zero `-lm` dependency!).
   - **Strict O(1)-stack iterative validator (`qnx_cbor_validate`)**: zero C recursion, bounded container nesting depth `<= 16`, O(1) array/map length-bomb rejection (`0x9AFFFFFFFF`), rejection of non-canonical overlong integers, indefinite-length streaming frames (`0x1F` DoS vector), stray `0xFF` break codes, reserved additional info (`28..30`), invalid UTF-8 (overlongs & surrogates), and trailing garbage.

2. **Pure C99 FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 & RFC 9052 `COSE_Mac0` (`qnx_cose_mac0.h`, `qnx_cose_mac0.c`):**
   - Full **RFC 9052 Tag 17 (`0xD1`)** `COSE_Mac0` authenticated wire envelopes (`alg = 5`, `HMAC 256/256`, optional `kid`, and `external_aad`).
   - Streams RFC 9052 §6.3 `MAC_structure` (`["MAC0", protected, external_aad, payload]`) directly into HMAC-SHA256 with **zero temporary payload copies** and **O(1) stack RAM**.
   - Constant-time 32-byte tag verification (`qnx_ct_memeq`) + volatile stack scrubbing (`qnx_secure_zero`) to eliminate timing side channels and lingering stack keys.

3. **Native QNX Neutrino 8.0 Zero-Copy Scatter-Gather `MsgSendv` / `MsgReceivev` Bridge (`qnx_ipc_bridge.h`, `qnx_ipc_bridge.c`):**
   - Under `#ifdef __QNXNTO__`, integrates directly with `<sys/neutrino.h>` (`ChannelCreate_r`, `ConnectAttach_r`, `MsgSendv`, `MsgReceivev`, `MsgReplyv`, `SETIOV`).
   - Assembles a **4-part `iov_t` scatter-gather vector** (`siov[0]` 16B `QCB8` header with monotonic `seq_no` replay protection, `siov[1]` COSE prefix, **`siov[2]` direct pointer to caller's CBOR payload — ZERO copies!**, `siov[3]` 34B HMAC-SHA256 tail) sent in a single kernel trap with zero heap allocations.

4. **Official `qnx-ports`-Style Packaging (`qnx-port/`) + Interactive Conformance & Benchmark Lab (`docs/`):**
   - Ships `CMakeLists.txt`, `cmake/qnx8_x86_64.cmake`, `cmake/qnx8_aarch64.cmake`, `build.sh`, `libqnx-cbor-rt.pc` (`pkg-config`), and `qnx_port_manifest.yaml`.
   - Ships a zero-dependency GitHub Pages interactive lab featuring **100% bit-exact C11 ↔ JS wire parity**, live byte-by-byte RFC 8949 hex inspection, an interactive **1-bit COSE-MAC0 wire tamper test**, a 38-vector live RFC 8949 & CBOR-bomb runner, real C11 benchmark charts, and drop-in QNX 8.0 code snippets.

### Real Native C11 Benchmark Results (50,000 Packets / Workload, 0 Heap Bytes)
Compiled natively with MSVC `cl /W4 /WX /O2 /std:c11` (`0` warnings, `166/166` conformance & fuzz checks PASS):

| QNX 8.0 Telemetry Workload | Minified JSON | Canonical CBOR | Wire Savings | Authenticated COSE-MAC0 | JSON `snprintf` | CBOR Encode | Speedup | Throughput | COSE + IPC SG |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **CAN-FD 4-Wheel Brake Frame** | 138 B | **81 B** | **-41.3%** | **124 B** *(14 B < JSON)* | 2,749.4 ns | **260.7 ns** | **10.5×** | **310.8 MB/s** | 2,163.6 ns |
| **Surgical Arm 6-DoF Pose** | 142 B | **77 B** | **-45.8%** | **120 B** *(22 B < JSON)* | 4,729.8 ns | **159.2 ns** | **29.7×** | **483.6 MB/s** | 2,044.0 ns |
| **QNX APS 4-Partition Window** | 124 B | **67 B** | **-46.0%** | **110 B** *(14 B < JSON)* | 1,421.7 ns | **215.5 ns** | **6.6×** | **310.8 MB/s** | 2,215.8 ns |

> **Result:** Even with a full 32-byte HMAC-SHA256 authentication tag and RFC 9052 Tag-17 framing, **`COSE_Mac0` is smaller on the wire than unauthenticated minified JSON**, while canonical CBOR encodes up to **29.7× faster** (`159.2 ns/op`, `483.6 MB/s`) with **0 heap bytes allocated**.

### Verification & Standards Compliance
- **166 / 166 Native C11 Conformance & Fuzz Checks PASS** (official RFC 8949 Appendix A, NIST FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256 TC1–TC7, official COSE WG RFC 9052 `mac0-01` tag `a1a848d3...8d8c58`, exhaustive 1-bit flip across every envelope bit, Depth-16 valid vs Depth-17 `MAX_DEPTH` bomb, 4 GB array-length DoS, invalid UTF-8).
- **28 / 28 Automated Verification Tests PASS** (`tests/verify.mjs`, zero npm deps): static zero-`malloc` audit, MSVC `/W4 /WX` 0-warning compile, 100% bit-exact C11 ↔ JS wire parity, `qnx-port/` toolchain/manifest lint, and live Headless Chrome QA (`0` console errors, `0` page errors, `0` failed requests, `0px` horizontal overflow at `1440×900` & `1280×720`).

### Challenges & Engineering Highlights
- **Exact IEEE-754 Half-Precision Without `-lm`:** Implementing lossless `binary64 ↔ binary16` (including subnormals `2^-24`, `-0.0`, `±Inf`, and canonical quiet `NaN 0x7E00`) via pure 64-bit integer bit manipulation eliminates `<math.h>` linking requirements on minimal QNX RTOS images.
- **Zero-Copy Streaming COSE-MAC0 over `MsgSendv`:** Computing the RFC 9052 `MAC_structure` tag via streaming HMAC-SHA256 updates (`prefix` → `protected` → `aad` → `payload`) lets `qnx_ipc_msgsendv_cose()` hand the QNX microkernel a 4-part `iov_t` scatter-gather array pointing directly at the caller's CBOR payload with zero intermediate payload copies.

### What's Next for `libqnx-cbor-rt`
- Upstream submission to BlackBerry QNX's `qnx-ports` community catalog for SDP 8.0 (`x86_64` & `aarch64le`).
- Optional Ed25519 (`COSE_Sign1`, Tag 18) asymmetric signing extension using the same zero-allocation streaming architecture.
- CDDL schema code-generator outputting zero-copy C99 typed struct codecs for QNX resource managers.
