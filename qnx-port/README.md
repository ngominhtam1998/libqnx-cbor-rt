# QNX Neutrino 8.0 Port Guide — `libqnx-cbor-rt`

This directory packages `libqnx-cbor-rt` following the QNX SDP 8.0 `qnx-ports` convention with ready-to-use CMake toolchains (`x86_64` and `aarch64le`), `pkg-config` metadata, and a zero-dependency cross-build script.

## Prerequisites
- **QNX Software Development Platform (SDP) 8.0** installed (e.g. `~/qnx800`)
- **CMake >= 3.16**

## 1. Cross-Build & Stage for QNX 8.0 (`x86_64` & `aarch64le`)

```bash
source ~/qnx800/qnxsdp-env.sh
chmod +x qnx-port/build.sh

# Build both x86_64 (gcc_ntox86_64) and ARM64 (gcc_ntoaarch64le)
./qnx-port/build.sh all

# Or target a single architecture:
./qnx-port/build.sh aarch64le
```

Artifacts are staged into `$QNX_TARGET/<arch>/usr/local`:
- `lib/libqnx-cbor-rt.a` and `lib/libqnx-cbor-rt.so.1.0.0`
- `include/qnx-cbor-rt/{qnx_cbor_rt.h,qnx_cose_mac0.h,qnx_ipc_bridge.h}`
- `lib/pkgconfig/libqnx-cbor-rt.pc`
- `bin/qnx-cbor-cli-bench` (run directly on QNX 8.0 QEMU/Raspberry Pi 4/x86_64 target!)

## 2. Direct One-Line `qcc` Build (No CMake Required)

```bash
source ~/qnx800/qnxsdp-env.sh

# ARM64 (Raspberry Pi 4 / NXP i.MX8 / NVIDIA Orin QNX 8.0)
qcc -Vgcc_ntoaarch64le -std=c99 -O2 -Wall -Wextra -Werror \
    -Ic/include \
    c/src/qnx_cbor_enc.c c/src/qnx_cbor_dec.c \
    c/src/qnx_cose_mac0.c c/src/qnx_ipc_bridge.c \
    my_qnx_service.c -o my_qnx_service

# x86_64 (QNX 8.0 QEMU / x86 IPC target)
qcc -Vgcc_ntox86_64 -std=c99 -O2 -Wall -Wextra -Werror \
    -Ic/include $(pkg-config --cflags --libs libqnx-cbor-rt) \
    my_qnx_service.c -o my_qnx_service
```

## 3. Drop-In Zero-Copy `MsgSendv` / `MsgReceivev` (`iov_t`) Example

```c
#include "qnx_ipc_bridge.h"

/* Client: zero-copy 4-part scatter-gather COSE-MAC0 transmit over QNX IPC */
qnx_ipc_err_t send_brake_frame(int coid, uint32_t seq, const uint8_t key[32]) {
    uint8_t cbor[128];
    qnx_cbor_enc_t enc;
    qnx_cbor_enc_init(&enc, cbor, sizeof(cbor));
    qnx_cbor_enc_map(&enc, 3);
    qnx_cbor_enc_tstr_cstr(&enc, "id");  qnx_cbor_enc_uint(&enc, 291);
    qnx_cbor_enc_tstr_cstr(&enc, "bar"); qnx_cbor_enc_float_preferred(&enc, 84.5);
    qnx_cbor_enc_tstr_cstr(&enc, "abs"); qnx_cbor_enc_bool(&enc, true);

    qnx_ipc_reply_hdr_t reply_hdr;
    uint8_t reply_cbor[64];
    /* iov[2] points directly to `cbor` — zero payload copy, zero heap allocs! */
    return qnx_ipc_msgsendv_cose(
        coid, seq, key, 32, NULL, 0,
        (const uint8_t *)"qnx8-can0", 9,
        cbor, qnx_cbor_enc_size(&enc),
        &reply_hdr, reply_cbor, sizeof(reply_cbor));
}
```
