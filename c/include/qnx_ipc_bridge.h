/*
 * libqnx-cbor-rt — Zero-Copy QNX Neutrino 8.0 Scatter-Gather MsgSendv/MsgReceivev
 *                  (iov_t) Authenticated CBOR/COSE-MAC0 IPC Bridge
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 *
 * Architecture:
 *  On QNX Neutrino 8.0 (__QNXNTO__):
 *   - Uses native <sys/neutrino.h> ChannelCreate_r / ConnectAttach_r / MsgSendv /
 *     MsgReceivev / MsgReplyv with 4-part scatter-gather iov_t vectors so the
 *     caller's CBOR payload is NEVER copied into an intermediate staging buffer:
 *       iov[0] = 16-byte fixed qnx_ipc_frame_hdr_t ("QCB8" magic, seq, lengths)
 *       iov[1] = COSE_Mac0 canonical prefix (Tag 17, protected, unprotected, bstr hdr)
 *       iov[2] = Caller's raw CBOR payload slice (ZERO COPY!)
 *       iov[3] = 34-byte COSE_Mac0 tag tail (0x58 0x20 + 32-byte HMAC-SHA256)
 *   - Bounded stack reply buffer guarantees zero dynamic memory allocation.
 *
 *  On non-QNX development hosts (Windows / Linux CI):
 *   - Exposes identical scatter-gather iov_t framing & an in-memory loopback
 *     channel transport so developers can run full round-trip IPC authentication
 *     and tamper tests natively before cross-compiling with QNX SDP 8.0 qcc.
 */

#ifndef QNX_IPC_BRIDGE_H
#define QNX_IPC_BRIDGE_H

#include "qnx_cose_mac0.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QNX_IPC_FRAME_MAGIC       0x38424351U /**< "QCB8" little-endian */
#define QNX_IPC_PROTO_VERSION     1U
#define QNX_IPC_FLAG_COSE_MAC0    0x0001U
#define QNX_IPC_FLAG_HAS_AAD      0x0002U
#define QNX_IPC_MAX_FRAME_BYTES   65536U

/** Fixed 16-byte wire framing header prepended as iov[0] in MsgSendv. */
typedef struct qnx_ipc_frame_hdr_s {
    uint32_t magic;       /**< QNX_IPC_FRAME_MAGIC ("QCB8") */
    uint16_t version;     /**< Protocol version (1) */
    uint16_t flags;       /**< Bitmask (QNX_IPC_FLAG_*) */
    uint32_t seq_no;      /**< Monotonic sequence counter for replay detection */
    uint32_t cose_len;    /**< Exact byte length of COSE_Mac0 envelope following header */
} qnx_ipc_frame_hdr_t;

/** Fixed 16-byte server reply status header. */
typedef struct qnx_ipc_reply_hdr_s {
    uint32_t magic;       /**< QNX_IPC_FRAME_MAGIC */
    int32_t  status;      /**< 0 (OK) or negative qnx_ipc_err_t / qnx_cose_err_t */
    uint32_t seq_ack;     /**< Echoed client sequence counter */
    uint32_t reply_len;   /**< Length of optional CBOR reply body */
} qnx_ipc_reply_hdr_t;

/** Portable scatter-gather descriptor mirroring QNX iov_t. */
typedef struct qnx_sg_iov_s {
    const void *base;
    size_t      len;
} qnx_sg_iov_t;

/** IPC bridge status codes. */
typedef enum qnx_ipc_err_e {
    QNX_IPC_OK                  = 0,
    QNX_IPC_ERR_NULL_ARG        = -200,
    QNX_IPC_ERR_FRAME_TOO_LARGE = -201,
    QNX_IPC_ERR_BAD_MAGIC       = -202,
    QNX_IPC_ERR_BAD_VERSION     = -203,
    QNX_IPC_ERR_TRUNCATED       = -204,
    QNX_IPC_ERR_AUTH_FAILED     = -205,
    QNX_IPC_ERR_OS_CALL         = -206,
    QNX_IPC_ERR_REPLAY_SEQ      = -207
} qnx_ipc_err_t;

/**
 * Zero-copy 4-part scatter-gather COSE_Mac0 packet descriptor.
 * All framing buffers sit directly inside this struct (~192 bytes on stack).
 */
typedef struct qnx_ipc_sg_packet_s {
    qnx_ipc_frame_hdr_t hdr;
    uint8_t             cose_prefix[96];
    size_t              cose_prefix_len;
    uint8_t             cose_tag_tail[34]; /**< 0x58, 0x20, 32-byte HMAC-SHA256 */
    qnx_sg_iov_t        iov[4];
    size_t              total_wire_bytes;
} qnx_ipc_sg_packet_t;

/**
 * Assemble a zero-copy 4-part scatter-gather COSE_Mac0 IPC frame.
 * Notice: `payload` is NEVER copied; iov[2] points directly to `payload`,
 * while the HMAC-SHA256 tag is streamed directly into `cose_tag_tail`.
 */
qnx_ipc_err_t qnx_ipc_prepare_sg_frame(
    qnx_ipc_sg_packet_t *pkt,
    uint32_t seq_no,
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len);

/**
 * Verify a received framed COSE_Mac0 buffer (header + COSE wire bytes),
 * optionally checking monotonic seq_no against *last_seq_inout (if non-NULL).
 */
qnx_ipc_err_t qnx_ipc_verify_frame(
    const qnx_ipc_frame_hdr_t *hdr,
    const uint8_t *cose_wire, size_t cose_wire_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    uint32_t *last_seq_inout,
    qnx_cose_mac0_view_t *out_view);

/**
 * Flatten a scatter-gather packet into a contiguous buffer (host testing /
 * wire inspection). Returns total bytes written or negative qnx_ipc_err_t.
 */
qnx_ipc_err_t qnx_ipc_sg_flatten(
    const qnx_ipc_sg_packet_t *pkt,
    uint8_t *out_buf, size_t out_cap, size_t *out_len);

#ifdef __QNXNTO__
/* -------------------------------------------------------------------------
 * Native QNX Neutrino 8.0 Microkernel IPC API (<sys/neutrino.h>)
 * ------------------------------------------------------------------------- */

/** Create a QNX Neutrino IPC channel (returns chid >= 0 or negative errno). */
int qnx_ipc_channel_create(unsigned flags);

/** Attach to a local QNX Neutrino channel (returns coid >= 0 or negative errno). */
int qnx_ipc_connect_local(int pid, int chid);

/** Detach an active QNX connection id. */
int qnx_ipc_disconnect(int coid);

/**
 * Zero-copy scatter-gather MsgSendv(coid, siov[4], 4, riov[2], 2).
 * Transmits authenticated COSE-MAC0 payload in one kernel trap with 0 heap allocs.
 */
qnx_ipc_err_t qnx_ipc_msgsendv_cose(
    int coid,
    uint32_t seq_no,
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    qnx_ipc_reply_hdr_t *out_reply_hdr,
    uint8_t *reply_body_buf, size_t reply_body_cap);

/**
 * Receive & authenticate a framed COSE-MAC0 message via MsgReceivev on `chid`,
 * writing caller-owned reply status via MsgReplyv.
 */
qnx_ipc_err_t qnx_ipc_msgreceivev_cose(
    int chid,
    uint8_t *rx_buf, size_t rx_cap,
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    uint32_t *last_seq_inout,
    qnx_cose_mac0_view_t *out_view,
    int *out_rcvid,
    uint32_t *out_seq);

/** Reply to a received QNX IPC message with zero-copy MsgReplyv. */
qnx_ipc_err_t qnx_ipc_msgreplyv_cbor(
    int rcvid,
    int32_t status,
    uint32_t seq_ack,
    const uint8_t *reply_cbor, size_t reply_cbor_len);

#endif /* __QNXNTO__ */

#ifdef __cplusplus
}
#endif

#endif /* QNX_IPC_BRIDGE_H */
