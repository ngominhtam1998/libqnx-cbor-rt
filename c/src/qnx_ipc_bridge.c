/*
 * libqnx-cbor-rt — Zero-Copy QNX Neutrino 8.0 Scatter-Gather MsgSendv/MsgReceivev
 *                  (iov_t) Authenticated CBOR/COSE-MAC0 IPC Bridge
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */

#include "qnx_ipc_bridge.h"

#include <string.h>

#ifdef __QNXNTO__
#include <errno.h>
#include <sys/netmgr.h>
#include <sys/neutrino.h>
#endif

static const uint8_t IPC_COSE_PROTECTED_HMAC256[3] = { 0xA1U, 0x01U, 0x05U };

qnx_ipc_err_t qnx_ipc_prepare_sg_frame(
    qnx_ipc_sg_packet_t *pkt,
    uint32_t seq_no,
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len)
{
    qnx_cbor_enc_t enc;
    qnx_cbor_err_t err;
    qnx_cose_err_t cerr;
    size_t cose_total;

    if (pkt == NULL || key == NULL ||
        (kid_len > 0U && kid == NULL) ||
        (external_aad_len > 0U && external_aad == NULL) ||
        (payload_len > 0U && payload == NULL)) {
        return QNX_IPC_ERR_NULL_ARG;
    }
    if (kid_len > QNX_COSE_MAX_KID_LEN) {
        return QNX_IPC_ERR_FRAME_TOO_LARGE;
    }
    if (payload_len > QNX_IPC_MAX_FRAME_BYTES) {
        return QNX_IPC_ERR_FRAME_TOO_LARGE;
    }

    memset(pkt, 0, sizeof(*pkt));

    /*
     * Build COSE_Mac0 canonical prefix into pkt->cose_prefix (stack-local):
     *   Tag(17) + Array(4) + bstr({1:5}) + unprotected_map + bstr_hdr(payload_len)
     * Notice: `payload` bytes are NOT copied — they stay in caller memory as iov[2]!
     */
    err = qnx_cbor_enc_init(&enc, pkt->cose_prefix, sizeof(pkt->cose_prefix));
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_tag(&enc, QNX_COSE_TAG_MAC0); }
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_array(&enc, 4U); }
    if (err == QNX_CBOR_OK) {
        err = qnx_cbor_enc_bstr(&enc, IPC_COSE_PROTECTED_HMAC256,
                                sizeof(IPC_COSE_PROTECTED_HMAC256));
    }
    if (err == QNX_CBOR_OK) {
        if (kid_len > 0U) {
            err = qnx_cbor_enc_map(&enc, 1U);
            if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_uint(&enc, QNX_COSE_HDR_KID); }
            if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_bstr(&enc, kid, kid_len); }
        } else {
            err = qnx_cbor_enc_map(&enc, 0U);
        }
    }
    if (err == QNX_CBOR_OK) {
        err = qnx_cbor_enc_bstr_hdr(&enc, payload_len);
    }
    if (err != QNX_CBOR_OK) {
        return QNX_IPC_ERR_FRAME_TOO_LARGE;
    }
    pkt->cose_prefix_len = enc.len;

    /* Tail: 0x58 0x20 + 32-byte HMAC-SHA256 computed via zero-copy streaming */
    pkt->cose_tag_tail[0] = 0x58U;
    pkt->cose_tag_tail[1] = 0x20U;
    cerr = qnx_cose_mac0_compute_tag(
        key, key_len,
        IPC_COSE_PROTECTED_HMAC256, sizeof(IPC_COSE_PROTECTED_HMAC256),
        external_aad, external_aad_len,
        payload, payload_len,
        pkt->cose_tag_tail + 2U);
    if (cerr != QNX_COSE_OK) {
        return QNX_IPC_ERR_AUTH_FAILED;
    }

    cose_total = pkt->cose_prefix_len + payload_len + sizeof(pkt->cose_tag_tail);
    if (cose_total > QNX_IPC_MAX_FRAME_BYTES) {
        return QNX_IPC_ERR_FRAME_TOO_LARGE;
    }

    pkt->hdr.magic    = QNX_IPC_FRAME_MAGIC;
    pkt->hdr.version  = QNX_IPC_PROTO_VERSION;
    pkt->hdr.flags    = (uint16_t)(QNX_IPC_FLAG_COSE_MAC0 |
                                   ((external_aad_len > 0U) ? QNX_IPC_FLAG_HAS_AAD : 0U));
    pkt->hdr.seq_no   = seq_no;
    pkt->hdr.cose_len = (uint32_t)cose_total;

    pkt->iov[0].base = &pkt->hdr;
    pkt->iov[0].len  = sizeof(pkt->hdr);
    pkt->iov[1].base = pkt->cose_prefix;
    pkt->iov[1].len  = pkt->cose_prefix_len;
    pkt->iov[2].base = payload;
    pkt->iov[2].len  = payload_len;
    pkt->iov[3].base = pkt->cose_tag_tail;
    pkt->iov[3].len  = sizeof(pkt->cose_tag_tail);

    pkt->total_wire_bytes = sizeof(pkt->hdr) + cose_total;
    return QNX_IPC_OK;
}

qnx_ipc_err_t qnx_ipc_sg_flatten(
    const qnx_ipc_sg_packet_t *pkt,
    uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    size_t pos = 0U;
    unsigned int i;

    if (pkt == NULL || out_buf == NULL || out_len == NULL) {
        return QNX_IPC_ERR_NULL_ARG;
    }
    if (pkt->total_wire_bytes > out_cap) {
        return QNX_IPC_ERR_FRAME_TOO_LARGE;
    }
    for (i = 0U; i < 4U; ++i) {
        if (pkt->iov[i].len > 0U) {
            memcpy(out_buf + pos, pkt->iov[i].base, pkt->iov[i].len);
            pos += pkt->iov[i].len;
        }
    }
    *out_len = pos;
    return QNX_IPC_OK;
}

qnx_ipc_err_t qnx_ipc_verify_frame(
    const qnx_ipc_frame_hdr_t *hdr,
    const uint8_t *cose_wire, size_t cose_wire_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    uint32_t *last_seq_inout,
    qnx_cose_mac0_view_t *out_view)
{
    qnx_cose_err_t cerr;

    if (hdr == NULL || cose_wire == NULL || key == NULL || out_view == NULL) {
        return QNX_IPC_ERR_NULL_ARG;
    }
    if (hdr->magic != QNX_IPC_FRAME_MAGIC) {
        return QNX_IPC_ERR_BAD_MAGIC;
    }
    if (hdr->version != QNX_IPC_PROTO_VERSION) {
        return QNX_IPC_ERR_BAD_VERSION;
    }
    if (hdr->cose_len == 0U || (size_t)hdr->cose_len != cose_wire_len) {
        return QNX_IPC_ERR_TRUNCATED;
    }
    if (last_seq_inout != NULL && hdr->seq_no <= *last_seq_inout) {
        return QNX_IPC_ERR_REPLAY_SEQ;
    }

    cerr = qnx_cose_mac0_open(
        key, key_len,
        external_aad, external_aad_len,
        cose_wire, cose_wire_len,
        out_view);
    if (cerr != QNX_COSE_OK) {
        return QNX_IPC_ERR_AUTH_FAILED;
    }

    if (last_seq_inout != NULL) {
        *last_seq_inout = hdr->seq_no;
    }
    return QNX_IPC_OK;
}

#ifdef __QNXNTO__

int qnx_ipc_channel_create(unsigned flags)
{
    return ChannelCreate_r(flags);
}

int qnx_ipc_connect_local(int pid, int chid)
{
    return ConnectAttach_r(ND_LOCAL_NODE, (pid_t)pid, chid, _NTO_SIDE_CHANNEL, 0);
}

int qnx_ipc_disconnect(int coid)
{
    return ConnectDetach_r(coid);
}

qnx_ipc_err_t qnx_ipc_msgsendv_cose(
    int coid,
    uint32_t seq_no,
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    qnx_ipc_reply_hdr_t *out_reply_hdr,
    uint8_t *reply_body_buf, size_t reply_body_cap)
{
    qnx_ipc_sg_packet_t pkt;
    iov_t siov[4];
    iov_t riov[2];
    int rparts = 1;
    qnx_ipc_err_t ierr;
    long rc;

    if (out_reply_hdr == NULL) {
        return QNX_IPC_ERR_NULL_ARG;
    }

    ierr = qnx_ipc_prepare_sg_frame(
        &pkt, seq_no, key, key_len, kid, kid_len,
        external_aad, external_aad_len, payload, payload_len);
    if (ierr != QNX_IPC_OK) {
        return ierr;
    }

    /* Zero-copy 4-part kernel scatter-gather MsgSendv */
    SETIOV(&siov[0], pkt.iov[0].base, pkt.iov[0].len);
    SETIOV(&siov[1], pkt.iov[1].base, pkt.iov[1].len);
    SETIOV(&siov[2], pkt.iov[2].base, pkt.iov[2].len);
    SETIOV(&siov[3], pkt.iov[3].base, pkt.iov[3].len);

    memset(out_reply_hdr, 0, sizeof(*out_reply_hdr));
    SETIOV(&riov[0], out_reply_hdr, sizeof(*out_reply_hdr));
    if (reply_body_buf != NULL && reply_body_cap > 0U) {
        SETIOV(&riov[1], reply_body_buf, reply_body_cap);
        rparts = 2;
    }

    rc = MsgSendv(coid, siov, 4, riov, rparts);
    qnx_secure_zero(pkt.cose_tag_tail, sizeof(pkt.cose_tag_tail));
    if (rc < 0) {
        return QNX_IPC_ERR_OS_CALL;
    }
    if (out_reply_hdr->magic != QNX_IPC_FRAME_MAGIC) {
        return QNX_IPC_ERR_BAD_MAGIC;
    }
    return (out_reply_hdr->status == 0) ? QNX_IPC_OK : (qnx_ipc_err_t)out_reply_hdr->status;
}

qnx_ipc_err_t qnx_ipc_msgreceivev_cose(
    int chid,
    uint8_t *rx_buf, size_t rx_cap,
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    uint32_t *last_seq_inout,
    qnx_cose_mac0_view_t *out_view,
    int *out_rcvid,
    uint32_t *out_seq)
{
    qnx_ipc_frame_hdr_t hdr;
    iov_t riov[2];
    struct _msg_info info;
    int rcvid;

    if (rx_buf == NULL || rx_cap == 0U || key == NULL ||
        out_view == NULL || out_rcvid == NULL) {
        return QNX_IPC_ERR_NULL_ARG;
    }

    SETIOV(&riov[0], &hdr, sizeof(hdr));
    SETIOV(&riov[1], rx_buf, rx_cap);

    rcvid = MsgReceivev(chid, riov, 2, &info);
    if (rcvid <= 0) {
        return QNX_IPC_ERR_OS_CALL;
    }
    *out_rcvid = rcvid;
    if (out_seq != NULL) {
        *out_seq = hdr.seq_no;
    }
    if ((size_t)info.srcmsglen < sizeof(hdr)) {
        return QNX_IPC_ERR_TRUNCATED;
    }
    if ((size_t)hdr.cose_len > rx_cap ||
        (size_t)info.srcmsglen != sizeof(hdr) + (size_t)hdr.cose_len) {
        return QNX_IPC_ERR_TRUNCATED;
    }

    return qnx_ipc_verify_frame(
        &hdr, rx_buf, (size_t)hdr.cose_len,
        key, key_len, external_aad, external_aad_len,
        last_seq_inout, out_view);
}

qnx_ipc_err_t qnx_ipc_msgreplyv_cbor(
    int rcvid,
    int32_t status,
    uint32_t seq_ack,
    const uint8_t *reply_cbor, size_t reply_cbor_len)
{
    qnx_ipc_reply_hdr_t rhdr;
    iov_t siov[2];
    int sparts = 1;

    rhdr.magic     = QNX_IPC_FRAME_MAGIC;
    rhdr.status    = status;
    rhdr.seq_ack   = seq_ack;
    rhdr.reply_len = (uint32_t)reply_cbor_len;

    SETIOV(&siov[0], &rhdr, sizeof(rhdr));
    if (reply_cbor != NULL && reply_cbor_len > 0U) {
        SETIOV(&siov[1], reply_cbor, reply_cbor_len);
        sparts = 2;
    }
    if (MsgReplyv(rcvid, (long)status, siov, sparts) < 0) {
        return QNX_IPC_ERR_OS_CALL;
    }
    return QNX_IPC_OK;
}

#endif /* __QNXNTO__ */
