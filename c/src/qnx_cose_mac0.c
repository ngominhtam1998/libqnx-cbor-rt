/*
 * libqnx-cbor-rt — Pure C99 FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 &
 *                  RFC 9052 COSE_Mac0 (Tag 17) Sealed Envelope Engine
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */

#include "qnx_cose_mac0.h"

#include <string.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

/* Canonical CBOR protected header: { 1 (alg): 5 (HMAC 256/256) } */
static const uint8_t COSE_PROTECTED_HMAC256[3] = { 0xA1U, 0x01U, 0x05U };

const char *qnx_cose_err_str(qnx_cose_err_t err)
{
    switch (err) {
    case QNX_COSE_OK:                  return "QNX_COSE_OK";
    case QNX_COSE_ERR_NULL_ARG:        return "QNX_COSE_ERR_NULL_ARG";
    case QNX_COSE_ERR_BUFFER_TOO_SMALL:return "QNX_COSE_ERR_BUFFER_TOO_SMALL";
    case QNX_COSE_ERR_INVALID_CBOR:    return "QNX_COSE_ERR_INVALID_CBOR";
    case QNX_COSE_ERR_BAD_STRUCTURE:   return "QNX_COSE_ERR_BAD_STRUCTURE";
    case QNX_COSE_ERR_UNSUPPORTED_ALG: return "QNX_COSE_ERR_UNSUPPORTED_ALG";
    case QNX_COSE_ERR_BAD_TAG:         return "QNX_COSE_ERR_BAD_TAG";
    case QNX_COSE_ERR_KID_TOO_LONG:    return "QNX_COSE_ERR_KID_TOO_LONG";
    default:                           return "QNX_COSE_ERR_UNKNOWN";
    }
}

void qnx_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;
    if (ptr == NULL) {
        return;
    }
    for (i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

bool qnx_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0U;
    size_t i;
    if (a == NULL || b == NULL) {
        return false;
    }
    for (i = 0U; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return (diff == 0U);
}

static uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(qnx_sha256_ctx_t *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned int i;

    for (i = 0U; i < 16U; ++i) {
        w[i] = ((uint32_t)block[i * 4U] << 24U) |
               ((uint32_t)block[i * 4U + 1U] << 16U) |
               ((uint32_t)block[i * 4U + 2U] << 8U) |
               (uint32_t)block[i * 4U + 3U];
    }
    for (i = 16U; i < 64U; ++i) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0U; i < 64U; ++i) {
        uint32_t S1    = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch    = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0    = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    qnx_secure_zero(w, sizeof(w));
}

void qnx_sha256_init(qnx_sha256_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bit_count = 0ULL;
    ctx->block_len = 0U;
}

void qnx_sha256_update(qnx_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t offset = 0U;
    if (ctx == NULL || (len > 0U && data == NULL)) {
        return;
    }
    ctx->bit_count += (uint64_t)len * 8ULL;

    if (ctx->block_len > 0U) {
        size_t take = QNX_SHA256_BLOCK_SIZE - ctx->block_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == QNX_SHA256_BLOCK_SIZE) {
            sha256_transform(ctx, ctx->block);
            ctx->block_len = 0U;
        }
    }

    while (offset + QNX_SHA256_BLOCK_SIZE <= len) {
        sha256_transform(ctx, data + offset);
        offset += QNX_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        ctx->block_len = len - offset;
        memcpy(ctx->block, data + offset, ctx->block_len);
    }
}

void qnx_sha256_final(qnx_sha256_ctx_t *ctx, uint8_t out_digest[QNX_SHA256_DIGEST_SIZE])
{
    uint64_t bits;
    unsigned int i;

    if (ctx == NULL || out_digest == NULL) {
        return;
    }
    bits = ctx->bit_count;

    ctx->block[ctx->block_len++] = 0x80U;
    if (ctx->block_len > 56U) {
        memset(ctx->block + ctx->block_len, 0, QNX_SHA256_BLOCK_SIZE - ctx->block_len);
        sha256_transform(ctx, ctx->block);
        ctx->block_len = 0U;
    }
    memset(ctx->block + ctx->block_len, 0, 56U - ctx->block_len);

    ctx->block[56] = (uint8_t)((bits >> 56U) & 0xFFULL);
    ctx->block[57] = (uint8_t)((bits >> 48U) & 0xFFULL);
    ctx->block[58] = (uint8_t)((bits >> 40U) & 0xFFULL);
    ctx->block[59] = (uint8_t)((bits >> 32U) & 0xFFULL);
    ctx->block[60] = (uint8_t)((bits >> 24U) & 0xFFULL);
    ctx->block[61] = (uint8_t)((bits >> 16U) & 0xFFULL);
    ctx->block[62] = (uint8_t)((bits >> 8U) & 0xFFULL);
    ctx->block[63] = (uint8_t)(bits & 0xFFULL);
    sha256_transform(ctx, ctx->block);

    for (i = 0U; i < 8U; ++i) {
        out_digest[i * 4U]      = (uint8_t)((ctx->state[i] >> 24U) & 0xFFU);
        out_digest[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16U) & 0xFFU);
        out_digest[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8U) & 0xFFU);
        out_digest[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }

    qnx_secure_zero(ctx, sizeof(*ctx));
}

void qnx_sha256(const uint8_t *data, size_t len, uint8_t out_digest[QNX_SHA256_DIGEST_SIZE])
{
    qnx_sha256_ctx_t ctx;
    qnx_sha256_init(&ctx);
    if (len > 0U && data != NULL) {
        qnx_sha256_update(&ctx, data, len);
    }
    qnx_sha256_final(&ctx, out_digest);
}

void qnx_hmac_sha256_init(qnx_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t k_block[QNX_SHA256_BLOCK_SIZE];
    uint8_t i_key_pad[QNX_SHA256_BLOCK_SIZE];
    unsigned int i;

    if (ctx == NULL) {
        return;
    }
    memset(k_block, 0, sizeof(k_block));
    if (key != NULL && key_len > 0U) {
        if (key_len > QNX_SHA256_BLOCK_SIZE) {
            qnx_sha256(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (i = 0U; i < QNX_SHA256_BLOCK_SIZE; ++i) {
        i_key_pad[i]      = (uint8_t)(k_block[i] ^ 0x36U);
        ctx->o_key_pad[i] = (uint8_t)(k_block[i] ^ 0x5CU);
    }

    qnx_sha256_init(&ctx->inner);
    qnx_sha256_update(&ctx->inner, i_key_pad, QNX_SHA256_BLOCK_SIZE);

    qnx_secure_zero(k_block, sizeof(k_block));
    qnx_secure_zero(i_key_pad, sizeof(i_key_pad));
}

void qnx_hmac_sha256_update(qnx_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || (len > 0U && data == NULL)) {
        return;
    }
    qnx_sha256_update(&ctx->inner, data, len);
}

void qnx_hmac_sha256_final(qnx_hmac_sha256_ctx_t *ctx, uint8_t out_mac[QNX_SHA256_DIGEST_SIZE])
{
    uint8_t inner_hash[QNX_SHA256_DIGEST_SIZE];
    qnx_sha256_ctx_t outer;

    if (ctx == NULL || out_mac == NULL) {
        return;
    }
    qnx_sha256_final(&ctx->inner, inner_hash);

    qnx_sha256_init(&outer);
    qnx_sha256_update(&outer, ctx->o_key_pad, QNX_SHA256_BLOCK_SIZE);
    qnx_sha256_update(&outer, inner_hash, QNX_SHA256_DIGEST_SIZE);
    qnx_sha256_final(&outer, out_mac);

    qnx_secure_zero(inner_hash, sizeof(inner_hash));
    qnx_secure_zero(ctx, sizeof(*ctx));
}

void qnx_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out_mac[QNX_SHA256_DIGEST_SIZE])
{
    qnx_hmac_sha256_ctx_t ctx;
    qnx_hmac_sha256_init(&ctx, key, key_len);
    if (msg_len > 0U && msg != NULL) {
        qnx_hmac_sha256_update(&ctx, msg, msg_len);
    }
    qnx_hmac_sha256_final(&ctx, out_mac);
}

qnx_cose_err_t qnx_cose_mac0_compute_tag(
    const uint8_t *key, size_t key_len,
    const uint8_t *protected_bytes, size_t protected_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t out_tag[QNX_SHA256_DIGEST_SIZE])
{
    /*
     * Stream RFC 9052 Section 6.3 MAC_structure directly into HMAC-SHA256:
     *   [ "MAC0", bstr(protected), bstr(external_aad), bstr(payload) ]
     * Zero payload copy, O(1) stack memory!
     */
    qnx_hmac_sha256_ctx_t hmac;
    uint8_t hdr_buf[16];
    qnx_cbor_enc_t enc;

    if (key == NULL || out_tag == NULL ||
        (protected_len > 0U && protected_bytes == NULL) ||
        (external_aad_len > 0U && external_aad == NULL) ||
        (payload_len > 0U && payload == NULL)) {
        return QNX_COSE_ERR_NULL_ARG;
    }

    qnx_hmac_sha256_init(&hmac, key, key_len);

    /* 1. Array(4) + tstr("MAC0") = 0x84 0x64 'M' 'A' 'C' '0' */
    {
        static const uint8_t mac0_prefix[6] = { 0x84U, 0x64U, 'M', 'A', 'C', '0' };
        qnx_hmac_sha256_update(&hmac, mac0_prefix, sizeof(mac0_prefix));
    }

    /* 2. bstr(body_protected) */
    (void)qnx_cbor_enc_init(&enc, hdr_buf, sizeof(hdr_buf));
    (void)qnx_cbor_enc_bstr_hdr(&enc, protected_len);
    qnx_hmac_sha256_update(&hmac, hdr_buf, enc.len);
    if (protected_len > 0U) {
        qnx_hmac_sha256_update(&hmac, protected_bytes, protected_len);
    }

    /* 3. bstr(external_aad) */
    (void)qnx_cbor_enc_init(&enc, hdr_buf, sizeof(hdr_buf));
    (void)qnx_cbor_enc_bstr_hdr(&enc, external_aad_len);
    qnx_hmac_sha256_update(&hmac, hdr_buf, enc.len);
    if (external_aad_len > 0U) {
        qnx_hmac_sha256_update(&hmac, external_aad, external_aad_len);
    }

    /* 4. bstr(payload) */
    (void)qnx_cbor_enc_init(&enc, hdr_buf, sizeof(hdr_buf));
    (void)qnx_cbor_enc_bstr_hdr(&enc, payload_len);
    qnx_hmac_sha256_update(&hmac, hdr_buf, enc.len);
    if (payload_len > 0U) {
        qnx_hmac_sha256_update(&hmac, payload, payload_len);
    }

    qnx_hmac_sha256_final(&hmac, out_tag);
    return QNX_COSE_OK;
}

qnx_cose_err_t qnx_cose_mac0_seal(
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    uint8_t tag[QNX_SHA256_DIGEST_SIZE];
    qnx_cbor_enc_t enc;
    qnx_cose_err_t cerr;
    qnx_cbor_err_t err;

    if (key == NULL || out_buf == NULL || out_len == NULL ||
        (kid_len > 0U && kid == NULL) ||
        (external_aad_len > 0U && external_aad == NULL) ||
        (payload_len > 0U && payload == NULL)) {
        return QNX_COSE_ERR_NULL_ARG;
    }
    if (kid_len > QNX_COSE_MAX_KID_LEN) {
        return QNX_COSE_ERR_KID_TOO_LONG;
    }

    cerr = qnx_cose_mac0_compute_tag(
        key, key_len,
        COSE_PROTECTED_HMAC256, sizeof(COSE_PROTECTED_HMAC256),
        external_aad, external_aad_len,
        payload, payload_len,
        tag);
    if (cerr != QNX_COSE_OK) {
        return cerr;
    }

    err = qnx_cbor_enc_init(&enc, out_buf, out_cap);
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_tag(&enc, QNX_COSE_TAG_MAC0); }
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_array(&enc, 4U); }
    if (err == QNX_CBOR_OK) {
        err = qnx_cbor_enc_bstr(&enc, COSE_PROTECTED_HMAC256, sizeof(COSE_PROTECTED_HMAC256));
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
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_bstr(&enc, payload, payload_len); }
    if (err == QNX_CBOR_OK) { err = qnx_cbor_enc_bstr(&enc, tag, sizeof(tag)); }

    qnx_secure_zero(tag, sizeof(tag));

    if (err != QNX_CBOR_OK) {
        return (err == QNX_CBOR_ERR_BUFFER_TOO_SMALL)
                   ? QNX_COSE_ERR_BUFFER_TOO_SMALL
                   : QNX_COSE_ERR_INVALID_CBOR;
    }
    *out_len = enc.len;
    return QNX_COSE_OK;
}

static qnx_cose_err_t parse_protected_alg(const uint8_t *prot, size_t prot_len, int64_t *out_alg)
{
    qnx_cbor_dec_t dec;
    size_t pairs = 0U;
    size_t i;
    bool found_alg = false;
    int64_t alg_val = 0;

    if (prot_len == 0U) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    if (qnx_cbor_validate(prot, prot_len, NULL) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_INVALID_CBOR;
    }
    if (qnx_cbor_dec_init(&dec, prot, prot_len) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_INVALID_CBOR;
    }
    if (qnx_cbor_dec_map(&dec, &pairs) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    for (i = 0U; i < pairs; ++i) {
        int64_t key_id = 0;
        if (qnx_cbor_dec_int(&dec, &key_id) != QNX_CBOR_OK) {
            return QNX_COSE_ERR_BAD_STRUCTURE;
        }
        if (key_id == (int64_t)QNX_COSE_HDR_ALG) {
            if (qnx_cbor_dec_int(&dec, &alg_val) != QNX_CBOR_OK) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
            found_alg = true;
        } else {
            /* Skip unsupported header parameter value strictly */
            qnx_cbor_item_t dummy;
            if (qnx_cbor_dec_next(&dec, &dummy) != QNX_CBOR_OK) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
            if (dummy.major == QNX_CBOR_MAJOR_ARRAY ||
                dummy.major == QNX_CBOR_MAJOR_MAP ||
                dummy.major == QNX_CBOR_MAJOR_TAG) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
        }
    }
    if (qnx_cbor_dec_remaining(&dec) != 0U || !found_alg) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    *out_alg = alg_val;
    return QNX_COSE_OK;
}

qnx_cose_err_t qnx_cose_mac0_open(
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *wire_buf, size_t wire_len,
    qnx_cose_mac0_view_t *out_view)
{
    qnx_cbor_dec_t dec;
    uint64_t tag_num = 0ULL;
    size_t arr_len = 0U;
    size_t unprot_pairs = 0U;
    size_t i;
    qnx_cose_mac0_view_t view;
    uint8_t expected_tag[QNX_SHA256_DIGEST_SIZE];
    qnx_cose_err_t cerr;

    if (key == NULL || wire_buf == NULL || out_view == NULL ||
        (external_aad_len > 0U && external_aad == NULL)) {
        return QNX_COSE_ERR_NULL_ARG;
    }

    /* Full strict canonical RFC 8949 structural validation first */
    if (qnx_cbor_validate(wire_buf, wire_len, NULL) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_INVALID_CBOR;
    }

    memset(&view, 0, sizeof(view));
    (void)qnx_cbor_dec_init(&dec, wire_buf, wire_len);

    if (qnx_cbor_dec_tag(&dec, &tag_num) != QNX_CBOR_OK || tag_num != QNX_COSE_TAG_MAC0) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    if (qnx_cbor_dec_array(&dec, &arr_len) != QNX_CBOR_OK || arr_len != 4U) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }

    /* 1. protected bstr */
    if (qnx_cbor_dec_bstr(&dec, &view.protected_ptr, &view.protected_len) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    cerr = parse_protected_alg(view.protected_ptr, view.protected_len, &view.alg);
    if (cerr != QNX_COSE_OK) {
        return cerr;
    }
    if (view.alg != QNX_COSE_ALG_HMAC_256) {
        return QNX_COSE_ERR_UNSUPPORTED_ALG;
    }

    /* 2. unprotected map (supports empty {} or { 4: kid }) */
    if (qnx_cbor_dec_map(&dec, &unprot_pairs) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    for (i = 0U; i < unprot_pairs; ++i) {
        int64_t hdr_k = 0;
        if (qnx_cbor_dec_int(&dec, &hdr_k) != QNX_CBOR_OK) {
            return QNX_COSE_ERR_BAD_STRUCTURE;
        }
        if (hdr_k == (int64_t)QNX_COSE_HDR_KID) {
            if (qnx_cbor_dec_bstr(&dec, &view.kid_ptr, &view.kid_len) != QNX_CBOR_OK) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
        } else {
            qnx_cbor_item_t dummy;
            if (qnx_cbor_dec_next(&dec, &dummy) != QNX_CBOR_OK) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
            if (dummy.major == QNX_CBOR_MAJOR_ARRAY ||
                dummy.major == QNX_CBOR_MAJOR_MAP ||
                dummy.major == QNX_CBOR_MAJOR_TAG) {
                return QNX_COSE_ERR_BAD_STRUCTURE;
            }
        }
    }

    /* 3. payload bstr */
    if (qnx_cbor_dec_bstr(&dec, &view.payload_ptr, &view.payload_len) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }

    /* 4. tag bstr (must be exact 32 bytes for HMAC 256/256) */
    if (qnx_cbor_dec_bstr(&dec, &view.tag_ptr, &view.tag_len) != QNX_CBOR_OK) {
        return QNX_COSE_ERR_BAD_STRUCTURE;
    }
    if (view.tag_len != QNX_SHA256_DIGEST_SIZE) {
        return QNX_COSE_ERR_BAD_TAG;
    }
    if (qnx_cbor_dec_remaining(&dec) != 0U) {
        return QNX_COSE_ERR_INVALID_CBOR;
    }

    cerr = qnx_cose_mac0_compute_tag(
        key, key_len,
        view.protected_ptr, view.protected_len,
        external_aad, external_aad_len,
        view.payload_ptr, view.payload_len,
        expected_tag);
    if (cerr != QNX_COSE_OK) {
        return cerr;
    }

    if (!qnx_ct_memeq(expected_tag, view.tag_ptr, QNX_SHA256_DIGEST_SIZE)) {
        qnx_secure_zero(expected_tag, sizeof(expected_tag));
        return QNX_COSE_ERR_BAD_TAG;
    }

    qnx_secure_zero(expected_tag, sizeof(expected_tag));
    *out_view = view;
    return QNX_COSE_OK;
}
