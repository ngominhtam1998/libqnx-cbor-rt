/*
 * libqnx-cbor-rt — Pure C99 FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 &
 *                  RFC 9052 COSE_Mac0 (Tag 17) Authenticated Envelope
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 *
 * Wire format (RFC 9052 Section 6.2, CBOR Tag 17 = 0xD1):
 *   17([
 *     h'a10105',          ; protected header { 1 (alg): 5 (HMAC 256/256) }
 *     {} | { 4: kid },    ; unprotected header (empty or optional kid bstr)
 *     bstr(payload),      ; application CBOR payload
 *     bstr(tag32)         ; 32-byte HMAC-SHA256 over MAC_structure
 *   ])
 *
 * MAC_structure (RFC 9052 Section 6.3):
 *   [ "MAC0", body_protected, external_aad, payload ]
 *
 * Security properties:
 *  - ZERO heap allocation, O(1) stack footprint (streams MAC_structure directly
 *    into HMAC-SHA256 without copying payload!).
 *  - Constant-time 32-byte tag verification (zero timing side-channel).
 *  - Volatile stack scrubbing of key pads and intermediate MAC state.
 */

#ifndef QNX_COSE_MAC0_H
#define QNX_COSE_MAC0_H

#include "qnx_cbor_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QNX_SHA256_DIGEST_SIZE  32U
#define QNX_SHA256_BLOCK_SIZE   64U
#define QNX_COSE_TAG_MAC0       17ULL
#define QNX_COSE_HDR_ALG        1ULL
#define QNX_COSE_HDR_KID        4ULL
#define QNX_COSE_ALG_HMAC_256   5LL   /**< RFC 9053 Table 7: HMAC 256/256 */
#define QNX_COSE_MAX_KID_LEN    64U

/** COSE_Mac0 error codes. */
typedef enum qnx_cose_err_e {
    QNX_COSE_OK                 = 0,
    QNX_COSE_ERR_NULL_ARG       = -100,
    QNX_COSE_ERR_BUFFER_TOO_SMALL = -101,
    QNX_COSE_ERR_INVALID_CBOR   = -102,
    QNX_COSE_ERR_BAD_STRUCTURE  = -103,
    QNX_COSE_ERR_UNSUPPORTED_ALG = -104,
    QNX_COSE_ERR_BAD_TAG        = -105,
    QNX_COSE_ERR_KID_TOO_LONG   = -106
} qnx_cose_err_t;

/** Streaming FIPS 180-4 SHA-256 context (stack-allocatable). */
typedef struct qnx_sha256_ctx_s {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  block[QNX_SHA256_BLOCK_SIZE];
    size_t   block_len;
} qnx_sha256_ctx_t;

/** Streaming RFC 2104 HMAC-SHA256 context (stack-allocatable). */
typedef struct qnx_hmac_sha256_ctx_s {
    qnx_sha256_ctx_t inner;
    uint8_t          o_key_pad[QNX_SHA256_BLOCK_SIZE];
} qnx_hmac_sha256_ctx_t;

/** Decoded & verified COSE_Mac0 view (zero-copy pointers into wire buffer). */
typedef struct qnx_cose_mac0_view_s {
    const uint8_t *protected_ptr;
    size_t         protected_len;
    const uint8_t *kid_ptr;
    size_t         kid_len;
    const uint8_t *payload_ptr;
    size_t         payload_len;
    const uint8_t *tag_ptr;
    size_t         tag_len;
    int64_t        alg;
} qnx_cose_mac0_view_t;

/* -------------------------------------------------------------------------
 * Utilities & Crypto Primitives
 * ------------------------------------------------------------------------- */

const char *qnx_cose_err_str(qnx_cose_err_t err);

/** Volatile memory scrub resistant to dead-store elimination. */
void qnx_secure_zero(void *ptr, size_t len);

/** Constant-time byte comparison (returns true iff all len bytes match). */
bool qnx_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/* SHA-256 */
void qnx_sha256_init(qnx_sha256_ctx_t *ctx);
void qnx_sha256_update(qnx_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void qnx_sha256_final(qnx_sha256_ctx_t *ctx, uint8_t out_digest[QNX_SHA256_DIGEST_SIZE]);
void qnx_sha256(const uint8_t *data, size_t len, uint8_t out_digest[QNX_SHA256_DIGEST_SIZE]);

/* HMAC-SHA256 */
void qnx_hmac_sha256_init(qnx_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len);
void qnx_hmac_sha256_update(qnx_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void qnx_hmac_sha256_final(qnx_hmac_sha256_ctx_t *ctx, uint8_t out_mac[QNX_SHA256_DIGEST_SIZE]);
void qnx_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out_mac[QNX_SHA256_DIGEST_SIZE]);

/* -------------------------------------------------------------------------
 * RFC 9052 COSE_Mac0 (Tag 17, HMAC-SHA256) Seal & Open API
 * ------------------------------------------------------------------------- */

/**
 * Compute RFC 9052 Section 6.3 MAC_structure tag directly via streaming HMAC
 * without allocating or copying payload.
 */
qnx_cose_err_t qnx_cose_mac0_compute_tag(
    const uint8_t *key, size_t key_len,
    const uint8_t *protected_bytes, size_t protected_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t out_tag[QNX_SHA256_DIGEST_SIZE]);

/**
 * Seal a payload into a canonical CBOR Tag-17 COSE_Mac0 wire envelope.
 * - kid/kid_len may be NULL/0 for empty unprotected header {}.
 * - external_aad/external_aad_len may be NULL/0.
 * - out_len receives exact encoded byte count.
 */
qnx_cose_err_t qnx_cose_mac0_seal(
    const uint8_t *key, size_t key_len,
    const uint8_t *kid, size_t kid_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * Strictly parse and authenticate a canonical Tag-17 COSE_Mac0 wire envelope.
 * Returns zero-copy slices inside wire_buf via out_view iff CBOR canonical
 * structure is valid, algorithm == HMAC 256/256 (5), AND constant-time tag
 * verification succeeds.
 */
qnx_cose_err_t qnx_cose_mac0_open(
    const uint8_t *key, size_t key_len,
    const uint8_t *external_aad, size_t external_aad_len,
    const uint8_t *wire_buf, size_t wire_len,
    qnx_cose_mac0_view_t *out_view);

#ifdef __cplusplus
}
#endif

#endif /* QNX_COSE_MAC0_H */
