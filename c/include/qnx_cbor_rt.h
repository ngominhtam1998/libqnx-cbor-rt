/*
 * libqnx-cbor-rt — Zero-Allocation Canonical RFC 8949 CBOR Engine for QNX 8.0
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 *
 * Design guarantees:
 *  - ZERO dynamic memory allocation (no malloc/calloc/realloc/free).
 *  - Deterministic RFC 8949 Section 4.2.1 canonical encoding (shortest integers,
 *    preferred IEEE-754 float16/32/64 lossless serialization).
 *  - Strict canonical decoding: rejects overlong integers, indefinite-length
 *    streaming items (0x1F DoS vector), reserved additional info (28..30),
 *    stray break codes (0xFF), invalid UTF-8, trailing garbage, and nested
 *    CBOR bombs exceeding QNX_CBOR_MAX_DEPTH (16) using O(1) iterative stack.
 *  - Compiles cleanly under QNX SDP 8.0 qcc (-Wall -Wextra -Werror -std=c99)
 *    and MSVC (/W4 /WX /std:c11).
 */

#ifndef QNX_CBOR_RT_H
#define QNX_CBOR_RT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QNX_CBOR_VERSION_MAJOR 1
#define QNX_CBOR_VERSION_MINOR 0
#define QNX_CBOR_VERSION_PATCH 0

/** Hard upper bound on container nesting depth to block CBOR-bomb DoS. */
#define QNX_CBOR_MAX_DEPTH 16U

/** RFC 8949 Major Types (bits 7..5 of initial byte). */
typedef enum qnx_cbor_major_e {
    QNX_CBOR_MAJOR_UINT   = 0U, /**< Unsigned integer (0 .. 2^64-1) */
    QNX_CBOR_MAJOR_NEGINT = 1U, /**< Negative integer (-1 - n) */
    QNX_CBOR_MAJOR_BSTR   = 2U, /**< Definite-length byte string */
    QNX_CBOR_MAJOR_TSTR   = 3U, /**< Definite-length UTF-8 text string */
    QNX_CBOR_MAJOR_ARRAY  = 4U, /**< Definite-length array */
    QNX_CBOR_MAJOR_MAP    = 5U, /**< Definite-length key/value map */
    QNX_CBOR_MAJOR_TAG    = 6U, /**< Semantic tag */
    QNX_CBOR_MAJOR_SIMPLE = 7U  /**< Simple values & IEEE-754 floats */
} qnx_cbor_major_t;

/** Deterministic error codes returned by all encoder & decoder APIs. */
typedef enum qnx_cbor_err_e {
    QNX_CBOR_OK                    = 0,
    QNX_CBOR_ERR_NULL_ARG          = -1,
    QNX_CBOR_ERR_BUFFER_TOO_SMALL  = -2,
    QNX_CBOR_ERR_TRUNCATED         = -3,
    QNX_CBOR_ERR_NON_CANONICAL     = -4,
    QNX_CBOR_ERR_INDEFINITE_LENGTH = -5,
    QNX_CBOR_ERR_MAX_DEPTH         = -6,
    QNX_CBOR_ERR_INVALID_AI        = -7,
    QNX_CBOR_ERR_BREAK_CODE        = -8,
    QNX_CBOR_ERR_TYPE_MISMATCH     = -9,
    QNX_CBOR_ERR_TRAILING_DATA     = -10,
    QNX_CBOR_ERR_OVERFLOW          = -11,
    QNX_CBOR_ERR_INVALID_UTF8      = -12
} qnx_cbor_err_t;

/** Zero-allocation CBOR encoder cursor over caller-owned buffer. */
typedef struct qnx_cbor_enc_s {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
} qnx_cbor_enc_t;

/** Zero-allocation CBOR decoder cursor over caller-owned const buffer. */
typedef struct qnx_cbor_dec_s {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    uint32_t       depth;
} qnx_cbor_dec_t;

/** Decoded CBOR item header metadata (zero-copy slices for bstr/tstr). */
typedef struct qnx_cbor_item_s {
    qnx_cbor_major_t major;
    uint8_t          ai;          /**< Raw 5-bit additional info */
    uint64_t         arg;         /**< Decoded integer/length/tag/simple value */
    double           fval;        /**< Decoded IEEE-754 float (major==7, ai=25..27) */
    bool             is_float;    /**< True if major==7 and IEEE-754 float */
    const uint8_t   *slice_ptr;   /**< Zero-copy pointer for bstr/tstr */
    size_t           slice_len;   /**< Byte length for bstr/tstr */
} qnx_cbor_item_t;

/* -------------------------------------------------------------------------
 * Utility & Diagnostics
 * ------------------------------------------------------------------------- */

/** Human-readable static string for any qnx_cbor_err_t code. */
const char *qnx_cbor_err_str(qnx_cbor_err_t err);

/** Validate UTF-8 byte sequence per RFC 3629 (rejects overlongs & surrogates). */
bool qnx_cbor_is_valid_utf8(const uint8_t *data, size_t len);

/* -------------------------------------------------------------------------
 * Canonical RFC 8949 Encoder API (ZERO heap allocation)
 * ------------------------------------------------------------------------- */

qnx_cbor_err_t qnx_cbor_enc_init(qnx_cbor_enc_t *enc, uint8_t *buf, size_t cap);
size_t         qnx_cbor_enc_size(const qnx_cbor_enc_t *enc);

qnx_cbor_err_t qnx_cbor_enc_uint(qnx_cbor_enc_t *enc, uint64_t val);
qnx_cbor_err_t qnx_cbor_enc_negint_raw(qnx_cbor_enc_t *enc, uint64_t n);
qnx_cbor_err_t qnx_cbor_enc_int(qnx_cbor_enc_t *enc, int64_t val);

qnx_cbor_err_t qnx_cbor_enc_bstr_hdr(qnx_cbor_enc_t *enc, size_t byte_len);
qnx_cbor_err_t qnx_cbor_enc_bstr(qnx_cbor_enc_t *enc, const uint8_t *data, size_t byte_len);

qnx_cbor_err_t qnx_cbor_enc_tstr(qnx_cbor_enc_t *enc, const char *utf8, size_t byte_len);
qnx_cbor_err_t qnx_cbor_enc_tstr_cstr(qnx_cbor_enc_t *enc, const char *cstr);

qnx_cbor_err_t qnx_cbor_enc_array(qnx_cbor_enc_t *enc, size_t count);
qnx_cbor_err_t qnx_cbor_enc_map(qnx_cbor_enc_t *enc, size_t pair_count);
qnx_cbor_err_t qnx_cbor_enc_tag(qnx_cbor_enc_t *enc, uint64_t tag_num);

qnx_cbor_err_t qnx_cbor_enc_bool(qnx_cbor_enc_t *enc, bool val);
qnx_cbor_err_t qnx_cbor_enc_null(qnx_cbor_enc_t *enc);
qnx_cbor_err_t qnx_cbor_enc_undefined(qnx_cbor_enc_t *enc);
qnx_cbor_err_t qnx_cbor_enc_simple(qnx_cbor_enc_t *enc, uint8_t simple_val);

/** Explicit IEEE-754 half/single/double encoders. */
qnx_cbor_err_t qnx_cbor_enc_float16_bits(qnx_cbor_enc_t *enc, uint16_t f16_bits);
qnx_cbor_err_t qnx_cbor_enc_float32(qnx_cbor_enc_t *enc, float val);
qnx_cbor_err_t qnx_cbor_enc_float64(qnx_cbor_enc_t *enc, double val);

/**
 * RFC 8949 Section 4.2.1 preferred floating-point serialization:
 * losslessly selects IEEE-754 float16 (3B) -> float32 (5B) -> float64 (9B).
 */
qnx_cbor_err_t qnx_cbor_enc_float_preferred(qnx_cbor_enc_t *enc, double val);

/** Raw pre-encoded byte append (useful for splicing canonical sub-frames). */
qnx_cbor_err_t qnx_cbor_enc_raw(qnx_cbor_enc_t *enc, const uint8_t *raw, size_t raw_len);

/* -------------------------------------------------------------------------
 * Strict Canonical RFC 8949 Decoder & Iterative Validator API
 * ------------------------------------------------------------------------- */

qnx_cbor_err_t qnx_cbor_dec_init(qnx_cbor_dec_t *dec, const uint8_t *buf, size_t len);
size_t         qnx_cbor_dec_remaining(const qnx_cbor_dec_t *dec);

/** Peek major type at current cursor without advancing. */
qnx_cbor_err_t qnx_cbor_dec_peek_major(const qnx_cbor_dec_t *dec, qnx_cbor_major_t *out_major);

/** Decode the next CBOR item (strict canonical rules; zero-copy for bstr/tstr). */
qnx_cbor_err_t qnx_cbor_dec_next(qnx_cbor_dec_t *dec, qnx_cbor_item_t *out_item);

/** Typed convenience decoders (verify expected major type + canonical form). */
qnx_cbor_err_t qnx_cbor_dec_uint(qnx_cbor_dec_t *dec, uint64_t *out_val);
qnx_cbor_err_t qnx_cbor_dec_int(qnx_cbor_dec_t *dec, int64_t *out_val);
qnx_cbor_err_t qnx_cbor_dec_bstr(qnx_cbor_dec_t *dec, const uint8_t **out_ptr, size_t *out_len);
qnx_cbor_err_t qnx_cbor_dec_tstr(qnx_cbor_dec_t *dec, const char **out_ptr, size_t *out_len);
qnx_cbor_err_t qnx_cbor_dec_array(qnx_cbor_dec_t *dec, size_t *out_count);
qnx_cbor_err_t qnx_cbor_dec_map(qnx_cbor_dec_t *dec, size_t *out_pair_count);
qnx_cbor_err_t qnx_cbor_dec_tag(qnx_cbor_dec_t *dec, uint64_t *out_tag);
qnx_cbor_err_t qnx_cbor_dec_bool(qnx_cbor_dec_t *dec, bool *out_val);
qnx_cbor_err_t qnx_cbor_dec_float(qnx_cbor_dec_t *dec, double *out_val);

/**
 * Full iterative, zero-recursion, bounded-depth (<= QNX_CBOR_MAX_DEPTH)
 * strict canonical RFC 8949 validator over an entire CBOR document.
 * Rejects trailing data, non-canonical integers, indefinite lengths,
 * invalid UTF-8, break codes, truncated payloads, and depth > 16 bombs.
 * Optionally writes the number of decoded CBOR items to out_item_count.
 */
qnx_cbor_err_t qnx_cbor_validate(const uint8_t *buf, size_t len, size_t *out_item_count);

/** IEEE-754 binary16 -> binary64 helper exposed for test & tooling parity. */
double   qnx_cbor_float16_to_double(uint16_t bits);
/** IEEE-754 binary64 -> binary16 lossless check (returns true if exact). */
bool     qnx_cbor_double_to_float16_exact(double val, uint16_t *out_bits);

#ifdef __cplusplus
}
#endif

#endif /* QNX_CBOR_RT_H */
