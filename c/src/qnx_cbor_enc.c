/*
 * libqnx-cbor-rt — Deterministic RFC 8949 Canonical CBOR Encoder (Zero-Alloc)
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */

#include "qnx_cbor_rt.h"

#include <string.h>

const char *qnx_cbor_err_str(qnx_cbor_err_t err)
{
    switch (err) {
    case QNX_CBOR_OK:                    return "QNX_CBOR_OK";
    case QNX_CBOR_ERR_NULL_ARG:          return "QNX_CBOR_ERR_NULL_ARG";
    case QNX_CBOR_ERR_BUFFER_TOO_SMALL:  return "QNX_CBOR_ERR_BUFFER_TOO_SMALL";
    case QNX_CBOR_ERR_TRUNCATED:         return "QNX_CBOR_ERR_TRUNCATED";
    case QNX_CBOR_ERR_NON_CANONICAL:     return "QNX_CBOR_ERR_NON_CANONICAL";
    case QNX_CBOR_ERR_INDEFINITE_LENGTH: return "QNX_CBOR_ERR_INDEFINITE_LENGTH";
    case QNX_CBOR_ERR_MAX_DEPTH:         return "QNX_CBOR_ERR_MAX_DEPTH";
    case QNX_CBOR_ERR_INVALID_AI:        return "QNX_CBOR_ERR_INVALID_AI";
    case QNX_CBOR_ERR_BREAK_CODE:        return "QNX_CBOR_ERR_BREAK_CODE";
    case QNX_CBOR_ERR_TYPE_MISMATCH:     return "QNX_CBOR_ERR_TYPE_MISMATCH";
    case QNX_CBOR_ERR_TRAILING_DATA:     return "QNX_CBOR_ERR_TRAILING_DATA";
    case QNX_CBOR_ERR_OVERFLOW:          return "QNX_CBOR_ERR_OVERFLOW";
    case QNX_CBOR_ERR_INVALID_UTF8:      return "QNX_CBOR_ERR_INVALID_UTF8";
    default:                             return "QNX_CBOR_ERR_UNKNOWN";
    }
}

bool qnx_cbor_is_valid_utf8(const uint8_t *data, size_t len)
{
    size_t i = 0U;
    if (len > 0U && data == NULL) {
        return false;
    }
    while (i < len) {
        uint8_t c0 = data[i];
        if (c0 <= 0x7FU) {
            i += 1U;
        } else if (c0 >= 0xC2U && c0 <= 0xDFU) {
            if (i + 1U >= len) {
                return false;
            }
            if ((data[i + 1U] & 0xC0U) != 0x80U) {
                return false;
            }
            i += 2U;
        } else if (c0 >= 0xE0U && c0 <= 0xEFU) {
            uint8_t c1, c2;
            if (i + 2U >= len) {
                return false;
            }
            c1 = data[i + 1U];
            c2 = data[i + 2U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U) {
                return false;
            }
            if (c0 == 0xE0U && c1 < 0xA0U) {
                return false; /* overlong */
            }
            if (c0 == 0xEDU && c1 >= 0xA0U) {
                return false; /* UTF-16 surrogate */
            }
            i += 3U;
        } else if (c0 >= 0xF0U && c0 <= 0xF4U) {
            uint8_t c1, c2, c3;
            if (i + 3U >= len) {
                return false;
            }
            c1 = data[i + 1U];
            c2 = data[i + 2U];
            c3 = data[i + 3U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U || (c3 & 0xC0U) != 0x80U) {
                return false;
            }
            if (c0 == 0xF0U && c1 < 0x90U) {
                return false; /* overlong */
            }
            if (c0 == 0xF4U && c1 > 0x8FU) {
                return false; /* > U+10FFFF */
            }
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

static qnx_cbor_err_t enc_reserve(const qnx_cbor_enc_t *enc, size_t need)
{
    if (enc == NULL || (enc->buf == NULL && enc->cap > 0U)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    if (need > enc->cap || enc->len > enc->cap - need) {
        return QNX_CBOR_ERR_BUFFER_TOO_SMALL;
    }
    return QNX_CBOR_OK;
}

static qnx_cbor_err_t enc_write_head(qnx_cbor_enc_t *enc, qnx_cbor_major_t major, uint64_t arg)
{
    uint8_t mt = (uint8_t)(((uint8_t)major & 0x07U) << 5U);
    qnx_cbor_err_t err;

    if (arg < 24ULL) {
        err = enc_reserve(enc, 1U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = (uint8_t)(mt | (uint8_t)arg);
        return QNX_CBOR_OK;
    }
    if (arg <= 0xFFULL) {
        err = enc_reserve(enc, 2U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = (uint8_t)(mt | 24U);
        enc->buf[enc->len++] = (uint8_t)(arg & 0xFFULL);
        return QNX_CBOR_OK;
    }
    if (arg <= 0xFFFFULL) {
        err = enc_reserve(enc, 3U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = (uint8_t)(mt | 25U);
        enc->buf[enc->len++] = (uint8_t)((arg >> 8U) & 0xFFULL);
        enc->buf[enc->len++] = (uint8_t)(arg & 0xFFULL);
        return QNX_CBOR_OK;
    }
    if (arg <= 0xFFFFFFFFULL) {
        err = enc_reserve(enc, 5U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = (uint8_t)(mt | 26U);
        enc->buf[enc->len++] = (uint8_t)((arg >> 24U) & 0xFFULL);
        enc->buf[enc->len++] = (uint8_t)((arg >> 16U) & 0xFFULL);
        enc->buf[enc->len++] = (uint8_t)((arg >> 8U) & 0xFFULL);
        enc->buf[enc->len++] = (uint8_t)(arg & 0xFFULL);
        return QNX_CBOR_OK;
    }

    err = enc_reserve(enc, 9U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    enc->buf[enc->len++] = (uint8_t)(mt | 27U);
    enc->buf[enc->len++] = (uint8_t)((arg >> 56U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 48U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 40U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 32U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 24U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 16U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((arg >> 8U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)(arg & 0xFFULL);
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_init(qnx_cbor_enc_t *enc, uint8_t *buf, size_t cap)
{
    if (enc == NULL || (buf == NULL && cap > 0U)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    enc->buf = buf;
    enc->cap = cap;
    enc->len = 0U;
    return QNX_CBOR_OK;
}

size_t qnx_cbor_enc_size(const qnx_cbor_enc_t *enc)
{
    return (enc != NULL) ? enc->len : 0U;
}

qnx_cbor_err_t qnx_cbor_enc_uint(qnx_cbor_enc_t *enc, uint64_t val)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_UINT, val);
}

qnx_cbor_err_t qnx_cbor_enc_negint_raw(qnx_cbor_enc_t *enc, uint64_t n)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_NEGINT, n);
}

qnx_cbor_err_t qnx_cbor_enc_int(qnx_cbor_enc_t *enc, int64_t val)
{
    if (val >= 0) {
        return enc_write_head(enc, QNX_CBOR_MAJOR_UINT, (uint64_t)val);
    }
    /* Compute -(val + 1) safely without overflowing INT64_MIN. */
    return enc_write_head(enc, QNX_CBOR_MAJOR_NEGINT, (uint64_t)(-(val + 1)));
}

qnx_cbor_err_t qnx_cbor_enc_bstr_hdr(qnx_cbor_enc_t *enc, size_t byte_len)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_BSTR, (uint64_t)byte_len);
}

qnx_cbor_err_t qnx_cbor_enc_bstr(qnx_cbor_enc_t *enc, const uint8_t *data, size_t byte_len)
{
    size_t saved_len;
    qnx_cbor_err_t err;

    if (enc == NULL || (byte_len > 0U && data == NULL)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved_len = enc->len;
    err = enc_write_head(enc, QNX_CBOR_MAJOR_BSTR, (uint64_t)byte_len);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    err = enc_reserve(enc, byte_len);
    if (err != QNX_CBOR_OK) {
        enc->len = saved_len;
        return err;
    }
    if (byte_len > 0U) {
        memcpy(enc->buf + enc->len, data, byte_len);
        enc->len += byte_len;
    }
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_tstr(qnx_cbor_enc_t *enc, const char *utf8, size_t byte_len)
{
    size_t saved_len;
    qnx_cbor_err_t err;

    if (enc == NULL || (byte_len > 0U && utf8 == NULL)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    if (!qnx_cbor_is_valid_utf8((const uint8_t *)utf8, byte_len)) {
        return QNX_CBOR_ERR_INVALID_UTF8;
    }
    saved_len = enc->len;
    err = enc_write_head(enc, QNX_CBOR_MAJOR_TSTR, (uint64_t)byte_len);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    err = enc_reserve(enc, byte_len);
    if (err != QNX_CBOR_OK) {
        enc->len = saved_len;
        return err;
    }
    if (byte_len > 0U) {
        memcpy(enc->buf + enc->len, utf8, byte_len);
        enc->len += byte_len;
    }
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_tstr_cstr(qnx_cbor_enc_t *enc, const char *cstr)
{
    if (cstr == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    return qnx_cbor_enc_tstr(enc, cstr, strlen(cstr));
}

qnx_cbor_err_t qnx_cbor_enc_array(qnx_cbor_enc_t *enc, size_t count)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_ARRAY, (uint64_t)count);
}

qnx_cbor_err_t qnx_cbor_enc_map(qnx_cbor_enc_t *enc, size_t pair_count)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_MAP, (uint64_t)pair_count);
}

qnx_cbor_err_t qnx_cbor_enc_tag(qnx_cbor_enc_t *enc, uint64_t tag_num)
{
    return enc_write_head(enc, QNX_CBOR_MAJOR_TAG, tag_num);
}

qnx_cbor_err_t qnx_cbor_enc_bool(qnx_cbor_enc_t *enc, bool val)
{
    qnx_cbor_err_t err = enc_reserve(enc, 1U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    enc->buf[enc->len++] = val ? 0xF5U : 0xF4U;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_null(qnx_cbor_enc_t *enc)
{
    qnx_cbor_err_t err = enc_reserve(enc, 1U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    enc->buf[enc->len++] = 0xF6U;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_undefined(qnx_cbor_enc_t *enc)
{
    qnx_cbor_err_t err = enc_reserve(enc, 1U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    enc->buf[enc->len++] = 0xF7U;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_simple(qnx_cbor_enc_t *enc, uint8_t simple_val)
{
    if (simple_val >= 24U && simple_val <= 31U) {
        return QNX_CBOR_ERR_NON_CANONICAL; /* RFC 8949 Section 3.3 reserved range */
    }
    if (simple_val < 24U) {
        qnx_cbor_err_t err = enc_reserve(enc, 1U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = (uint8_t)(0xE0U | simple_val);
        return QNX_CBOR_OK;
    }
    {
        qnx_cbor_err_t err = enc_reserve(enc, 2U);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        enc->buf[enc->len++] = 0xF8U;
        enc->buf[enc->len++] = simple_val;
        return QNX_CBOR_OK;
    }
}

double qnx_cbor_float16_to_double(uint16_t bits)
{
    uint64_t sign = (uint64_t)((bits >> 15U) & 1U);
    uint32_t exp  = (uint32_t)((bits >> 10U) & 0x1FU);
    uint32_t mant = (uint32_t)(bits & 0x3FFU);
    uint64_t f64_bits;
    double out;

    if (exp == 0U) {
        if (mant == 0U) {
            f64_bits = sign << 63U;
        } else {
            int e = -14;
            while ((mant & 0x400U) == 0U) {
                mant <<= 1U;
                e -= 1;
            }
            mant &= 0x3FFU;
            f64_bits = (sign << 63U) |
                       ((uint64_t)(e + 1023) << 52U) |
                       ((uint64_t)mant << 42U);
        }
    } else if (exp == 31U) {
        f64_bits = (sign << 63U) | (0x7FFULL << 52U) | ((uint64_t)mant << 42U);
    } else {
        f64_bits = (sign << 63U) |
                   ((uint64_t)(exp - 15U + 1023U) << 52U) |
                   ((uint64_t)mant << 42U);
    }

    memcpy(&out, &f64_bits, sizeof(out));
    return out;
}

bool qnx_cbor_double_to_float16_exact(double val, uint16_t *out_bits)
{
    uint64_t bits;
    uint16_t sign;
    int exp;
    uint64_t mant;

    if (out_bits == NULL) {
        return false;
    }
    memcpy(&bits, &val, sizeof(bits));
    sign = (uint16_t)((bits >> 63U) & 1ULL);
    exp  = (int)((bits >> 52U) & 0x7FFULL) - 1023;
    mant = bits & 0x000FFFFFFFFFFFFFULL;

    if (exp == 1024) {
        if (mant == 0ULL) {
            *out_bits = (uint16_t)((uint16_t)(sign << 15U) | 0x7C00U);
            return true;
        }
        /* RFC 8949 Section 4.2.1 canonical quiet NaN */
        *out_bits = 0x7E00U;
        return true;
    }
    if ((bits & 0x7FFFFFFFFFFFFFFFULL) == 0ULL) {
        *out_bits = (uint16_t)(sign << 15U);
        return true;
    }
    if (exp >= -14 && exp <= 15) {
        if ((mant & 0x000003FFFFFFFFFFULL) == 0ULL) {
            *out_bits = (uint16_t)((uint16_t)(sign << 15U) |
                                   (uint16_t)((uint16_t)(exp + 15) << 10U) |
                                   (uint16_t)(mant >> 42U));
            return true;
        }
        return false;
    }
    if (exp >= -24 && exp <= -15) {
        unsigned int shift = (unsigned int)(42 + (-14 - exp));
        uint64_t sig = (1ULL << 52U) | mant;
        uint64_t mask = (1ULL << shift) - 1ULL;
        if ((sig & mask) == 0ULL) {
            *out_bits = (uint16_t)((uint16_t)(sign << 15U) | (uint16_t)(sig >> shift));
            return true;
        }
    }
    return false;
}

qnx_cbor_err_t qnx_cbor_enc_float16_bits(qnx_cbor_enc_t *enc, uint16_t f16_bits)
{
    qnx_cbor_err_t err = enc_reserve(enc, 3U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    enc->buf[enc->len++] = 0xF9U;
    enc->buf[enc->len++] = (uint8_t)((f16_bits >> 8U) & 0xFFU);
    enc->buf[enc->len++] = (uint8_t)(f16_bits & 0xFFU);
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_float32(qnx_cbor_enc_t *enc, float val)
{
    uint32_t bits;
    qnx_cbor_err_t err = enc_reserve(enc, 5U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    memcpy(&bits, &val, sizeof(bits));
    enc->buf[enc->len++] = 0xFAU;
    enc->buf[enc->len++] = (uint8_t)((bits >> 24U) & 0xFFU);
    enc->buf[enc->len++] = (uint8_t)((bits >> 16U) & 0xFFU);
    enc->buf[enc->len++] = (uint8_t)((bits >> 8U) & 0xFFU);
    enc->buf[enc->len++] = (uint8_t)(bits & 0xFFU);
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_float64(qnx_cbor_enc_t *enc, double val)
{
    uint64_t bits;
    qnx_cbor_err_t err = enc_reserve(enc, 9U);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    memcpy(&bits, &val, sizeof(bits));
    enc->buf[enc->len++] = 0xFBU;
    enc->buf[enc->len++] = (uint8_t)((bits >> 56U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 48U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 40U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 32U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 24U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 16U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)((bits >> 8U) & 0xFFULL);
    enc->buf[enc->len++] = (uint8_t)(bits & 0xFFULL);
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_enc_float_preferred(qnx_cbor_enc_t *enc, double val)
{
    uint16_t f16_bits = 0U;
    float f32;
    double back;
    uint64_t b_orig, b_back;

    if (qnx_cbor_double_to_float16_exact(val, &f16_bits)) {
        return qnx_cbor_enc_float16_bits(enc, f16_bits);
    }

    f32 = (float)val;
    back = (double)f32;
    memcpy(&b_orig, &val, sizeof(b_orig));
    memcpy(&b_back, &back, sizeof(b_back));
    if (b_orig == b_back) {
        return qnx_cbor_enc_float32(enc, f32);
    }

    return qnx_cbor_enc_float64(enc, val);
}

qnx_cbor_err_t qnx_cbor_enc_raw(qnx_cbor_enc_t *enc, const uint8_t *raw, size_t raw_len)
{
    qnx_cbor_err_t err;
    if (enc == NULL || (raw_len > 0U && raw == NULL)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    err = enc_reserve(enc, raw_len);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (raw_len > 0U) {
        memcpy(enc->buf + enc->len, raw, raw_len);
        enc->len += raw_len;
    }
    return QNX_CBOR_OK;
}
