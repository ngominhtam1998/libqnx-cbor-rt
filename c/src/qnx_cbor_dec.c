/*
 * libqnx-cbor-rt — Strict Canonical RFC 8949 CBOR Decoder & O(1)-Stack Validator
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */

#include "qnx_cbor_rt.h"

#include <limits.h>
#include <string.h>

qnx_cbor_err_t qnx_cbor_dec_init(qnx_cbor_dec_t *dec, const uint8_t *buf, size_t len)
{
    if (dec == NULL || (buf == NULL && len > 0U)) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    dec->buf   = buf;
    dec->len   = len;
    dec->pos   = 0U;
    dec->depth = 0U;
    return QNX_CBOR_OK;
}

size_t qnx_cbor_dec_remaining(const qnx_cbor_dec_t *dec)
{
    if (dec == NULL || dec->pos > dec->len) {
        return 0U;
    }
    return dec->len - dec->pos;
}

qnx_cbor_err_t qnx_cbor_dec_peek_major(const qnx_cbor_dec_t *dec, qnx_cbor_major_t *out_major)
{
    if (dec == NULL || out_major == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    if (dec->pos >= dec->len) {
        return QNX_CBOR_ERR_TRUNCATED;
    }
    *out_major = (qnx_cbor_major_t)((dec->buf[dec->pos] >> 5U) & 0x07U);
    return QNX_CBOR_OK;
}

static qnx_cbor_err_t dec_read_uint_arg(const qnx_cbor_dec_t *dec, uint8_t ai,
                                        size_t *inout_pos, uint64_t *out_arg)
{
    size_t pos = *inout_pos;
    size_t rem = dec->len - pos;

    if (ai < 24U) {
        *out_arg = (uint64_t)ai;
        return QNX_CBOR_OK;
    }
    if (ai == 24U) {
        uint8_t v;
        if (rem < 1U) {
            return QNX_CBOR_ERR_TRUNCATED;
        }
        v = dec->buf[pos];
        if (v < 24U) {
            return QNX_CBOR_ERR_NON_CANONICAL;
        }
        *out_arg = (uint64_t)v;
        *inout_pos = pos + 1U;
        return QNX_CBOR_OK;
    }
    if (ai == 25U) {
        uint64_t v;
        if (rem < 2U) {
            return QNX_CBOR_ERR_TRUNCATED;
        }
        v = ((uint64_t)dec->buf[pos] << 8U) | (uint64_t)dec->buf[pos + 1U];
        if (v <= 0xFFULL) {
            return QNX_CBOR_ERR_NON_CANONICAL;
        }
        *out_arg = v;
        *inout_pos = pos + 2U;
        return QNX_CBOR_OK;
    }
    if (ai == 26U) {
        uint64_t v;
        if (rem < 4U) {
            return QNX_CBOR_ERR_TRUNCATED;
        }
        v = ((uint64_t)dec->buf[pos] << 24U) |
            ((uint64_t)dec->buf[pos + 1U] << 16U) |
            ((uint64_t)dec->buf[pos + 2U] << 8U) |
            (uint64_t)dec->buf[pos + 3U];
        if (v <= 0xFFFFULL) {
            return QNX_CBOR_ERR_NON_CANONICAL;
        }
        *out_arg = v;
        *inout_pos = pos + 4U;
        return QNX_CBOR_OK;
    }
    if (ai == 27U) {
        uint64_t v;
        if (rem < 8U) {
            return QNX_CBOR_ERR_TRUNCATED;
        }
        v = ((uint64_t)dec->buf[pos] << 56U) |
            ((uint64_t)dec->buf[pos + 1U] << 48U) |
            ((uint64_t)dec->buf[pos + 2U] << 40U) |
            ((uint64_t)dec->buf[pos + 3U] << 32U) |
            ((uint64_t)dec->buf[pos + 4U] << 24U) |
            ((uint64_t)dec->buf[pos + 5U] << 16U) |
            ((uint64_t)dec->buf[pos + 6U] << 8U) |
            (uint64_t)dec->buf[pos + 7U];
        if (v <= 0xFFFFFFFFULL) {
            return QNX_CBOR_ERR_NON_CANONICAL;
        }
        *out_arg = v;
        *inout_pos = pos + 8U;
        return QNX_CBOR_OK;
    }
    if (ai == 31U) {
        return QNX_CBOR_ERR_INDEFINITE_LENGTH;
    }
    return QNX_CBOR_ERR_INVALID_AI;
}

qnx_cbor_err_t qnx_cbor_dec_next(qnx_cbor_dec_t *dec, qnx_cbor_item_t *out_item)
{
    uint8_t ib;
    qnx_cbor_major_t major;
    uint8_t ai;
    size_t pos;
    qnx_cbor_item_t item;
    qnx_cbor_err_t err;

    if (dec == NULL || out_item == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    if (dec->pos >= dec->len) {
        return QNX_CBOR_ERR_TRUNCATED;
    }

    memset(&item, 0, sizeof(item));
    ib = dec->buf[dec->pos];
    if (ib == 0xFFU) {
        return QNX_CBOR_ERR_BREAK_CODE;
    }

    major = (qnx_cbor_major_t)((ib >> 5U) & 0x07U);
    ai    = (uint8_t)(ib & 0x1FU);
    pos   = dec->pos + 1U;

    item.major = major;
    item.ai    = ai;

    if (major == QNX_CBOR_MAJOR_SIMPLE) {
        size_t rem = dec->len - pos;
        if (ai <= 23U) {
            item.arg = (uint64_t)ai;
            dec->pos = pos;
            *out_item = item;
            return QNX_CBOR_OK;
        }
        if (ai == 24U) {
            uint8_t sv;
            if (rem < 1U) {
                return QNX_CBOR_ERR_TRUNCATED;
            }
            sv = dec->buf[pos];
            if (sv < 32U) {
                return QNX_CBOR_ERR_NON_CANONICAL; /* RFC 8949 Section 3.3 */
            }
            item.arg = (uint64_t)sv;
            dec->pos = pos + 1U;
            *out_item = item;
            return QNX_CBOR_OK;
        }
        if (ai == 25U) {
            uint16_t f16;
            if (rem < 2U) {
                return QNX_CBOR_ERR_TRUNCATED;
            }
            f16 = (uint16_t)(((uint16_t)dec->buf[pos] << 8U) | (uint16_t)dec->buf[pos + 1U]);
            item.is_float = true;
            item.arg      = (uint64_t)f16;
            item.fval     = qnx_cbor_float16_to_double(f16);
            dec->pos      = pos + 2U;
            *out_item     = item;
            return QNX_CBOR_OK;
        }
        if (ai == 26U) {
            uint32_t f32_bits;
            float f32;
            if (rem < 4U) {
                return QNX_CBOR_ERR_TRUNCATED;
            }
            f32_bits = ((uint32_t)dec->buf[pos] << 24U) |
                       ((uint32_t)dec->buf[pos + 1U] << 16U) |
                       ((uint32_t)dec->buf[pos + 2U] << 8U) |
                       (uint32_t)dec->buf[pos + 3U];
            memcpy(&f32, &f32_bits, sizeof(f32));
            item.is_float = true;
            item.arg      = (uint64_t)f32_bits;
            item.fval     = (double)f32;
            dec->pos      = pos + 4U;
            *out_item     = item;
            return QNX_CBOR_OK;
        }
        if (ai == 27U) {
            uint64_t f64_bits;
            double f64;
            if (rem < 8U) {
                return QNX_CBOR_ERR_TRUNCATED;
            }
            f64_bits = ((uint64_t)dec->buf[pos] << 56U) |
                       ((uint64_t)dec->buf[pos + 1U] << 48U) |
                       ((uint64_t)dec->buf[pos + 2U] << 40U) |
                       ((uint64_t)dec->buf[pos + 3U] << 32U) |
                       ((uint64_t)dec->buf[pos + 4U] << 24U) |
                       ((uint64_t)dec->buf[pos + 5U] << 16U) |
                       ((uint64_t)dec->buf[pos + 6U] << 8U) |
                       (uint64_t)dec->buf[pos + 7U];
            memcpy(&f64, &f64_bits, sizeof(f64));
            item.is_float = true;
            item.arg      = f64_bits;
            item.fval     = f64;
            dec->pos      = pos + 8U;
            *out_item     = item;
            return QNX_CBOR_OK;
        }
        return QNX_CBOR_ERR_INVALID_AI;
    }

    err = dec_read_uint_arg(dec, ai, &pos, &item.arg);
    if (err != QNX_CBOR_OK) {
        return err;
    }

    if (major == QNX_CBOR_MAJOR_BSTR || major == QNX_CBOR_MAJOR_TSTR) {
        size_t rem = dec->len - pos;
        if (item.arg > (uint64_t)rem) {
            return QNX_CBOR_ERR_TRUNCATED;
        }
        item.slice_ptr = dec->buf + pos;
        item.slice_len = (size_t)item.arg;
        if (major == QNX_CBOR_MAJOR_TSTR) {
            if (!qnx_cbor_is_valid_utf8(item.slice_ptr, item.slice_len)) {
                return QNX_CBOR_ERR_INVALID_UTF8;
            }
        }
        pos += item.slice_len;
    }

    dec->pos = pos;
    *out_item = item;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_uint(qnx_cbor_dec_t *dec, uint64_t *out_val)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_val == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_UINT) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_val = item.arg;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_int(qnx_cbor_dec_t *dec, int64_t *out_val)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_val == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major == QNX_CBOR_MAJOR_UINT) {
        if (item.arg > (uint64_t)INT64_MAX) {
            dec->pos = saved;
            return QNX_CBOR_ERR_OVERFLOW;
        }
        *out_val = (int64_t)item.arg;
        return QNX_CBOR_OK;
    }
    if (item.major == QNX_CBOR_MAJOR_NEGINT) {
        if (item.arg > (uint64_t)INT64_MAX) {
            dec->pos = saved;
            return QNX_CBOR_ERR_OVERFLOW;
        }
        *out_val = -(int64_t)item.arg - 1;
        return QNX_CBOR_OK;
    }
    dec->pos = saved;
    return QNX_CBOR_ERR_TYPE_MISMATCH;
}

qnx_cbor_err_t qnx_cbor_dec_bstr(qnx_cbor_dec_t *dec, const uint8_t **out_ptr, size_t *out_len)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_ptr == NULL || out_len == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_BSTR) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_ptr = item.slice_ptr;
    *out_len = item.slice_len;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_tstr(qnx_cbor_dec_t *dec, const char **out_ptr, size_t *out_len)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_ptr == NULL || out_len == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_TSTR) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_ptr = (const char *)item.slice_ptr;
    *out_len = item.slice_len;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_array(qnx_cbor_dec_t *dec, size_t *out_count)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_count == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_ARRAY) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    if (item.arg > (uint64_t)(dec->len - dec->pos)) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TRUNCATED;
    }
    *out_count = (size_t)item.arg;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_map(qnx_cbor_dec_t *dec, size_t *out_pair_count)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_pair_count == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_MAP) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    if (item.arg > (uint64_t)((dec->len - dec->pos) / 2U)) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TRUNCATED;
    }
    *out_pair_count = (size_t)item.arg;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_tag(qnx_cbor_dec_t *dec, uint64_t *out_tag)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_tag == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_TAG) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_tag = item.arg;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_bool(qnx_cbor_dec_t *dec, bool *out_val)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_val == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_SIMPLE || item.is_float ||
        (item.arg != 20ULL && item.arg != 21ULL)) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_val = (item.arg == 21ULL);
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_dec_float(qnx_cbor_dec_t *dec, double *out_val)
{
    qnx_cbor_item_t item;
    size_t saved;
    qnx_cbor_err_t err;

    if (dec == NULL || out_val == NULL) {
        return QNX_CBOR_ERR_NULL_ARG;
    }
    saved = dec->pos;
    err = qnx_cbor_dec_next(dec, &item);
    if (err != QNX_CBOR_OK) {
        return err;
    }
    if (item.major != QNX_CBOR_MAJOR_SIMPLE || !item.is_float) {
        dec->pos = saved;
        return QNX_CBOR_ERR_TYPE_MISMATCH;
    }
    *out_val = item.fval;
    return QNX_CBOR_OK;
}

qnx_cbor_err_t qnx_cbor_validate(const uint8_t *buf, size_t len, size_t *out_item_count)
{
    /*
     * Iterative O(1)-stack validator (ZERO C recursion, ZERO heap).
     * Each entry in `stack` counts remaining child items expected at that level.
     * Index 0 represents the top-level document (expects 1 root item).
     * Container nesting depth = sp (0 = root, 1..16 = inside containers).
     */
    uint64_t stack[QNX_CBOR_MAX_DEPTH + 1U];
    size_t sp = 0U;
    size_t items = 0U;
    qnx_cbor_dec_t dec;
    qnx_cbor_err_t err;

    if (buf == NULL || len == 0U) {
        return (buf == NULL) ? QNX_CBOR_ERR_NULL_ARG : QNX_CBOR_ERR_TRUNCATED;
    }

    err = qnx_cbor_dec_init(&dec, buf, len);
    if (err != QNX_CBOR_OK) {
        return err;
    }

    stack[0] = 1ULL;

    while (true) {
        qnx_cbor_item_t item;
        size_t rem_bytes;

        while (stack[sp] == 0ULL) {
            if (sp == 0U) {
                if (dec.pos != dec.len) {
                    return QNX_CBOR_ERR_TRAILING_DATA;
                }
                if (out_item_count != NULL) {
                    *out_item_count = items;
                }
                return QNX_CBOR_OK;
            }
            sp -= 1U;
        }

        /* Consume one expected slot at current depth */
        stack[sp] -= 1ULL;

        err = qnx_cbor_dec_next(&dec, &item);
        if (err != QNX_CBOR_OK) {
            return err;
        }
        items += 1U;
        rem_bytes = dec.len - dec.pos;

        if (item.major == QNX_CBOR_MAJOR_ARRAY) {
            if (item.arg > (uint64_t)rem_bytes) {
                return QNX_CBOR_ERR_TRUNCATED; /* O(1) array-length DoS block */
            }
            if (sp >= QNX_CBOR_MAX_DEPTH) {
                return QNX_CBOR_ERR_MAX_DEPTH;
            }
            if (item.arg > 0ULL) {
                sp += 1U;
                stack[sp] = item.arg;
            }
        } else if (item.major == QNX_CBOR_MAJOR_MAP) {
            if (item.arg > (uint64_t)(rem_bytes / 2U)) {
                return QNX_CBOR_ERR_TRUNCATED; /* O(1) map-length DoS block */
            }
            if (sp >= QNX_CBOR_MAX_DEPTH) {
                return QNX_CBOR_ERR_MAX_DEPTH;
            }
            if (item.arg > 0ULL) {
                sp += 1U;
                stack[sp] = item.arg * 2ULL;
            }
        } else if (item.major == QNX_CBOR_MAJOR_TAG) {
            if (rem_bytes == 0U) {
                return QNX_CBOR_ERR_TRUNCATED;
            }
            if (sp >= QNX_CBOR_MAX_DEPTH) {
                return QNX_CBOR_ERR_MAX_DEPTH;
            }
            sp += 1U;
            stack[sp] = 1ULL; /* Tag wraps exactly 1 tagged item */
        }
    }
}
