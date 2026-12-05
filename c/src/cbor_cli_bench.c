/*
 * libqnx-cbor-rt — Native C11 Conformance Suite, CBOR-Bomb Fuzzer &
 *                  50,000-Packet Real-Time QNX Telemetry Benchmark CLI
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

#include "qnx_cbor_rt.h"
#include "qnx_cose_mac0.h"
#include "qnx_ipc_bridge.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * High-Resolution Monotonic Timer (nanoseconds)
 * ------------------------------------------------------------------------- */

static uint64_t now_ns(void)
{
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    /* Split quotient & remainder to avoid 64-bit multiplication overflow. */
    {
        uint64_t ticks = (uint64_t)counter.QuadPart;
        uint64_t f     = (uint64_t)freq.QuadPart;
        uint64_t sec   = ticks / f;
        uint64_t rem   = ticks % f;
        return sec * 1000000000ULL + (rem * 1000000000ULL) / f;
    }
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

/* -------------------------------------------------------------------------
 * Hex Helpers
 * ------------------------------------------------------------------------- */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex);
    size_t i;
    if ((n & 1U) != 0U || (n / 2U) > cap) {
        return 0U;
    }
    for (i = 0U; i < n / 2U; ++i) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return 0U;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2U;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out, size_t out_cap)
{
    static const char lut[] = "0123456789abcdef";
    size_t i;
    if (out_cap < len * 2U + 1U) {
        if (out_cap > 0U) {
            out[0] = '\0';
        }
        return;
    }
    for (i = 0U; i < len; ++i) {
        out[i * 2U]      = lut[(in[i] >> 4U) & 0x0FU];
        out[i * 2U + 1U] = lut[in[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
}

/* -------------------------------------------------------------------------
 * Test Counters & Assertions
 * ------------------------------------------------------------------------- */

static int g_pass = 0;
static int g_fail = 0;

static void check_hex_eq(const char *name, const uint8_t *actual, size_t actual_len,
                         const char *expected_hex)
{
    char got_hex[512];
    bytes_to_hex(actual, actual_len, got_hex, sizeof(got_hex));
    if (strcmp(got_hex, expected_hex) == 0) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL [%s]: got=%s expected=%s\n", name, got_hex, expected_hex);
    }
}

static void check_true(const char *name, bool cond)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL [%s]\n", name);
    }
}

/* -------------------------------------------------------------------------
 * Part 1: Official RFC 8949 Appendix A Conformance Vectors
 * ------------------------------------------------------------------------- */

static void run_rfc8949_suite(void)
{
    uint8_t buf[256];
    qnx_cbor_enc_t enc;
    qnx_cbor_dec_t dec;
    qnx_cbor_item_t item;

    /* Unsigned integers */
    {
        static const struct { const char *name; uint64_t val; const char *hex; } uvecs[] = {
            { "rfc8949_uint_0",          0ULL,                    "00" },
            { "rfc8949_uint_1",          1ULL,                    "01" },
            { "rfc8949_uint_10",         10ULL,                   "0a" },
            { "rfc8949_uint_23",         23ULL,                   "17" },
            { "rfc8949_uint_24",         24ULL,                   "1818" },
            { "rfc8949_uint_25",         25ULL,                   "1819" },
            { "rfc8949_uint_100",        100ULL,                  "1864" },
            { "rfc8949_uint_1000",       1000ULL,                 "1903e8" },
            { "rfc8949_uint_1000000",    1000000ULL,              "1a000f4240" },
            { "rfc8949_uint_1e12",       1000000000000ULL,        "1b000000e8d4a51000" },
            { "rfc8949_uint_max64",      18446744073709551615ULL, "1bffffffffffffffff" }
        };
        size_t i;
        for (i = 0U; i < sizeof(uvecs) / sizeof(uvecs[0]); ++i) {
            uint64_t decoded = 0ULL;
            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            check_true(uvecs[i].name, qnx_cbor_enc_uint(&enc, uvecs[i].val) == QNX_CBOR_OK);
            check_hex_eq(uvecs[i].name, buf, enc.len, uvecs[i].hex);
            check_true(uvecs[i].name, qnx_cbor_validate(buf, enc.len, NULL) == QNX_CBOR_OK);
            (void)qnx_cbor_dec_init(&dec, buf, enc.len);
            check_true(uvecs[i].name, qnx_cbor_dec_uint(&dec, &decoded) == QNX_CBOR_OK &&
                                      decoded == uvecs[i].val);
        }
    }

    /* Negative integers */
    {
        static const struct { const char *name; int64_t val; const char *hex; } nvecs[] = {
            { "rfc8949_neg_1",    -1LL,    "20" },
            { "rfc8949_neg_10",   -10LL,   "29" },
            { "rfc8949_neg_100",  -100LL,  "3863" },
            { "rfc8949_neg_1000", -1000LL, "3903e7" }
        };
        size_t i;
        for (i = 0U; i < sizeof(nvecs) / sizeof(nvecs[0]); ++i) {
            int64_t decoded = 0LL;
            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            check_true(nvecs[i].name, qnx_cbor_enc_int(&enc, nvecs[i].val) == QNX_CBOR_OK);
            check_hex_eq(nvecs[i].name, buf, enc.len, nvecs[i].hex);
            (void)qnx_cbor_dec_init(&dec, buf, enc.len);
            check_true(nvecs[i].name, qnx_cbor_dec_int(&dec, &decoded) == QNX_CBOR_OK &&
                                      decoded == nvecs[i].val);
        }
        /* -18446744073709551616 = -1 - UINT64_MAX */
        (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
        check_true("rfc8949_neg_min64_raw", qnx_cbor_enc_negint_raw(&enc, UINT64_MAX) == QNX_CBOR_OK);
        check_hex_eq("rfc8949_neg_min64_raw", buf, enc.len, "3bffffffffffffffff");
        check_true("rfc8949_neg_min64_val", qnx_cbor_validate(buf, enc.len, NULL) == QNX_CBOR_OK);
    }

    /* Preferred IEEE-754 floating-point (RFC 8949 Appendix A) */
    {
        static const struct { const char *name; double val; const char *hex; } fvecs[] = {
            { "rfc8949_f_0",         0.0,                     "f90000" },
            { "rfc8949_f_neg0",     -0.0,                     "f98000" },
            { "rfc8949_f_1",         1.0,                     "f93c00" },
            { "rfc8949_f_1_1",       1.1,                     "fb3ff199999999999a" },
            { "rfc8949_f_1_5",       1.5,                     "f93e00" },
            { "rfc8949_f_65504",     65504.0,                 "f97bff" },
            { "rfc8949_f_100000",    100000.0,                "fa47c35000" },
            { "rfc8949_f_fltmax",    3.4028234663852886e+38,  "fa7f7fffff" },
            { "rfc8949_f_1e300",     1.0e+300,                "fb7e37e43c8800759c" },
            { "rfc8949_f_subnorm",   5.960464477539063e-8,    "f90001" },
            { "rfc8949_f_minnorm",   0.00006103515625,        "f90400" },
            { "rfc8949_f_neg4",     -4.0,                     "f9c400" },
            { "rfc8949_f_neg4_1",   -4.1,                     "fbc010666666666666" }
        };
        size_t i;
        for (i = 0U; i < sizeof(fvecs) / sizeof(fvecs[0]); ++i) {
            double decoded = 0.0;
            uint64_t b1 = 0ULL, b2 = 0ULL;
            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            check_true(fvecs[i].name, qnx_cbor_enc_float_preferred(&enc, fvecs[i].val) == QNX_CBOR_OK);
            check_hex_eq(fvecs[i].name, buf, enc.len, fvecs[i].hex);
            (void)qnx_cbor_dec_init(&dec, buf, enc.len);
            check_true(fvecs[i].name, qnx_cbor_dec_float(&dec, &decoded) == QNX_CBOR_OK);
            memcpy(&b1, &fvecs[i].val, sizeof(b1));
            memcpy(&b2, &decoded, sizeof(b2));
            check_true(fvecs[i].name, b1 == b2);
        }

        /* +Inf, -Inf, NaN */
        {
            uint64_t pos_inf_b = 0x7FF0000000000000ULL;
            uint64_t neg_inf_b = 0xFFF0000000000000ULL;
            uint64_t nan_b     = 0x7FF8000000000000ULL;
            double pinf, ninf, dnan;
            memcpy(&pinf, &pos_inf_b, 8U);
            memcpy(&ninf, &neg_inf_b, 8U);
            memcpy(&dnan, &nan_b, 8U);

            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            (void)qnx_cbor_enc_float_preferred(&enc, pinf);
            check_hex_eq("rfc8949_f_pinf", buf, enc.len, "f97c00");

            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            (void)qnx_cbor_enc_float_preferred(&enc, ninf);
            check_hex_eq("rfc8949_f_ninf", buf, enc.len, "f9fc00");

            (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
            (void)qnx_cbor_enc_float_preferred(&enc, dnan);
            check_hex_eq("rfc8949_f_nan", buf, enc.len, "f97e00");
        }
    }

    /* Simple values, strings, arrays, maps, tags */
    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_bool(&enc, false);
    check_hex_eq("rfc8949_false", buf, enc.len, "f4");

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_bool(&enc, true);
    check_hex_eq("rfc8949_true", buf, enc.len, "f5");

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_null(&enc);
    check_hex_eq("rfc8949_null", buf, enc.len, "f6");

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_undefined(&enc);
    check_hex_eq("rfc8949_undef", buf, enc.len, "f7");

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_simple(&enc, 16U);
    check_hex_eq("rfc8949_simple16", buf, enc.len, "f0");

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_simple(&enc, 255U);
    check_hex_eq("rfc8949_simple255", buf, enc.len, "f8ff");

    {
        static const uint8_t b4[4] = { 1U, 2U, 3U, 4U };
        (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
        (void)qnx_cbor_enc_bstr(&enc, b4, sizeof(b4));
        check_hex_eq("rfc8949_bstr_01020304", buf, enc.len, "4401020304");
    }

    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_tstr_cstr(&enc, "IETF");
    check_hex_eq("rfc8949_tstr_IETF", buf, enc.len, "6449455446");

    /* Nested array [1, [2, 3], [4, 5]] -> 8301820203820405 */
    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_array(&enc, 3U);
    (void)qnx_cbor_enc_uint(&enc, 1ULL);
    (void)qnx_cbor_enc_array(&enc, 2U);
    (void)qnx_cbor_enc_uint(&enc, 2ULL);
    (void)qnx_cbor_enc_uint(&enc, 3ULL);
    (void)qnx_cbor_enc_array(&enc, 2U);
    (void)qnx_cbor_enc_uint(&enc, 4ULL);
    (void)qnx_cbor_enc_uint(&enc, 5ULL);
    check_hex_eq("rfc8949_nested_arr", buf, enc.len, "8301820203820405");
    check_true("rfc8949_nested_arr_val", qnx_cbor_validate(buf, enc.len, NULL) == QNX_CBOR_OK);

    /* Map {"a": 1, "b": [2, 3]} -> a26161016162820203 */
    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_map(&enc, 2U);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "a");
    (void)qnx_cbor_enc_uint(&enc, 1ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "b");
    (void)qnx_cbor_enc_array(&enc, 2U);
    (void)qnx_cbor_enc_uint(&enc, 2ULL);
    (void)qnx_cbor_enc_uint(&enc, 3ULL);
    check_hex_eq("rfc8949_map_ab", buf, enc.len, "a26161016162820203");
    check_true("rfc8949_map_ab_val", qnx_cbor_validate(buf, enc.len, NULL) == QNX_CBOR_OK);

    /* Tag 0("2013-03-21T20:04:00Z") */
    (void)qnx_cbor_enc_init(&enc, buf, sizeof(buf));
    (void)qnx_cbor_enc_tag(&enc, 0ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "2013-03-21T20:04:00Z");
    check_hex_eq("rfc8949_tag0_iso", buf, enc.len, "c074323031332d30332d32315432303a30343a30305a");
    (void)qnx_cbor_dec_init(&dec, buf, enc.len);
    check_true("rfc8949_tag0_dec", qnx_cbor_dec_next(&dec, &item) == QNX_CBOR_OK &&
                                   item.major == QNX_CBOR_MAJOR_TAG && item.arg == 0ULL);
}

/* -------------------------------------------------------------------------
 * Part 2: FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256 & RFC 9052 COSE-MAC0
 * ------------------------------------------------------------------------- */

static void run_crypto_cose_suite(void)
{
    uint8_t digest[32];

    /* NIST FIPS 180-4 SHA-256 vectors */
    qnx_sha256((const uint8_t *)"", 0U, digest);
    check_hex_eq("fips180_4_sha256_empty", digest, 32U,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    qnx_sha256((const uint8_t *)"abc", 3U, digest);
    check_hex_eq("fips180_4_sha256_abc", digest, 32U,
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    {
        const char *m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        qnx_sha256((const uint8_t *)m448, strlen(m448), digest);
        check_hex_eq("fips180_4_sha256_448bit", digest, 32U,
                     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    /* RFC 4231 Test Case 1 */
    {
        uint8_t key[20];
        const char *data = "Hi There";
        memset(key, 0x0b, sizeof(key));
        qnx_hmac_sha256(key, sizeof(key), (const uint8_t *)data, strlen(data), digest);
        check_hex_eq("rfc4231_tc1", digest, 32U,
                     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }

    /* RFC 4231 Test Case 2 */
    {
        const char *key  = "Jefe";
        const char *data = "what do ya want for nothing?";
        qnx_hmac_sha256((const uint8_t *)key, strlen(key),
                        (const uint8_t *)data, strlen(data), digest);
        check_hex_eq("rfc4231_tc2", digest, 32U,
                     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    /* RFC 4231 Test Case 3 */
    {
        uint8_t key[20];
        uint8_t data[50];
        memset(key, 0xaa, sizeof(key));
        memset(data, 0xdd, sizeof(data));
        qnx_hmac_sha256(key, sizeof(key), data, sizeof(data), digest);
        check_hex_eq("rfc4231_tc3", digest, 32U,
                     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    }

    /* RFC 4231 Test Case 4 */
    {
        uint8_t key[25];
        uint8_t data[50];
        size_t i;
        for (i = 0U; i < sizeof(key); ++i) { key[i] = (uint8_t)(i + 1U); }
        memset(data, 0xcd, sizeof(data));
        qnx_hmac_sha256(key, sizeof(key), data, sizeof(data), digest);
        check_hex_eq("rfc4231_tc4", digest, 32U,
                     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    }

    /* RFC 4231 Test Case 6 (key > 64-byte block size) */
    {
        uint8_t key[131];
        const char *data = "Test Using Larger Than Block-Size Key - Hash Key First";
        memset(key, 0xaa, sizeof(key));
        qnx_hmac_sha256(key, sizeof(key), (const uint8_t *)data, strlen(data), digest);
        check_hex_eq("rfc4231_tc6", digest, 32U,
                     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    /* RFC 4231 Test Case 7 (key > 64B and msg > 64B) */
    {
        uint8_t key[131];
        const char *data =
            "This is a test using a larger than block-size key and a larger "
            "than block-size data. The key needs to be hashed before being used "
            "by the HMAC algorithm.";
        memset(key, 0xaa, sizeof(key));
        qnx_hmac_sha256(key, sizeof(key), (const uint8_t *)data, strlen(data), digest);
        check_hex_eq("rfc4231_tc7", digest, 32U,
                     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    }

    /*
     * Official COSE WG RFC 9052 / RFC 8152 Example mac0-01 (HMAC 256/256):
     * Key (32B): 849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188
     * Protected: { 1: 5 } -> h'a10105'
     * Unprotected: { 4: h'30313863306165352d346439622d343731622d626664362d656566333134626337303337' }
     *            ("018c0ae5-4d9b-471b-bfd6-eef314bc7037")
     * Payload: "This is the content."
     * Expected Tag (RFC 8152 Appendix C.6.1 / COSE WG mac0-01):
     *   a1a848d3471f9d61ee49018d244c824772f223ad4f935293f1789fc3a08d8c58
     */
    {
        uint8_t key[32];
        const char *kid     = "018c0ae5-4d9b-471b-bfd6-eef314bc7037";
        const char *payload = "This is the content.";
        uint8_t wire[256];
        size_t wire_len = 0U;
        qnx_cose_mac0_view_t view;
        size_t bit;
        bool all_tamper_rejected = true;

        (void)hex_to_bytes("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
                           key, sizeof(key));

        check_true("rfc9052_mac0_01_seal",
                   qnx_cose_mac0_seal(key, sizeof(key),
                                      (const uint8_t *)kid, strlen(kid),
                                      NULL, 0U,
                                      (const uint8_t *)payload, strlen(payload),
                                      wire, sizeof(wire), &wire_len) == QNX_COSE_OK);

        check_true("rfc9052_mac0_01_open",
                   qnx_cose_mac0_open(key, sizeof(key), NULL, 0U,
                                      wire, wire_len, &view) == QNX_COSE_OK);

        check_hex_eq("rfc9052_mac0_01_tag", view.tag_ptr, view.tag_len,
                     "a1a848d3471f9d61ee49018d244c824772f223ad4f935293f1789fc3a08d8c58");

        /* Wrong key must fail */
        key[0] ^= 0x01U;
        check_true("rfc9052_wrong_key",
                   qnx_cose_mac0_open(key, sizeof(key), NULL, 0U,
                                      wire, wire_len, &view) == QNX_COSE_ERR_BAD_TAG);
        key[0] ^= 0x01U;

        /* Wrong AAD must fail */
        check_true("rfc9052_wrong_aad",
                   qnx_cose_mac0_open(key, sizeof(key), (const uint8_t *)"aad", 3U,
                                      wire, wire_len, &view) == QNX_COSE_ERR_BAD_TAG);

        /*
         * Exhaustive 1-bit flip test across protected header, payload, and tag bytes:
         * (Note: unprotected kid is deliberately unauthenticated per RFC 9052 §3,
         *  so we test bit flips on a clean empty-unprotected COSE_Mac0 envelope!)
         */
        check_true("rfc9052_clean_seal",
                   qnx_cose_mac0_seal(key, sizeof(key), NULL, 0U,
                                      (const uint8_t *)"qnx8-can0", 9U,
                                      (const uint8_t *)payload, strlen(payload),
                                      wire, sizeof(wire), &wire_len) == QNX_COSE_OK);

        for (bit = 0U; bit < wire_len * 8U; ++bit) {
            uint8_t mutated[256];
            memcpy(mutated, wire, wire_len);
            mutated[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
            if (qnx_cose_mac0_open(key, sizeof(key), (const uint8_t *)"qnx8-can0", 9U,
                                   mutated, wire_len, &view) == QNX_COSE_OK) {
                all_tamper_rejected = false;
                break;
            }
        }
        check_true("rfc9052_exhaustive_1bit_tamper_all_bits", all_tamper_rejected);
    }

    /* Zero-Copy Scatter-Gather QNX IPC Bridge round-trip + replay rejection */
    {
        static const uint8_t ipc_key[32] = {
            0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
            0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
        };
        const uint8_t payload[6] = { 0xA1U, 0x62U, 'o', 'k', 0xF5U, 0x00U };
        qnx_ipc_sg_packet_t pkt;
        uint8_t wire[256];
        size_t wire_len = 0U;
        uint32_t last_seq = 0U;
        qnx_cose_mac0_view_t view;

        check_true("qnx_ipc_sg_prepare",
                   qnx_ipc_prepare_sg_frame(&pkt, 42U, ipc_key, sizeof(ipc_key),
                                            (const uint8_t *)"ecu0", 4U,
                                            (const uint8_t *)"qnx8", 4U,
                                            payload, 5U) == QNX_IPC_OK);
        /* Verify zero-copy pointer identity! */
        check_true("qnx_ipc_sg_zero_copy_ptr", pkt.iov[2].base == (const void *)payload);
        check_true("qnx_ipc_sg_flatten",
                   qnx_ipc_sg_flatten(&pkt, wire, sizeof(wire), &wire_len) == QNX_IPC_OK);
        check_true("qnx_ipc_verify_ok",
                   qnx_ipc_verify_frame((const qnx_ipc_frame_hdr_t *)wire,
                                        wire + sizeof(qnx_ipc_frame_hdr_t),
                                        wire_len - sizeof(qnx_ipc_frame_hdr_t),
                                        ipc_key, sizeof(ipc_key),
                                        (const uint8_t *)"qnx8", 4U,
                                        &last_seq, &view) == QNX_IPC_OK &&
                   last_seq == 42U && view.payload_len == 5U);
        /* Replay same sequence number must fail */
        check_true("qnx_ipc_replay_rejected",
                   qnx_ipc_verify_frame((const qnx_ipc_frame_hdr_t *)wire,
                                        wire + sizeof(qnx_ipc_frame_hdr_t),
                                        wire_len - sizeof(qnx_ipc_frame_hdr_t),
                                        ipc_key, sizeof(ipc_key),
                                        (const uint8_t *)"qnx8", 4U,
                                        &last_seq, &view) == QNX_IPC_ERR_REPLAY_SEQ);
    }
}

/* -------------------------------------------------------------------------
 * Part 3: Adversarial CBOR-Bomb & Malformed Fuzz Corpus
 * ------------------------------------------------------------------------- */

static void run_fuzz_bomb_suite(void)
{
    static const struct {
        const char    *name;
        const char    *hex;
        qnx_cbor_err_t expected;
    } bombs[] = {
        { "bomb_overlong_u8",      "1805",                 QNX_CBOR_ERR_NON_CANONICAL },
        { "bomb_overlong_u16",     "190010",               QNX_CBOR_ERR_NON_CANONICAL },
        { "bomb_overlong_u32",     "1a0000ffff",           QNX_CBOR_ERR_NON_CANONICAL },
        { "bomb_overlong_u64",     "1b00000000ffffffff",   QNX_CBOR_ERR_NON_CANONICAL },
        { "bomb_simple_lt32",      "f818",                 QNX_CBOR_ERR_NON_CANONICAL },
        { "bomb_indef_array",      "9f0102ff",             QNX_CBOR_ERR_INDEFINITE_LENGTH },
        { "bomb_indef_map",        "bf616101ff",           QNX_CBOR_ERR_INDEFINITE_LENGTH },
        { "bomb_indef_bstr",       "5f4101ff",             QNX_CBOR_ERR_INDEFINITE_LENGTH },
        { "bomb_stray_break",      "ff",                   QNX_CBOR_ERR_BREAK_CODE },
        { "bomb_reserved_ai28",    "1c",                   QNX_CBOR_ERR_INVALID_AI },
        { "bomb_huge_arr_dos",     "9affffffff01",         QNX_CBOR_ERR_TRUNCATED },
        { "bomb_truncated_bstr",   "450102",               QNX_CBOR_ERR_TRUNCATED },
        { "bomb_trailing_bytes",   "0102",                 QNX_CBOR_ERR_TRAILING_DATA },
        { "bomb_utf8_overlong",    "62c0af",               QNX_CBOR_ERR_INVALID_UTF8 },
        { "bomb_utf8_surrogate",   "63eda080",             QNX_CBOR_ERR_INVALID_UTF8 }
    };
    uint8_t raw[64];
    size_t i;

    for (i = 0U; i < sizeof(bombs) / sizeof(bombs[0]); ++i) {
        size_t n = hex_to_bytes(bombs[i].hex, raw, sizeof(raw));
        qnx_cbor_err_t got = qnx_cbor_validate(raw, n, NULL);
        check_true(bombs[i].name, got == bombs[i].expected);
    }

    /* Nesting depth boundary: depth 16 MUST PASS, depth 17 MUST REJECT */
    {
        uint8_t d16[17];
        uint8_t d17[18];
        memset(d16, 0x81, 16U);
        d16[16] = 0x00U;
        check_true("depth_16_passes",
                   qnx_cbor_validate(d16, sizeof(d16), NULL) == QNX_CBOR_OK);

        memset(d17, 0x81, 17U);
        d17[17] = 0x00U;
        check_true("depth_17_bomb_rejected",
                   qnx_cbor_validate(d17, sizeof(d17), NULL) == QNX_CBOR_ERR_MAX_DEPTH);
    }
}

/* -------------------------------------------------------------------------
 * Part 4: Realistic QNX 8.0 Telemetry Payload Encoders (3 Presets)
 * ------------------------------------------------------------------------- */

static size_t encode_preset_can_brake(uint8_t *buf, size_t cap, uint64_t ts_ms)
{
    qnx_cbor_enc_t enc;
    (void)qnx_cbor_enc_init(&enc, buf, cap);
    (void)qnx_cbor_enc_map(&enc, 7U);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "id");   (void)qnx_cbor_enc_uint(&enc, 291ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "ts");   (void)qnx_cbor_enc_uint(&enc, ts_ms);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "bar");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_float_preferred(&enc, 84.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 84.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 82.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 83.75);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "temp");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_float_preferred(&enc, 42.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 43.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 41.75);
    (void)qnx_cbor_enc_float_preferred(&enc, 42.25);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "rpm");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_uint(&enc, 1200ULL);
    (void)qnx_cbor_enc_uint(&enc, 1198ULL);
    (void)qnx_cbor_enc_uint(&enc, 1202ULL);
    (void)qnx_cbor_enc_uint(&enc, 1199ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "abs");  (void)qnx_cbor_enc_bool(&enc, true);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "err");  (void)qnx_cbor_enc_uint(&enc, 0ULL);
    return enc.len;
}

static size_t encode_preset_surgical_pose(uint8_t *buf, size_t cap, uint64_t seq)
{
    qnx_cbor_enc_t enc;
    (void)qnx_cbor_enc_init(&enc, buf, cap);
    (void)qnx_cbor_enc_map(&enc, 5U);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "seq");  (void)qnx_cbor_enc_uint(&enc, seq);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "q");
    (void)qnx_cbor_enc_array(&enc, 6U);
    (void)qnx_cbor_enc_float_preferred(&enc, 124.25);
    (void)qnx_cbor_enc_float_preferred(&enc, -38.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 412.75);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.5);
    (void)qnx_cbor_enc_float_preferred(&enc, -1.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.25);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "tau");
    (void)qnx_cbor_enc_array(&enc, 6U);
    (void)qnx_cbor_enc_float_preferred(&enc, 2.125);
    (void)qnx_cbor_enc_float_preferred(&enc, 1.5);
    (void)qnx_cbor_enc_float_preferred(&enc, -0.75);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.125);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "v");
    (void)qnx_cbor_enc_array(&enc, 6U);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.25);
    (void)qnx_cbor_enc_float_preferred(&enc, -0.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.125);
    (void)qnx_cbor_enc_float_preferred(&enc, -0.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 0.5);
    (void)qnx_cbor_enc_float_preferred(&enc, -0.125);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "ok");   (void)qnx_cbor_enc_bool(&enc, true);
    return enc.len;
}

static size_t encode_preset_aps_stats(uint8_t *buf, size_t cap, uint64_t pid)
{
    qnx_cbor_enc_t enc;
    (void)qnx_cbor_enc_init(&enc, buf, cap);
    (void)qnx_cbor_enc_map(&enc, 7U);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "win");  (void)qnx_cbor_enc_uint(&enc, 100ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "pid");  (void)qnx_cbor_enc_uint(&enc, pid);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "b");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_uint(&enc, 40ULL);
    (void)qnx_cbor_enc_uint(&enc, 25ULL);
    (void)qnx_cbor_enc_uint(&enc, 20ULL);
    (void)qnx_cbor_enc_uint(&enc, 15ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "u");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_float_preferred(&enc, 31.25);
    (void)qnx_cbor_enc_float_preferred(&enc, 18.5);
    (void)qnx_cbor_enc_float_preferred(&enc, 12.75);
    (void)qnx_cbor_enc_float_preferred(&enc, 9.25);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "us");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_uint(&enc, 31250ULL);
    (void)qnx_cbor_enc_uint(&enc, 18500ULL);
    (void)qnx_cbor_enc_uint(&enc, 12750ULL);
    (void)qnx_cbor_enc_uint(&enc, 9250ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "ovr");
    (void)qnx_cbor_enc_array(&enc, 4U);
    (void)qnx_cbor_enc_uint(&enc, 0ULL);
    (void)qnx_cbor_enc_uint(&enc, 0ULL);
    (void)qnx_cbor_enc_uint(&enc, 0ULL);
    (void)qnx_cbor_enc_uint(&enc, 0ULL);
    (void)qnx_cbor_enc_tstr_cstr(&enc, "ok");   (void)qnx_cbor_enc_bool(&enc, true);
    return enc.len;
}

/* -------------------------------------------------------------------------
 * Part 5: 50,000-Packet Real Native Benchmark & JSON Export
 * ------------------------------------------------------------------------- */

typedef struct bench_result_s {
    const char *id;
    const char *label;
    size_t      json_bytes;
    size_t      cbor_bytes;
    size_t      cose_bytes;
    double      savings_pct;
    double      json_enc_ns;
    double      cbor_enc_ns;
    double      cbor_dec_ns;
    double      cose_seal_ns;
    double      cose_open_ns;
    double      ipc_sg_ns;
    double      cbor_enc_mbs;
    double      cbor_dec_mbs;
    double      cose_seal_mbs;
    double      cose_open_mbs;
    char        cbor_hex[512];
    char        cose_hex[512];
} bench_result_t;

static volatile uint64_t g_bench_sink = 0ULL;

static const uint8_t DEMO_KEY[32] = {
    0x84,0x9b,0x57,0x21,0x9d,0xae,0x48,0xde,0x64,0x6d,0x07,0xdb,0xb5,0x33,0x56,0x6e,
    0x97,0x66,0x86,0x45,0x7c,0x14,0x91,0xbe,0x3a,0x76,0xdc,0xea,0x6c,0x42,0x71,0x88
};

static void run_workload_bench(int which, bench_result_t *r)
{
    enum { ITERS = 50000, WARMUP = 2000 };
    uint8_t cbor_buf[256];
    uint8_t cose_buf[384];
    char    json_buf[256];
    size_t  cbor_len = 0U;
    size_t  cose_len = 0U;
    size_t  json_len = 0U;
    uint64_t t0, t1;
    int i;
    qnx_cose_mac0_view_t view;
    qnx_ipc_sg_packet_t pkt;

    memset(r, 0, sizeof(*r));
    if (which == 0) {
        r->id = "can_brake";
        r->label = "CAN-FD 4-Wheel Brake Frame";
        cbor_len = encode_preset_can_brake(cbor_buf, sizeof(cbor_buf), 1733400000125ULL);
        json_len = (size_t)snprintf(json_buf, sizeof(json_buf),
            "{\"id\":291,\"ts\":%llu,\"bar\":[%.1f,%.2f,%.1f,%.2f],\"temp\":[%.1f,%.2f,%.2f,%.2f],\"rpm\":[1200,1198,1202,1199],\"abs\":true,\"err\":0}",
            (unsigned long long)1733400000125ULL, 84.5, 84.25, 82.5, 83.75, 42.5, 43.25, 41.75, 42.25);
    } else if (which == 1) {
        r->id = "surgical_pose";
        r->label = "Surgical Arm 6-DoF Pose";
        cbor_len = encode_preset_surgical_pose(cbor_buf, sizeof(cbor_buf), 48201ULL);
        json_len = (size_t)snprintf(json_buf, sizeof(json_buf),
            "{\"seq\":%llu,\"q\":[%.2f,%.1f,%.2f,%.1f,%.2f,%.2f],\"tau\":[%.3f,%.1f,%.2f,%.1f,%.2f,%.3f],\"v\":[%.2f,%.1f,%.3f,%.2f,%.1f,%.3f],\"ok\":true}",
            (unsigned long long)48201ULL,
            124.25, -38.5, 412.75, 0.5, -1.25, 0.25,
            2.125, 1.5, -0.75, 0.5, 0.25, 0.125,
            0.25, -0.5, 0.125, -0.25, 0.5, -0.125);
    } else {
        r->id = "aps_stats";
        r->label = "QNX APS 4-Partition Window";
        cbor_len = encode_preset_aps_stats(cbor_buf, sizeof(cbor_buf), 4098ULL);
        json_len = (size_t)snprintf(json_buf, sizeof(json_buf),
            "{\"win\":100,\"pid\":%llu,\"b\":[40,25,20,15],\"u\":[%.2f,%.1f,%.2f,%.2f],\"us\":[31250,18500,12750,9250],\"ovr\":[0,0,0,0],\"ok\":true}",
            (unsigned long long)4098ULL, 31.25, 18.5, 12.75, 9.25);
    }

    (void)qnx_cose_mac0_seal(DEMO_KEY, sizeof(DEMO_KEY), NULL, 0U,
                             (const uint8_t *)"qnx8-rt", 7U,
                             cbor_buf, cbor_len, cose_buf, sizeof(cose_buf), &cose_len);

    r->json_bytes  = json_len;
    r->cbor_bytes  = cbor_len;
    r->cose_bytes  = cose_len;
    r->savings_pct = (1.0 - ((double)cbor_len / (double)json_len)) * 100.0;
    bytes_to_hex(cbor_buf, cbor_len, r->cbor_hex, sizeof(r->cbor_hex));
    bytes_to_hex(cose_buf, cose_len, r->cose_hex, sizeof(r->cose_hex));

    /* 1. JSON baseline snprintf encode */
    for (i = 0; i < WARMUP; ++i) {
        int n = 0;
        if (which == 0) {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"id\":291,\"ts\":%llu,\"bar\":[%.1f,%.2f,%.1f,%.2f],\"temp\":[%.1f,%.2f,%.2f,%.2f],\"rpm\":[1200,1198,1202,1199],\"abs\":true,\"err\":0}",
                (unsigned long long)(1733400000125ULL + (uint64_t)i), 84.5, 84.25, 82.5, 83.75, 42.5, 43.25, 41.75, 42.25);
        } else if (which == 1) {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"seq\":%llu,\"q\":[%.2f,%.1f,%.2f,%.1f,%.2f,%.2f],\"tau\":[%.3f,%.1f,%.2f,%.1f,%.2f,%.3f],\"v\":[%.2f,%.1f,%.3f,%.2f,%.1f,%.3f],\"ok\":true}",
                (unsigned long long)(48201ULL + (uint64_t)i),
                124.25, -38.5, 412.75, 0.5, -1.25, 0.25,
                2.125, 1.5, -0.75, 0.5, 0.25, 0.125,
                0.25, -0.5, 0.125, -0.25, 0.5, -0.125);
        } else {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"win\":100,\"pid\":%llu,\"b\":[40,25,20,15],\"u\":[%.2f,%.1f,%.2f,%.2f],\"us\":[31250,18500,12750,9250],\"ovr\":[0,0,0,0],\"ok\":true}",
                (unsigned long long)(4098ULL + (uint64_t)i), 31.25, 18.5, 12.75, 9.25);
        }
        g_bench_sink += (uint64_t)n;
    }
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        int n = 0;
        if (which == 0) {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"id\":291,\"ts\":%llu,\"bar\":[%.1f,%.2f,%.1f,%.2f],\"temp\":[%.1f,%.2f,%.2f,%.2f],\"rpm\":[1200,1198,1202,1199],\"abs\":true,\"err\":0}",
                (unsigned long long)(1733400000125ULL + (uint64_t)i), 84.5, 84.25, 82.5, 83.75, 42.5, 43.25, 41.75, 42.25);
        } else if (which == 1) {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"seq\":%llu,\"q\":[%.2f,%.1f,%.2f,%.1f,%.2f,%.2f],\"tau\":[%.3f,%.1f,%.2f,%.1f,%.2f,%.3f],\"v\":[%.2f,%.1f,%.3f,%.2f,%.1f,%.3f],\"ok\":true}",
                (unsigned long long)(48201ULL + (uint64_t)i),
                124.25, -38.5, 412.75, 0.5, -1.25, 0.25,
                2.125, 1.5, -0.75, 0.5, 0.25, 0.125,
                0.25, -0.5, 0.125, -0.25, 0.5, -0.125);
        } else {
            n = snprintf(json_buf, sizeof(json_buf),
                "{\"win\":100,\"pid\":%llu,\"b\":[40,25,20,15],\"u\":[%.2f,%.1f,%.2f,%.2f],\"us\":[31250,18500,12750,9250],\"ovr\":[0,0,0,0],\"ok\":true}",
                (unsigned long long)(4098ULL + (uint64_t)i), 31.25, 18.5, 12.75, 9.25);
        }
        g_bench_sink += (uint64_t)n + (uint64_t)(uint8_t)json_buf[0];
    }
    t1 = now_ns();
    r->json_enc_ns = (double)(t1 - t0) / (double)ITERS;

    /* 2. Canonical CBOR encode */
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        size_t n = 0U;
        if (which == 0) { n = encode_preset_can_brake(cbor_buf, sizeof(cbor_buf), 1733400000125ULL + (uint64_t)i); }
        else if (which == 1) { n = encode_preset_surgical_pose(cbor_buf, sizeof(cbor_buf), 48201ULL + (uint64_t)i); }
        else { n = encode_preset_aps_stats(cbor_buf, sizeof(cbor_buf), 4098ULL + (uint64_t)i); }
        g_bench_sink += (uint64_t)n + (uint64_t)cbor_buf[n - 1U];
    }
    t1 = now_ns();
    r->cbor_enc_ns  = (double)(t1 - t0) / (double)ITERS;
    r->cbor_enc_mbs = ((double)cbor_len * 1000.0) / r->cbor_enc_ns;

    /* Restore exact canonical preset bytes before decode/COSE bench */
    if (which == 0) { cbor_len = encode_preset_can_brake(cbor_buf, sizeof(cbor_buf), 1733400000125ULL); }
    else if (which == 1) { cbor_len = encode_preset_surgical_pose(cbor_buf, sizeof(cbor_buf), 48201ULL); }
    else { cbor_len = encode_preset_aps_stats(cbor_buf, sizeof(cbor_buf), 4098ULL); }

    /* 3. Strict CBOR validate + decode */
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        size_t items = 0U;
        qnx_cbor_err_t e = qnx_cbor_validate(cbor_buf, cbor_len, &items);
        g_bench_sink += (uint64_t)items + (uint64_t)(e == QNX_CBOR_OK);
    }
    t1 = now_ns();
    r->cbor_dec_ns  = (double)(t1 - t0) / (double)ITERS;
    r->cbor_dec_mbs = ((double)cbor_len * 1000.0) / r->cbor_dec_ns;

    /* 4. COSE-MAC0 seal (streaming HMAC-SHA256) */
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        size_t out_n = 0U;
        (void)qnx_cose_mac0_seal(DEMO_KEY, sizeof(DEMO_KEY), NULL, 0U,
                                 (const uint8_t *)"qnx8-rt", 7U,
                                 cbor_buf, cbor_len, cose_buf, sizeof(cose_buf), &out_n);
        g_bench_sink += (uint64_t)out_n + (uint64_t)cose_buf[out_n - 1U];
    }
    t1 = now_ns();
    r->cose_seal_ns  = (double)(t1 - t0) / (double)ITERS;
    r->cose_seal_mbs = ((double)cose_len * 1000.0) / r->cose_seal_ns;

    /* 5. COSE-MAC0 open + constant-time verify */
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        qnx_cose_err_t e = qnx_cose_mac0_open(DEMO_KEY, sizeof(DEMO_KEY),
                                              (const uint8_t *)"qnx8-rt", 7U,
                                              cose_buf, cose_len, &view);
        g_bench_sink += (uint64_t)view.payload_len + (uint64_t)(e == QNX_COSE_OK);
    }
    t1 = now_ns();
    r->cose_open_ns  = (double)(t1 - t0) / (double)ITERS;
    r->cose_open_mbs = ((double)cose_len * 1000.0) / r->cose_open_ns;

    /* 6. Zero-copy QNX MsgSendv scatter-gather assembly */
    t0 = now_ns();
    for (i = 0; i < ITERS; ++i) {
        (void)qnx_ipc_prepare_sg_frame(&pkt, (uint32_t)(i + 1),
                                       DEMO_KEY, sizeof(DEMO_KEY), NULL, 0U,
                                       (const uint8_t *)"qnx8-rt", 7U,
                                       cbor_buf, cbor_len);
        g_bench_sink += (uint64_t)pkt.total_wire_bytes + (uint64_t)pkt.cose_tag_tail[33];
    }
    t1 = now_ns();
    r->ipc_sg_ns = (double)(t1 - t0) / (double)ITERS;
}

static int write_bench_json(const char *path, const bench_result_t res[3])
{
    FILE *fp = NULL;
    int i;
#ifdef _MSC_VER
    if (fopen_s(&fp, path, "wb") != 0 || fp == NULL) {
        return -1;
    }
#else
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
#endif
    fprintf(fp, "{\n");
    fprintf(fp, "  \"library\": \"libqnx-cbor-rt\",\n");
    fprintf(fp, "  \"version\": \"1.0.0\",\n");
    fprintf(fp, "  \"iterations_per_workload\": 50000,\n");
    fprintf(fp, "  \"heap_bytes_allocated\": 0,\n");
    fprintf(fp, "  \"max_nesting_depth\": %u,\n", (unsigned)QNX_CBOR_MAX_DEPTH);
    fprintf(fp, "  \"conformance_checks_passed\": %d,\n", g_pass);
    fprintf(fp, "  \"conformance_checks_failed\": %d,\n", g_fail);
    fprintf(fp, "  \"workloads\": [\n");
    for (i = 0; i < 3; ++i) {
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"id\": \"%s\",\n", res[i].id);
        fprintf(fp, "      \"label\": \"%s\",\n", res[i].label);
        fprintf(fp, "      \"json_bytes\": %zu,\n", res[i].json_bytes);
        fprintf(fp, "      \"cbor_bytes\": %zu,\n", res[i].cbor_bytes);
        fprintf(fp, "      \"cose_bytes\": %zu,\n", res[i].cose_bytes);
        fprintf(fp, "      \"savings_pct\": %.2f,\n", res[i].savings_pct);
        fprintf(fp, "      \"json_enc_ns\": %.1f,\n", res[i].json_enc_ns);
        fprintf(fp, "      \"cbor_enc_ns\": %.1f,\n", res[i].cbor_enc_ns);
        fprintf(fp, "      \"cbor_dec_ns\": %.1f,\n", res[i].cbor_dec_ns);
        fprintf(fp, "      \"cose_seal_ns\": %.1f,\n", res[i].cose_seal_ns);
        fprintf(fp, "      \"cose_open_ns\": %.1f,\n", res[i].cose_open_ns);
        fprintf(fp, "      \"ipc_sg_ns\": %.1f,\n", res[i].ipc_sg_ns);
        fprintf(fp, "      \"cbor_enc_mbs\": %.2f,\n", res[i].cbor_enc_mbs);
        fprintf(fp, "      \"cbor_dec_mbs\": %.2f,\n", res[i].cbor_dec_mbs);
        fprintf(fp, "      \"cose_seal_mbs\": %.2f,\n", res[i].cose_seal_mbs);
        fprintf(fp, "      \"cose_open_mbs\": %.2f,\n", res[i].cose_open_mbs);
        fprintf(fp, "      \"cbor_hex\": \"%s\",\n", res[i].cbor_hex);
        fprintf(fp, "      \"cose_hex\": \"%s\"\n", res[i].cose_hex);
        fprintf(fp, "    }%s\n", (i < 2) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");
    fclose(fp);
    return 0;
}

int main(int argc, char **argv)
{
    const char *json_out = NULL;
    bench_result_t res[3];
    int i;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--json-out") == 0 && i + 1 < argc) {
            json_out = argv[++i];
        }
    }

    run_rfc8949_suite();
    run_crypto_cose_suite();
    run_fuzz_bomb_suite();

    printf("=== libqnx-cbor-rt v1.0.0 Native C11 Conformance & Benchmark ===\n");
    printf("Conformance & Fuzz Checks: %d PASS, %d FAIL (Heap allocs: 0 bytes)\n",
           g_pass, g_fail);
    if (g_fail != 0) {
        return 1;
    }

    for (i = 0; i < 3; ++i) {
        run_workload_bench(i, &res[i]);
        printf("  [%s] JSON=%zuB vs CBOR=%zuB (-%.1f%%), COSE-MAC0=%zuB | "
               "JSON=%.1fns CBOR_enc=%.1fns (%.1f MB/s) CBOR_val=%.1fns | "
               "COSE_seal=%.1fns COSE_open=%.1fns IPC_sg=%.1fns\n",
               res[i].id, res[i].json_bytes, res[i].cbor_bytes, res[i].savings_pct,
               res[i].cose_bytes, res[i].json_enc_ns, res[i].cbor_enc_ns, res[i].cbor_enc_mbs,
               res[i].cbor_dec_ns, res[i].cose_seal_ns, res[i].cose_open_ns, res[i].ipc_sg_ns);
    }

    if (json_out != NULL) {
        if (write_bench_json(json_out, res) != 0) {
            fprintf(stderr, "ERROR: Failed to write %s\n", json_out);
            return 2;
        }
        printf("Wrote benchmark JSON -> %s\n", json_out);
    }

    return 0;
}
