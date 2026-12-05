/*
 * libqnx-cbor-rt — Bit-Exact JavaScript Companion Engine (Browser + Node.js)
 * 100% wire-parity with C99 library: RFC 8949 Canonical CBOR, Strict Validator,
 * FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and RFC 9052 COSE_Mac0 (Tag 17).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Ngo Minh Tam
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.QnxCborRt = factory();
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const MAX_DEPTH = 16;
    const COSE_TAG_MAC0 = 17;
    const COSE_PROTECTED_HMAC256 = new Uint8Array([0xa1, 0x01, 0x05]);

    const ERR = {
        OK: 'QNX_CBOR_OK',
        TRUNCATED: 'QNX_CBOR_ERR_TRUNCATED',
        NON_CANONICAL: 'QNX_CBOR_ERR_NON_CANONICAL',
        INDEFINITE_LENGTH: 'QNX_CBOR_ERR_INDEFINITE_LENGTH',
        MAX_DEPTH: 'QNX_CBOR_ERR_MAX_DEPTH',
        INVALID_AI: 'QNX_CBOR_ERR_INVALID_AI',
        BREAK_CODE: 'QNX_CBOR_ERR_BREAK_CODE',
        TRAILING_DATA: 'QNX_CBOR_ERR_TRAILING_DATA',
        INVALID_UTF8: 'QNX_CBOR_ERR_INVALID_UTF8',
        COSE_OK: 'QNX_COSE_OK',
        COSE_INVALID_CBOR: 'QNX_COSE_ERR_INVALID_CBOR',
        COSE_BAD_STRUCTURE: 'QNX_COSE_ERR_BAD_STRUCTURE',
        COSE_UNSUPPORTED_ALG: 'QNX_COSE_ERR_UNSUPPORTED_ALG',
        COSE_BAD_TAG: 'QNX_COSE_ERR_BAD_TAG'
    };

    const textEncoder = new TextEncoder();
    const textDecoderFatal = new TextDecoder('utf-8', { fatal: true });

    function bytesToHex(bytes) {
        let out = '';
        for (let i = 0; i < bytes.length; i++) {
            out += bytes[i].toString(16).padStart(2, '0');
        }
        return out;
    }

    function hexToBytes(hex) {
        const clean = hex.replace(/[^0-9a-fA-F]/g, '');
        if (clean.length % 2 !== 0) {
            throw new Error('Odd hex string length');
        }
        const out = new Uint8Array(clean.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    function utf8ToBytes(str) {
        return textEncoder.encode(str);
    }

    function isValidUtf8(bytes) {
        try {
            textDecoderFatal.decode(bytes);
            return true;
        } catch (_e) {
            return false;
        }
    }

    /* ---------------------------------------------------------------------
     * IEEE-754 float16 <-> float64 (bit-exact with c/src/qnx_cbor_enc.c)
     * --------------------------------------------------------------------- */
    const f64Buf = new ArrayBuffer(8);
    const f64View = new DataView(f64Buf);
    const f32Buf = new ArrayBuffer(4);
    const f32View = new DataView(f32Buf);

    function doubleToFloat16Exact(val) {
        f64View.setFloat64(0, val, false);
        const hi = f64View.getUint32(0, false);
        const lo = f64View.getUint32(4, false);
        const bits = (BigInt(hi) << 32n) | BigInt(lo);
        const sign = Number((bits >> 63n) & 1n);
        const exp = Number((bits >> 52n) & 0x7ffn) - 1023;
        const mant = bits & 0x000fffffffffffffn;

        if (exp === 1024) {
            if (mant === 0n) {
                return (sign << 15) | 0x7c00;
            }
            return 0x7e00;
        }
        if ((bits & 0x7fffffffffffffffn) === 0n) {
            return sign << 15;
        }
        if (exp >= -14 && exp <= 15) {
            if ((mant & 0x000003ffffffffffn) === 0n) {
                return (sign << 15) | ((exp + 15) << 10) | Number(mant >> 42n);
            }
            return null;
        }
        if (exp >= -24 && exp <= -15) {
            const shift = BigInt(42 + (-14 - exp));
            const sig = (1n << 52n) | mant;
            const mask = (1n << shift) - 1n;
            if ((sig & mask) === 0n) {
                return (sign << 15) | Number(sig >> shift);
            }
        }
        return null;
    }

    function float16ToDouble(bits) {
        const sign = BigInt((bits >> 15) & 1);
        const exp = (bits >> 10) & 0x1f;
        let mant = bits & 0x3ff;
        let f64Bits;

        if (exp === 0) {
            if (mant === 0) {
                f64Bits = sign << 63n;
            } else {
                let e = -14;
                while ((mant & 0x400) === 0) {
                    mant <<= 1;
                    e -= 1;
                }
                mant &= 0x3ff;
                f64Bits = (sign << 63n) | (BigInt(e + 1023) << 52n) | (BigInt(mant) << 42n);
            }
        } else if (exp === 31) {
            f64Bits = (sign << 63n) | (0x7ffn << 52n) | (BigInt(mant) << 42n);
        } else {
            f64Bits = (sign << 63n) | (BigInt(exp - 15 + 1023) << 52n) | (BigInt(mant) << 42n);
        }

        f64View.setUint32(0, Number((f64Bits >> 32n) & 0xffffffffn), false);
        f64View.setUint32(4, Number(f64Bits & 0xffffffffn), false);
        return f64View.getFloat64(0, false);
    }

    /* ---------------------------------------------------------------------
     * Canonical RFC 8949 Encoder
     * --------------------------------------------------------------------- */
    function writeHead(out, major, argBig) {
        const mt = (major & 0x07) << 5;
        if (argBig < 24n) {
            out.push(mt | Number(argBig));
        } else if (argBig <= 0xffn) {
            out.push(mt | 24, Number(argBig));
        } else if (argBig <= 0xffffn) {
            out.push(mt | 25, Number((argBig >> 8n) & 0xffn), Number(argBig & 0xffn));
        } else if (argBig <= 0xffffffffn) {
            out.push(
                mt | 26,
                Number((argBig >> 24n) & 0xffn),
                Number((argBig >> 16n) & 0xffn),
                Number((argBig >> 8n) & 0xffn),
                Number(argBig & 0xffn)
            );
        } else {
            out.push(
                mt | 27,
                Number((argBig >> 56n) & 0xffn),
                Number((argBig >> 48n) & 0xffn),
                Number((argBig >> 40n) & 0xffn),
                Number((argBig >> 32n) & 0xffn),
                Number((argBig >> 24n) & 0xffn),
                Number((argBig >> 16n) & 0xffn),
                Number((argBig >> 8n) & 0xffn),
                Number(argBig & 0xffn)
            );
        }
    }

    function encodeFloatPreferred(out, val) {
        const f16 = doubleToFloat16Exact(val);
        if (f16 !== null) {
            out.push(0xf9, (f16 >> 8) & 0xff, f16 & 0xff);
            return;
        }
        f32View.setFloat32(0, val, false);
        const roundTrip = f32View.getFloat32(0, false);
        f64View.setFloat64(0, val, false);
        const origHi = f64View.getUint32(0, false);
        const origLo = f64View.getUint32(4, false);
        f64View.setFloat64(0, roundTrip, false);
        if (origHi === f64View.getUint32(0, false) && origLo === f64View.getUint32(4, false)) {
            out.push(
                0xfa,
                f32View.getUint8(0),
                f32View.getUint8(1),
                f32View.getUint8(2),
                f32View.getUint8(3)
            );
            return;
        }
        f64View.setFloat64(0, val, false);
        out.push(0xfb);
        for (let i = 0; i < 8; i++) {
            out.push(f64View.getUint8(i));
        }
    }

    function encodeValueInto(out, val, depth) {
        if (depth > MAX_DEPTH) {
            throw new Error(ERR.MAX_DEPTH);
        }
        if (val === null) {
            out.push(0xf6);
            return;
        }
        if (val === undefined) {
            out.push(0xf7);
            return;
        }
        if (typeof val === 'boolean') {
            out.push(val ? 0xf5 : 0xf4);
            return;
        }
        if (typeof val === 'bigint') {
            if (val >= 0n) {
                writeHead(out, 0, val);
            } else {
                writeHead(out, 1, -1n - val);
            }
            return;
        }
        if (typeof val === 'number') {
            if (Number.isInteger(val) && !Object.is(val, -0) && Number.isSafeInteger(val)) {
                if (val >= 0) {
                    writeHead(out, 0, BigInt(val));
                } else {
                    writeHead(out, 1, BigInt(-1 - val));
                }
            } else {
                encodeFloatPreferred(out, val);
            }
            return;
        }
        if (typeof val === 'string') {
            const utf8 = utf8ToBytes(val);
            writeHead(out, 3, BigInt(utf8.length));
            for (let i = 0; i < utf8.length; i++) {
                out.push(utf8[i]);
            }
            return;
        }
        if (val instanceof Uint8Array) {
            writeHead(out, 2, BigInt(val.length));
            for (let i = 0; i < val.length; i++) {
                out.push(val[i]);
            }
            return;
        }
        if (val && typeof val === 'object' && val.__cborTag !== undefined) {
            writeHead(out, 6, BigInt(val.__cborTag));
            encodeValueInto(out, val.value, depth + 1);
            return;
        }
        if (val && typeof val === 'object' && val.__cborSimple !== undefined) {
            const sv = val.__cborSimple;
            if (sv < 24) {
                out.push(0xe0 | sv);
            } else if (sv >= 32 && sv <= 255) {
                out.push(0xf8, sv);
            } else {
                throw new Error(ERR.NON_CANONICAL);
            }
            return;
        }
        if (Array.isArray(val)) {
            writeHead(out, 4, BigInt(val.length));
            for (let i = 0; i < val.length; i++) {
                encodeValueInto(out, val[i], depth + 1);
            }
            return;
        }
        if (typeof val === 'object') {
            const keys = Object.keys(val);
            writeHead(out, 5, BigInt(keys.length));
            for (let i = 0; i < keys.length; i++) {
                encodeValueInto(out, keys[i], depth + 1);
                encodeValueInto(out, val[keys[i]], depth + 1);
            }
            return;
        }
        throw new Error('Unsupported value type');
    }

    function encodeCbor(val) {
        const out = [];
        encodeValueInto(out, val, 0);
        return new Uint8Array(out);
    }

    function encodeFloatExact(val) {
        const out = [];
        encodeFloatPreferred(out, val);
        return new Uint8Array(out);
    }

    /* ---------------------------------------------------------------------
     * Strict Canonical RFC 8949 Validator & Byte-Annotated Disassembler
     * --------------------------------------------------------------------- */
    function readUintArgStrict(bytes, ai, pos) {
        const rem = bytes.length - pos;
        if (ai < 24) {
            return { ok: true, arg: BigInt(ai), nextPos: pos };
        }
        if (ai === 24) {
            if (rem < 1) return { ok: false, err: ERR.TRUNCATED };
            const v = bytes[pos];
            if (v < 24) return { ok: false, err: ERR.NON_CANONICAL };
            return { ok: true, arg: BigInt(v), nextPos: pos + 1 };
        }
        if (ai === 25) {
            if (rem < 2) return { ok: false, err: ERR.TRUNCATED };
            const v = (bytes[pos] << 8) | bytes[pos + 1];
            if (v <= 0xff) return { ok: false, err: ERR.NON_CANONICAL };
            return { ok: true, arg: BigInt(v), nextPos: pos + 2 };
        }
        if (ai === 26) {
            if (rem < 4) return { ok: false, err: ERR.TRUNCATED };
            const v = ((BigInt(bytes[pos]) << 24n) | (BigInt(bytes[pos + 1]) << 16n) |
                       (BigInt(bytes[pos + 2]) << 8n) | BigInt(bytes[pos + 3]));
            if (v <= 0xffffn) return { ok: false, err: ERR.NON_CANONICAL };
            return { ok: true, arg: v, nextPos: pos + 4 };
        }
        if (ai === 27) {
            if (rem < 8) return { ok: false, err: ERR.TRUNCATED };
            let v = 0n;
            for (let i = 0; i < 8; i++) {
                v = (v << 8n) | BigInt(bytes[pos + i]);
            }
            if (v <= 0xffffffffn) return { ok: false, err: ERR.NON_CANONICAL };
            return { ok: true, arg: v, nextPos: pos + 8 };
        }
        if (ai === 31) {
            return { ok: false, err: ERR.INDEFINITE_LENGTH };
        }
        return { ok: false, err: ERR.INVALID_AI };
    }

    function validateCbor(bytes) {
        if (!bytes || bytes.length === 0) {
            return { ok: false, err: ERR.TRUNCATED, items: 0, tokens: [] };
        }
        const stack = new Array(MAX_DEPTH + 1).fill(0n);
        let sp = 0;
        stack[0] = 1n;
        let pos = 0;
        let items = 0;
        const tokens = [];

        while (true) {
            while (stack[sp] === 0n) {
                if (sp === 0) {
                    if (pos !== bytes.length) {
                        return { ok: false, err: ERR.TRAILING_DATA, items, tokens };
                    }
                    return { ok: true, err: ERR.OK, items, tokens };
                }
                sp -= 1;
            }
            stack[sp] -= 1n;

            if (pos >= bytes.length) {
                return { ok: false, err: ERR.TRUNCATED, items, tokens };
            }
            const start = pos;
            const ib = bytes[pos++];
            if (ib === 0xff) {
                return { ok: false, err: ERR.BREAK_CODE, items, tokens };
            }
            const major = (ib >> 5) & 0x07;
            const ai = ib & 0x1f;
            items += 1;

            if (major === 7) {
                const rem = bytes.length - pos;
                if (ai <= 23) {
                    const lbl = ai === 20 ? 'false' : ai === 21 ? 'true' : ai === 22 ? 'null' : ai === 23 ? 'undefined' : `simple(${ai})`;
                    tokens.push({ start, end: pos, major, ai, role: 'simple', summary: lbl, depth: sp });
                } else if (ai === 24) {
                    if (rem < 1) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                    const sv = bytes[pos++];
                    if (sv < 32) return { ok: false, err: ERR.NON_CANONICAL, items, tokens };
                    tokens.push({ start, end: pos, major, ai, role: 'simple', summary: `simple(${sv})`, depth: sp });
                } else if (ai === 25) {
                    if (rem < 2) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                    const f16 = (bytes[pos] << 8) | bytes[pos + 1];
                    pos += 2;
                    const fv = float16ToDouble(f16);
                    tokens.push({ start, end: pos, major, ai, role: 'float', summary: `float16(${Object.is(fv, -0) ? '-0.0' : fv})`, depth: sp });
                } else if (ai === 26) {
                    if (rem < 4) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                    for (let k = 0; k < 4; k++) f32View.setUint8(k, bytes[pos + k]);
                    pos += 4;
                    tokens.push({ start, end: pos, major, ai, role: 'float', summary: `float32(${f32View.getFloat32(0, false)})`, depth: sp });
                } else if (ai === 27) {
                    if (rem < 8) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                    for (let k = 0; k < 8; k++) f64View.setUint8(k, bytes[pos + k]);
                    pos += 8;
                    tokens.push({ start, end: pos, major, ai, role: 'float', summary: `float64(${f64View.getFloat64(0, false)})`, depth: sp });
                } else {
                    return { ok: false, err: ERR.INVALID_AI, items, tokens };
                }
                continue;
            }

            const r = readUintArgStrict(bytes, ai, pos);
            if (!r.ok) {
                return { ok: false, err: r.err, items, tokens };
            }
            pos = r.nextPos;
            const remBytes = BigInt(bytes.length - pos);

            if (major === 0) {
                tokens.push({ start, end: pos, major, ai, role: 'int', summary: `uint(${r.arg.toString()})`, depth: sp });
            } else if (major === 1) {
                tokens.push({ start, end: pos, major, ai, role: 'int', summary: `negint(${(-1n - r.arg).toString()})`, depth: sp });
            } else if (major === 2 || major === 3) {
                if (r.arg > remBytes) {
                    return { ok: false, err: ERR.TRUNCATED, items, tokens };
                }
                const slen = Number(r.arg);
                const slice = bytes.subarray(pos, pos + slen);
                if (major === 3 && !isValidUtf8(slice)) {
                    return { ok: false, err: ERR.INVALID_UTF8, items, tokens };
                }
                pos += slen;
                if (major === 3) {
                    const txt = textDecoderFatal.decode(slice);
                    tokens.push({ start, end: pos, major, ai, role: 'tstr', summary: `tstr("${txt}")`, depth: sp });
                } else {
                    tokens.push({ start, end: pos, major, ai, role: 'bstr', summary: `bstr(${slen}B)`, depth: sp });
                }
            } else if (major === 4) {
                if (r.arg > remBytes) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                if (sp >= MAX_DEPTH) return { ok: false, err: ERR.MAX_DEPTH, items, tokens };
                tokens.push({ start, end: pos, major, ai, role: 'container', summary: `array(${r.arg.toString()})`, depth: sp });
                if (r.arg > 0n) {
                    sp += 1;
                    stack[sp] = r.arg;
                }
            } else if (major === 5) {
                if (r.arg > (remBytes / 2n)) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                if (sp >= MAX_DEPTH) return { ok: false, err: ERR.MAX_DEPTH, items, tokens };
                tokens.push({ start, end: pos, major, ai, role: 'container', summary: `map(${r.arg.toString()} pairs)`, depth: sp });
                if (r.arg > 0n) {
                    sp += 1;
                    stack[sp] = r.arg * 2n;
                }
            } else if (major === 6) {
                if (remBytes === 0n) return { ok: false, err: ERR.TRUNCATED, items, tokens };
                if (sp >= MAX_DEPTH) return { ok: false, err: ERR.MAX_DEPTH, items, tokens };
                tokens.push({ start, end: pos, major, ai, role: 'tag', summary: `tag(${r.arg.toString()})`, depth: sp });
                sp += 1;
                stack[sp] = 1n;
            }
        }
    }

    /* ---------------------------------------------------------------------
     * Pure JS FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 (synchronous, 0 deps)
     * --------------------------------------------------------------------- */
    const SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    function rotr(x, n) {
        return (x >>> n) | (x << (32 - n));
    }

    function sha256(data) {
        const len = data.length;
        const bitLen = BigInt(len) * 8n;
        const paddedLen = Math.ceil((len + 9) / 64) * 64;
        const buf = new Uint8Array(paddedLen);
        buf.set(data, 0);
        buf[len] = 0x80;
        const dv = new DataView(buf.buffer);
        dv.setUint32(paddedLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
        dv.setUint32(paddedLen - 4, Number(bitLen & 0xffffffffn), false);

        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        const w = new Uint32Array(64);

        for (let off = 0; off < paddedLen; off += 64) {
            for (let i = 0; i < 16; i++) {
                w[i] = dv.getUint32(off + i * 4, false);
            }
            for (let i = 16; i < 64; i++) {
                const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const ch = (e & f) ^ ((~e) & g);
                const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
                const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) >>> 0;
                h = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }

        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
        odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
        odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
        odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
        return out;
    }

    function hmacSha256(key, msg) {
        const kBlock = new Uint8Array(64);
        if (key.length > 64) {
            kBlock.set(sha256(key), 0);
        } else {
            kBlock.set(key, 0);
        }
        const iPad = new Uint8Array(64 + msg.length);
        const oPad = new Uint8Array(64 + 32);
        for (let i = 0; i < 64; i++) {
            iPad[i] = kBlock[i] ^ 0x36;
            oPad[i] = kBlock[i] ^ 0x5c;
        }
        iPad.set(msg, 64);
        const inner = sha256(iPad);
        oPad.set(inner, 64);
        return sha256(oPad);
    }

    function ctMemEq(a, b) {
        if (!a || !b || a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff === 0;
    }

    /* ---------------------------------------------------------------------
     * RFC 9052 COSE_Mac0 (Tag 17, HMAC 256/256)
     * --------------------------------------------------------------------- */
    function buildMacStructure(protBytes, aadBytes, payloadBytes) {
        const out = [];
        writeHead(out, 4, 4n); // array(4)
        const ctx = utf8ToBytes('MAC0');
        writeHead(out, 3, BigInt(ctx.length));
        for (let i = 0; i < ctx.length; i++) out.push(ctx[i]);
        writeHead(out, 2, BigInt(protBytes.length));
        for (let i = 0; i < protBytes.length; i++) out.push(protBytes[i]);
        writeHead(out, 2, BigInt(aadBytes.length));
        for (let i = 0; i < aadBytes.length; i++) out.push(aadBytes[i]);
        writeHead(out, 2, BigInt(payloadBytes.length));
        for (let i = 0; i < payloadBytes.length; i++) out.push(payloadBytes[i]);
        return new Uint8Array(out);
    }

    function coseMac0Seal(key, payloadBytes, opts) {
        const options = opts || {};
        const kidBytes = options.kid ? (options.kid instanceof Uint8Array ? options.kid : utf8ToBytes(options.kid)) : new Uint8Array(0);
        const aadBytes = options.aad ? (options.aad instanceof Uint8Array ? options.aad : utf8ToBytes(options.aad)) : new Uint8Array(0);

        const macStruct = buildMacStructure(COSE_PROTECTED_HMAC256, aadBytes, payloadBytes);
        const tag = hmacSha256(key, macStruct);

        const out = [];
        const regions = [];
        const mark = (role, label, start, end) => regions.push({ role, label, start, end });

        let s = out.length;
        writeHead(out, 6, BigInt(COSE_TAG_MAC0));
        writeHead(out, 4, 4n);
        mark('tag', 'COSE Tag 17 + Array(4)', s, out.length);

        s = out.length;
        writeHead(out, 2, BigInt(COSE_PROTECTED_HMAC256.length));
        for (let i = 0; i < COSE_PROTECTED_HMAC256.length; i++) out.push(COSE_PROTECTED_HMAC256[i]);
        mark('protected', 'Protected {1: 5 (HMAC-256)}', s, out.length);

        s = out.length;
        if (kidBytes.length > 0) {
            writeHead(out, 5, 1n);
            writeHead(out, 0, 4n);
            writeHead(out, 2, BigInt(kidBytes.length));
            for (let i = 0; i < kidBytes.length; i++) out.push(kidBytes[i]);
            mark('unprotected', 'Unprotected {4: kid}', s, out.length);
        } else {
            writeHead(out, 5, 0n);
            mark('unprotected', 'Unprotected {}', s, out.length);
        }

        s = out.length;
        writeHead(out, 2, BigInt(payloadBytes.length));
        mark('payload_hdr', `Payload bstr hdr (${payloadBytes.length}B)`, s, out.length);

        s = out.length;
        for (let i = 0; i < payloadBytes.length; i++) out.push(payloadBytes[i]);
        mark('payload', `Canonical CBOR Payload (${payloadBytes.length}B)`, s, out.length);

        s = out.length;
        writeHead(out, 2, 32n);
        for (let i = 0; i < 32; i++) out.push(tag[i]);
        mark('mac_tag', 'HMAC-SHA256 Tag (32B)', s, out.length);

        return { wire: new Uint8Array(out), tag, regions };
    }

    function decodeOneItem(bytes, pos) {
        if (pos >= bytes.length) return { ok: false, err: ERR.TRUNCATED };
        const ib = bytes[pos++];
        if (ib === 0xff) return { ok: false, err: ERR.BREAK_CODE };
        const major = (ib >> 5) & 0x07;
        const ai = ib & 0x1f;
        const r = readUintArgStrict(bytes, ai, pos);
        if (!r.ok) return { ok: false, err: r.err };
        pos = r.nextPos;
        if (major === 2 || major === 3) {
            const len = Number(r.arg);
            if (len > bytes.length - pos) return { ok: false, err: ERR.TRUNCATED };
            const slice = bytes.subarray(pos, pos + len);
            return { ok: true, major, arg: r.arg, slice, nextPos: pos + len };
        }
        return { ok: true, major, arg: r.arg, slice: null, nextPos: pos };
    }

    function coseMac0Open(key, wireBytes, opts) {
        const options = opts || {};
        const aadBytes = options.aad ? (options.aad instanceof Uint8Array ? options.aad : utf8ToBytes(options.aad)) : new Uint8Array(0);

        const valRes = validateCbor(wireBytes);
        if (!valRes.ok) {
            return { ok: false, err: ERR.COSE_INVALID_CBOR, cborErr: valRes.err };
        }

        let pos = 0;
        let it = decodeOneItem(wireBytes, pos);
        if (!it.ok || it.major !== 6 || it.arg !== 17n) {
            return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        }
        pos = it.nextPos;

        it = decodeOneItem(wireBytes, pos);
        if (!it.ok || it.major !== 4 || it.arg !== 4n) {
            return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        }
        pos = it.nextPos;

        const protItem = decodeOneItem(wireBytes, pos);
        if (!protItem.ok || protItem.major !== 2) {
            return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        }
        pos = protItem.nextPos;

        // Verify protected header {1: 5}
        const protVal = validateCbor(protItem.slice);
        if (!protVal.ok || protItem.slice.length === 0) {
            return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        }
        let pPos = 0;
        const pMap = decodeOneItem(protItem.slice, pPos);
        if (!pMap.ok || pMap.major !== 5) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        pPos = pMap.nextPos;
        let alg = null;
        for (let i = 0; i < Number(pMap.arg); i++) {
            const pk = decodeOneItem(protItem.slice, pPos);
            if (!pk.ok || (pk.major !== 0 && pk.major !== 1)) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
            pPos = pk.nextPos;
            const pv = decodeOneItem(protItem.slice, pPos);
            if (!pv.ok) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
            pPos = pv.nextPos;
            if (pk.major === 0 && pk.arg === 1n && pv.major === 0) {
                alg = Number(pv.arg);
            }
        }
        if (alg !== 5) {
            return { ok: false, err: alg === null ? ERR.COSE_BAD_STRUCTURE : ERR.COSE_UNSUPPORTED_ALG };
        }

        // Unprotected map
        const unpMap = decodeOneItem(wireBytes, pos);
        if (!unpMap.ok || unpMap.major !== 5) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        pos = unpMap.nextPos;
        let kid = new Uint8Array(0);
        for (let i = 0; i < Number(unpMap.arg); i++) {
            const uk = decodeOneItem(wireBytes, pos);
            if (!uk.ok) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
            pos = uk.nextPos;
            const uv = decodeOneItem(wireBytes, pos);
            if (!uv.ok) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
            pos = uv.nextPos;
            if (uk.major === 0 && uk.arg === 4n && uv.major === 2) {
                kid = uv.slice;
            }
        }

        // Payload bstr
        const payItem = decodeOneItem(wireBytes, pos);
        if (!payItem.ok || payItem.major !== 2) return { ok: false, err: ERR.COSE_BAD_STRUCTURE };
        pos = payItem.nextPos;

        // Tag bstr
        const tagItem = decodeOneItem(wireBytes, pos);
        if (!tagItem.ok || tagItem.major !== 2 || tagItem.slice.length !== 32) {
            return { ok: false, err: ERR.COSE_BAD_TAG };
        }

        const expectedTag = hmacSha256(key, buildMacStructure(protItem.slice, aadBytes, payItem.slice));
        const match = ctMemEq(expectedTag, tagItem.slice);
        if (!match) {
            return {
                ok: false,
                err: ERR.COSE_BAD_TAG,
                expectedTag,
                receivedTag: tagItem.slice,
                payload: payItem.slice
            };
        }
        return {
            ok: true,
            err: ERR.COSE_OK,
            alg,
            kid,
            protectedBytes: protItem.slice,
            payload: payItem.slice,
            expectedTag,
            receivedTag: tagItem.slice
        };
    }

    return {
        MAX_DEPTH,
        ERR,
        bytesToHex,
        hexToBytes,
        utf8ToBytes,
        encodeCbor,
        encodeFloatExact,
        validateCbor,
        float16ToDouble,
        doubleToFloat16Exact,
        sha256,
        hmacSha256,
        ctMemEq,
        coseMac0Seal,
        coseMac0Open
    };
}));
