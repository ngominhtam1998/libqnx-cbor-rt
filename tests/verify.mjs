#!/usr/bin/env node
/*
 * libqnx-cbor-rt — Zero-Dependency End-to-End Verification & Headless Chrome QA Suite
 *
 * Checks:
 *  1. Zero-malloc static audit across all C99 library files
 *  2. MSVC /W4 /WX /O2 /std:c11 0-warning build + native C11 166-check & 50,000-packet bench
 *  3. 100% Bit-Exact C11 <-> JS wire parity (RFC 8949, RFC 4231, RFC 9052 mac0-01, 3 QNX presets)
 *  4. Exhaustive 1-bit wire tamper rejection & CBOR-bomb DoS fuzz rejection
 *  5. qnx-port/ CMake, toolchains, build.sh, pkg-config, manifest & __QNXNTO__ IPC lint
 *  6. Live Headless Chrome CDP QA (0 console errors, 0 page errors, 0 failed reqs,
 *     0px horizontal overflow at 1440x900 & 1280x720, live interactive DOM tests)
 *
 * Pass --capture-shots to also capture 5 crisp 1280x720 live UI screenshots into media/.
 */

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');
const MEDIA_DIR = path.join(ROOT, 'media');
const BUILD_DIR = path.join(ROOT, 'build');
const BENCH_JSON = path.join(ROOT, 'benchmarks', 'native_c11_bench.json');
const CAPTURE_SHOTS = process.argv.includes('--capture-shots');
const UPDATE_BENCH = process.argv.includes('--update-bench');

const RT = require(path.join(DOCS_DIR, 'cbor_rt.js'));

let passed = 0;
let failed = 0;

function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
}

async function runTest(id, name, fn) {
    try {
        await fn();
        passed++;
        console.log(`  [PASS] ${id}: ${name}`);
    } catch (err) {
        failed++;
        console.error(`  [FAIL] ${id}: ${name} -> ${err.message}`);
    }
}

function findFreePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const port = srv.address().port;
            srv.close(() => resolve(port));
        });
    });
}

function startStaticServer(rootDir) {
    const mime = {
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
        '.svg': 'image/svg+xml',
        '.png': 'image/png',
        '.jpg': 'image/jpeg'
    };
    return new Promise((resolve, reject) => {
        const srv = http.createServer((req, res) => {
            const cleanUrl = (req.url || '/').split('?')[0];
            let rel = cleanUrl === '/' ? 'index.html' : cleanUrl.replace(/^\/+/, '');
            const full = path.resolve(rootDir, rel);
            if (!full.startsWith(rootDir) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
                res.writeHead(404);
                res.end('Not Found');
                return;
            }
            const ext = path.extname(full).toLowerCase();
            res.writeHead(200, { 'Content-Type': mime[ext] || 'application/octet-stream' });
            fs.createReadStream(full).pipe(res);
        });
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            resolve({ server: srv, port: srv.address().port });
        });
    });
}

class SimpleCDP {
    constructor(wsUrl) {
        this.wsUrl = wsUrl;
        this.ws = null;
        this.seq = 0;
        this.pending = new Map();
        this.listeners = new Map();
    }
    async connect() {
        this.ws = new WebSocket(this.wsUrl);
        await new Promise((resolve, reject) => {
            this.ws.addEventListener('open', resolve, { once: true });
            this.ws.addEventListener('error', reject, { once: true });
        });
        this.ws.addEventListener('message', (ev) => {
            const msg = JSON.parse(String(ev.data));
            if (msg.id && this.pending.has(msg.id)) {
                const { resolve, reject } = this.pending.get(msg.id);
                this.pending.delete(msg.id);
                if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
                else resolve(msg.result || {});
            } else if (msg.method && this.listeners.has(msg.method)) {
                for (const cb of this.listeners.get(msg.method)) cb(msg.params || {});
            }
        });
    }
    on(method, cb) {
        if (!this.listeners.has(method)) this.listeners.set(method, []);
        this.listeners.get(method).push(cb);
    }
    send(method, params = {}) {
        return new Promise((resolve, reject) => {
            const id = ++this.seq;
            this.pending.set(id, { resolve, reject });
            this.ws.send(JSON.stringify({ id, method, params }));
        });
    }
    close() {
        try { this.ws && this.ws.close(); } catch (_e) {}
    }
}

async function waitForChromeWs(port, timeoutMs = 10000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
        try {
            const res = await fetch(`http://127.0.0.1:${port}/json/list`);
            if (res.ok) {
                const targets = await res.json();
                const page = targets.find(t => t.type === 'page' && t.webSocketDebuggerUrl);
                if (page) return page.webSocketDebuggerUrl;
            }
        } catch (_e) {}
        await new Promise(r => setTimeout(r, 150));
    }
    throw new Error('Timed out waiting for Headless Chrome CDP');
}

function findVcvars() {
    const candidates = [
        'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Auxiliary\\Build\\vcvars64.bat',
        'C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\VC\\Auxiliary\\Build\\vcvars64.bat',
        'C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\VC\\Auxiliary\\Build\\vcvars64.bat'
    ];
    for (const c of candidates) {
        if (fs.existsSync(c)) return c;
    }
    return null;
}

async function main() {
    console.log('=== libqnx-cbor-rt Automated Verification Suite ===');

    // T01: Zero-malloc static source audit
    await runTest('T01', 'Zero heap allocation (malloc/calloc/realloc/free) static audit in c/', async () => {
        const libFiles = [
            'c/include/qnx_cbor_rt.h',
            'c/include/qnx_cose_mac0.h',
            'c/include/qnx_ipc_bridge.h',
            'c/src/qnx_cbor_enc.c',
            'c/src/qnx_cbor_dec.c',
            'c/src/qnx_cose_mac0.c',
            'c/src/qnx_ipc_bridge.c'
        ];
        const forbidden = /\b(malloc|calloc|realloc|free)\s*\(/;
        for (const rel of libFiles) {
            const txt = fs.readFileSync(path.join(ROOT, rel), 'utf8');
            // Strip comments so prose comments mentioning malloc aren't false positives
            const codeOnly = txt.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*/g, '');
            assert(!forbidden.test(codeOnly), `Forbidden heap call found in ${rel}`);
        }
    });

    // T02: Strict MSVC /W4 /WX /O2 /std:c11 compilation
    await runTest('T02', 'MSVC cl /W4 /WX /O2 /std:c11 compilation (0 warnings, 0 errors)', async () => {
        const vcvars = findVcvars();
        assert(vcvars, 'vcvars64.bat not found');
        fs.mkdirSync(BUILD_DIR, { recursive: true });
        fs.mkdirSync(path.dirname(BENCH_JSON), { recursive: true });
        const cmd = `call "${vcvars}" >nul && cl /nologo /W4 /WX /O2 /std:c11 /I"${path.join(ROOT, 'c', 'include')}" ` +
            `"${path.join(ROOT, 'c', 'src', 'qnx_cbor_enc.c')}" ` +
            `"${path.join(ROOT, 'c', 'src', 'qnx_cbor_dec.c')}" ` +
            `"${path.join(ROOT, 'c', 'src', 'qnx_cose_mac0.c')}" ` +
            `"${path.join(ROOT, 'c', 'src', 'qnx_ipc_bridge.c')}" ` +
            `"${path.join(ROOT, 'c', 'src', 'cbor_cli_bench.c')}" ` +
            `/Fo"${BUILD_DIR}\\\\" /Fe:"${path.join(BUILD_DIR, 'cbor_cli_bench.exe')}"`;
        const r = spawnSync(cmd, { shell: true, encoding: 'utf8' });
        assert(r.status === 0, `MSVC compile failed:\n${r.stdout}\n${r.stderr}`);
        assert(!/warning C\d+/i.test(r.stdout + r.stderr), `Compiler warnings detected:\n${r.stdout}`);
    });

    // T03: Native C11 CLI conformance + 50,000-packet benchmark
    let benchData = null;
    await runTest('T03', 'Native C11 CLI 166/166 conformance & 50,000-packet QNX telemetry benchmark', async () => {
        const exe = path.join(BUILD_DIR, 'cbor_cli_bench.exe');
        const outPath = (UPDATE_BENCH || !fs.existsSync(BENCH_JSON))
            ? BENCH_JSON
            : path.join(BUILD_DIR, 'live_bench_run.json');
        const r = spawnSync(exe, ['--json-out', outPath], { encoding: 'utf8' });
        assert(r.status === 0, `CLI exited ${r.status}:\n${r.stdout}\n${r.stderr}`);
        assert(r.stdout.includes('166 PASS, 0 FAIL'), `Unexpected CLI output:\n${r.stdout}`);
        benchData = JSON.parse(fs.readFileSync(outPath, 'utf8'));
        assert(benchData.conformance_checks_passed === 166, 'Expected 166 C11 checks');
        assert(benchData.conformance_checks_failed === 0, 'Expected 0 C11 failures');
        assert(benchData.heap_bytes_allocated === 0, 'Expected 0 heap bytes');
        assert(benchData.iterations_per_workload === 50000, 'Expected 50,000 iterations');
        if (UPDATE_BENCH) {
            fs.writeFileSync(
                path.join(DOCS_DIR, 'bench_data.js'),
                'window.QNX_CBOR_NATIVE_BENCH = ' + JSON.stringify(benchData, null, 2) + ';\n'
            );
        }
    });

    // T04-T06: 100% Bit-Exact C11 <-> JS parity across all 3 QNX telemetry presets
    const DEMO_KEY = RT.hexToBytes('849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188');
    const PRESETS = {
        can_brake: { id: 291, ts: 1733400000125, bar: [84.5, 84.25, 82.5, 83.75], temp: [42.5, 43.25, 41.75, 42.25], rpm: [1200, 1198, 1202, 1199], abs: true, err: 0 },
        surgical_pose: { seq: 48201, q: [124.25, -38.5, 412.75, 0.5, -1.25, 0.25], tau: [2.125, 1.5, -0.75, 0.5, 0.25, 0.125], v: [0.25, -0.5, 0.125, -0.25, 0.5, -0.125], ok: true },
        aps_stats: { win: 100, pid: 4098, b: [40, 25, 20, 15], u: [31.25, 18.5, 12.75, 9.25], us: [31250, 18500, 12750, 9250], ovr: [0, 0, 0, 0], ok: true }
    };

    for (const [idx, key] of ['can_brake', 'surgical_pose', 'aps_stats'].entries()) {
        await runTest(`T0${4 + idx}`, `Bit-exact C11 <-> JS CBOR & COSE-MAC0 parity (${key})`, async () => {
            const w = benchData.workloads.find(x => x.id === key);
            assert(w, `Missing workload ${key}`);
            const cbor = RT.encodeCbor(PRESETS[key]);
            const cose = RT.coseMac0Seal(DEMO_KEY, cbor, { aad: 'qnx8-rt' });
            assert(JSON.stringify(PRESETS[key]).length === w.json_bytes, 'JSON length mismatch');
            assert(RT.bytesToHex(cbor) === w.cbor_hex, 'CBOR hex mismatch vs C11');
            assert(RT.bytesToHex(cose.wire) === w.cose_hex, 'COSE-MAC0 hex mismatch vs C11');
            assert(w.savings_pct >= 40.0, `Expected >=40% wire savings, got ${w.savings_pct}%`);
            assert(w.cose_bytes < w.json_bytes, 'Authenticated COSE-MAC0 must be smaller than plain JSON');
        });
    }

    // T07-T10: RFC 8949 Appendix A JS checks
    await runTest('T07', 'RFC 8949 Appendix A canonical uint64 & negint64 encoding', async () => {
        assert(RT.bytesToHex(RT.encodeCbor(0)) === '00');
        assert(RT.bytesToHex(RT.encodeCbor(23)) === '17');
        assert(RT.bytesToHex(RT.encodeCbor(24)) === '1818');
        assert(RT.bytesToHex(RT.encodeCbor(1000)) === '1903e8');
        assert(RT.bytesToHex(RT.encodeCbor(18446744073709551615n)) === '1bffffffffffffffff');
        assert(RT.bytesToHex(RT.encodeCbor(-1)) === '20');
        assert(RT.bytesToHex(RT.encodeCbor(-1000)) === '3903e7');
        assert(RT.bytesToHex(RT.encodeCbor(-18446744073709551616n)) === '3bffffffffffffffff');
    });

    await runTest('T08', 'RFC 8949 §4.2.1 preferred IEEE-754 float16/32/64 & subnormal/NaN', async () => {
        assert(RT.bytesToHex(RT.encodeFloatExact(0.0)) === 'f90000');
        assert(RT.bytesToHex(RT.encodeFloatExact(-0.0)) === 'f98000');
        assert(RT.bytesToHex(RT.encodeFloatExact(1.5)) === 'f93e00');
        assert(RT.bytesToHex(RT.encodeFloatExact(5.960464477539063e-8)) === 'f90001');
        assert(RT.bytesToHex(RT.encodeFloatExact(100000.0)) === 'fa47c35000');
        assert(RT.bytesToHex(RT.encodeFloatExact(1.1)) === 'fb3ff199999999999a');
        assert(RT.bytesToHex(RT.encodeFloatExact(Infinity)) === 'f97c00');
        assert(RT.bytesToHex(RT.encodeFloatExact(-Infinity)) === 'f9fc00');
        assert(RT.bytesToHex(RT.encodeFloatExact(NaN)) === 'f97e00');
    });

    await runTest('T09', 'RFC 8949 Appendix A strings, nested arrays, maps & tags', async () => {
        assert(RT.bytesToHex(RT.encodeCbor('IETF')) === '6449455446');
        assert(RT.bytesToHex(RT.encodeCbor([1, [2, 3], [4, 5]])) === '8301820203820405');
        assert(RT.bytesToHex(RT.encodeCbor({ a: 1, b: [2, 3] })) === 'a26161016162820203');
        assert(RT.bytesToHex(RT.encodeCbor({ __cborTag: 0, value: '2013-03-21T20:04:00Z' })) === 'c074323031332d30332d32315432303a30343a30305a');
    });

    await runTest('T10', 'Float16 subnormal & negative zero decode round-trip', async () => {
        assert(Object.is(RT.float16ToDouble(0x8000), -0));
        assert(RT.float16ToDouble(0x0001) === 5.960464477539063e-8);
        assert(RT.float16ToDouble(0x7bff) === 65504.0);
    });

    // T11-T14: Crypto & COSE-MAC0
    await runTest('T11', 'FIPS 180-4 SHA-256 official test vectors', async () => {
        assert(RT.bytesToHex(RT.sha256(new Uint8Array(0))) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
        assert(RT.bytesToHex(RT.sha256(RT.utf8ToBytes('abc'))) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    });

    await runTest('T12', 'RFC 4231 HMAC-SHA256 Test Cases 1, 2, 6', async () => {
        const k1 = new Uint8Array(20).fill(0x0b);
        assert(RT.bytesToHex(RT.hmacSha256(k1, RT.utf8ToBytes('Hi There'))) === 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
        assert(RT.bytesToHex(RT.hmacSha256(RT.utf8ToBytes('Jefe'), RT.utf8ToBytes('what do ya want for nothing?'))) === '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
        const k6 = new Uint8Array(131).fill(0xaa);
        assert(RT.bytesToHex(RT.hmacSha256(k6, RT.utf8ToBytes('Test Using Larger Than Block-Size Key - Hash Key First'))) === '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
    });

    await runTest('T13', 'RFC 9052 / COSE WG mac0-01 exact Tag-17 verification', async () => {
        const sealed = RT.coseMac0Seal(DEMO_KEY, RT.utf8ToBytes('This is the content.'), {
            kid: '018c0ae5-4d9b-471b-bfd6-eef314bc7037'
        });
        assert(RT.bytesToHex(sealed.tag) === 'a1a848d3471f9d61ee49018d244c824772f223ad4f935293f1789fc3a08d8c58');
        const opened = RT.coseMac0Open(DEMO_KEY, sealed.wire);
        assert(opened.ok && opened.alg === 5);
    });

    await runTest('T14', 'Exhaustive 1-bit wire tamper rejection across every single bit', async () => {
        const cbor = RT.encodeCbor(PRESETS.can_brake);
        const sealed = RT.coseMac0Seal(DEMO_KEY, cbor, { aad: 'qnx8-rt' });
        for (let b = 0; b < sealed.wire.length * 8; b++) {
            const copy = new Uint8Array(sealed.wire);
            copy[b >> 3] ^= (1 << (b & 7));
            const res = RT.coseMac0Open(DEMO_KEY, copy, { aad: 'qnx8-rt' });
            assert(!res.ok, `Bit ${b} tamper was NOT rejected!`);
        }
        const aadBad = RT.coseMac0Open(DEMO_KEY, sealed.wire, { aad: 'wrong-aad' });
        assert(!aadBad.ok && aadBad.err === RT.ERR.COSE_BAD_TAG);
    });

    // T15-T18: Adversarial CBOR-Bomb & Fuzz suite
    await runTest('T15', 'Reject overlong non-canonical integer & simple encodings', async () => {
        for (const hx of ['1805', '190010', '1a0000ffff', '1b00000000ffffffff', 'f818']) {
            const r = RT.validateCbor(RT.hexToBytes(hx));
            assert(!r.ok && r.err === RT.ERR.NON_CANONICAL, `${hx} got ${r.err}`);
        }
    });

    await runTest('T16', 'Reject indefinite-length DoS, stray 0xFF break, reserved AI', async () => {
        for (const hx of ['9f0102ff', 'bf616101ff', '5f4101ff']) {
            assert(RT.validateCbor(RT.hexToBytes(hx)).err === RT.ERR.INDEFINITE_LENGTH);
        }
        assert(RT.validateCbor(RT.hexToBytes('ff')).err === RT.ERR.BREAK_CODE);
        assert(RT.validateCbor(RT.hexToBytes('1c')).err === RT.ERR.INVALID_AI);
    });

    await runTest('T17', 'Depth-16 allowed vs Depth-17 recursion CBOR-bomb blocked', async () => {
        assert(RT.validateCbor(RT.hexToBytes('81'.repeat(16) + '00')).ok === true);
        assert(RT.validateCbor(RT.hexToBytes('81'.repeat(17) + '00')).err === RT.ERR.MAX_DEPTH);
    });

    await runTest('T18', 'O(1) 4GB array-length DoS, truncation, trailing bytes & bad UTF-8 blocked', async () => {
        assert(RT.validateCbor(RT.hexToBytes('9affffffff01')).err === RT.ERR.TRUNCATED);
        assert(RT.validateCbor(RT.hexToBytes('450102')).err === RT.ERR.TRUNCATED);
        assert(RT.validateCbor(RT.hexToBytes('0102')).err === RT.ERR.TRAILING_DATA);
        assert(RT.validateCbor(RT.hexToBytes('62c0af')).err === RT.ERR.INVALID_UTF8);
        assert(RT.validateCbor(RT.hexToBytes('63eda080')).err === RT.ERR.INVALID_UTF8);
    });

    // T19-T22: qnx-port/ packaging & QNX Neutrino 8.0 IPC lint
    await runTest('T19', 'qnx-port/ CMakeLists.txt & x86_64/aarch64 QNX 8.0 toolchains valid', async () => {
        const cm = fs.readFileSync(path.join(ROOT, 'qnx-port', 'CMakeLists.txt'), 'utf8');
        const tcX86 = fs.readFileSync(path.join(ROOT, 'qnx-port', 'cmake', 'qnx8_x86_64.cmake'), 'utf8');
        const tcArm = fs.readFileSync(path.join(ROOT, 'qnx-port', 'cmake', 'qnx8_aarch64.cmake'), 'utf8');
        assert(cm.includes('CMAKE_C_STANDARD 99') && cm.includes('libqnx-cbor-rt.pc'));
        assert(tcX86.includes('gcc_ntox86_64') && tcX86.includes('CMAKE_SYSTEM_NAME QNX'));
        assert(tcArm.includes('gcc_ntoaarch64le') && tcArm.includes('CMAKE_SYSTEM_NAME QNX'));
    });

    await runTest('T20', 'qnx-port/build.sh, libqnx-cbor-rt.pc & qnx_port_manifest.yaml lint', async () => {
        const sh = fs.readFileSync(path.join(ROOT, 'qnx-port', 'build.sh'), 'utf8');
        const pc = fs.readFileSync(path.join(ROOT, 'qnx-port', 'libqnx-cbor-rt.pc'), 'utf8');
        const mf = fs.readFileSync(path.join(ROOT, 'qnx-port', 'qnx_port_manifest.yaml'), 'utf8');
        assert(sh.startsWith('#!/usr/bin/env bash') && sh.includes('gcc_ntox86_64') && sh.includes('gcc_ntoaarch64le'));
        assert(pc.includes('-lqnx-cbor-rt') && pc.includes('Version: 1.0.0'));
        assert(mf.includes('sdp_version: "8.0"') && mf.includes('heap_allocations: 0'));
    });

    await runTest('T21', 'qnx_ipc_bridge.c native __QNXNTO__ MsgSendv/MsgReceivev/SETIOV verification', async () => {
        const src = fs.readFileSync(path.join(ROOT, 'c', 'src', 'qnx_ipc_bridge.c'), 'utf8');
        for (const sym of ['#ifdef __QNXNTO__', '<sys/neutrino.h>', 'ChannelCreate_r', 'ConnectAttach_r', 'MsgSendv', 'MsgReceivev', 'MsgReplyv', 'SETIOV']) {
            assert(src.includes(sym), `Missing QNX symbol ${sym}`);
        }
    });

    await runTest('T22', 'Zero external npm dependencies & MIT license present', async () => {
        assert(!fs.existsSync(path.join(ROOT, 'package.json')), 'Expected zero npm deps / no package.json bloat');
        const lic = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');
        assert(lic.includes('MIT License') && lic.includes('Ngo Minh Tam'));
    });

    // T23-T28: Live Headless Chrome CDP QA + optional 5x 1280x720 screenshot capture
    const chromePath = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
    assert(fs.existsSync(chromePath), 'Chrome executable not found');

    const { server, port: httpPort } = await startStaticServer(DOCS_DIR);
    const cdpPort = await findFreePort();
    const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-cbor-qa-'));
    const chromeProc = spawn(chromePath, [
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        '--window-size=1440,900',
        `--remote-debugging-port=${cdpPort}`,
        `--user-data-dir=${tmpProfile}`,
        'about:blank'
    ], { stdio: 'ignore' });

    const consoleErrors = [];
    const pageErrors = [];
    const failedRequests = [];

    let cdp = null;
    try {
        const wsUrl = await waitForChromeWs(cdpPort);
        cdp = new SimpleCDP(wsUrl);
        await cdp.connect();
        await cdp.send('Page.enable');
        await cdp.send('Runtime.enable');
        await cdp.send('Network.enable');

        cdp.on('Runtime.consoleAPICalled', (p) => {
            if (p.type === 'error') consoleErrors.push(JSON.stringify(p.args));
        });
        cdp.on('Runtime.exceptionThrown', (p) => {
            pageErrors.push(p.exceptionDetails?.text || JSON.stringify(p));
        });
        cdp.on('Network.responseReceived', (p) => {
            if (p.response && p.response.status >= 400) {
                failedRequests.push(`${p.response.status} ${p.response.url}`);
            }
        });
        cdp.on('Network.loadingFailed', (p) => {
            failedRequests.push(`LOAD_FAIL ${p.errorText}`);
        });

        const evalJs = async (expr) => {
            const res = await cdp.send('Runtime.evaluate', { expression: expr, returnByValue: true });
            if (res.exceptionDetails) throw new Error(res.exceptionDetails.text);
            return res.result?.value;
        };

        await cdp.send('Page.navigate', { url: `http://127.0.0.1:${httpPort}/index.html` });
        await new Promise(r => setTimeout(r, 900));

        await runTest('T23', 'Headless Chrome: 0 console errors, 0 page errors, 0 failed HTTP requests', async () => {
            assert(consoleErrors.length === 0, `Console errors: ${consoleErrors.join('; ')}`);
            assert(pageErrors.length === 0, `Page errors: ${pageErrors.join('; ')}`);
            assert(failedRequests.length === 0, `Failed requests: ${failedRequests.join('; ')}`);
        });

        await runTest('T24', 'Headless Chrome: 0px horizontal overflow across all 5 views at 1440x900 & 1280x720', async () => {
            const views = ['wire', 'tamper', 'conformance', 'bench', 'port'];
            for (const [w, h] of [[1440, 900], [1280, 720]]) {
                await cdp.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
                for (const v of views) {
                    await evalJs(`document.querySelector('[data-view="${v}"]').click()`);
                    await new Promise(r => setTimeout(r, 120));
                    const ov = await evalJs(`({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })`);
                    assert(ov.sw <= ov.iw, `Horizontal overflow on ${v} at ${w}x${h}: scrollWidth=${ov.sw} > innerWidth=${ov.iw}`);
                }
            }
        });

        await runTest('T25', 'Headless Chrome: View 1 Wire Inspector presets, KPIs & C11 parity pill', async () => {
            await evalJs(`document.querySelector('[data-view="wire"]').click()`);
            await evalJs(`document.querySelector('[data-preset="surgical_pose"]').click()`);
            const kpi = await evalJs(`({
                json: document.getElementById('kpiJsonBytes').textContent,
                cbor: document.getElementById('kpiCborBytes').textContent,
                sav: document.getElementById('kpiSavingsPct').textContent,
                pill: document.getElementById('wireC11MatchPill').textContent,
                bytes: document.querySelectorAll('#cborHexTape .hex-byte').length
            })`);
            assert(kpi.json === '142 B' && kpi.cbor === '77 B' && kpi.sav === '-45.8%', `Bad KPIs: ${JSON.stringify(kpi)}`);
            assert(kpi.pill.includes('100% Bit-Exact Match'), `Parity pill mismatch: ${kpi.pill}`);
            assert(kpi.bytes === 77, `Expected 77 hex bytes, got ${kpi.bytes}`);
            await evalJs(`document.querySelector('[data-preset="can_brake"]').click()`);
        });

        await runTest('T26', 'Headless Chrome: View 2 live 1-bit wire tamper flips AUTHENTICATED -> ERR_BAD_TAG', async () => {
            await evalJs(`document.querySelector('[data-view="tamper"]').click()`);
            const s0 = await evalJs(`document.getElementById('tamperStatusCode').textContent`);
            assert(s0.includes('AUTHENTICATED'), `Expected AUTHENTICATED initially, got ${s0}`);
            await evalJs(`document.getElementById('btnFlipPayload').click()`);
            const s1 = await evalJs(`document.getElementById('tamperStatusCode').textContent`);
            assert(s1.includes('QNX_COSE_ERR_BAD_TAG'), `Expected BAD_TAG after flip, got ${s1}`);
            await evalJs(`document.getElementById('btnRestoreFrame').click()`);
            const s2 = await evalJs(`document.getElementById('tamperStatusCode').textContent`);
            assert(s2.includes('AUTHENTICATED'), `Expected AUTHENTICATED after restore, got ${s2}`);
        });

        await runTest('T27', 'Headless Chrome: View 3 Conformance Matrix 38/38 PASS & live fuzz sandbox', async () => {
            await evalJs(`document.querySelector('[data-view="conformance"]').click()`);
            const m = await evalJs(`({
                passed: document.getElementById('mPassed').textContent,
                bombs: document.getElementById('mBombs').textContent,
                fuzz: document.getElementById('customHexResult').textContent
            })`);
            assert(m.passed === '38/38', `Expected 38/38 matrix pass, got ${m.passed}`);
            assert(m.bombs === '17/17', `Expected 17/17 bombs blocked, got ${m.bombs}`);
            assert(m.fuzz === 'QNX_CBOR_ERR_TRUNCATED', `Unexpected fuzz badge: ${m.fuzz}`);
        });

        await runTest('T28', 'Headless Chrome: View 4 Native C11 SVG charts & View 5 QNX 8.0 Port Guide', async () => {
            await evalJs(`document.querySelector('[data-view="bench"]').click()`);
            const b = await evalJs(`({
                svgs: document.querySelectorAll('#view-bench svg.chart-svg').length,
                rows: document.querySelectorAll('#benchTbody tr').length
            })`);
            assert(b.svgs === 2 && b.rows === 3, `Benchmark view broken: ${JSON.stringify(b)}`);

            await evalJs(`document.querySelector('[data-view="port"]').click()`);
            await evalJs(`document.querySelector('[data-snippet="client"]').click()`);
            const sn = await evalJs(`document.getElementById('snippetPre').textContent`);
            assert(sn.includes('qnx_ipc_msgsendv_cose'), 'QNX MsgSendv snippet missing');
        });

        if (CAPTURE_SHOTS) {
            fs.mkdirSync(MEDIA_DIR, { recursive: true });
            await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });

            const capture = async (fileName) => {
                await new Promise(r => setTimeout(r, 250));
                const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
                fs.writeFileSync(path.join(MEDIA_DIR, fileName), Buffer.from(shot.data, 'base64'));
                console.log(`  [SHOT] Saved media/${fileName} (1280x720)`);
            };

            // Shot 1: Wire Inspector (CAN-FD Brake Frame)
            await evalJs(`window.scrollTo(0,0); document.querySelector('[data-view="wire"]').click(); document.querySelector('[data-preset="can_brake"]').click();`);
            await capture('shot_01_wire_inspector.png');

            // Shot 2: 1-Bit COSE Tamper Lab with active 1-bit payload tamper!
            await evalJs(`window.scrollTo(0,0); document.querySelector('[data-view="tamper"]').click(); document.getElementById('btnRestoreFrame').click(); document.getElementById('btnFlipPayload').click();`);
            await capture('shot_02_cose_tamper.png');

            // Shot 3: Conformance & Fuzz Matrix (with Depth-17 bomb selected)
            await evalJs(`window.scrollTo(0,0); document.querySelector('[data-view="conformance"]').click(); document.querySelector('[data-fuzz="818181818181818181818181818181818100"]').click();`);
            await capture('shot_03_conformance_matrix.png');

            // Shot 4: Native C11 Benchmarks & MsgSendv
            await evalJs(`window.scrollTo(0,0); document.querySelector('[data-view="bench"]').click();`);
            await capture('shot_04_benchmarks.png');

            // Shot 5: QNX 8.0 Port Guide (showing QNX MsgSendv Client snippet!)
            await evalJs(`window.scrollTo(0,0); document.querySelector('[data-view="port"]').click(); document.querySelector('[data-snippet="client"]').click();`);
            await capture('shot_05_qnx_port_guide.png');
        }
    } finally {
        if (cdp) cdp.close();
        try { chromeProc.kill(); } catch (_e) {}
        server.close();
        await new Promise(r => setTimeout(r, 300));
        try { fs.rmSync(tmpProfile, { recursive: true, force: true }); } catch (_e) {}
    }

    console.log(`\n=== SUMMARY: ${passed}/${passed + failed} TESTS PASS ===`);
    if (failed > 0) process.exit(1);
}

main().catch((err) => {
    console.error('FATAL:', err);
    process.exit(1);
});
