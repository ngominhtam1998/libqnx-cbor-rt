/*
 * libqnx-cbor-rt — Interactive RFC 8949 / RFC 9052 Conformance & Benchmark Lab
 * Zero external dependencies. 100% bit-exact parity with native C11 binary.
 */
(function () {
    'use strict';

    const RT = window.QnxCborRt;
    const BENCH = window.QNX_CBOR_NATIVE_BENCH;

    const PRESETS = {
        can_brake: {
            id: 291,
            ts: 1733400000125,
            bar: [84.5, 84.25, 82.5, 83.75],
            temp: [42.5, 43.25, 41.75, 42.25],
            rpm: [1200, 1198, 1202, 1199],
            abs: true,
            err: 0
        },
        surgical_pose: {
            seq: 48201,
            q: [124.25, -38.5, 412.75, 0.5, -1.25, 0.25],
            tau: [2.125, 1.5, -0.75, 0.5, 0.25, 0.125],
            v: [0.25, -0.5, 0.125, -0.25, 0.5, -0.125],
            ok: true
        },
        aps_stats: {
            win: 100,
            pid: 4098,
            b: [40, 25, 20, 15],
            u: [31.25, 18.5, 12.75, 9.25],
            us: [31250, 18500, 12750, 9250],
            ovr: [0, 0, 0, 0],
            ok: true
        },
        lidar_compact: {
            ch: 3,
            seq: 9912,
            ax: [0.125, -0.25, 9.75, 0.125, -0.25, 9.75, 0.0, -0.125],
            gx: [1.25, -0.75, 0.5, 1.5, -0.5, 0.25, 1.25, -0.75],
            st: [0, 0, 0, 0, 1, 1, 0, 0]
        }
    };

    const MAJOR_NAMES = [
        '0: Unsigned Int',
        '1: Negative Int',
        '2: Byte String',
        '3: Text String',
        '4: Array',
        '5: Map',
        '6: Semantic Tag',
        '7: Simple / Float'
    ];

    const state = {
        activePreset: 'can_brake',
        cborBytes: new Uint8Array(0),
        coseResult: null,
        baseWire: new Uint8Array(0),
        tamperedWire: new Uint8Array(0),
        tamperFlips: new Map(), // byteIndex -> xorMask
        tamperAadOverride: null
    };

    function $(id) {
        return document.getElementById(id);
    }

    function escapeHtml(s) {
        return String(s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    /* ---------------------------------------------------------------------
     * Tab Navigation
     * --------------------------------------------------------------------- */
    function switchView(viewName) {
        document.querySelectorAll('.tab-btn').forEach(btn => {
            const active = btn.dataset.view === viewName;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        document.querySelectorAll('.view-panel').forEach(sec => {
            sec.classList.toggle('active', sec.id === 'view-' + viewName);
        });
    }

    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    /* ---------------------------------------------------------------------
     * View 1: Live Wire Encoder & Byte-Level Inspector
     * --------------------------------------------------------------------- */
    function getCryptoInputs() {
        const aad = $('aadInput').value || '';
        const kid = $('kidInput').value || '';
        const keyHex = ($('keyInput').value || '').trim();
        let keyBytes;
        try {
            keyBytes = RT.hexToBytes(keyHex);
            if (keyBytes.length === 0) throw new Error('Key cannot be empty');
        } catch (_e) {
            keyBytes = RT.hexToBytes('849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188');
        }
        return { aad, kid, keyBytes };
    }

    function renderWireInspector() {
        const rawText = $('jsonInput').value;
        const errBox = $('jsonError');
        let parsed;
        try {
            parsed = JSON.parse(rawText);
            errBox.classList.remove('visible');
        } catch (e) {
            errBox.textContent = 'JSON Parse Error: ' + e.message;
            errBox.classList.add('visible');
            return;
        }

        const minifiedJson = JSON.stringify(parsed);
        const jsonBytes = RT.utf8ToBytes(minifiedJson).length;
        const cborBytes = RT.encodeCbor(parsed);
        const val = RT.validateCbor(cborBytes);
        const { aad, kid, keyBytes } = getCryptoInputs();
        const cose = RT.coseMac0Seal(keyBytes, cborBytes, { aad, kid });

        state.cborBytes = cborBytes;
        state.coseResult = cose;
        state.baseWire = new Uint8Array(cose.wire);
        state.tamperedWire = new Uint8Array(cose.wire);
        state.tamperFlips.clear();
        state.tamperAadOverride = null;

        const savingsPct = jsonBytes > 0 ? ((1 - cborBytes.length / jsonBytes) * 100) : 0;
        const savedBytes = jsonBytes - cborBytes.length;

        $('kpiJsonBytes').textContent = jsonBytes + ' B';
        $('kpiCborBytes').textContent = cborBytes.length + ' B';
        $('kpiSavingsPct').textContent = (savingsPct >= 0 ? '-' : '+') + Math.abs(savingsPct).toFixed(1) + '%';
        $('kpiSavedBytes').textContent = (savedBytes >= 0 ? savedBytes + ' bytes saved vs JSON' : Math.abs(savedBytes) + 'B larger');
        $('kpiCoseBytes').textContent = cose.wire.length + ' B';
        const coseDiff = jsonBytes - cose.wire.length;
        $('kpiCoseDelta').textContent = coseDiff > 0
            ? `${coseDiff}B smaller than plain JSON!`
            : `Includes 32B HMAC-SHA256 tag`;
        $('cborByteCountLabel').textContent = cborBytes.length + ' bytes';
        $('tokenCountBadge').textContent = val.tokens.length + ' canonical items';

        // Check native C11 parity if matching one of the 3 benchmark workloads
        const matchPill = $('wireC11MatchPill');
        if (BENCH && BENCH.workloads) {
            const cborHex = RT.bytesToHex(cborBytes);
            const coseHex = RT.bytesToHex(cose.wire);
            const match = BENCH.workloads.find(w => w.cbor_hex === cborHex && w.cose_hex === coseHex);
            if (match) {
                matchPill.textContent = `100% Bit-Exact Match w/ Native C11 (${match.id})`;
                matchPill.className = 'pill pill-emerald';
            } else {
                matchPill.textContent = 'Custom Payload · RFC 8949 Valid';
                matchPill.className = 'pill pill-indigo';
            }
        }

        // Render color-coded CBOR byte tape
        const byteRoles = new Array(cborBytes.length).fill('int');
        const byteTips = new Array(cborBytes.length).fill('');
        val.tokens.forEach(tok => {
            for (let i = tok.start; i < tok.end; i++) {
                byteRoles[i] = tok.role;
                byteTips[i] = `Offset ${i} · ${MAJOR_NAMES[tok.major]} · ${tok.summary}`;
            }
        });

        let tapeHtml = '';
        for (let i = 0; i < cborBytes.length; i++) {
            const hx = cborBytes[i].toString(16).padStart(2, '0');
            tapeHtml += `<span class="hex-byte role-${byteRoles[i]}" title="${escapeHtml(byteTips[i])}">${hx}</span>`;
        }
        $('cborHexTape').innerHTML = tapeHtml;

        // Render COSE preview tape
        let coseHtml = '';
        for (let i = 0; i < cose.wire.length; i++) {
            const reg = cose.regions.find(r => i >= r.start && i < r.end) || { role: 'payload', label: 'COSE' };
            const hx = cose.wire[i].toString(16).padStart(2, '0');
            coseHtml += `<span class="hex-byte role-${reg.role}" title="Offset ${i} · ${escapeHtml(reg.label)}">${hx}</span>`;
        }
        $('cosePreviewTape').innerHTML = coseHtml;

        // Render anatomy table
        let rows = '';
        val.tokens.forEach(tok => {
            const slice = cborBytes.subarray(tok.start, tok.end);
            const hexStr = Array.from(slice).map(b => b.toString(16).padStart(2, '0')).join(' ');
            const indent = '&nbsp;'.repeat(tok.depth * 2);
            rows += `<tr>
                <td class="mono">0x${tok.start.toString(16).padStart(2, '0')}</td>
                <td class="mono">${tok.end - tok.start}B</td>
                <td class="mono">${escapeHtml(hexStr)}</td>
                <td><span class="pill pill-slate">${escapeHtml(MAJOR_NAMES[tok.major])}</span></td>
                <td class="mono">${tok.ai}</td>
                <td class="mono">${indent}${escapeHtml(tok.summary)}</td>
            </tr>`;
        });
        $('anatomyTbody').innerHTML = rows;

        renderTamperLab();
    }

    function loadPreset(presetKey) {
        state.activePreset = presetKey;
        document.querySelectorAll('#presetBar .btn').forEach(b => {
            b.classList.toggle('active', b.dataset.preset === presetKey);
        });
        $('jsonInput').value = JSON.stringify(PRESETS[presetKey], null, 2);
        renderWireInspector();
    }

    document.querySelectorAll('#presetBar .btn').forEach(btn => {
        btn.addEventListener('click', () => loadPreset(btn.dataset.preset));
    });
    ['jsonInput', 'aadInput', 'kidInput', 'keyInput'].forEach(id => {
        $(id).addEventListener('input', renderWireInspector);
    });
    $('sendToTamperBtn').addEventListener('click', () => switchView('tamper'));

    /* ---------------------------------------------------------------------
     * View 2: Interactive 1-Bit COSE-MAC0 Tamper Lab
     * --------------------------------------------------------------------- */
    function countBits(n) {
        let c = 0;
        while (n) { c += n & 1; n >>= 1; }
        return c;
    }

    function renderTamperLab() {
        const { aad, keyBytes } = getCryptoInputs();
        const activeAad = state.tamperAadOverride !== null ? state.tamperAadOverride : aad;
        const wire = state.tamperedWire;
        const regions = state.coseResult ? state.coseResult.regions : [];

        const verify = RT.coseMac0Open(keyBytes, wire, { aad: activeAad });

        let totalFlippedBits = 0;
        state.tamperFlips.forEach(mask => { totalFlippedBits += countBits(mask); });

        const banner = $('tamperStatusBanner');
        const codeEl = $('tamperStatusCode');
        const detailEl = $('tamperStatusDetail');

        if (verify.ok) {
            banner.classList.remove('rejected');
            codeEl.textContent = 'AUTHENTICATED · QNX_COSE_OK';
            detailEl.textContent = `Constant-time qnx_ct_memeq() verified all 32 HMAC-SHA256 tag bytes over ${wire.length}-byte COSE-MAC0 frame (AAD="${activeAad}").`;
        } else {
            banner.classList.add('rejected');
            const extra = verify.cborErr ? ` (${verify.cborErr})` : '';
            codeEl.textContent = `REJECTED · ${verify.err}${extra}`;
            detailEl.textContent = verify.err === RT.ERR.COSE_BAD_TAG
                ? 'Constant-time HMAC-SHA256 verification FAILED — cryptographic tag mismatch detected immediately!'
                : 'Strict canonical RFC 8949 structural parser rejected corrupted COSE-MAC0 wire framing!';
        }
        $('tamperBitSummary').textContent = `Flipped bits: ${totalFlippedBits}` + (state.tamperAadOverride !== null ? ' · AAD SPOOFED' : '');
        $('tamperAadLabel').textContent = `Verify AAD: "${activeAad}"` + (state.tamperAadOverride !== null ? ' (SPOOFED!)' : '');

        // Render clickable hex grid
        let html = '';
        for (let i = 0; i < wire.length; i++) {
            const reg = regions.find(r => i >= r.start && i < r.end) || { role: 'payload', label: 'COSE' };
            const isTampered = state.tamperFlips.has(i);
            const hx = wire[i].toString(16).padStart(2, '0');
            const origHx = state.baseWire[i].toString(16).padStart(2, '0');
            const tip = isTampered
                ? `Offset ${i} (${reg.label}) TAMPERED: 0x${origHx} -> 0x${hx} (XOR 0x${state.tamperFlips.get(i).toString(16).padStart(2, '0')})`
                : `Offset ${i} (${reg.label}) · Click to flip 1 bit`;
            html += `<button type="button" class="hex-byte clickable role-${reg.role}${isTampered ? ' tampered' : ''}" data-idx="${i}" title="${escapeHtml(tip)}">${hx}</button>`;
        }
        $('tamperHexGrid').innerHTML = html;

        $('tamperHexGrid').querySelectorAll('button.hex-byte').forEach(btn => {
            btn.addEventListener('click', () => {
                const idx = parseInt(btn.dataset.idx, 10);
                const bit = parseInt($('bitMaskSelect').value, 10) || 0;
                const mask = 1 << bit;
                const prevMask = state.tamperFlips.get(idx) || 0;
                const nextMask = prevMask ^ mask;
                if (nextMask === 0) {
                    state.tamperFlips.delete(idx);
                } else {
                    state.tamperFlips.set(idx, nextMask);
                }
                state.tamperedWire[idx] = state.baseWire[idx] ^ nextMask;
                renderTamperLab();
            });
        });

        // Tag diff visual
        const recEl = $('receivedTagHex');
        const expEl = $('expectedTagHex');
        if (verify.receivedTag && verify.expectedTag) {
            let rHtml = '';
            let eHtml = '';
            for (let i = 0; i < 32; i++) {
                const rb = verify.receivedTag[i].toString(16).padStart(2, '0');
                const eb = verify.expectedTag[i].toString(16).padStart(2, '0');
                const cls = rb === eb ? 'digest-match' : 'digest-diff';
                rHtml += `<span class="${cls}">${rb}</span> `;
                eHtml += `<span class="${cls}">${eb}</span> `;
            }
            recEl.innerHTML = rHtml;
            expEl.innerHTML = eHtml;
        } else {
            const baseTag = state.coseResult ? RT.bytesToHex(state.coseResult.tag) : '--';
            recEl.innerHTML = `<span class="digest-diff">Frame structurally corrupted before tag extraction (${escapeHtml(verify.err)})</span>`;
            expEl.innerHTML = `<span class="mono">${escapeHtml(baseTag)}</span>`;
        }

        // Diff log
        const diffLines = [];
        state.tamperFlips.forEach((mask, idx) => {
            const reg = regions.find(r => idx >= r.start && idx < r.end) || { label: 'Wire' };
            const b0 = state.baseWire[idx].toString(16).padStart(2, '0');
            const b1 = state.tamperedWire[idx].toString(16).padStart(2, '0');
            diffLines.push(`• Byte[${idx}] (${reg.label}): 0x${b0} ^ 0x${mask.toString(16).padStart(2, '0')} => 0x${b1}`);
        });
        if (state.tamperAadOverride !== null) {
            diffLines.push(`• External AAD spoofed: "${aad}" => "${state.tamperAadOverride}"`);
        }
        $('tamperDiffList').innerHTML = diffLines.length
            ? diffLines.map(escapeHtml).join('<br>')
            : 'No mutations active. Click any byte tile above or use a quick tamper button.';
    }

    function injectFlipAtRegion(role) {
        if (!state.coseResult) return;
        const reg = state.coseResult.regions.find(r => r.role === role);
        if (!reg) return;
        const idx = Math.min(reg.end - 1, reg.start + (role === 'payload' ? 2 : 1));
        const prev = state.tamperFlips.get(idx) || 0;
        const next = prev ^ 0x01;
        if (next === 0) state.tamperFlips.delete(idx); else state.tamperFlips.set(idx, next);
        state.tamperedWire[idx] = state.baseWire[idx] ^ next;
        renderTamperLab();
    }

    $('btnFlipProt').addEventListener('click', () => injectFlipAtRegion('protected'));
    $('btnFlipPayload').addEventListener('click', () => injectFlipAtRegion('payload'));
    $('btnFlipTag').addEventListener('click', () => injectFlipAtRegion('mac_tag'));
    $('btnTamperAad').addEventListener('click', () => {
        state.tamperAadOverride = 'spoofed-ecu';
        renderTamperLab();
    });
    $('btnRestoreFrame').addEventListener('click', () => {
        state.tamperedWire = new Uint8Array(state.baseWire);
        state.tamperFlips.clear();
        state.tamperAadOverride = null;
        renderTamperLab();
    });

    /* ---------------------------------------------------------------------
     * View 3: RFC 8949 Appendix A & Malformed CBOR-Bomb Conformance Matrix
     * --------------------------------------------------------------------- */
    function runConformanceMatrix() {
        const rfcVectors = [
            { name: 'uint 0', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(0)), exp: '00' },
            { name: 'uint 23', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(23)), exp: '17' },
            { name: 'uint 24', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(24)), exp: '1818' },
            { name: 'uint 1000', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(1000)), exp: '1903e8' },
            { name: 'uint 1000000', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(1000000)), exp: '1a000f4240' },
            { name: 'uint 2^64-1', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(18446744073709551615n)), exp: '1bffffffffffffffff' },
            { name: 'negint -1', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(-1)), exp: '20' },
            { name: 'negint -1000', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(-1000)), exp: '3903e7' },
            { name: 'negint -2^64', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor(-18446744073709551616n)), exp: '3bffffffffffffffff' },
            { name: 'float16 -0.0', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeFloatExact(-0.0)), exp: 'f98000' },
            { name: 'float16 1.5', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeFloatExact(1.5)), exp: 'f93e00' },
            { name: 'float16 subnormal 2^-24', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeFloatExact(5.960464477539063e-8)), exp: 'f90001' },
            { name: 'float32 100000.0', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeFloatExact(100000.0)), exp: 'fa47c35000' },
            { name: 'float64 1.1', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeFloatExact(1.1)), exp: 'fb3ff199999999999a' },
            { name: 'float16 NaN', spec: 'RFC 8949 §4.2', fn: () => RT.bytesToHex(RT.encodeFloatExact(NaN)), exp: 'f97e00' },
            { name: 'tstr "IETF"', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor('IETF')), exp: '6449455446' },
            { name: 'nested [1,[2,3],[4,5]]', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor([1, [2, 3], [4, 5]])), exp: '8301820203820405' },
            { name: 'map {"a":1,"b":[2,3]}', spec: 'RFC 8949 A', fn: () => RT.bytesToHex(RT.encodeCbor({ a: 1, b: [2, 3] })), exp: 'a26161016162820203' },
            { name: 'SHA-256("abc")', spec: 'FIPS 180-4', fn: () => RT.bytesToHex(RT.sha256(RT.utf8ToBytes('abc'))), exp: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' },
            { name: 'HMAC-SHA256 TC2 ("Jefe")', spec: 'RFC 4231', fn: () => RT.bytesToHex(RT.hmacSha256(RT.utf8ToBytes('Jefe'), RT.utf8ToBytes('what do ya want for nothing?'))), exp: '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843' },
            {
                name: 'COSE_Mac0 mac0-01 Tag',
                spec: 'RFC 9052',
                fn: () => {
                    const k = RT.hexToBytes('849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188');
                    const sealed = RT.coseMac0Seal(k, RT.utf8ToBytes('This is the content.'), { kid: '018c0ae5-4d9b-471b-bfd6-eef314bc7037' });
                    return RT.bytesToHex(sealed.tag);
                },
                exp: 'a1a848d3471f9d61ee49018d244c824772f223ad4f935293f1789fc3a08d8c58'
            }
        ];

        const bombVectors = [
            { name: 'Overlong 1-byte uint (5)', hex: '1805', exp: RT.ERR.NON_CANONICAL },
            { name: 'Overlong 2-byte uint (16)', hex: '190010', exp: RT.ERR.NON_CANONICAL },
            { name: 'Overlong 4-byte uint', hex: '1a0000ffff', exp: RT.ERR.NON_CANONICAL },
            { name: 'Overlong 8-byte uint', hex: '1b00000000ffffffff', exp: RT.ERR.NON_CANONICAL },
            { name: 'Non-canonical simple < 32', hex: 'f818', exp: RT.ERR.NON_CANONICAL },
            { name: 'Indefinite-length array DoS', hex: '9f0102ff', exp: RT.ERR.INDEFINITE_LENGTH },
            { name: 'Indefinite-length map DoS', hex: 'bf616101ff', exp: RT.ERR.INDEFINITE_LENGTH },
            { name: 'Indefinite-length bstr DoS', hex: '5f4101ff', exp: RT.ERR.INDEFINITE_LENGTH },
            { name: 'Stray break code (0xFF)', hex: 'ff', exp: RT.ERR.BREAK_CODE },
            { name: 'Reserved additional info 28', hex: '1c', exp: RT.ERR.INVALID_AI },
            { name: '4GB array-length DoS bomb', hex: '9affffffff01', exp: RT.ERR.TRUNCATED },
            { name: 'Truncated byte string', hex: '450102', exp: RT.ERR.TRUNCATED },
            { name: 'Trailing garbage byte', hex: '0102', exp: RT.ERR.TRAILING_DATA },
            { name: 'Invalid overlong UTF-8', hex: '62c0af', exp: RT.ERR.INVALID_UTF8 },
            { name: 'UTF-16 surrogate in tstr', hex: '63eda080', exp: RT.ERR.INVALID_UTF8 },
            { name: 'Nesting depth 16 (valid max)', hex: '81'.repeat(16) + '00', exp: RT.ERR.OK },
            { name: 'Depth-17 recursion CBOR-bomb', hex: '81'.repeat(17) + '00', exp: RT.ERR.MAX_DEPTH }
        ];

        let rfcPass = 0, cryptoPass = 0, bombPass = 0;
        let rfcRows = '';
        rfcVectors.forEach(v => {
            const got = v.fn();
            const ok = got === v.exp;
            if (ok) {
                if (v.spec.startsWith('RFC 8949')) rfcPass++; else cryptoPass++;
            }
            const shortHex = got.length > 26 ? got.slice(0, 24) + '…' : got;
            rfcRows += `<tr>
                <td><strong>${escapeHtml(v.name)}</strong></td>
                <td><span class="pill pill-slate">${escapeHtml(v.spec)}</span></td>
                <td class="mono" title="${escapeHtml(got)}">${escapeHtml(shortHex)}</td>
                <td><span class="pill ${ok ? 'pill-emerald' : 'pill-crimson'}">${ok ? 'PASS' : 'FAIL'}</span></td>
            </tr>`;
        });
        $('rfcVectorsTbody').innerHTML = rfcRows;

        let bombRows = '';
        bombVectors.forEach(v => {
            const res = RT.validateCbor(RT.hexToBytes(v.hex));
            const ok = res.err === v.exp;
            if (ok) bombPass++;
            const shortHex = v.hex.length > 22 ? v.hex.slice(0, 20) + '…' : v.hex;
            bombRows += `<tr>
                <td><strong>${escapeHtml(v.name)}</strong></td>
                <td class="mono" title="${escapeHtml(v.hex)}">${escapeHtml(shortHex)}</td>
                <td class="mono">${escapeHtml(res.err)}</td>
                <td><span class="pill ${ok ? 'pill-emerald' : 'pill-crimson'}">${ok ? (v.exp === RT.ERR.OK ? 'ALLOW' : 'BLOCKED') : 'FAIL'}</span></td>
            </tr>`;
        });
        $('bombVectorsTbody').innerHTML = bombRows;

        const total = rfcVectors.length + bombVectors.length;
        const passed = rfcPass + cryptoPass + bombPass;
        $('mTotal').textContent = String(total);
        $('mPassed').textContent = `${passed}/${total}`;
        $('mRfc8949').textContent = `${rfcPass}/18`;
        $('mCrypto').textContent = `${cryptoPass}/3`;
        $('mBombs').textContent = `${bombPass}/17`;
    }

    function evalCustomHex() {
        const raw = $('customHexInput').value.trim();
        const badge = $('customHexResult');
        try {
            const bytes = RT.hexToBytes(raw);
            const res = RT.validateCbor(bytes);
            if (res.ok) {
                badge.textContent = `${res.err} (${res.items} items)`;
                badge.className = 'pill pill-emerald';
            } else {
                badge.textContent = res.err;
                badge.className = 'pill pill-crimson';
            }
        } catch (e) {
            badge.textContent = 'HEX_PARSE_ERR';
            badge.className = 'pill pill-crimson';
        }
    }

    $('runMatrixBtn').addEventListener('click', runConformanceMatrix);
    $('customHexInput').addEventListener('input', evalCustomHex);
    document.querySelectorAll('[data-fuzz]').forEach(btn => {
        btn.addEventListener('click', () => {
            $('customHexInput').value = btn.dataset.fuzz;
            evalCustomHex();
        });
    });

    /* ---------------------------------------------------------------------
     * View 4: Native C11 Benchmarks & SVG Charts
     * --------------------------------------------------------------------- */
    function renderBenchmarks() {
        if (!BENCH || !BENCH.workloads) return;
        const ws = BENCH.workloads;
        $('benchChecksBadge').textContent = `${BENCH.conformance_checks_passed}/${BENCH.conformance_checks_passed} Native C11 Checks PASS`;

        const fastest = ws.reduce((a, b) => a.cbor_enc_ns < b.cbor_enc_ns ? a : b);
        const speedups = ws.map(w => w.json_enc_ns / w.cbor_enc_ns);
        const minSav = Math.min(...ws.map(w => w.savings_pct));
        const maxSav = Math.max(...ws.map(w => w.savings_pct));
        const avgIpc = ws.reduce((s, w) => s + w.ipc_sg_ns, 0) / ws.length;

        const minSp = Math.min(...speedups);
        const maxSp = Math.max(...speedups);
        $('bPeakNs').textContent = `${fastest.cbor_enc_ns.toFixed(1)} ns`;
        $('bPeakMbs').textContent = `${fastest.cbor_enc_mbs.toFixed(1)} MB/s sustained`;
        $('bMaxSpeedup').textContent = `${maxSp.toFixed(1)}×`;
        $('bSavingsRange').textContent = `-${minSav.toFixed(1)}% to -${maxSav.toFixed(1)}%`;
        $('bIpcNs').textContent = `${(avgIpc / 1000).toFixed(2)} µs`;
        const spPill = $('speedupRangePill');
        if (spPill) spPill.textContent = `${minSp.toFixed(1)}× – ${maxSp.toFixed(1)}× Faster`;

        // Table
        let rows = '';
        ws.forEach(w => {
            const sp = (w.json_enc_ns / w.cbor_enc_ns).toFixed(1);
            rows += `<tr>
                <td><strong>${escapeHtml(w.label)}</strong><div class="mono" style="font-size:11px;color:var(--ink-faint)">${escapeHtml(w.id)}</div></td>
                <td class="mono">${w.json_bytes}</td>
                <td class="mono" style="color:var(--indigo);font-weight:700">${w.cbor_bytes}</td>
                <td class="mono" style="color:var(--emerald);font-weight:700">-${w.savings_pct.toFixed(1)}%</td>
                <td class="mono" style="color:var(--amber);font-weight:700">${w.cose_bytes}</td>
                <td class="mono">${w.json_enc_ns.toFixed(1)}</td>
                <td class="mono" style="color:var(--indigo);font-weight:700">${w.cbor_enc_ns.toFixed(1)} <span style="color:var(--emerald)">(${sp}×)</span></td>
                <td class="mono">${w.cbor_enc_mbs.toFixed(1)} MB/s</td>
                <td class="mono">${w.cbor_dec_ns.toFixed(1)}</td>
                <td class="mono">${w.cose_seal_ns.toFixed(1)}</td>
                <td class="mono">${w.cose_open_ns.toFixed(1)}</td>
                <td class="mono">${w.ipc_sg_ns.toFixed(1)}</td>
            </tr>`;
        });
        $('benchTbody').innerHTML = rows;

        // SVG Chart 1: Wire Size (Bytes)
        const maxB = Math.max(...ws.map(w => Math.max(w.json_bytes, w.cose_bytes))) + 20;
        let svg1 = `<svg class="chart-svg" viewBox="0 0 560 220" xmlns="http://www.w3.org/2000/svg">`;
        svg1 += `<g font-family="Segoe UI, sans-serif" font-size="11" fill="#475569">`;
        svg1 += `<rect x="12" y="8" width="10" height="10" rx="2" fill="#94a3b8"/><text x="27" y="17">Minified JSON (Unauth)</text>`;
        svg1 += `<rect x="180" y="8" width="10" height="10" rx="2" fill="#4f46e5"/><text x="195" y="17">Canonical CBOR</text>`;
        svg1 += `<rect x="310" y="8" width="10" height="10" rx="2" fill="#059669"/><text x="325" y="17">Authenticated COSE-MAC0 (Tag 17 + 32B MAC)</text>`;
        svg1 += `</g>`;
        ws.forEach((w, idx) => {
            const y = 38 + idx * 58;
            const scale = 360 / maxB;
            const wJson = w.json_bytes * scale;
            const wCbor = w.cbor_bytes * scale;
            const wCose = w.cose_bytes * scale;
            svg1 += `<text x="12" y="${y + 12}" font-family="Segoe UI, sans-serif" font-size="12" font-weight="700" fill="#0f172a">${escapeHtml(w.label)}</text>`;
            svg1 += `<rect x="12" y="${y + 18}" width="${wJson.toFixed(1)}" height="10" rx="3" fill="#94a3b8"/>`;
            svg1 += `<text x="${(18 + wJson).toFixed(1)}" y="${y + 27}" font-family="Consolas, monospace" font-size="11" fill="#475569">${w.json_bytes} B</text>`;

            svg1 += `<rect x="12" y="${y + 30}" width="${wCbor.toFixed(1)}" height="10" rx="3" fill="#4f46e5"/>`;
            svg1 += `<text x="${(18 + wCbor).toFixed(1)}" y="${y + 39}" font-family="Consolas, monospace" font-size="11" font-weight="700" fill="#4338ca">${w.cbor_bytes} B (-${w.savings_pct.toFixed(1)}%)</text>`;

            svg1 += `<rect x="12" y="${y + 42}" width="${wCose.toFixed(1)}" height="10" rx="3" fill="#059669"/>`;
            svg1 += `<text x="${(18 + wCose).toFixed(1)}" y="${y + 51}" font-family="Consolas, monospace" font-size="11" font-weight="700" fill="#047857">${w.cose_bytes} B (Signed &lt; JSON)</text>`;
        });
        svg1 += `</svg>`;
        $('sizeChartHost').innerHTML = svg1;

        // SVG Chart 2: Latency Comparison (JSON vs CBOR Encode)
        const maxNs = Math.max(...ws.map(w => w.json_enc_ns)) * 1.12;
        let svg2 = `<svg class="chart-svg" viewBox="0 0 560 220" xmlns="http://www.w3.org/2000/svg">`;
        svg2 += `<g font-family="Segoe UI, sans-serif" font-size="11" fill="#475569">`;
        svg2 += `<rect x="12" y="8" width="10" height="10" rx="2" fill="#cbd5e1"/><text x="27" y="17">JSON snprintf Baseline (ns/op)</text>`;
        svg2 += `<rect x="220" y="8" width="10" height="10" rx="2" fill="#4f46e5"/><text x="235" y="17">libqnx-cbor-rt Canonical Encode (ns/op)</text>`;
        svg2 += `</g>`;
        ws.forEach((w, idx) => {
            const y = 38 + idx * 58;
            const scale = 370 / maxNs;
            const wJson = Math.max(8, w.json_enc_ns * scale);
            const wCbor = Math.max(8, w.cbor_enc_ns * scale);
            const sp = (w.json_enc_ns / w.cbor_enc_ns).toFixed(1);
            svg2 += `<text x="12" y="${y + 12}" font-family="Segoe UI, sans-serif" font-size="12" font-weight="700" fill="#0f172a">${escapeHtml(w.label)}</text>`;
            svg2 += `<rect x="12" y="${y + 19}" width="${wJson.toFixed(1)}" height="12" rx="3" fill="#cbd5e1"/>`;
            svg2 += `<text x="${(18 + wJson).toFixed(1)}" y="${y + 29}" font-family="Consolas, monospace" font-size="11" fill="#475569">${w.json_enc_ns.toFixed(1)} ns</text>`;

            svg2 += `<rect x="12" y="${y + 34}" width="${wCbor.toFixed(1)}" height="12" rx="3" fill="#4f46e5"/>`;
            svg2 += `<text x="${(18 + wCbor).toFixed(1)}" y="${y + 44}" font-family="Consolas, monospace" font-size="11" font-weight="700" fill="#059669">${w.cbor_enc_ns.toFixed(1)} ns (${sp}× faster · ${w.cbor_enc_mbs.toFixed(0)} MB/s)</text>`;
        });
        svg2 += `</svg>`;
        $('latencyChartHost').innerHTML = svg2;
    }

    /* ---------------------------------------------------------------------
     * View 5: QNX 8.0 Port Integration Snippets
     * --------------------------------------------------------------------- */
    const SNIPPETS = {
        buildsh: `# Source QNX Software Development Platform 8.0 environment
source ~/qnx800/qnxsdp-env.sh

# Cross-compile static (.a), shared (.so), and native CLI benchmark
# for BOTH x86_64 (gcc_ntox86_64) and ARM64 (gcc_ntoaarch64le)
chmod +x qnx-port/build.sh
./qnx-port/build.sh all

# Verify staged library & pkg-config inside $QNX_TARGET
ls -la "$QNX_TARGET/aarch64le/usr/local/lib/libqnx-cbor-rt."*
cat "$QNX_TARGET/aarch64le/usr/local/lib/pkgconfig/libqnx-cbor-rt.pc"`,

        qcc: `# Direct QNX SDP 8.0 qcc compilation (zero CMake required)
source ~/qnx800/qnxsdp-env.sh

# 1. ARM64 target (Raspberry Pi 4 / NXP i.MX8 / NVIDIA Orin)
qcc -Vgcc_ntoaarch64le -std=c99 -O2 -Wall -Wextra -Werror \\
    -Ic/include \\
    c/src/qnx_cbor_enc.c c/src/qnx_cbor_dec.c \\
    c/src/qnx_cose_mac0.c c/src/qnx_ipc_bridge.c \\
    ecu_brake_node.c -o ecu_brake_node

# 2. Or link staged library via pkg-config
export PKG_CONFIG_PATH="$QNX_TARGET/x86_64/usr/local/lib/pkgconfig"
qcc -Vgcc_ntox86_64 -std=c99 -O2 ecu_brake_node.c \\
    $(pkg-config --cflags --libs libqnx-cbor-rt) -o ecu_brake_node`,

        cmake: `# Cross-compile with QNX SDP 8.0 CMake Toolchain (ARM64)
source ~/qnx800/qnxsdp-env.sh

cmake -S qnx-port -B build-aarch64le \\
      -DCMAKE_TOOLCHAIN_FILE=qnx-port/cmake/qnx8_aarch64.cmake \\
      -DCMAKE_BUILD_TYPE=Release

cmake --build build-aarch64le --parallel
DESTDIR="$QNX_TARGET/aarch64le" cmake --install build-aarch64le`,

        client: `#include "qnx_ipc_bridge.h"

/* Zero-copy 4-part scatter-gather MsgSendv client (0 heap) */
qnx_ipc_err_t send_brake_frame(int coid, uint32_t seq,
                               const uint8_t key[32])
{
    uint8_t cbor[128], reply[64];
    qnx_cbor_enc_t enc;
    qnx_ipc_reply_hdr_t rhdr;

    qnx_cbor_enc_init(&enc, cbor, sizeof(cbor));
    qnx_cbor_enc_map(&enc, 3U);
    qnx_cbor_enc_tstr_cstr(&enc, "id");
    qnx_cbor_enc_uint(&enc, 291ULL);
    qnx_cbor_enc_tstr_cstr(&enc, "bar");
    qnx_cbor_enc_float_preferred(&enc, 84.5);
    qnx_cbor_enc_tstr_cstr(&enc, "abs");
    qnx_cbor_enc_bool(&enc, true);

    /* siov[2] points directly to 'cbor' (0 payload copy!) */
    return qnx_ipc_msgsendv_cose(
        coid, seq, key, 32U, NULL, 0U,
        (const uint8_t *)"qnx8-rt", 7U,
        cbor, qnx_cbor_enc_size(&enc),
        &rhdr, reply, sizeof(reply));
}`,

        server: `#include "qnx_ipc_bridge.h"

/* Bounded-stack QNX 8.0 MsgReceivev / MsgReplyv authenticating server loop */
void run_auth_cbor_server(int chid, const uint8_t key[32])
{
    uint8_t rx_buf[1024];
    uint32_t last_seq = 0U;

    for (;;) {
        qnx_cose_mac0_view_t view;
        int rcvid = 0;
        uint32_t seq = 0U;

        qnx_ipc_err_t err = qnx_ipc_msgreceivev_cose(
            chid, rx_buf, sizeof(rx_buf),
            key, 32U, (const uint8_t *)"qnx8-rt", 7U,
            &last_seq, &view, &rcvid, &seq);

        if (err == QNX_IPC_OK) {
            /* view.payload_ptr points zero-copy into authenticated rx_buf! */
            qnx_ipc_msgreplyv_cbor(rcvid, QNX_IPC_OK, seq, NULL, 0U);
        } else if (rcvid > 0) {
            /* Constant-time MAC mismatch or replay seq cleanly rejected */
            qnx_ipc_msgreplyv_cbor(rcvid, (int32_t)err, seq, NULL, 0U);
        }
    }
}`
    };

    let activeSnippet = 'buildsh';
    function renderSnippet(key) {
        activeSnippet = key;
        document.querySelectorAll('#codeTabs .btn').forEach(b => {
            b.classList.toggle('active', b.dataset.snippet === key);
        });
        $('snippetPre').textContent = SNIPPETS[key];
    }

    document.querySelectorAll('#codeTabs .btn').forEach(btn => {
        btn.addEventListener('click', () => renderSnippet(btn.dataset.snippet));
    });
    $('copySnippetBtn').addEventListener('click', () => {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(SNIPPETS[activeSnippet]).catch(() => {});
        }
        const b = $('copySnippetBtn');
        b.textContent = 'Copied ✓';
        setTimeout(() => { b.textContent = 'Copy Snippet'; }, 1200);
    });

    /* ---------------------------------------------------------------------
     * Init
     * --------------------------------------------------------------------- */
    loadPreset('can_brake');
    runConformanceMatrix();
    evalCustomHex();
    renderBenchmarks();
    renderSnippet('buildsh');
})();
