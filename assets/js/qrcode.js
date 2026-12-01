/*!
 * FG Shield – lokaler QR-Code-Generator (Byte-Modus, Fehlerkorrektur M, Version 1–20).
 * Algorithmus nach ISO/IEC 18004. Das TOTP-Secret verlässt den Browser nicht.
 */
(function (root) {
	'use strict';

	// Index = Version. Fehlerkorrektur-Stufe M.
	var ECC_PER_BLOCK = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26];
	var NUM_BLOCKS = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16];
	var MAX_VERSION = 20;
	var FORMAT_BITS_M = 0;

	function rawModules(ver) {
		var r = (16 * ver + 128) * ver + 64;
		if (ver >= 2) {
			var n = Math.floor(ver / 7) + 2;
			r -= (25 * n - 10) * n - 55;
			if (ver >= 7) { r -= 36; }
		}
		return r;
	}

	function dataCodewords(ver) {
		return Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ver] * NUM_BLOCKS[ver];
	}

	function gfMul(x, y) {
		var z = 0;
		for (var i = 7; i >= 0; i--) {
			z = (z << 1) ^ ((z >>> 7) * 0x11d);
			z ^= ((y >>> i) & 1) * x;
		}
		return z & 0xff;
	}

	function rsDivisor(degree) {
		var res = [];
		for (var i = 0; i < degree - 1; i++) { res.push(0); }
		res.push(1);
		var root = 1;
		for (i = 0; i < degree; i++) {
			for (var j = 0; j < res.length; j++) {
				res[j] = gfMul(res[j], root);
				if (j + 1 < res.length) { res[j] ^= res[j + 1]; }
			}
			root = gfMul(root, 0x02);
		}
		return res;
	}

	function rsRemainder(data, divisor) {
		var res = divisor.map(function () { return 0; });
		data.forEach(function (b) {
			var factor = b ^ res.shift();
			res.push(0);
			divisor.forEach(function (coef, i) { res[i] ^= gfMul(coef, factor); });
		});
		return res;
	}

	function utf8(text) {
		var out = [];
		var s = unescape(encodeURIComponent(text));
		for (var i = 0; i < s.length; i++) { out.push(s.charCodeAt(i)); }
		return out;
	}

	function encode(text) {
		var bytes = utf8(text);
		var ver;
		for (ver = 1; ver <= MAX_VERSION; ver++) {
			var ccBits = ver <= 9 ? 8 : 16;
			if (4 + ccBits + bytes.length * 8 <= dataCodewords(ver) * 8) { break; }
		}
		if (ver > MAX_VERSION) { throw new Error('Text zu lang für QR-Code'); }

		var bits = [];
		function push(val, len) { for (var i = len - 1; i >= 0; i--) { bits.push((val >>> i) & 1); } }
		push(4, 4);
		push(bytes.length, ver <= 9 ? 8 : 16);
		bytes.forEach(function (b) { push(b, 8); });
		var cap = dataCodewords(ver) * 8;
		push(0, Math.min(4, cap - bits.length));
		push(0, (8 - bits.length % 8) % 8);
		for (var pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) { push(pad, 8); }

		var data = [];
		for (var i = 0; i < bits.length; i += 8) {
			var v = 0;
			for (var j = 0; j < 8; j++) { v = (v << 1) | bits[i + j]; }
			data.push(v);
		}

		// Blöcke + Fehlerkorrektur, verschränkt.
		var nb = NUM_BLOCKS[ver], eccLen = ECC_PER_BLOCK[ver];
		var raw = Math.floor(rawModules(ver) / 8);
		var nShort = nb - raw % nb;
		var shortLen = Math.floor(raw / nb);
		var div = rsDivisor(eccLen);
		var blocks = [], k = 0;
		for (i = 0; i < nb; i++) {
			var dat = data.slice(k, k + shortLen - eccLen + (i < nShort ? 0 : 1));
			k += dat.length;
			var ecc = rsRemainder(dat, div);
			if (i < nShort) { dat.push(0); }
			blocks.push(dat.concat(ecc));
		}
		var result = [];
		for (i = 0; i < blocks[0].length; i++) {
			for (j = 0; j < blocks.length; j++) {
				if (i !== shortLen - eccLen || j >= nShort) { result.push(blocks[j][i]); }
			}
		}
		return { version: ver, codewords: result };
	}

	function build(text) {
		var enc = encode(text);
		var ver = enc.version;
		var size = ver * 4 + 17;
		var m = [], fn = [];
		for (var y = 0; y < size; y++) {
			m.push(new Array(size).fill(false));
			fn.push(new Array(size).fill(false));
		}
		function setF(x, y, dark) { m[y][x] = dark; fn[y][x] = true; }
		function bit(x, i) { return ((x >>> i) & 1) !== 0; }

		// Timing.
		for (var i = 0; i < size; i++) { setF(6, i, i % 2 === 0); setF(i, 6, i % 2 === 0); }
		// Finder.
		[[3, 3], [size - 4, 3], [3, size - 4]].forEach(function (p) {
			for (var dy = -4; dy <= 4; dy++) {
				for (var dx = -4; dx <= 4; dx++) {
					var d = Math.max(Math.abs(dx), Math.abs(dy)), xx = p[0] + dx, yy = p[1] + dy;
					if (xx >= 0 && xx < size && yy >= 0 && yy < size) { setF(xx, yy, d !== 2 && d !== 4); }
				}
			}
		});
		// Alignment.
		var pos = [];
		if (ver > 1) {
			var n = Math.floor(ver / 7) + 2;
			var step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
			pos = [6];
			for (var p = size - 7; pos.length < n; p -= step) { pos.splice(1, 0, p); }
		}
		pos.forEach(function (ay, a) {
			pos.forEach(function (ax, b) {
				if ((a === 0 && b === 0) || (a === 0 && b === pos.length - 1) || (a === pos.length - 1 && b === 0)) { return; }
				for (var dy = -2; dy <= 2; dy++) {
					for (var dx = -2; dx <= 2; dx++) { setF(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1); }
				}
			});
		});

		function drawFormat(mask) {
			var data = FORMAT_BITS_M << 3 | mask, rem = data;
			for (var i = 0; i < 10; i++) { rem = (rem << 1) ^ ((rem >>> 9) * 0x537); }
			var bits = (data << 10 | rem) ^ 0x5412;
			for (i = 0; i <= 5; i++) { setF(8, i, bit(bits, i)); }
			setF(8, 7, bit(bits, 6));
			setF(8, 8, bit(bits, 7));
			setF(7, 8, bit(bits, 8));
			for (i = 9; i < 15; i++) { setF(14 - i, 8, bit(bits, i)); }
			for (i = 0; i < 8; i++) { setF(size - 1 - i, 8, bit(bits, i)); }
			for (i = 8; i < 15; i++) { setF(8, size - 15 + i, bit(bits, i)); }
			setF(8, size - 8, true);
		}
		drawFormat(0); // Platzhalter reservieren.

		if (ver >= 7) {
			var rem = ver;
			for (i = 0; i < 12; i++) { rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25); }
			var vbits = ver << 12 | rem;
			for (i = 0; i < 18; i++) {
				var b = bit(vbits, i), aa = size - 11 + i % 3, bb = Math.floor(i / 3);
				setF(aa, bb, b);
				setF(bb, aa, b);
			}
		}

		// Daten.
		var cw = enc.codewords, idx = 0;
		for (var right = size - 1; right >= 1; right -= 2) {
			if (right === 6) { right = 5; }
			for (var vert = 0; vert < size; vert++) {
				for (var j = 0; j < 2; j++) {
					var x = right - j;
					var up = ((right + 1) & 2) === 0;
					var yy = up ? size - 1 - vert : vert;
					if (!fn[yy][x] && idx < cw.length * 8) {
						m[yy][x] = bit(cw[idx >>> 3], 7 - (idx & 7));
						idx++;
					}
				}
			}
		}

		function applyMask(mask) {
			for (var y = 0; y < size; y++) {
				for (var x = 0; x < size; x++) {
					var inv;
					switch (mask) {
						case 0: inv = (x + y) % 2 === 0; break;
						case 1: inv = y % 2 === 0; break;
						case 2: inv = x % 3 === 0; break;
						case 3: inv = (x + y) % 3 === 0; break;
						case 4: inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
						case 5: inv = x * y % 2 + x * y % 3 === 0; break;
						case 6: inv = (x * y % 2 + x * y % 3) % 2 === 0; break;
						default: inv = ((x + y) % 2 + x * y % 3) % 2 === 0;
					}
					if (!fn[y][x] && inv) { m[y][x] = !m[y][x]; }
				}
			}
		}

		function penalty() {
			var score = 0, dark = 0, x, y, run, c;
			for (y = 0; y < size; y++) {
				for (var dir = 0; dir < 2; dir++) {
					run = 1;
					for (x = 1; x < size; x++) {
						var a = dir ? m[x][y] : m[y][x], b2 = dir ? m[x - 1][y] : m[y][x - 1];
						if (a === b2) { run++; if (run === 5) { score += 3; } else if (run > 5) { score++; } } else { run = 1; }
					}
					// Finder-ähnliche Muster 1:1:3:1:1 mit 4 hellen Modulen.
					var line = '';
					for (x = 0; x < size; x++) { line += (dir ? m[x][y] : m[y][x]) ? '1' : '0'; }
					line = '0000' + line + '0000';
					for (c = line.indexOf('10111010000'); c !== -1; c = line.indexOf('10111010000', c + 1)) { score += 40; }
					for (c = line.indexOf('00001011101'); c !== -1; c = line.indexOf('00001011101', c + 1)) { score += 40; }
				}
			}
			for (y = 0; y < size - 1; y++) {
				for (x = 0; x < size - 1; x++) {
					var v = m[y][x];
					if (v === m[y][x + 1] && v === m[y + 1][x] && v === m[y + 1][x + 1]) { score += 3; }
				}
			}
			for (y = 0; y < size; y++) { for (x = 0; x < size; x++) { if (m[y][x]) { dark++; } } }
			var total = size * size;
			score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
			return score;
		}

		var best = 0, bestScore = Infinity;
		for (var mask = 0; mask < 8; mask++) {
			applyMask(mask);
			drawFormat(mask);
			var s = penalty();
			if (s < bestScore) { bestScore = s; best = mask; }
			applyMask(mask); // Rückgängig (XOR).
		}
		applyMask(best);
		drawFormat(best);
		return m;
	}

	function svg(text, px) {
		var m = build(text), size = m.length, q = 4, dim = size + q * 2, d = '';
		for (var y = 0; y < size; y++) {
			for (var x = 0; x < size; x++) {
				if (m[y][x]) { d += 'M' + (x + q) + ',' + (y + q) + 'h1v1h-1z'; }
			}
		}
		px = px || 220;
		return '<svg xmlns="http://www.w3.org/2000/svg" width="' + px + '" height="' + px + '" viewBox="0 0 ' + dim + ' ' + dim + '" shape-rendering="crispEdges" role="img" aria-label="QR-Code"><rect width="100%" height="100%" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
	}

	var api = { matrix: build, svg: svg };
	if (typeof module !== 'undefined' && module.exports) { module.exports = api; } else { root.FGSQR = api; }
})(typeof window !== 'undefined' ? window : this);
