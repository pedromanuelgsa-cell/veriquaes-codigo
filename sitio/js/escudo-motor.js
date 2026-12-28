/* VeriQuaes · Escudo VQ, motor de análisis. Todo corre en el navegador: el archivo nunca sale del equipo.
   Mira el archivo por dentro sin ejecutarlo: tipo real por sus primeros bytes, trucos en el nombre, macros de Office
   (lee el proyecto VBA de verdad, no solo busca palabras), PDF con JavaScript o acciones automáticas, comprimidos
   con contraseña o con programas adentro, accesos directos y scripts que bajan cosas, apps de Android que piden
   permisos peligrosos o imitan billeteras cripto, HTML que arma descargas solo, y textos/firmas cripto peligrosas.
   Devuelve señales con código + datos; la página las traduce. Sin dependencias. También corre en Node (pruebas). */
(function (G) {
'use strict';
const MAXZIP = 25 * 1024 * 1024, MAXTOTAL = 120 * 1024 * 1024, MAXDEPTH = 2;
const td = new TextDecoder('latin1'), tu8 = new TextDecoder('utf-8', { fatal: false });
const lat = (b, a, z) => td.decode(b.subarray(a || 0, z === undefined ? b.length : z));
const u16 = (b, o) => b[o] | (b[o + 1] << 8), u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const startsWith = (b, arr, off) => arr.every((x, i) => b[(off || 0) + i] === x);
const ascii = s => [...s].map(c => c.charCodeAt(0));
const extOf = n => { const m = /\.([A-Za-z0-9]{1,12})$/.exec(n.trim()); return m ? m[1].toLowerCase() : ''; };
function idx(b, pat, from) { // búsqueda de bytes
  const p = typeof pat === 'string' ? ascii(pat) : pat, n = p.length, f = p[0];
  for (let i = from || 0, e = b.length - n; i <= e; i++) { if (b[i] !== f) continue; let k = 1; while (k < n && b[i + k] === p[k]) k++; if (k === n) return i; }
  return -1;
}
const utf16 = s => { const a = []; for (const c of s) a.push(c.charCodeAt(0), 0); return a; };

/* ---------- extensiones ---------- */
const EXE = ['exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'ps1', 'psm1', 'msi', 'msp', 'mst', 'hta', 'cpl', 'lnk', 'reg', 'jar', 'scf', 'inf', 'url', 'dll', 'sys', 'ocx', 'gadget', 'msc', 'application', 'appref-ms', 'xll', 'iqy', 'slk', 'settingcontent-ms', 'library-ms', 'searchconnector-ms', 'chm', 'appx', 'msix', 'appinstaller', 'ws', 'sct', 'xbap', 'diagcab', 'vb', 'wsc', 'command', 'app', 'sh', 'run', 'bin', 'elf', 'deb', 'rpm', 'apk', 'xapk', 'apks', 'ipa', 'dmg', 'pkg'];
const CONT = ['iso', 'img', 'vhd', 'vhdx'];
const MACRO = ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'xlsb', 'pptm', 'potm', 'ppam', 'ppsm', 'sldm'];
const ARCH = ['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'cab', 'arj', 'ace', 'xz', 'bz2', 'lzh', 'z', 'zipx'];
const HARMLESS = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp', 'rtf', 'txt', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'heic', 'tif', 'tiff', 'svg', 'mp3', 'mp4', 'mov', 'm4a', 'wav', 'ogg', 'avi', 'mkv', 'webm', 'flac', 'html', 'htm', 'xml', 'json', 'eml', 'msg', 'one', 'epub'];
/* tipo real → extensiones esperadas y si es "activo" (puede ejecutar algo) */
const TYPES = {
  pe: ['Programa de Windows (PE)', ['exe', 'dll', 'scr', 'sys', 'com', 'cpl', 'ocx', 'efi', 'mui', 'drv', 'ax', 'xll'], 1],
  elf: ['Programa de Linux/Android (ELF)', ['', 'so', 'elf', 'bin', 'run', 'o'], 1],
  macho: ['Programa de Mac (Mach-O)', ['', 'dylib', 'bundle', 'app'], 1],
  java: ['Clase Java', ['class'], 1],
  pdf: ['PDF', ['pdf', 'ai'], 0], zip: ['ZIP', ['zip', 'zipx'], 0], ooxml: ['Documento de Office', ['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'dotx', 'dotm', 'xltx', 'xltm', 'potx', 'potm', 'ppsx', 'ppsm', 'xlam', 'ppam', 'vsdx', 'xlsb'], 0],
  odf: ['Documento OpenDocument', ['odt', 'ods', 'odp', 'odg', 'ott'], 0], epub: ['Libro EPUB', ['epub'], 0],
  apk: ['App de Android (APK)', ['apk', 'xapk', 'apks', 'zip'], 1], jar: ['Programa Java (JAR)', ['jar', 'zip'], 1], xpi: ['Extensión de navegador', ['xpi', 'zip', 'crx'], 1], crx: ['Extensión de Chrome', ['crx'], 1],
  msix: ['Paquete de app de Windows', ['msix', 'appx', 'msixbundle', 'appxbundle'], 1], ipa: ['App de iPhone (IPA)', ['ipa', 'zip'], 1],
  ole: ['Documento de Office antiguo (OLE)', ['doc', 'xls', 'ppt', 'dot', 'xlt', 'pot', 'pps', 'msg', 'vsd', 'pub', 'mpp', 'xla', 'ppa', 'wps'], 0], msi: ['Instalador de Windows (MSI)', ['msi', 'msp', 'mst'], 1],
  rtf: ['RTF', ['rtf', 'doc', 'wri'], 0], rar: ['RAR', ['rar', 'cbr'], 0], '7z': ['7-Zip', ['7z'], 0], gz: ['GZIP', ['gz', 'tgz'], 0], cab: ['CAB', ['cab'], 0],
  chm: ['Ayuda compilada (CHM)', ['chm'], 1], lnk: ['Acceso directo de Windows', ['lnk'], 1], iso: ['Imagen de disco', ['iso', 'img', 'udf'], 0], vhd: ['Disco virtual', ['vhd', 'vhdx'], 0], one: ['OneNote', ['one', 'onepkg'], 0], dex: ['Código de Android (DEX)', ['dex'], 1], dmg: ['Imagen de Mac (DMG)', ['dmg'], 0],
  jpg: ['Imagen JPEG', ['jpg', 'jpeg', 'jpe', 'jfif'], 0], png: ['Imagen PNG', ['png'], 0], gif: ['Imagen GIF', ['gif'], 0], webp: ['Imagen WebP', ['webp'], 0], bmp: ['Imagen BMP', ['bmp', 'dib'], 0], tiff: ['Imagen TIFF', ['tif', 'tiff', 'dng', 'nef', 'cr2', 'arw'], 0],
  heic: ['Imagen HEIC/AVIF', ['heic', 'heif', 'avif'], 0], ico: ['Ícono', ['ico', 'cur'], 0],
  mp4: ['Video/audio MP4', ['mp4', 'm4a', 'm4v', 'mov', '3gp', 'm4b'], 0], mkv: ['Video MKV/WebM', ['mkv', 'webm', 'mka'], 0], avi: ['Video AVI', ['avi'], 0], wav: ['Audio WAV', ['wav'], 0], mp3: ['Audio MP3', ['mp3'], 0], ogg: ['Audio OGG', ['ogg', 'oga', 'opus', 'ogv'], 0], flac: ['Audio FLAC', ['flac'], 0],
  html: ['Página web (HTML)', ['html', 'htm', 'xhtml', 'shtml', 'mht', 'mhtml'], 1], svg: ['Imagen SVG', ['svg', 'svgz'], 0], hta: ['Aplicación HTML (HTA)', ['hta'], 1], xml: ['XML', ['xml', 'config', 'plist', 'xaml', 'library-ms', 'searchconnector-ms'], 0],
  ps1: ['Script de PowerShell', ['ps1', 'psm1', 'psd1'], 1], bat: ['Script de comandos de Windows', ['bat', 'cmd'], 1], vbs: ['Script VBScript', ['vbs', 'vbe', 'wsf'], 1], js: ['Script JavaScript', ['js', 'jse', 'mjs', 'cjs'], 1], sh: ['Script de Linux/Mac', ['sh', 'bash', 'command', 'zsh', 'run'], 1], py: ['Script de Python', ['py', 'pyw'], 1],
  urlf: ['Acceso directo a internet', ['url', 'website', 'desktop'], 1], reg: ['Cambios del registro de Windows', ['reg'], 1], text: ['Texto', ['txt', 'csv', 'log', 'md', 'json', 'ini', 'cfg', 'conf', 'yml', 'yaml', 'tsv', 'srt', 'vtt', 'ics', 'vcf', 'eml', 'css', 'nfo', ''], 0]
};

/* ---------- tipo real por bytes ---------- */
function sniff(b, name) {
  const n = b.length;
  if (n >= 2 && b[0] === 0x4D && b[1] === 0x5A) return 'pe';
  if (startsWith(b, [0x7F, 0x45, 0x4C, 0x46])) return 'elf';
  if (startsWith(b, [0xCF, 0xFA, 0xED, 0xFE]) || startsWith(b, [0xCE, 0xFA, 0xED, 0xFE]) || startsWith(b, [0xFE, 0xED, 0xFA, 0xCE]) || startsWith(b, [0xFE, 0xED, 0xFA, 0xCF])) return 'macho';
  if (startsWith(b, [0xCA, 0xFE, 0xBA, 0xBE])) return u32be(b, 4) < 40 ? 'macho' : 'java';
  if (idx(b.subarray(0, 1024), '%PDF-') >= 0) return 'pdf';
  if (startsWith(b, [0x50, 0x4B, 0x03, 0x04]) || startsWith(b, [0x50, 0x4B, 0x05, 0x06]) || startsWith(b, [0x50, 0x4B, 0x30, 0x30])) return 'zip';
  if (startsWith(b, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])) return 'ole';
  if (startsWith(b, ascii('{\\rt'))) return 'rtf';
  if (startsWith(b, ascii('Rar!\x1A\x07'))) return 'rar';
  if (startsWith(b, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return '7z';
  if (startsWith(b, [0x1F, 0x8B])) return 'gz';
  if (startsWith(b, ascii('MSCF'))) return 'cab';
  if (startsWith(b, ascii('ITSF'))) return 'chm';
  if (startsWith(b, [0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0])) return 'lnk';
  if (startsWith(b, ascii('Cr24'))) return 'crx';
  if (startsWith(b, ascii('dex\n'))) return 'dex';
  if (startsWith(b, [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3])) return 'one';
  if (startsWith(b, ascii('vhdxfile')) || (n > 512 && startsWith(b, ascii('conectix'), n - 512))) return 'vhd';
  if ((n > 0x8006 && startsWith(b, ascii('CD001'), 0x8001)) || (n > 0x9006 && startsWith(b, ascii('CD001'), 0x9001)) || (n > 0x8006 && startsWith(b, ascii('BEA01'), 0x8001))) return 'iso';
  if (n > 512 && startsWith(b, ascii('koly'), n - 512)) return 'dmg';
  if (startsWith(b, [0xFF, 0xD8, 0xFF])) return 'jpg';
  if (startsWith(b, [0x89, 0x50, 0x4E, 0x47])) return 'png';
  if (startsWith(b, ascii('GIF8'))) return 'gif';
  if (startsWith(b, ascii('RIFF')) && startsWith(b, ascii('WEBP'), 8)) return 'webp';
  if (startsWith(b, ascii('RIFF')) && startsWith(b, ascii('WAVE'), 8)) return 'wav';
  if (startsWith(b, ascii('RIFF')) && startsWith(b, ascii('AVI '), 8)) return 'avi';
  if (startsWith(b, ascii('II*\0')) || startsWith(b, ascii('MM\0*'))) return 'tiff';
  if (startsWith(b, [0, 0, 1, 0]) && n > 6 && b[4] > 0 && b[5] === 0) return 'ico';
  if (startsWith(b, ascii('ftyp'), 4)) { const br = lat(b, 8, 12); return /hei|mif|avi|hev/.test(br) ? 'heic' : 'mp4'; }
  if (startsWith(b, [0x1A, 0x45, 0xDF, 0xA3])) return 'mkv';
  if (startsWith(b, ascii('ID3')) || (b[0] === 0xFF && (b[1] & 0xE0) === 0xE0 && b[1] !== 0xFF)) return 'mp3';
  if (startsWith(b, ascii('OggS'))) return 'ogg';
  if (startsWith(b, ascii('fLaC'))) return 'flac';
  if (startsWith(b, ascii('BM')) && n > 26 && u32(b, 2) === n) return 'bmp';
  return textKind(b, name);
}
function u32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function isText(b) {
  const h = b.subarray(0, 8192); if (!h.length) return true;
  if (h[0] === 0xFF && h[1] === 0xFE || h[0] === 0xFE && h[1] === 0xFF) return true;
  let bad = 0; for (const x of h) { if (x === 0) return false; if (x < 9 || (x > 13 && x < 32)) bad++; }
  return bad / h.length < 0.02;
}
function decodeText(b) {
  if (b[0] === 0xFF && b[1] === 0xFE) return new TextDecoder('utf-16le').decode(b.subarray(2));
  if (b[0] === 0xFE && b[1] === 0xFF) return new TextDecoder('utf-16be').decode(b.subarray(2));
  return tu8.decode(b);
}
function textKind(b, name) {
  if (!isText(b)) return 'bin';
  const s = decodeText(b.subarray(0, 65536)), l = s.toLowerCase(), t = l.trimStart(), ext = extOf(name || '');
  if (/<hta:application/.test(l)) return 'hta';
  if (/^\[internetshortcut\]|^\[desktop entry\]/.test(t)) return 'urlf';
  if (/^windows registry editor|^regedit4/.test(t)) return 'reg';
  if (/^<\?xml[^>]*>\s*(<!--[\s\S]*?-->\s*)*<svg|^<svg/.test(t)) return 'svg';
  if (/^<!doctype html|^<html|<head[\s>]|<body[\s>]|<script[\s>]|<iframe|<form[\s>]/.test(l)) return 'html';
  if (/^<\?xml|^<[a-z]/.test(t)) return 'xml';
  if (/^#!.*(python)/.test(t) || ext === 'py' || ext === 'pyw') return 'py';
  if (/^#!/.test(t)) return 'sh';
  if (/^@echo off|^@?rem |(\n|^)\s*(set \w+=|goto :|if exist |start "" )/i.test(t) && (ext === 'bat' || ext === 'cmd' || /^@echo/.test(t))) return 'bat';
  if (['ps1', 'psm1', 'psd1'].includes(ext) || /\b(invoke-expression|set-executionpolicy|\$env:|new-object\s+(system\.)?net\.webclient|start-process|-encodedcommand)\b/.test(l) && !/^[{[]/.test(t)) return /\$\w+\s*=|function \w+|param\s*\(|\bwrite-host\b|\$env:/.test(l) || ['ps1', 'psm1'].includes(ext) ? 'ps1' : 'text';
  if (['vbs', 'vbe', 'wsf'].includes(ext) || /\bcreateobject\s*\(\s*"(wscript|scripting|msxml2|adodb|shell)/.test(l) || /^\s*(dim |option explicit|on error resume next)/m.test(l)) return 'vbs';
  if (['js', 'jse', 'mjs', 'cjs'].includes(ext) || /\b(activexobject|wscript\.(shell|createobject))\b/.test(l)) return 'js';
  return 'text';
}

/* ---------- nombre ---------- */
function nameSignals(name, S) {
  if (/[\u202E\u202D\u202B\u202A\u2066-\u2069\u200E\u200F]/.test(name)) S.push(['bad', 'n_rtlo', { x: name.replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g, '⟨!⟩') }]);
  const ext = extOf(name), parts = name.toLowerCase().split('.');
  if (/\s{4,}\.[a-z0-9]+$|[_\-.]{6,}[a-z0-9]{2,4}$/i.test(name)) S.push(['bad', 'n_spaces', {}]);
  if (parts.length >= 3) {
    const prev = parts[parts.length - 2].trim();
    if (HARMLESS.includes(prev) && (EXE.includes(ext) || CONT.includes(ext))) S.push(['bad', 'n_double', { a: prev, b: ext }]);
  }
  if (EXE.includes(ext)) S.push([['apk', 'xapk', 'apks', 'ipa', 'dmg', 'pkg', 'deb', 'rpm', 'dll', 'sys', 'bin'].includes(ext) ? 'mid' : 'bad', 'n_exe', { x: ext }]);
  else if (CONT.includes(ext)) S.push(['mid', 'n_cont', { x: ext }]);
  else if (MACRO.includes(ext)) S.push(['mid', 'n_macroext', { x: ext }]);
  return ext;
}

/* ---------- ZIP ---------- */
function zipEntries(b) {
  let e = -1; for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b[i] === 0x50 && b[i + 1] === 0x4B && b[i + 2] === 5 && b[i + 3] === 6) { e = i; break; }
  const out = [];
  if (e < 0) { // sin directorio central: recorrer cabeceras locales
    let p = 0; while (p + 30 < b.length && out.length < 5000 && b[p] === 0x50 && b[p + 1] === 0x4B && b[p + 2] === 3 && b[p + 3] === 4) {
      const fl = u16(b, p + 6), m = u16(b, p + 8), cs = u32(b, p + 18), us = u32(b, p + 22), nl = u16(b, p + 26), xl = u16(b, p + 28);
      const nm = tu8.decode(b.subarray(p + 30, p + 30 + nl)); out.push({ name: nm, flags: fl, method: m, csize: cs, usize: us, off: p });
      if (fl & 8 || !cs) break; p += 30 + nl + xl + cs;
    } return out;
  }
  let cnt = u16(b, e + 10), cd = u32(b, e + 16);
  if (cd === 0xFFFFFFFF || cnt === 0xFFFF) { const l = idx(b, [0x50, 0x4B, 6, 6], Math.max(0, e - 100)); if (l >= 0) { cnt = Number(new DataView(b.buffer, b.byteOffset + l + 32, 8).getBigUint64(0, true)); cd = Number(new DataView(b.buffer, b.byteOffset + l + 48, 8).getBigUint64(0, true)); } }
  let p = cd;
  for (let i = 0; i < cnt && p + 46 <= b.length && out.length < 5000; i++) {
    if (u32(b, p) !== 0x02014B50) break;
    const fl = u16(b, p + 8), m = u16(b, p + 10); let cs = u32(b, p + 20), us = u32(b, p + 24); const nl = u16(b, p + 28), xl = u16(b, p + 30), cl = u16(b, p + 32); let off = u32(b, p + 42);
    const nm = (fl & 0x800 ? tu8 : td).decode(b.subarray(p + 46, p + 46 + nl));
    let x = p + 46 + nl, xe = x + xl;
    while (x + 4 <= xe) { const id = u16(b, x), sz = u16(b, x + 2); if (id === 1) { const dv = new DataView(b.buffer, b.byteOffset + x + 4, sz); let q = 0; if (us === 0xFFFFFFFF && q + 8 <= sz) { us = Number(dv.getBigUint64(q, true)); q += 8; } if (cs === 0xFFFFFFFF && q + 8 <= sz) { cs = Number(dv.getBigUint64(q, true)); q += 8; } if (off === 0xFFFFFFFF && q + 8 <= sz) { off = Number(dv.getBigUint64(q, true)); } } x += 4 + sz; }
    out.push({ name: nm, flags: fl, method: m, csize: cs, usize: us, off }); p = xe + cl;
  }
  return out;
}
async function inflateRaw(data) {
  if (typeof DecompressionStream === 'undefined') return null;
  const ds = new DecompressionStream('deflate-raw'), w = ds.writable.getWriter(); w.write(data).catch(() => {}); w.close().catch(() => {});
  const r = ds.readable.getReader(), parts = []; let tot = 0;
  try { for (;;) { const { done, value } = await r.read(); if (done) break; parts.push(value); tot += value.length; if (tot > MAXZIP) { r.cancel().catch(() => {}); break; } } } catch (_) { if (!tot) return null; }
  const o = new Uint8Array(tot); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o;
}
async function zipRead(b, en) {
  if (en.flags & 1) return null; const p = en.off; if (u32(b, p) !== 0x04034B50) return null;
  const s = p + 30 + u16(b, p + 26) + u16(b, p + 28), d = b.subarray(s, s + en.csize);
  if (en.method === 0) return d; if (en.method === 8) return inflateRaw(d); return null;
}
async function inflate(data) { // zlib (PDF FlateDecode)
  if (typeof DecompressionStream === 'undefined') return null;
  try { const ds = new DecompressionStream('deflate'), w = ds.writable.getWriter(); w.write(data).catch(() => {}); w.close().catch(() => {});
    const r = ds.readable.getReader(), parts = []; let tot = 0;
    try { for (;;) { const { done, value } = await r.read(); if (done) break; parts.push(value); tot += value.length; if (tot > 8 * 1024 * 1024) { r.cancel().catch(() => {}); break; } } } catch (_) {}
    if (!tot) return null; const o = new Uint8Array(tot); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o;
  } catch (_) { return null; }
}

/* ---------- OLE / CFB + VBA ---------- */
function cfb(b) {
  if (b.length < 512 || !startsWith(b, [0xD0, 0xCF, 0x11, 0xE0])) return null;
  const ss = 1 << u16(b, 30), mss = 1 << u16(b, 32), nfat = u32(b, 44), dir0 = u32(b, 48), cutoff = u32(b, 56), mfat0 = u32(b, 60), nmfat = u32(b, 64); let difat0 = u32(b, 68), ndifat = u32(b, 72);
  const sec = i => 512 + i * ss, rd32 = (s, k) => u32(b, sec(s) + k * 4);
  const fatSecs = []; for (let i = 0; i < 109 && fatSecs.length < nfat; i++) { const v = u32(b, 76 + i * 4); if (v >= 0xFFFFFFFA) break; fatSecs.push(v); }
  let guard = 0; while (difat0 < 0xFFFFFFFA && ndifat-- > 0 && guard++ < 1000 && sec(difat0) + ss <= b.length) { const per = ss / 4 - 1; for (let i = 0; i < per && fatSecs.length < nfat; i++) { const v = rd32(difat0, i); if (v < 0xFFFFFFFA) fatSecs.push(v); } difat0 = rd32(difat0, per); }
  const fat = []; for (const s of fatSecs) { if (sec(s) + ss > b.length) break; for (let i = 0; i < ss / 4; i++) fat.push(rd32(s, i)); }
  const chain = (s, lim) => { const o = []; let g = 0; while (s < 0xFFFFFFFA && s < fat.length + 1 && g++ < (lim || 200000)) { o.push(s); s = fat[s]; } return o; };
  const readChain = (s, size) => { const c = chain(s), o = new Uint8Array(c.length * ss); c.forEach((x, i) => { const a = sec(x); if (a < b.length) o.set(b.subarray(a, Math.min(a + ss, b.length)), i * ss); }); return size !== undefined ? o.subarray(0, size) : o; };
  const dirb = readChain(dir0), ents = [];
  for (let i = 0; i + 128 <= dirb.length; i += 128) {
    const nl = u16(dirb, i + 64), type = dirb[i + 66]; let nm = ''; for (let k = 0; k + 1 < Math.min(nl, 64) - 1; k += 2) nm += String.fromCharCode(u16(dirb, i + k));
    ents.push({ name: nm, type, left: u32(dirb, i + 68), right: u32(dirb, i + 72), child: u32(dirb, i + 76), start: u32(dirb, i + 116), size: u32(dirb, i + 120) });
  }
  const root = ents[0] || { start: 0xFFFFFFFE, size: 0 }, ministream = root.start < 0xFFFFFFFA ? readChain(root.start) : new Uint8Array(0);
  const mfat = []; if (mfat0 < 0xFFFFFFFA) for (const s of chain(mfat0)) for (let i = 0; i < ss / 4; i++) mfat.push(rd32(s, i));
  const readMini = (s, size) => { const o = new Uint8Array(size); let k = 0, g = 0; while (s < 0xFFFFFFFA && k < size && g++ < 1e6) { o.set(ministream.subarray(s * mss, s * mss + Math.min(mss, size - k)), k); k += mss; s = mfat[s]; } return o; };
  const read = e => e.size < cutoff ? readMini(e.start, e.size) : readChain(e.start, e.size);
  // rutas: recorrer el árbol rojo-negro
  const paths = []; const walk = (i, pre, d) => { if (i >= ents.length || i === 0xFFFFFFFF || d > 64) return; const e = ents[i]; if (!e || e.done) return; e.done = 1; walk(e.left, pre, d + 1); const p = pre ? pre + '/' + e.name : e.name; e.path = p; paths.push(e); if (e.type === 1) walk(e.child, p, d + 1); walk(e.right, pre, d + 1); };
  if (ents[0]) walk(ents[0].child, '', 0);
  return { entries: paths, read };
}
function ovbaDecompress(c, start) {
  const out = []; let p = start; if (c[p] !== 1) return null; p++;
  while (p + 2 <= c.length) {
    const hdr = u16(c, p), size = (hdr & 0xFFF) + 3, comp = (hdr >> 15) & 1, end = Math.min(c.length, p + size); p += 2; const base = out.length;
    if (!comp) { for (let i = 0; i < 4096 && p < end; i++) out.push(c[p++]); continue; }
    while (p < end) {
      const flags = c[p++];
      for (let bit = 0; bit < 8 && p < end; bit++) {
        if (!((flags >> bit) & 1)) { out.push(c[p++]); continue; }
        if (p + 2 > end) { p = end; break; }
        const tok = u16(c, p); p += 2; const dpos = out.length - base; let bc = 4; while ((1 << bc) < dpos) bc++; if (bc > 12) bc = 12;
        const lenMask = 0xFFFF >> bc, off = (tok >> (16 - bc)) + 1, len = (tok & lenMask) + 3, src = out.length - off;
        if (src < 0) return out.length ? new Uint8Array(out) : null;
        for (let k = 0; k < len; k++) out.push(out[src + k]);
      }
    }
  }
  return new Uint8Array(out);
}
function vbaSource(o) { // o = cfb(); devuelve el texto de las macros o null
  const dir = o.entries.find(e => /(^|\/)VBA\/dir$/i.test(e.path)); if (!dir) return null;
  const d = ovbaDecompress(o.read(dir), 0); if (!d) return '';
  const mods = []; let p = 0, cur = null;
  while (p + 6 <= d.length) {
    const id = u16(d, p), sz = u32(d, p + 2); p += 6;
    if (id === 9) { p += 6; continue; } // PROJECTVERSION: tamaño fijo raro
    if (id === 0x19) { cur = { name: lat(d, p, p + sz) }; mods.push(cur); }
    else if (id === 0x1A && cur) cur.stream = lat(d, p, p + sz);
    else if (id === 0x31 && cur) cur.off = u32(d, p);
    p += sz;
  }
  const base = dir.path.replace(/dir$/i, ''); let src = '';
  for (const m of mods) {
    const e = o.entries.find(x => x.path.toLowerCase() === (base + (m.stream || m.name)).toLowerCase()); if (!e) continue;
    const r = ovbaDecompress(o.read(e), m.off || 0); if (r) src += '\n\'--- ' + m.name + '\n' + lat(r);
  }
  return src;
}
const AUTO = ['AutoOpen', 'Auto_Open', 'Document_Open', 'DocumentOpen', 'Workbook_Open', 'Workbook_Activate', 'Auto_Close', 'AutoClose', 'Document_Close', 'AutoExec', 'AutoNew', 'Document_New', 'Workbook_BeforeClose', 'Presentation_Open', 'App_DocumentOpen', 'Document_ContentControlOnEnter', 'InkPicture1_Painted', 'Frame1_Layout', 'MultiPage1_Layout', 'Image1_MouseMove', 'Workbook_SheetActivate', 'Worksheet_Activate', 'Document_BeforeClose'];
const VBA_BAD = [['Shell', /\bShell(Execute)?\s*[\(\s"]/i], ['WScript.Shell', /wscript\.shell/i], ['CreateObject', /\bCreateObject\s*\(/i], ['GetObject', /\bGetObject\s*\(/i], ['PowerShell', /powershell/i], ['cmd.exe', /cmd(\.exe)?\s+\/c/i], ['URLDownloadToFile', /URLDownloadToFile/i], ['XMLHTTP', /xmlhttp|winhttp/i], ['ADODB.Stream', /adodb\.stream/i], ['SaveToFile', /SaveToFile/i], ['Kill', /\bKill\s+/], ['CallByName', /CallByName/i], ['Environ', /\bEnviron\s*\(/i], ['Chr()', /(Chr[BW]?\$?\s*\(\s*\d+\s*\)\s*&\s*){8,}/i], ['StrReverse', /StrReverse/i], ['Lib (API de Windows)', /\bDeclare\s+(PtrSafe\s+)?(Function|Sub)\b.*\bLib\b/i], ['VirtualAlloc / RtlMoveMemory', /VirtualAlloc|RtlMoveMemory|CreateThread/i], ['Base64', /base64/i], ['mshta / regsvr32 / rundll32 / certutil', /mshta|regsvr32|rundll32|certutil/i], ['ExecuteExcel4Macro', /ExecuteExcel4Macro/i]];
function vbaSignals(src, S) {
  S.push(['bad', 'o_macro', {}]);
  const auto = AUTO.filter(a => new RegExp('\\b' + a + '\\b', 'i').test(src)); if (auto.length) S.push(['bad', 'o_autoexec', { x: auto.slice(0, 4).join(', ') }]);
  const bad = VBA_BAD.filter(x => x[1].test(src)).map(x => x[0]); if (bad.length) S.push(['bad', 'o_vbasusp', { x: bad.slice(0, 6).join(', ') }]);
}
async function oleAnalyze(b, S, R, ext) {
  const o = cfb(b); if (!o) { S.push(['mid', 'g_broken', {}]); return; }
  const names = o.entries.map(e => e.path);
  if (names.some(n => /EncryptedPackage$/i.test(n))) { S.push(['mid', 'o_enc', {}]); R.real = 'ole'; return; }
  if (names.some(n => /^!?MsiTables|^\u4840/.test(n)) || ['msi', 'msp', 'mst'].includes(ext)) { R.real = 'msi'; }
  let src = null; try { src = vbaSource(o); } catch (_) { src = ''; }
  if (src === null && names.some(n => /PowerPoint Document$/i.test(n))) { // PPT: el proyecto VBA va comprimido (zlib) dentro del documento
    const pd = o.read(o.entries.find(n => /PowerPoint Document$/i.test(n.path)));
    for (let p = 0, k = 0; p + 8 <= pd.length && k < 100000 && src === null; k++) { // registros de PowerPoint: ExOleObjStg (0x1011)
      const ver = u16(pd, p), typ = u16(pd, p + 2), ln = u32(pd, p + 4);
      if ((ver & 0xF) === 0xF) { p += 8; continue; } // contenedor: entrar
      if (typ === 0x1011) { const body = pd.subarray(p + 8, p + 8 + ln), d = (ver >> 4) === 1 ? await inflate(body.subarray(4)) : body; if (d && startsWith(d, [0xD0, 0xCF, 0x11, 0xE0])) { const o2 = cfb(d); if (o2) try { src = vbaSource(o2); } catch (_) { src = ''; } } }
      p += 8 + ln;
    }
  }
  if (src !== null) { vbaSignals(src, S); R.macros = src.slice(0, 20000); }
  else if (names.some(n => /(^|\/)(_VBA_PROJECT_CUR|Macros|_VBA_PROJECT)(\/|$)/i.test(n))) S.push(['bad', 'o_macro', {}]);
  const lat1 = lat(b, 0, Math.min(b.length, 8 * 1024 * 1024));
  if (/Equation\.3|0002CE02-0000-0000-C000-000000000046/i.test(lat1) || names.some(n => /Equation Native/i.test(n))) S.push(['bad', 'o_eqn', {}]);
  if (names.some(n => /Ole10Native|ObjectPool|\u0001Ole10Native/i.test(n))) S.push(['mid', 'o_ole', {}]);
  if (/Excel 4\.0|\bEXEC\(|\bCALL\(|REGISTER\(/i.test(lat1) && /Workbook$/.test(names.join('|'))) S.push(['mid', 'o_xlm', {}]);
  if (/\bDDEAUTO\b|\bDDE\s+"?[a-z]:?\\/i.test(lat1)) S.push(['bad', 'o_dde', {}]);
  if (idx(b, utf16('Flash')) >= 0 && /ShockwaveFlash/i.test(lat1)) S.push(['bad', 'o_flash', {}]);
}

/* ---------- PDF ---------- */
async function pdfAnalyze(b, S, R) {
  const lim = Math.min(b.length, 60 * 1024 * 1024); let s = lat(b, 0, lim);
  const raw = s;
  const hexNames = /\/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*/.test(s);
  // descomprimir flujos de objetos (/ObjStm) donde se suelen esconder acciones
  let extra = '', objstm = 0, re = /\/Type\s*\/ObjStm[\s\S]{0,300}?stream\r?\n/g, m;
  while ((m = re.exec(raw)) && objstm < 300) { objstm++; const st = m.index + m[0].length, en = raw.indexOf('endstream', st); if (en < 0) break; const d = await inflate(b.subarray(st, en)); if (d) extra += lat(d); }
  // JavaScript a veces va en un flujo comprimido aparte: descomprimimos flujos chicos referidos por /JS
  s = (raw + '\n' + extra).replace(/\/([A-Za-z0-9#]+)/g, (_, n) => '/' + n.replace(/#([0-9A-Fa-f]{2})/g, (__, h) => String.fromCharCode(parseInt(h, 16))));
  const c = k => (s.match(new RegExp('/' + k + '(?![A-Za-z])', 'g')) || []).length;
  const js = c('JavaScript') + c('JS'), oa = c('OpenAction'), aa = c('AA'), la = c('Launch'), emb = c('EmbeddedFile') + c('EmbeddedFiles'), rm = c('RichMedia'), xfa = c('XFA'), sub = c('SubmitForm'), gr = c('GoToR') + c('GoToE'), imp = c('ImportData');
  if (js) S.push(['bad', 'p_js', { n: js }]);
  if (la) S.push(['bad', 'p_launch', {}]);
  if (oa || aa) S.push([js ? 'bad' : 'mid', 'p_auto', {}]);
  if (emb) { S.push(['mid', 'p_embed', {}]); const names = [...s.matchAll(/\/(?:UF|F)\s*\((.{1,120}?)\)/g)].map(x => x[1]).filter(x => /\.[a-z0-9]{2,5}$/i.test(x)); const bad = names.filter(x => EXE.includes(extOf(x)) || MACRO.includes(extOf(x)) || ['html', 'htm', 'svg', 'zip', 'rar', 'iso', 'img'].includes(extOf(x))); if (bad.length) S.push(['bad', 'z_danger', { n: bad.length, x: [...new Set(bad)].slice(0, 5).join(', ') }]); }
  if (rm) S.push(['mid', 'p_rich', {}]);
  if (xfa) S.push(['mid', 'p_xfa', {}]);
  if (sub || imp) S.push(['mid', 'p_form', {}]);
  if (gr) S.push(['mid', 'p_remote', {}]);
  if (hexNames && (js || oa || aa || la)) S.push(['bad', 'p_obf', {}]);
  const urls = [...s.matchAll(/\/URI\s*\(([^)]{4,500})\)/g)].map(x => x[1].replace(/\\(.)/g, '$1'));
  R.urls.push(...urls);
  if (/\/Encrypt\b/.test(s)) S.push(['mid', 'p_enc', {}]);
  if (objstm && !extra) S.push(['mid', 'p_hidden', {}]);
}

/* ---------- PE (programas de Windows) ---------- */
function entropy(b) { const f = new Uint32Array(256), n = Math.min(b.length, 8 * 1024 * 1024); for (let i = 0; i < n; i++) f[b[i]]++; let e = 0; for (const x of f) if (x) { const p = x / n; e -= p * Math.log2(p); } return e; }
function peAnalyze(b, S, R) {
  const o = u32(b, 0x3C); if (o + 24 > b.length || u32(b, o) !== 0x4550) { S.push(['bad', 't_exe', { x: 'MS-DOS' }]); return; }
  const ch = u16(b, o + 22), nsec = u16(b, o + 6), oh = o + 24, magic = u16(b, oh), dd = oh + (magic === 0x20B ? 112 : 96), sh = oh + u16(b, o + 20);
  R.dll = !!(ch & 0x2000);
  const dir = i => dd + i * 8 + 8 <= b.length ? [u32(b, dd + i * 8), u32(b, dd + i * 8 + 4)] : [0, 0];
  const [coff, csz] = dir(4), clr = dir(14)[1] > 0;
  const secs = []; for (let i = 0; i < Math.min(nsec, 96); i++) { const p = sh + i * 40; if (p + 40 > b.length) break; secs.push(lat(b, p, p + 8).replace(/\0.*$/, '')); }
  S.push(['bad', 't_exe', { x: (R.dll ? 'DLL' : 'EXE') + (clr ? ' .NET' : '') + (magic === 0x20B ? ' 64 bits' : ' 32 bits') }]);
  if (csz && coff + csz <= b.length + 16) {
    const cert = b.subarray(coff, Math.min(b.length, coff + csz)), names = [];
    for (let p = idx(cert, [0x06, 0x03, 0x55, 0x04]); p >= 0 && names.length < 30; p = idx(cert, [0x06, 0x03, 0x55, 0x04], p + 5)) {
      const t = cert[p + 5], tag = cert[p + 6]; let len = cert[p + 7], q = p + 8; if (len & 0x80) { const k = len & 0x7F; len = 0; for (let j = 0; j < k; j++) len = len * 256 + cert[q + j]; q += k; }
      if ((t === 3 || t === 10) && [0x0C, 0x13, 0x14, 0x16, 0x1E].includes(tag) && len < 200) names.push(tag === 0x1E ? new TextDecoder('utf-16be').decode(cert.subarray(q, q + len)) : tu8.decode(cert.subarray(q, q + len)));
    }
    const ca = /\b(CA|Root|Authority|Certification|Timestamp|Time Stamping|TSA|Code Signing|Signing|Trust Network|DigiCert|Sectigo|GlobalSign|VeriSign|Symantec|Entrust|Thawte|USERTrust|COMODO|Certum|SSL\.com|GoDaddy|Starfield)\b/i;
    const who = [...new Set(names)].filter(n => !ca.test(n)); R.signer = who.slice(0, 3).join(' · ');
    S.push(['mid', 't_signed', { x: R.signer || '?' }]);
  } else S.push(['mid', 't_unsigned', {}]);
  const pk = secs.find(s => /^(UPX\d?|\.?themida|\.vmp\d|\.aspack|\.adata|\.MPRESS\d|\.petite|\.nsp\d|\.enigma\d|PEC2|\.packed|\.boom|\.winlice)$/i.test(s));
  const ent = entropy(b);
  if (pk) S.push(['mid', 't_packed', { x: pk }]); else if (b.length > 200000 && ent > 7.4 && !/Nullsoft|Inno Setup|7-Zip|WinRAR SFX|InstallShield/.test(lat(b, 0, Math.min(b.length, 2e6)))) S.push(['mid', 't_packed', { x: 'entropy ' + ent.toFixed(2) }]);
  const ls = lat(b, 0, Math.min(b.length, 4e6)); const inst = /Nullsoft|Inno Setup|InstallShield|WiX Toolset|Squirrel|7-Zip SFX|WinRAR SFX|Advanced Installer/.exec(ls); if (inst) R.installer = inst[0];
}

/* ---------- LNK, scripts, HTML ---------- */
const CMD = [['PowerShell', /\bpowershell(\.exe)?\b|\bpwsh\b/i], ['-EncodedCommand', /\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}/i], ['Invoke-Expression (IEX)', /\binvoke-expression\b|\biex\s*[\(\$'"]|\|\s*iex\b/i], ['DownloadString/DownloadFile', /download(string|file|data)\s*\(/i], ['Invoke-WebRequest', /invoke-webrequest|\biwr\s+|invoke-restmethod|\birm\s+http/i], ['FromBase64String', /frombase64string/i], ['WScript.Shell', /wscript\.shell|shell\.application/i], ['ActiveXObject', /activexobject/i], ['mshta', /\bmshta(\.exe)?\b/i], ['certutil', /\bcertutil(\.exe)?\b.*-(urlcache|decode|f\b)/i], ['bitsadmin', /\bbitsadmin\b.*\/transfer/i], ['regsvr32', /\bregsvr32\b.*\/i:/i], ['rundll32', /\brundll32(\.exe)?\b/i], ['schtasks', /\bschtasks\b.*\/create/i], ['Run (arranque)', /currentversion\\run|startup\\/i], ['curl | sh', /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b/i], ['base64 -d | sh', /base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh/i], ['osascript', /\bosascript\b/i], ['chmod +x', /chmod\s+\+x/i], ['Start-Process', /start-process/i], ['Defender: exclusión', /add-mppreference|set-mppreference.*disable/i], ['vssadmin delete', /vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled/i], ['Webhook de Discord', /discord(app)?\.com\/api\/webhooks/i], ['Bot de Telegram', /api\.telegram\.org\/bot/i], ['eval(atob)', /eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)/i], ['Hidden window', /-w(indowstyle)?\s+h(idden)?\b|-nop\b/i], ['msiexec remoto', /msiexec.*\/i\s*https?:/i], ['finger/nslookup', /\bfinger\s+\S+@|nslookup\s+-q(uery)?=txt/i]];
function cmdSignals(s, S) { const hit = CMD.filter(x => x[1].test(s)).map(x => x[0]); if (hit.length) S.push(['bad', 's_cmd', { x: hit.slice(0, 6).join(', ') }]); return hit.length; }
function lnkAnalyze(b, S) {
  const str = (lat(b).replace(/\0/g, '') + ' ' + new TextDecoder('utf-16le').decode(b.subarray(0, b.length & ~1)).replace(/[^\x20-\x7E\u00A0-\uFFFF]/g, ' '));
  const tgt = /([a-z]:\\[^\s"']*?\.(exe|bat|cmd|ps1|vbs|js|hta|dll|msi|com|scr))/i.exec(str);
  if (!cmdSignals(str, S)) S.push(['bad', 't_lnk', { x: tgt ? tgt[1].slice(-80) : '?' }]);
  else if (tgt) S.push(['bad', 't_lnk', { x: tgt[1].slice(-80) }]);
}
function htmlAnalyze(s, S, R, svg) {
  const l = s.toLowerCase(), scripts = (l.match(/<script[\s>]/g) || []).length, onev = /\son(load|error|click|mouseover|focus|begin|end)\s*=/.test(l);
  if (/(new\s+blob|blob\s*\(|msSaveOrOpenBlob|createobjecturl)/i.test(s) && /(atob\s*\(|base64|\.download\s*=|download=)/i.test(s)) S.push(['bad', 'h_smuggle', {}]);
  if (/type\s*=\s*["']?password/i.test(s)) { const a = /<form[^>]*action\s*=\s*["']?([^"'\s>]+)/i.exec(s); S.push(['bad', 'h_pass', { x: a ? a[1].slice(0, 80) : (/fetch\(|xmlhttprequest|\$\.ajax|\$\.post|sendbeacon|api\.telegram/i.test(s) ? 'script' : '?') }]); }
  if (svg && (scripts || onev || /<foreignobject/i.test(l))) S.push(['bad', 'h_svgjs', {}]);
  else if (scripts > 0) S.push(['mid', 'h_script', { n: scripts }]);
  const mr = /http-equiv\s*=\s*["']?refresh["']?[^>]*url\s*=\s*([^"'>\s]+)/i.exec(s) || /(window|document|top|self)\.location(\.href)?\s*=\s*["']([^"']+)/i.exec(s) || /location\.replace\(\s*["']([^"']+)/i.exec(s);
  if (mr) S.push(['mid', 'h_refresh', { x: (mr[3] || mr[1]).slice(0, 100) }]);
  if (/(\\x[0-9a-f]{2}){30,}|(%[0-9a-f]{2}){60,}|[A-Za-z0-9+/]{3000,}={0,2}/i.test(s) && (scripts || onev)) S.push(['mid', 'h_obf', {}]);
  cmdSignals(s, S);
  if (/navigator\.clipboard\.writetext|execcommand\(\s*["']copy/i.test(l) && /(win(dows)?\s*\+\s*r|ctrl\s*\+\s*v|powershell|cmd)/i.test(l)) S.push(['bad', 'h_clickfix', {}]);
}

/* ---------- APK / extensiones ---------- */
const PERM = { BIND_ACCESSIBILITY_SERVICE: 'bad', BIND_DEVICE_ADMIN: 'bad', BIND_NOTIFICATION_LISTENER_SERVICE: 'bad', RECEIVE_SMS: 'bad', READ_SMS: 'bad', SEND_SMS: 'bad', BIND_VPN_SERVICE: 'mid', SYSTEM_ALERT_WINDOW: 'mid', REQUEST_INSTALL_PACKAGES: 'mid', READ_CONTACTS: 'mid', QUERY_ALL_PACKAGES: 'mid', READ_CALL_LOG: 'mid', CALL_PHONE: 'mid', PROCESS_OUTGOING_CALLS: 'mid', RECORD_AUDIO: 'mid', CAMERA: 'mid', MANAGE_EXTERNAL_STORAGE: 'mid', ACCESS_FINE_LOCATION: 'mid', ACCESS_BACKGROUND_LOCATION: 'mid', READ_PHONE_STATE: 'mid', REQUEST_IGNORE_BATTERY_OPTIMIZATIONS: 'mid', USE_FULL_SCREEN_INTENT: 'mid', READ_EXTERNAL_STORAGE: 'mid', PACKAGE_USAGE_STATS: 'mid', BIND_INPUT_METHOD: 'mid', WRITE_SETTINGS: 'mid', DISABLE_KEYGUARD: 'mid' };
const WALLETS = { metamask: ['io.metamask'], trustwallet: ['com.wallet.crypto.trustapp'], 'trust.wallet': ['com.wallet.crypto.trustapp'], binance: ['com.binance.dev', 'com.binance.us'], phantom: ['app.phantom'], exodus: ['exodusmovement.exodus'], coinbase: ['com.coinbase.android', 'org.toshi'], okx: ['com.okinc.okex.gp', 'com.okx.wallet'], okex: ['com.okinc.okex.gp'], bybit: ['com.bybit.app'], ledger: ['com.ledger.live'], tronlink: ['com.tronlinkpro.wallet'], tokenpocket: ['vip.mytokenpocket'], safepal: ['io.safepal.wallet'], bitget: ['com.bitget.exchange', 'com.bitkeep.wallet'], kucoin: ['com.kubi.kucoin'], kraken: ['com.kraken.trade', 'com.kraken.invest.app'], atomic: ['io.atomicwallet'], blockchain: ['piuk.blockchain.android'], lemon: ['com.applemoncash'], belo: ['com.belo.app'], ripio: ['com.ripio.android'], buenbit: ['com.buenbit.app'], uniswap: ['com.uniswap.mobile'], rabby: ['com.debank.rabbymobile'] };
function axmlStrings(b) {
  if (u16(b, 0) !== 3 || u16(b, 8) !== 1) return null;
  const sp = 8, n = u32(b, sp + 8), flags = u32(b, sp + 16), sst = sp + u32(b, sp + 20), utf8 = !!(flags & 0x100), out = [];
  for (let i = 0; i < Math.min(n, 20000); i++) {
    let p = sst + u32(b, sp + 28 + i * 4); if (p >= b.length) break;
    if (utf8) { let c = b[p++]; if (c & 0x80) p++; let l = b[p++]; if (l & 0x80) l = ((l & 0x7F) << 8) | b[p++]; out.push(tu8.decode(b.subarray(p, p + l))); }
    else { let l = u16(b, p); p += 2; if (l & 0x8000) { l = ((l & 0x7FFF) << 16) | u16(b, p); p += 2; } out.push(new TextDecoder('utf-16le').decode(b.subarray(p, p + l * 2))); }
  }
  // atributo package del elemento <manifest>
  let pkg = '', p = sp + u32(b, sp + 4);
  while (p + 8 < b.length) { const t = u16(b, p), sz = u32(b, p + 4); if (!sz) break;
    if (t === 0x0102) { const nm = out[u32(b, p + 20)], ac = u16(b, p + 28), ast = p + 16 + u16(b, p + 24);
      if (nm === 'manifest') for (let a = 0; a < ac; a++) { const q = ast + a * 20, an = out[u32(b, q + 4)], raw = u32(b, q + 8); if (an === 'package' && raw < out.length) pkg = out[raw]; }
      if (pkg || nm !== 'manifest') break; }
    p += sz; }
  return { strings: out, pkg };
}
function apkSignals(man, files, S, R) {
  const a = axmlStrings(man); if (!a) { S.push(['mid', 'a_apk', { p: '?' }]); return; }
  R.pkg = a.pkg; S.push(['mid', 'a_apk', { p: a.pkg || '?' }]);
  const perms = [...new Set(a.strings.filter(s => /^android\.permission\.[A-Z_]+$/.test(s)).map(s => s.slice(19)))];
  const bad = perms.filter(p => PERM[p] === 'bad'), mid = perms.filter(p => PERM[p] === 'mid'); R.perms = perms;
  if (bad.length) S.push(['bad', 'a_perm', { x: bad.join(', ') }]); if (mid.length) S.push(['mid', 'a_perm2', { x: mid.slice(0, 8).join(', ') }]);
  const pk = (a.pkg || '').toLowerCase();
  for (const [k, off] of Object.entries(WALLETS)) if (pk.replace(/[._-]/g, '').includes(k.replace(/[._-]/g, '')) && !off.includes(pk)) { S.push(['bad', 'a_wallet', { x: k, p: a.pkg, o: off.join(' / ') }]); break; }
  if (files.some(n => /^lib\/.*\.so$/.test(n)) && files.some(n => /jiagu|libjiagu|libsecexe|libDexHelper|libprotectClass|ijiami|bangcle|libshell/i.test(n))) S.push(['mid', 't_packed', { x: 'packer Android' }]);
}

/* ---------- análisis principal ---------- */
async function analyze(file, opts) {
  opts = opts || {};
  const name = file.name || 'archivo', b = file.bytes instanceof Uint8Array ? file.bytes : new Uint8Array(await file.arrayBuffer()), depth = opts.depth || 0;
  const S = [], R = { name, size: b.length, urls: [], children: [], sig: S };
  const ext = nameSignals(name, S); R.ext = ext;
  let real = sniff(b, name); R.real = real;
  if (!opts.noHash && typeof crypto !== 'undefined' && crypto.subtle) R.sha256 = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map(x => x.toString(16).padStart(2, '0')).join('');
  if (real === 'zip') await zipAnalyze(b, S, R, ext, depth, opts);
  else if (real === 'ole') await oleAnalyze(b, S, R, ext);
  else if (real === 'pdf') await pdfAnalyze(b, S, R);
  else if (real === 'pe') peAnalyze(b, S, R);
  else if (['elf', 'macho', 'java', 'dex'].includes(real)) S.push(['bad', 't_exe', { x: TYPES[real][0] }]);
  else if (real === 'lnk') lnkAnalyze(b, S);
  else if (real === 'rtf') { const s = lat(b, 0, Math.min(b.length, 2e7)); if (/\\objdata|\\objupdate|\\objemb|\\objlink|\\objautlink/i.test(s)) S.push([/\\objupdate|equation|0002ce02|ole2link/i.test(s) ? 'bad' : 'mid', 'o_ole', {}]); if (/equation\.3|0002ce02|eqnedt/i.test(s)) S.push(['bad', 'o_eqn', {}]); if (/\\\*\\template\s*https?:/i.test(s)) S.push(['bad', 'o_ext', { x: 'template' }]); }
  else if (['rar', '7z', 'gz', 'cab'].includes(real)) { S.push(['mid', 'z_cant', { x: TYPES[real][0] }]); if (real === 'rar' && b.length > 12) { const enc = b[6] === 0 ? (b[10] & 0x80) : idx(b.subarray(0, 64), [0x03, 0x04]) >= 0; if (enc) S.push(['bad', 'z_enc', {}]); } }
  else if (real === 'iso' || real === 'vhd' || real === 'dmg') S.push(['mid', 'n_cont', { x: TYPES[real][0] }]);
  else if (real === 'chm') S.push(['bad', 't_exe', { x: 'CHM' }]);
  else if (real === 'one') { S.push(['mid', 'o_one', {}]); const l = lat(b); const em = [...l.matchAll(/([\w \-]{1,60}\.(exe|bat|cmd|hta|vbs|js|wsf|lnk|ps1|chm|scr|msi))\b/gi)].map(x => x[1]); if (em.length) S.push(['bad', 'z_danger', { n: em.length, x: [...new Set(em)].slice(0, 4).join(', ') }]); }
  else if (real === 'crx') S.push(['mid', 'x_ext', { x: 'Chrome' }]);
  else if (['html', 'svg', 'hta', 'xml', 'text', 'ps1', 'bat', 'vbs', 'js', 'sh', 'py', 'urlf', 'reg'].includes(real)) {
    const s = decodeText(b.subarray(0, 4 * 1024 * 1024)); R.text = s.slice(0, 6000);
    if (real === 'html' || real === 'svg' || real === 'hta') { htmlAnalyze(s, S, R, real === 'svg'); if (real === 'hta') S.push(['bad', 't_script', { x: 'HTA' }]); if (real === 'html' && depth === 0) S.push(['mid', 'h_local', {}]); }
    else if (real === 'urlf') { const u = /url\s*=\s*(\S+)/i.exec(s); const t = u ? u[1] : '?'; S.push([/^(file|\\\\|smb|search-ms|ms-|javascript|vbscript)/i.test(t) || /\.(exe|hta|bat|cmd|js|vbs|lnk|scr)$/i.test(t) ? 'bad' : 'mid', 't_urlf', { x: t.slice(0, 120) }]); }
    else if (real === 'reg') S.push(['bad', 't_reg', {}]);
    else if (['ps1', 'bat', 'vbs', 'js', 'sh', 'py'].includes(real)) { S.push(['bad', 't_script', { x: TYPES[real][0] }]); cmdSignals(s, S); }
    else { cmdSignals(s, S); if (real === 'xml' && /searchconnectordescription|libraryDescription/i.test(s) && /<url>\s*(https?:|\\\\)/i.test(s)) S.push(['bad', 't_urlf', { x: 'search-ms/WebDAV' }]); }
    secretSignals(s, S);
    R.urls.push(...(s.match(/\bhttps?:\/\/[^\s"'<>()\\]{4,300}/gi) || []).slice(0, 200));
  }
  // tipo real vs extensión
  const T = TYPES[real];
  if (T && ext && !T[1].includes(ext) && !(real === 'zip' && R.real !== 'zip') && !S.some(s => s[1] === 'o_enc')) {
    const r = TYPES[R.real] || T, active = r[2] || ['ole', 'ooxml', 'pdf', 'rtf', 'iso', 'vhd', 'one', 'zip', 'rar', '7z'].includes(R.real) && !r[1].includes(ext);
    if (!r[1].includes(ext)) S.push([active && (HARMLESS.includes(ext) || !EXE.includes(ext)) && r[2] ? 'bad' : (active ? 'mid' : 'info'), 't_mismatch', { a: ext, b: r[0] }]);
  }
  if (!ext && T && T[2] && !S.some(s => s[1] === 't_exe' || s[1] === 't_script')) S.push(['mid', 't_noext', { b: T[0] }]);
  R.typeName = (TYPES[R.real] || ['Archivo binario'])[0];
  R.urls = [...new Set(R.urls.map(u => u.trim().replace(/[.,;:]+$/, '')))].filter(u => !/^https?:\/\/(schemas\.(openxmlformats|microsoft)\.org|purl\.org|www\.w3\.org|ns\.adobe\.com|schemas\.microsoft\.com|www\.apache\.org|xmlns\.)/i.test(u)).slice(0, 40);
  R.verdict = S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok';
  return R;
}
async function zipAnalyze(b, S, R, ext, depth, opts) {
  const en = zipEntries(b), names = en.map(e => e.name); R.entries = en.length;
  const has = re => names.some(n => re.test(n));
  if (has(/^\[Content_Types\]\.xml$/)) R.real = 'ooxml';
  else if (has(/^AndroidManifest\.xml$/) && has(/\.dex$/)) R.real = 'apk';
  else if (has(/^Payload\/[^/]+\.app\//)) R.real = 'ipa';
  else if (has(/^META-INF\/MANIFEST\.MF$/i) && has(/\.class$/)) R.real = 'jar';
  else if (has(/^mimetype$/) && has(/^META-INF\/container\.xml$/)) R.real = 'epub';
  else if (has(/^mimetype$/) && has(/^content\.xml$/)) R.real = 'odf';
  else if (has(/^AppxManifest\.xml$/i) || has(/^AppxMetadata\//i)) R.real = 'msix';
  else if (has(/^manifest\.json$/) && (has(/\.js$/) || ext === 'xpi' || ext === 'crx')) R.real = 'xpi';
  const enc = en.filter(e => e.flags & 1);
  if (enc.length) S.push(['bad', 'z_enc', {}]);
  const ratio = en.reduce((a, e) => a + (e.usize || 0), 0) / Math.max(1, b.length); if (ratio > 200) S.push(['mid', 'z_bomb', { x: Math.round(ratio) }]);
  const read = async n => { const e = en.find(x => x.name === n); return e && e.usize < MAXZIP ? zipRead(b, e) : null; };
  if (R.real === 'ooxml') {
    if (has(/vbaProject\.bin$/i)) { const e = en.find(x => /vbaProject\.bin$/i.test(x.name)); const d = e ? await zipRead(b, e) : null; const o = d && cfb(d); let src = null; if (o) try { src = vbaSource(o); } catch (_) {} if (src) { vbaSignals(src, S); R.macros = src.slice(0, 20000); } else S.push(['bad', 'o_macro', {}]); }
    if (has(/(^|\/)activeX\//i)) S.push(['mid', 'o_activex', {}]);
    const embs = names.filter(n => /\/embeddings\//i.test(n)); if (embs.length) S.push(['mid', 'o_ole', {}]);
    for (const n of embs.slice(0, 10)) { const d = await read(n); if (d && d.length > 8) { const o = cfb(d); const l = lat(d); if (/Equation\.3|0002CE02/i.test(l) || (o && o.entries.some(e => /Equation Native/i.test(e.name)))) S.push(['bad', 'o_eqn', {}]); const em = /([\w \-]{1,60}\.(exe|bat|cmd|hta|vbs|js|wsf|lnk|ps1|chm|scr|msi|jar))\0/i.exec(l); if (em) S.push(['bad', 'z_danger', { n: 1, x: em[1] }]); } }
    for (const n of names.filter(n => /\.rels$/i.test(n)).slice(0, 60)) {
      const d = await read(n); if (!d) continue; const s = tu8.decode(d);
      for (const m of s.matchAll(/<Relationship\b[^>]*>/gi)) { const r = m[0]; if (!/TargetMode\s*=\s*"External"/i.test(r)) continue; const t = (/Target\s*=\s*"([^"]*)"/i.exec(r) || [])[1] || '', ty = (/Type\s*=\s*"([^"]*)"/i.exec(r) || [])[1] || '';
        if (/attachedTemplate|oleObject|frame|subDocument|externalLinkPath|package/i.test(ty) || /^(\\\\|file:|mhtml:|ms-|search-ms)/i.test(t)) S.push(['bad', 'o_ext', { x: t.slice(0, 100) }]); else if (/^https?:/i.test(t)) R.urls.push(t); }
    }
    for (const n of names.filter(n => /^(word\/(document|header\d*|footer\d*)|xl\/worksheets\/sheet\d+|xl\/sharedStrings)\.xml$/i.test(n)).slice(0, 30)) {
      const d = await read(n); if (!d) continue; const s = tu8.decode(d);
      if (/\bDDEAUTO\b|<w:fldSimple[^>]*\bDDE\b|<w:instrText[^>]*>\s*DDE\b|\bddeService\b/i.test(s) || /=\s*(cmd|msexcel)\s*\|/i.test(s)) S.push(['bad', 'o_dde', {}]);
      if (/INCLUDEPICTURE|INCLUDETEXT/i.test(s) && /https?:|\\\\/.test(s)) S.push(['mid', 'o_include', {}]);
    }
    if (has(/^xl\/macrosheets\//i)) S.push(['bad', 'o_xlm', {}]);
  } else if (R.real === 'apk') {
    const d = await read('AndroidManifest.xml'); if (d) apkSignals(d, names, S, R); else S.push(['mid', 'a_apk', { p: '?' }]);
  } else if (R.real === 'xpi') {
    const d = await read('manifest.json'); let p = []; try { const j = JSON.parse(tu8.decode(d).replace(/^\uFEFF/, '')); p = [].concat(j.permissions || [], j.host_permissions || [], ((j.content_scripts || [])[0] || {}).matches || []); } catch (_) {}
    const wide = p.filter(x => /<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*|^(cookies|webRequest|webRequestBlocking|debugger|clipboardRead|nativeMessaging|management|proxy|history|tabs|scripting|declarativeNetRequest)$/.test(x));
    S.push([wide.length > 2 ? 'bad' : 'mid', 'x_ext', { x: wide.slice(0, 6).join(', ') || '—' }]);
  } else if (['jar', 'msix', 'ipa'].includes(R.real)) S.push(['bad', 't_exe', { x: TYPES[R.real][0] }]);
  else if (R.real === 'odf') { if (has(/^Basic\/.+\.xml$/) && !names.every(n => !/^Basic\/[^/]+\/(?!script-lb|dialog-lb).+\.xml$/.test(n))) S.push(['bad', 'o_macro', {}]); if (has(/^Scripts\//)) S.push(['bad', 'o_macro', {}]); }
  else {
    // zip común: mirar qué trae
    const danger = names.filter(n => !n.endsWith('/') && (EXE.includes(extOf(n)) || CONT.includes(extOf(n)) || MACRO.includes(extOf(n))));
    if (danger.length) S.push(['bad', 'z_danger', { n: danger.length, x: danger.slice(0, 5).map(n => n.split('/').pop()).join(', ') }]);
    const nested = names.filter(n => ARCH.includes(extOf(n)) || CONT.includes(extOf(n)));
    if (nested.length) S.push(['mid', 'z_nested', { x: nested.slice(0, 3).map(n => n.split('/').pop()).join(', ') }]);
    if (en.length === 1 && danger.length === 1) S.push(['bad', 'z_single', {}]);
    // revisar por dentro hasta MAXDEPTH (sin contraseña y archivos razonables)
    if (depth < MAXDEPTH) {
      let tot = 0;
      for (const e of en.filter(e => !e.name.endsWith('/') && !(e.flags & 1)).slice(0, 60)) {
        if (e.usize > MAXZIP || (tot += e.usize) > MAXTOTAL) break;
        const d = await zipRead(b, e); if (!d) continue;
        const c = await analyze({ name: e.name.split('/').pop(), bytes: d }, { depth: depth + 1, noHash: false });
        c.path = e.name; R.children.push(c);
      }
      for (const c of R.children) if (c.verdict === 'bad' && !danger.includes(c.path)) S.push(['bad', 'z_inner', { x: c.path.split('/').pop() }]);
      else if (c.verdict === 'mid' && !S.some(s => s[1] === 'z_inner_mid')) S.push(['mid', 'z_inner_mid', { x: c.path.split('/').pop() }]);
    }
  }
}

/* ---------- textos pegados: comandos, frases semilla, claves y firmas cripto ---------- */
function secretSignals(s, S) {
  const words = s.trim().toLowerCase().split(/\s+/);
  const seedish = (w) => [12, 15, 18, 21, 24].includes(w.length) && w.every(x => /^[a-z]{3,8}$/.test(x));
  let found = seedish(words);
  if (!found) { const lines = s.toLowerCase().match(/(?:\b[a-z]{3,8}\b[\s,]+){11,23}\b[a-z]{3,8}\b/g) || []; found = lines.some(l => seedish(l.trim().split(/[\s,]+/)) && /seed|semilla|frase|phrase|mnemonic|wallet|billetera|recovery|recuper|palabras|words/i.test(s)); }
  if (found) S.push(['bad', 'k_seed', {}]);
  if (/(^|[^0-9a-fA-Fx])(0x)?[0-9a-fA-F]{64}([^0-9a-fA-F]|$)/.test(s) && !/0x[0-9a-fA-F]{64}[0-9a-fA-F]/.test(s) && s.trim().length < 140) S.push(['bad', 'k_priv', {}]);
  if (/\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/.test(s)) S.push(['bad', 'k_priv', {}]);
}
const MAXU = 2n ** 255n;
const word = (h, i) => h.slice(8 + i * 64, 8 + (i + 1) * 64), addr = w => '0x' + w.slice(24), big = w => { try { return BigInt('0x' + w); } catch (_) { return 0n; } };
function sigCheck(txt) { // decodifica lo que te piden firmar
  const S = [], s = txt.trim();
  let j = null; try { j = JSON.parse(s); } catch (_) { const m = /\{[\s\S]*"primaryType"[\s\S]*\}/.exec(s); if (m) try { j = JSON.parse(m[0]); } catch (__) {} }
  if (j && typeof j === 'object') {
    if (Array.isArray(j) && j[0] && j[0].data) { j = j[0]; }
    if (j.params && j.method) { const p = j.params, d = Array.isArray(p) ? p.find(x => x && (x.data || x.input)) : null; if (d) return sigCheck(d.data || d.input); const t = Array.isArray(p) ? p.find(x => typeof x === 'string' && x.includes('primaryType')) : null; if (t) return sigCheck(t); if (/eth_sign$/.test(j.method)) { S.push(['bad', 'f_blind', {}]); return S; } }
    if (j.data && typeof j.data === 'string' && /^0x[0-9a-f]{8}/i.test(j.data)) return sigCheck(j.data);
    const pt = j.primaryType || '', m = j.message || {}, dom = j.domain || {};
    if (/^Permit(Single|Batch|TransferFrom|WitnessTransferFrom|BatchTransferFrom)?$/i.test(pt) || /permit/i.test(pt)) {
      const sp = m.spender || (m.details && m.spender) || '?', val = m.value || m.amount || (m.details && m.details.amount) || (m.permitted && m.permitted.amount) || '';
      let unl = false; try { unl = BigInt(val || 0) >= 2n ** 159n; } catch (_) {}
      S.push(['bad', 'f_permit', { s: sp, t: dom.name || dom.verifyingContract || '?', a: unl ? '∞' : (val || '?') }]);
    } else if (/OrderComponents|^Order$|BulkOrder|SeaportOrder/i.test(pt)) {
      const off = (m.offerer || m.trader || '').toLowerCase(), cons = (m.consideration || []).map(c => (c.recipient || '').toLowerCase());
      if (cons.length && !cons.includes(off)) S.push(['bad', 'f_order', {}]); else S.push(['mid', 'f_order2', {}]);
    } else if (pt) S.push(['mid', 'f_typed', { t: pt, d: dom.name || '?' }]);
    if (j.domain && j.domain.verifyingContract) S.push(['info', 'f_contract', { x: j.domain.verifyingContract }]);
    return S;
  }
  const h = s.replace(/^0x/i, '').replace(/\s+/g, '').toLowerCase();
  if (/^[0-9a-f]{8,}$/.test(h) && h.length % 2 === 0) {
    if (h.length === 64) { S.push(['bad', 'f_blind', {}]); S.push(['bad', 'k_priv', {}]); return S; }
    const sel = h.slice(0, 8), w = i => word(h, i);
    const amt = x => { const v = big(x); return v >= MAXU || v >= 10n ** 30n ? '∞' : v.toString(); };
    if (sel === '095ea7b3' || sel === '39509351') { const a = amt(w(1)); S.push([a === '∞' ? 'bad' : 'mid', a === '∞' ? 'f_approve_inf' : 'f_approve', { s: addr(w(0)), a }]); }
    else if (sel === 'a22cb465') S.push([big(w(1)) ? 'bad' : 'ok', big(w(1)) ? 'f_all' : 'f_all_off', { s: addr(w(0)) }]);
    else if (sel === 'a9059cbb') S.push(['mid', 'f_transfer', { s: addr(w(0)), a: big(w(1)).toString() }]);
    else if (sel === '23b872dd' || sel === '42842e0e' || sel === 'b88d4fde') S.push(['mid', 'f_transferfrom', { f: addr(w(0)), s: addr(w(1)) }]);
    else if (sel === 'd505accf') S.push(['bad', 'f_permit', { s: addr(w(1)), t: '?', a: amt(w(2)) }]);
    else if (sel === '87517c45') S.push(['bad', 'f_approve_inf', { s: addr(w(1)), a: amt(w(2)) }]);
    else if (sel === '2b67b570' || sel === '2a2d80d1') S.push(['bad', 'f_permit', { s: '?', t: 'Permit2', a: '?' }]);
    else if (['ac9650d8', '5ae401dc', '1f0464d1', '252dba42', '82ad56cb', '174dea71'].includes(sel)) S.push(['mid', 'f_multi', {}]);
    else if (sel === 'a0712d68' || sel === '1249c58b' || sel === '6a627842' || /^(4e71d92d|372500ab|2e7ba6ef|3d13f874)$/.test(sel)) S.push(['mid', 'f_claim', {}]);
    else S.push(['mid', 'f_unknown', { x: '0x' + sel }]);
    // direcciones de "dirección de quemado" o nulas como receptor
    return S;
  }
  if (/^0x[0-9a-f]+$/i.test(s) === false && /eth_sign|personal_sign/i.test(s)) S.push(['mid', 'f_msg', {}]);
  return S;
}
/* Links dentro de un mensaje: con https://, con "www." o escritos sin nada adelante (correo.com.ar/pago).
   No toma mails, nombres de archivo ni palabras pegadas por un punto ("llegó.El"). */
const TLDS = new Set(('com net org info biz online site website store app dev io ai me tv cc co page link club pro tech space fun blog news world today email cloud digital agency bank money finance network team one pw su ws name mobi asia eu lat goog example test ' + 'top xyz click cam rest lol icu buzz cfd sbs monster quest bond support live tk ml ga cf gq work country kim loan win vip shop claims gift cyou beauty hair pics autos boats homes skin motorcycles').split(' '));
const NOFILE = /\.(pdf|docx?|xlsx?|pptx?|zip|rar|7z|exe|msi|apk|jpe?g|png|gif|webp|mp[34]|mov|avi|txt|csv|html?|js|ts|py|sh|json|xml|md)$/i;
function findLinks(txt) {
  const out = [], seen = new Set(), t = txt.replace(/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g, '').replace(/\bhxxp(s?):/gi, 'http$1:').replace(/\[\.\]|\(\.\)/g, '.');
  const add = u => { u = u.replace(/[.,;:!?…*_~،؛؟。、]+$/, ''); const k = u.replace(/^https?:\/\//i, '').replace(/\/$/, '').toLowerCase(); if (u.length > 3 && !seen.has(k)) { seen.add(k); out.push(u); } };
  const rest = t.replace(/https?:\/\/[^\s"'<>()\[\]{}|\\^`«»“”‘’]{3,2000}/gi, m => { add(m); return ' '; });
  const L = 'a-z0-9\\u00df-\\u024f\\u0370-\\u03ff\\u0400-\\u04ff';
  const re = new RegExp('(?<![' + L + '@./_=-])((?:[' + L + '](?:[' + L + '-]{0,61}[' + L + '])?\\.)+)([a-z]{2,24})(?![' + L + '@_-])(?!\\.[' + L + '])(:\\d{2,5})?([/?#][^\\s"\'<>()\\[\\]{}|\\\\^`«»“”‘’]*)?', 'gi');
  for (const m of rest.matchAll(re)) {
    const host = (m[1] + m[2]).toLowerCase(), tld = m[2].toLowerCase(), n = host.split('.').length, path = m[4] || '', www = host.startsWith('www.');
    if (!path && !www && (NOFILE.test(host) || /^[A-Z]/.test(m[2]) && !/^[A-Z.]+$/.test(m[1] + m[2]))) continue;
    if (TLDS.has(tld) || www || (path && n >= 3) || (tld.length === 2 && (path.length > 1 || n >= 3 && SLD.includes(host.split('.')[n - 2])))) add(m[0]);
  }
  return out;
}
function textCheck(txt) {
  const S = [];
  cmdSignals(txt, S); secretSignals(txt, S);
  if (/(win(dows)?\s*(key|tecla)?\s*\+\s*r\b|⊞\s*\+\s*r\b|ctrl\s*\+\s*v\b|cmd\s*\+\s*space|(abr|open|ouvr|öffn|oeffn|افتح)\S*\s+(\S+\s+){0,3}terminal\b)/i.test(txt) && /(verif|vérif|captcha|human|humain|mensch|robot|confirm|fix|arregl|überprüf|تحقق|روبوت)/i.test(txt)) S.push(['bad', 'h_clickfix', {}]);
  const f = sigCheck(txt); for (const x of f) if (!S.some(y => y[1] === x[1])) S.push(x);
  const own = S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok';
  // cada link del mensaje pasa por el mismo análisis local que la casilla Links; vale el peor resultado
  const links = [];
  for (const u of findLinks(txt).slice(0, 200)) { let r = null; try { r = linkCheck(u); } catch (_) {} if (r && !r.err) links.push({ u, host: r.host || u.slice(0, 60), verdict: r.verdict, sig: r.sig }); }
  const rank = { bad: 0, mid: 1, ok: 2 }; links.sort((a, b) => rank[a.verdict] - rank[b.verdict]);
  for (const v of ['bad', 'mid']) { const h = [...new Set(links.filter(l => l.verdict === v).map(l => l.host))]; if (h.length) S.push([v, 't_link_' + v, { x: h.slice(0, 5).join(', ') + (h.length > 5 ? '…' : '') }]); }
  const verdict = S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok';
  return { sig: S, urls: links.map(l => l.u), links, verdict, byLink: verdict !== 'ok' && own !== verdict };
}

/* ---------- links ---------- */
const SH = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd', 'ow.ly', 'rebrand.ly', 'shorturl.at', 'goo.su', 't.ly', 's.id', 'rb.gy', 'tiny.cc', 'buff.ly', 'lnkd.in', 'qrco.de', 'linktr.ee', 'bit.do', 'v.gd', 'surl.li', 'urlz.fr', 'acortar.link', 'shorturl.asia'];
const BR = ['paypal', 'mercadopago', 'mercadolibre', 'mercadolivre', 'google', 'apple', 'icloud', 'microsoft', 'outlook', 'office365', 'netflix', 'whatsapp', 'facebook', 'instagram', 'binance', 'metamask', 'trustwallet', 'coinbase', 'phantom', 'uniswap', 'opensea', 'ledger', 'trezor', 'exodus', 'kraken', 'bybit', 'okx', 'kucoin', 'santander', 'bbva', 'galicia', 'macro', 'brubank', 'uala', 'naranjax', 'amazon', 'dhl', 'fedex', 'correo', 'afip', 'arca', 'anses', 'itau', 'nubank', 'caixa', 'bradesco', 'sparkasse', 'postbank', 'laposte', 'ameli', 'chase', 'wellsfargo', 'steam', 'roblox', 'tiktok', 'telegram', 'discord', 'lemon', 'belo', 'ripio', 'buenbit', 'tronlink', 'pancakeswap', 'blockchain'];
const OFFICIAL = { metamask: ['metamask.io'], trustwallet: ['trustwallet.com'], phantom: ['phantom.com', 'phantom.app'], coinbase: ['coinbase.com'], binance: ['binance.com', 'binance.us'], uniswap: ['uniswap.org', 'app.uniswap.org'], opensea: ['opensea.io'], ledger: ['ledger.com'], trezor: ['trezor.io'], exodus: ['exodus.com'], kraken: ['kraken.com'], bybit: ['bybit.com'], okx: ['okx.com'], kucoin: ['kucoin.com'], pancakeswap: ['pancakeswap.finance'], tronlink: ['tronlink.org'], lemon: ['lemon.me'], belo: ['belo.app'], ripio: ['ripio.com'], buenbit: ['buenbit.com'], paypal: ['paypal.com'], mercadopago: ['mercadopago.com.ar', 'mercadopago.com'], mercadolibre: ['mercadolibre.com.ar', 'mercadolibre.com'], google: ['google.com'], apple: ['apple.com'], microsoft: ['microsoft.com'], netflix: ['netflix.com'], whatsapp: ['whatsapp.com'], facebook: ['facebook.com'], instagram: ['instagram.com'], amazon: ['amazon.com'], steam: ['steampowered.com', 'steamcommunity.com'], discord: ['discord.com'], telegram: ['telegram.org'] };
const BADTLD = ['zip', 'mov', 'top', 'xyz', 'click', 'cam', 'rest', 'lol', 'icu', 'buzz', 'cfd', 'sbs', 'monster', 'quest', 'bond', 'support', 'live', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'country', 'kim', 'loan', 'win', 'vip', 'shop', 'claims', 'gift', 'cyou', 'beauty', 'hair', 'pics', 'autos', 'boats', 'homes', 'skin', 'motorcycles'];
const HOSTING = ['pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com', 'github.io', 'glitch.me', 'herokuapp.com', 'onrender.com', 'replit.app', 'repl.co', 'weebly.com', 'wixsite.com', 'blogspot.com', 'webflow.io', 'framer.app', 'ipfs.io', 'dweb.link', 'r2.dev', 'square.site', 'sites.google.com', 'forms.gle', 'docs.google.com', 'storage.googleapis.com', 'blob.core.windows.net', 'web.core.windows.net', 'translate.goog', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'surge.sh', 'carrd.co', 'gitbook.io', 'notion.site', 'typedream.app', 'mystrikingly.com', 'jimdosite.com'];
const FILEHOST = ['drive.google.com', 'dropbox.com', 'mega.nz', 'mediafire.com', 'cdn.discordapp.com', 'media.discordapp.net', 'we.tl', 'wetransfer.com', 'onedrive.live.com', '1drv.ms', 'sendspace.com', 'gofile.io', 'anonfiles.com', 'pixeldrain.com', 'transfer.sh', 'catbox.moe', 'files.catbox.moe', 'bitbucket.org', 'github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com', 'gitlab.com'];
const SLD = ['com', 'co', 'org', 'net', 'gob', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'mil', 'nom', 'int', 'ltd', 'plc', 'me', 'web'];
function regDom(h) { const p = h.split('.'); if (p.length <= 2) return h; return (SLD.includes(p[p.length - 2]) && p[p.length - 1].length === 2) ? p.slice(-3).join('.') : p.slice(-2).join('.'); }
function lev(a, b) { if (Math.abs(a.length - b.length) > 3) return 9; const d = [...Array(b.length + 1).keys()]; for (let i = 1; i <= a.length; i++) { let p = d[0]; d[0] = i; for (let j = 1; j <= b.length; j++) { const t = d[j]; d[j] = Math.min(d[j] + 1, d[j - 1] + 1, p + (a[i - 1] === b[j - 1] ? 0 : 1)); p = t; } } return d[b.length]; }
const fold = s => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/rn/g, 'm').replace(/vv/g, 'w');
/* Marca dentro de un nombre: palabra completa o marca + palabra de gancho ("bbvaonline"); las marcas largas valen en cualquier parte.
   Así "marca", "purchase" o "lemonde" no se confunden con arca, chase o lemon. */
const LURE = '(online|login|signin|segur[oa]|secure|security|app|web|home|homebanking|banking|bank|banco|pay|pago|id|help|ayuda|support|soporte|service|servicio|client\\w*|verif\\w*|account|cuenta|wallet|token|swap|claim|bonus|promo|premio|gift|update|alert\\w*|oficial|official|argentin[ao]|arg|ar|gob|express|envios?|paquetes?|turnos?|tramites?|deudas?|pagos|cobros?|bono|multas?|aduana|tracking|delivery)';
const BRW = {}; const brandRe = b => BRW[b] || (BRW[b] = b.length >= 6 && b !== 'google' && b !== 'ledger' && b !== 'exodus' && b !== 'chase' && b !== 'galicia' && b !== 'amazon' ? new RegExp(b) : new RegExp('^(' + LURE + ')?' + b + '(' + LURE + ')?\\d*$'));
const hasBrand = (toks, b) => toks.some(t => brandRe(b).test(t));
const toks = s => s.split(/[^a-z0-9]+/).filter(Boolean);
// dominios legítimos que contienen marcas o palabras como "banco" o "pago"
const SAFE = new Set('bancogalicia.com bancogalicia.com.ar galicia.ar bancoprovincia.com.ar bancociudad.com.ar bancopatagonia.com.ar bancocredicoop.coop bna.com.ar bancor.com.ar bancosantafe.com.ar bancoentrerios.com.ar hipotecario.com.ar supervielle.com.ar icbc.com.ar santander.com.ar santander.com santander.com.br santander.es santander.com.mx macro.com.ar bancomacro.com.ar bbva.com.ar bbva.com bbva.es bbva.mx bancodechile.cl bancoestado.cl bancolombia.com bancodebogota.com.co bancoppel.com pagofacil.com.ar rapipago.com.ar pagomiscuentas.com redlink.com.ar uala.com.ar naranjax.com brubank.com correoargentino.com.ar andreani.com correos.es correos.cl correosdemexico.gob.mx correios.com.br bb.com.br caixa.gov.br bradesco.com.br itau.com.br nubank.com.br laposte.fr labanquepostale.fr ameli.fr sparkasse.de postbank.de dhl.com dhl.de fedex.com chase.com wellsfargo.com bankofamerica.com microsoftonline.com office.com office365.com outlook.com live.com icloud.com googleusercontent.com googleapis.com google.dev googleblog.com facebookmail.com fbcdn.net amazonaws.com whatsapp.net wa.me t.me paypalobjects.com paypal.me steampowered.com steamcommunity.com steamstatic.com blockchain.com telegra.ph finance.com goggle.com paypay.ne.jp mercadolivre.com.br mercadopago.com.br mercadolibre.com.mx mercadolibre.cl mercadolibre.com.co mercadolibre.com.uy mercadolibre.com.pe mercadolibre.com.ve mercadolibre.com.ec mercadopago.com.mx mercadopago.cl mercadopago.com.co mercadopago.com.uy mercadopago.com.pe veriquaes.com dhl-express.com bancochile.cl bancofalabella.cl'.split(' '));
const GOV = /(^|\.)(gob|gov|gouv|edu|mil|jus)(\.[a-z]{2})?$/;
const CDN = /(^|\.)(cloudflare\.net|akamai(zed)?\.net|edgekey\.net|edgesuite\.net|cloudfront\.net|fastly\.net|azureedge\.net)$/;
const swap1 = (a, b) => { if (a.length !== b.length) return false; const d = []; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d.push(i); return d.length === 2 && d[1] === d[0] + 1 && a[d[0]] === b[d[1]] && a[d[1]] === b[d[0]]; };
function linkCheck(raw0) {
  let raw = (raw0 || '').trim(); if (!raw) return null;
  if (/^(javascript|vbscript|data):/i.test(raw)) return { sig: [['bad', 'l_scheme', { x: raw.split(':')[0] }]], verdict: 'bad', host: '', dom: '' };
  if (!/^[a-z][a-z0-9+.-]*:/i.test(raw)) raw = 'https://' + raw;
  let u; try { u = new URL(raw); } catch (_) { return { err: 1 }; }
  if (!/^https?:$/.test(u.protocol)) return { sig: [['bad', 'l_scheme', { x: u.protocol.replace(':', '') }]], verdict: 'bad', host: '', dom: '' };
  const host = u.hostname.toLowerCase().replace(/\.$/, ''), dom = regDom(host), S = [], path = (p => { try { return decodeURIComponent(p); } catch (_) { return p; } })((u.pathname + u.search).toLowerCase()).slice(0, 2000), base = dom.split('.')[0];
  const ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':') || /^\[/.test(host);
  if (!ip && (!host.includes('.') || /[%\s]/.test(host))) return { err: 1 };
  if (u.protocol === 'http:') S.push(['mid', 'l_http', {}]);
  if (ip) S.push(['bad', 'l_ip', {}]);
  if (/(^|\.)xn--/.test(host)) S.push(['bad', 'l_puny', {}]);
  if (u.username || /@/.test(raw.split('/').slice(0, 3).join('/'))) S.push(['bad', 'l_at', {}]);
  if (SH.includes(host)) S.push(['mid', 'l_short', {}]);
  const tld = host.split('.').pop(); if (BADTLD.includes(tld)) S.push(['mid', 'l_tld', { x: '.' + tld }]);
  const hostOn = HOSTING.find(h => host === h || host.endsWith('.' + h));
  const sub = host.slice(0, Math.max(0, host.length - dom.length));
  const isOff = Object.values(OFFICIAL).some(l => l.some(o => dom === regDom(o))) || SAFE.has(dom) || GOV.test(dom), known = isOff && !hostOn;
  const hostT = toks(sub + (hostOn ? host.slice(0, -hostOn.length) : '')), nested = /(?:^|\.)((?:[a-z0-9-]+)\.(?:com|net|org|gob|gov|gouv|edu)(?:\.[a-z]{2})?)\.$/.exec(sub);
  const segs = path.split('?')[0].split('/').map(toks).filter(t => t.length && t.length < 4), lureP = /(log-?in|sign-?in|verif|secure|account|cuenta|passw|contrase|webscr|unlock|suspend|update|wallet|connexion|anmeld|senha)/.test(path), odd = hostOn || ip || /wp-(content|includes|admin)|\.well-known/.test(path);
  const own = b => dom.includes(b) && b.length > 4 || base === b;
  const inHost = !known && BR.find(b => !own(b) && hasBrand(hostT, b)), inPath = !known && !inHost && BR.find(b => !own(b) && segs.some(t => hasBrand(t, b)));
  if (!known && nested && !hostOn && !CDN.test(dom)) S.push(['bad', 'l_brand', { x: nested[1], d: dom }]);
  else if (inHost) S.push(['bad', 'l_brand', { x: inHost, d: hostOn ? host : dom }]);
  else if (inPath && (odd || lureP)) S.push(['bad', 'l_brand', { x: inPath, d: hostOn ? host : dom }]);
  else if (hostOn) S.push(['mid', 'l_free', { x: hostOn }]);
  for (const [b, offs] of Object.entries(OFFICIAL)) {
    if (hostOn) break;
    if (offs.some(o => host === o || host.endsWith('.' + o))) { S.push(['ok', 'l_official', { x: b }]); break; }
    if (known) continue;
    const fb = fold(base), bt = toks(base);
    if (base !== b && (fb === b || (b.length >= 6 && (lev(base, b) <= (b.length > 8 ? 2 : 1) || swap1(base, b))) || hasBrand(bt, b) || (fb !== base && hasBrand(toks(fb), b)))) { S.push(['bad', 'l_look', { x: b, o: offs[0], d: dom }]); break; }
  }
  // bancos y servicios sin dominio oficial en la lista: marca + gancho ("bbva-online", "afip-gob") o marca con una terminación típica de estafa
  if (!known && !hostOn && !S.some(s => s[1] === 'l_brand' || s[1] === 'l_look')) {
    const bt = toks(base), lr = new RegExp('^' + LURE + '$'), b = BR.find(b => !OFFICIAL[b] && bt.some(t => t === b || t !== b && new RegExp('^(' + LURE + ')?' + b + '(' + LURE + ')?$').test(t)) && (bt.length === 1 ? bt[0] !== b || BADTLD.includes(tld) : bt.every(t => t.includes(b) || lr.test(t)) || BADTLD.includes(tld)));
    if (b) S.push([['correo', 'macro', 'galicia', 'caixa', 'arca', 'chase', 'blockchain'].includes(b) && !BADTLD.includes(tld) ? 'mid' : 'bad', 'l_brand', { x: b, d: dom }]);
  }
  if ((base.match(/-/g) || []).length >= 2) S.push(['mid', 'l_hyph', {}]);
  if (host.split('.').length > 4) S.push(['mid', 'l_deep', {}]);
  const fx = extOf(u.pathname); if (EXE.includes(fx) || CONT.includes(fx) || MACRO.includes(fx) || (['zip', 'rar', '7z'].includes(fx) && FILEHOST.some(h => host === h || host.endsWith('.' + h)))) S.push([EXE.includes(fx) || CONT.includes(fx) ? 'bad' : 'mid', 'l_dl', { x: fx }]);
  if (/(claim|airdrop|connect-?wallet|walletconnect|wallet-?connect|validate-?wallet|sync-?wallet|rectif|revoke|recover(y)?-?phrase|seed-?phrase|import-?wallet|dapp-?(fix|sync)|unlock-?wallet|giveaway|double-?your|free-?(btc|eth|usdt|nft|mint)|mint-?now|bonus-?usdt)/.test(host + path)) S.push(['bad', 'l_drain', {}]);
  if (/(login|signin|sign-in|verify|verific|secure|account|cuenta|update|actualiz|unlock|desbloq|suspend|confirm|wallet|billetera|banco|bank|token|pago|payment|refund|reembolso)/.test(sub + base) && !known) S.push(['mid', 'l_words', {}]);
  if (/[?&](url|redirect|redir|next|goto|target|dest|destination|continue|returnto|u|q)=https?/i.test(u.search) && (u.pathname !== '/search')) S.push(['mid', 'l_redir', {}]);
  if (FILEHOST.some(h => host === h || host.endsWith('.' + h)) && !S.some(s => s[1] === 'l_dl')) S.push(['mid', 'l_filehost', {}]);
  if (!S.some(s => s[0] !== 'ok')) S.push(['ok', 'l_none', {}]);
  for (let i = S.length - 1; i >= 0; i--) if (S.findIndex(y => y[1] === S[i][1]) !== i) S.splice(i, 1);
  return { sig: S, host, dom, url: u.href, origin: u.origin, ip, verdict: S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok' };
}

/* ---------- direcciones cripto ---------- */
function addrKind(a) {
  a = (a || '').trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(a)) return 'evm';
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a)) return 'tron';
  if (/^(bc1|tb1)[02-9ac-hj-np-z]{11,87}$/i.test(a) || /^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a)) return 'btc';
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) return 'sol';
  return '';
}

const API = { analyze, sniff, linkCheck, textCheck, findLinks, sigCheck, addrKind, zipEntries, cfb, vbaSource, TYPES, EXE, regDom };
if (typeof module !== 'undefined' && module.exports) module.exports = API; else G.VQEscudo = API;
})(typeof window !== 'undefined' ? window : globalThis);
