/* VeriQuaes · Escudo VQ (página). Usa escudo-motor.js. El archivo se analiza en el navegador y nunca se sube.
   Consultas opcionales que salen del equipo (solo datos mínimos): huella SHA-256 → hashlookup.circl.lu;
   dominio → rdap.org; origen del link (sin ruta ni parámetros) y direcciones cripto → api.gopluslabs.io. */
(function () {
'use strict';
const T = JSON.parse(document.getElementById('vqt').textContent), E = window.VQEscudo;
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (s, o) => String(s || '').replace(/\{(\w+)\}/g, (_, k) => o && o[k] !== undefined ? o[k] : '');
const LANG = document.documentElement.lang || 'es', nf = new Intl.NumberFormat(LANG);
const size = n => n < 1024 ? nf.format(n) + ' B' : n < 1048576 ? nf.format(+(n / 1024).toFixed(1)) + ' KB' : nf.format(+(n / 1048576).toFixed(1)) + ' MB';
const e = encodeURIComponent;
const LV = { bad: 'bad', mid: 'mid', ok: 'ok', info: 'info' };
const TN = {}; for (const [k, v] of Object.entries(E.TYPES)) TN[v[0]] = k;
const tr = o => { const r = {}; for (const k in o) { const v = o[k], key = TN[v]; r[k] = key && T.types && T.types[key] ? T.types[key] : v; } return r; };
function sigHTML(arr) {
  const order = { bad: 0, mid: 1, info: 2, ok: 3 };
  return arr.slice().sort((a, b) => order[a[0]] - order[b[0]]).map(s => `<li class="s-${LV[s[0]] || 'info'}">${esc(fmt(T['s_' + s[1]] || s[1], tr(s[2])))}</li>`).join('');
}
const linksHTML = arr => arr.map(a => `<li><a href="${esc(a[1])}" target="_blank" rel="noopener noreferrer">${esc(a[0])}</a>${a[2] ? ` <span class="note">${esc(a[2])}</span>` : ''}</li>`).join('');
const badge = v => `<span class="vd vd-${v}">${esc(T['v_' + v])}</span>`;
async function getJ(u, ms) { const c = new AbortController(), t = setTimeout(() => c.abort(), ms || 12000); try { const r = await fetch(u, { signal: c.signal, referrerPolicy: 'no-referrer', credentials: 'omit' }); if (r.status === 404) return { __404: 1 }; if (!r.ok) throw new Error(r.status); return await r.json(); } finally { clearTimeout(t); } }
const typeName = r => (T.types && T.types[r.real]) || r.typeName;

/* ---------- 1) archivos ---------- */
const MAX = 300 * 1024 * 1024;
async function handle(files) {
  const box = $('eres'), cards = files.map(f => { const c = document.createElement('article'); c.className = 'res'; c.innerHTML = `<p class="note">${esc(T.working)} <b>${esc(f.name)}</b>…</p>`; return c; });
  for (let i = cards.length - 1; i >= 0; i--) box.prepend(cards[i]);
  for (let i = 0; i < files.length; i++) {
    const f = files[i], card = cards[i];
    if (f.size > MAX) { card.innerHTML = `<p class="ok bad">${esc(fmt(T.too_big, { n: size(MAX) }))}</p>`; continue; }
    let r; try { r = await E.analyze(f); } catch (err) { card.innerHTML = `<p class="ok bad">${esc(T.fail)} (${esc(err && err.message || err)})</p>`; continue; }
    render(card, r);
  }
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
function childList(r, d) {
  if (!r.children || !r.children.length) return '';
  return `<ul class="kids">${r.children.map(c => `<li>${badge(c.verdict)} <span class="mono">${esc(c.path)}</span> <span class="note">· ${esc(typeName(c))} · ${size(c.size)}</span>${c.verdict !== 'ok' ? `<ul class="sig">${sigHTML(c.sig)}</ul>` : ''}${d < 2 ? childList(c, d + 1) : ''}</li>`).join('')}</ul>`;
}
function render(card, r) {
  const sig = r.sig.length ? r.sig : [['ok', 'g_clean', {}]];
  if (r.verdict === 'ok' && r.sig.length) sig.push(['ok', 'g_clean', {}]);
  const h = r.sha256 || '';
  card.className = 'res res-' + r.verdict;
  card.innerHTML = `
  <div class="rh">${badge(r.verdict)}<div><b class="fn">${esc(r.name)}</b><span class="note">${esc(typeName(r))} · ${size(r.size)}${r.entries ? ' · ' + esc(fmt(T.n_files, { n: nf.format(r.entries) })) : ''}${r.installer ? ' · ' + esc(r.installer) : ''}</span></div></div>
  <p class="vtxt">${esc(T['vt_' + r.verdict])}</p>
  <ul class="sig">${sigHTML(sig)}</ul>
  ${childList(r, 0) ? `<h3>${esc(T.inside)}</h3>${childList(r, 0)}` : ''}
  ${r.perms && r.perms.length ? `<details><summary>${esc(fmt(T.perms, { n: r.perms.length }))}</summary><p class="mono small">${esc(r.perms.join(', '))}</p></details>` : ''}
  ${h ? `<h3>${esc(T.hash_h)}</h3><p class="mono small">${h} <button class="btn sm" type="button" data-copy="${h}">${esc(T.copy)}</button></p>
  <p class="note">${esc(T.hash_p)}</p>
  <div class="row"><button class="btn gold" type="button" data-hash="${h}">${esc(T.hash_go)}</button></div>
  <ul class="sig hres" hidden></ul>
  <ul class="lk">${linksHTML([['VirusTotal', 'https://www.virustotal.com/gui/file/' + h, T.l_vt], ['MalwareBazaar', 'https://bazaar.abuse.ch/browse.php?search=sha256%3A' + h, T.l_mb], ['Hybrid Analysis', 'https://www.hybrid-analysis.com/search?query=' + h, T.l_ha], ['CIRCL hashlookup', 'https://hashlookup.circl.lu/lookup/sha256/' + h, T.l_circl]])}</ul>` : ''}
  ${r.urls && r.urls.length ? `<details><summary>${esc(fmt(T.urls_h, { n: r.urls.length }))}</summary><ul class="urls">${r.urls.map(u => `<li><span class="mono small">${esc(u)}</span> <button class="btn sm" type="button" data-url="${esc(u)}">${esc(T.check)}</button></li>`).join('')}</ul></details>` : ''}
  ${r.macros ? `<details><summary>${esc(T.macros_h)}</summary><p class="note">${esc(T.macros_p)}</p><pre class="code">${esc(r.macros)}</pre></details>` : ''}
  ${r.text ? `<details><summary>${esc(T.safe_h)}</summary><p class="note">${esc(T.safe_p)}</p><pre class="code">${esc(r.text)}</pre></details>` : ''}`;
}
document.addEventListener('click', async ev => {
  const b = ev.target.closest('button'); if (!b) return;
  if (b.dataset.copy) { try { await navigator.clipboard.writeText(b.dataset.copy); const t = b.textContent; b.textContent = T.copied; setTimeout(() => b.textContent = t, 1500); } catch (_) {} }
  if (b.dataset.url) { $('lurl').value = b.dataset.url; $('e-link').scrollIntoView({ behavior: 'smooth' }); checkLink(); }
  if (b.dataset.hash) {
    const ul = b.closest('.res').querySelector('.hres'); ul.hidden = false; ul.innerHTML = `<li class="s-info">${esc(T.loading)}</li>`; b.disabled = true;
    try {
      const j = await getJ('https://hashlookup.circl.lu/lookup/sha256/' + b.dataset.hash);
      if (j.__404) ul.innerHTML = `<li class="s-info">${esc(T.h_unknown)}</li>`;
      else {
        const nm = j.FileName || j['FileName'] || (j.parents && j.parents[0] && j.parents[0].FileName) || '', src = j.source || j['db'] || (j['hashlookup:trust'] !== undefined ? 'trust ' + j['hashlookup:trust'] : '');
        const mal = j.KnownMalicious || j['KnownMalicious'];
        ul.innerHTML = mal ? `<li class="s-bad">${esc(fmt(T.h_bad, { x: mal }))}</li>` : `<li class="s-ok">${esc(fmt(T.h_known, { x: [nm, j.ProductName || j['ProductName'] || '', src].filter(Boolean).join(' · ') || '—' }))}</li>`;
      }
    } catch (_) { ul.innerHTML = `<li class="s-mid">${esc(T.h_fail)}</li>`; }
    b.disabled = false;
  }
});
const dz = $('drop'), fi = $('efile');
fi.addEventListener('change', () => { if (fi.files.length) handle([...fi.files]); fi.value = ''; });
['dragenter', 'dragover'].forEach(t => document.addEventListener(t, ev => { if (ev.dataTransfer && [...ev.dataTransfer.types].includes('Files')) { ev.preventDefault(); dz.classList.add('on'); } }));
['dragleave', 'drop'].forEach(t => document.addEventListener(t, ev => { if (t === 'dragleave' && ev.relatedTarget) return; dz.classList.remove('on'); }));
document.addEventListener('drop', ev => { if (ev.dataTransfer && ev.dataTransfer.files.length) { ev.preventDefault(); handle([...ev.dataTransfer.files]); } });
document.addEventListener('paste', ev => { const fs = ev.clipboardData && [...ev.clipboardData.files]; if (fs && fs.length && !/^(INPUT|TEXTAREA)$/.test((ev.target || {}).tagName)) { ev.preventDefault(); handle(fs); } });

/* ---------- 2) links ---------- */
const df = d => { try { return new Intl.DateTimeFormat(LANG, { dateStyle: 'medium' }).format(d); } catch (_) { return d.toISOString().slice(0, 10); } };
function age(d) { const days = Math.floor((Date.now() - d) / 864e5); if (days < 0) return ''; if (days < 60) return fmt(T.days, { n: nf.format(days) }); if (days < 730) return fmt(T.months, { n: nf.format(Math.floor(days / 30.4)) }); return fmt(T.years, { n: nf.format(Math.floor(days / 365.25)) }); }
async function checkLink() {
  const raw = $('lurl').value.trim(), out = $('lout'), m = $('lmsg');
  if (!raw) { m.textContent = T.u_empty; return; }
  const r = E.linkCheck(raw); if (!r || r.err) { m.textContent = T.u_bad; return; }
  m.textContent = ''; out.hidden = false;
  const S = r.sig.slice(); const draw = () => { const v = S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok'; $('lverd').innerHTML = badge(v) + ` <span class="note">${esc(T['vl_' + v])}</span>`; $('lsig').innerHTML = sigHTML(S); };
  draw();
  if (!r.host) { $('llk').innerHTML = ''; return; }
  $('llk').innerHTML = linksHTML([['VirusTotal', 'https://www.virustotal.com/gui/domain/' + e(r.dom)], ['Google Safe Browsing', 'https://transparencyreport.google.com/safe-browsing/search?url=' + e(r.host)], ['urlscan.io', 'https://urlscan.io/domain/' + e(r.host)], ['ScamAdviser', 'https://www.scamadviser.com/check-website/' + e(r.dom)], ['Chainabuse', 'https://www.chainabuse.com/domain/' + e(r.dom)], [T.ver_n, $('lk-ver').getAttribute('href')]]);
  if (r.ip) return;
  const S0 = S.length; S.push(['info', 'loading', {}]); draw();
  const [rd, gp] = await Promise.allSettled([getJ('https://rdap.org/domain/' + e(r.dom)), getJ('https://api.gopluslabs.io/api/v1/phishing_site?url=' + e(r.origin))]);
  S.splice(S0, 1);
  if (rd.status === 'fulfilled' && !rd.value.__404) {
    const ev = (rd.value.events || []).find(v => v.eventAction === 'registration'), reg = ev && new Date(ev.eventDate);
    if (reg && !isNaN(reg)) S.push([Date.now() - reg < 90 * 864e5 ? 'bad' : Date.now() - reg < 365 * 864e5 ? 'mid' : 'info', 'l_age', { x: age(reg), d: df(reg) }]);
  } else S.push(['info', 'l_agefail', {}]);
  if (gp.status === 'fulfilled' && gp.value && gp.value.result) {
    const g = gp.value.result; if (+g.phishing_site === 1) S.push(['bad', 'l_gp_bad', {}]); else S.push(['info', 'l_gp_ok', {}]);
    for (const c of (g.website_contract_security || []).slice(0, 3)) if (c.contract && Object.values(c.standard || {}).concat(Object.values(c.contract_security || {})).some(v => +v === 1)) S.push(['bad', 'l_gp_contract', { x: c.contract }]);
  } else S.push(['info', 'l_gpfail', {}]);
  const i = S.findIndex(s => s[1] === 'l_none'); if (i >= 0 && S.some(s => s[0] === 'bad' || s[0] === 'mid')) S.splice(i, 1);
  draw();
}
$('lgo').addEventListener('click', checkLink); $('lurl').addEventListener('keydown', ev => { if (ev.key === 'Enter') checkLink(); });

/* ---------- 3) texto, comando o firma ---------- */
$('tgo').addEventListener('click', () => {
  const t = $('ttxt').value; if (!t.trim()) { $('tmsg').textContent = T.t_empty; return; } $('tmsg').textContent = '';
  const r = E.textCheck(t), S = r.sig.length ? r.sig : [['ok', 't_none', {}]];
  $('tout').hidden = false; $('tverd').innerHTML = badge(r.verdict) + ` <span class="note">${esc(T[(r.byLink ? 'vl_' : 'vx_') + r.verdict])}</span>`; $('tsig').innerHTML = sigHTML(S);
$('turls').innerHTML = r.links.slice(0, 20).map(l => `<li>${badge(l.verdict)} <span class="mono small lkm">${esc(l.u)}</span> <button class="btn sm" type="button" data-url="${esc(l.u)}">${esc(T.check)}</button>${l.verdict !== 'ok' ? `<ul class="sig">${sigHTML(l.sig)}</ul>` : ''}</li>`).join('');
});
$('tclr').addEventListener('click', () => { $('ttxt').value = ''; $('tout').hidden = true; });

/* ---------- 4) cripto ---------- */
const CH = { 1: ['Ethereum', 'https://etherscan.io/address/', 'eth'], 56: ['BNB Chain', 'https://bscscan.com/address/', 'bsc'], 137: ['Polygon', 'https://polygonscan.com/address/', 'polygon'], 42161: ['Arbitrum', 'https://arbiscan.io/address/', 'arbitrum'], 8453: ['Base', 'https://basescan.org/address/', 'base'], 10: ['Optimism', 'https://optimistic.etherscan.io/address/', 'optimism'], 43114: ['Avalanche', 'https://snowtrace.io/address/', 'avalanche'] };
const AFLAGS = ['cybercrime', 'money_laundering', 'number_of_malicious_contracts_created', 'financial_crime', 'darkweb_transactions', 'reinit', 'phishing_activities', 'fake_kyc', 'blacklist_doubt', 'fake_standard_interface', 'stealing_attack', 'blackmail_activities', 'sanctioned', 'malicious_mining_activities', 'mixer', 'fake_token', 'honeypot_related_address'];
const TBAD = ['is_honeypot', 'cannot_sell_all', 'cannot_buy', 'hidden_owner', 'owner_change_balance', 'selfdestruct', 'is_airdrop_scam', 'fake_token', 'take_back_ownership'];
const TMID = ['is_mintable', 'is_proxy', 'transfer_pausable', 'is_blacklisted', 'slippage_modifiable', 'trading_cooldown', 'personal_slippage_modifiable', 'external_call'];
$('cgo').addEventListener('click', async () => {
  const a = $('caddr').value.trim(), k = E.addrKind(a), out = $('cout'), S = [];
  if (!k) { $('cmsg').textContent = a ? T.c_unk : T.c_empty; out.hidden = true; return; } $('cmsg').textContent = '';
  const chain = $('cchain').value, lk = [];
  if (k === 'evm') { const c = CH[chain]; lk.push([c[0] + ' (explorer)', c[1] + a], ['Chainabuse', 'https://www.chainabuse.com/address/' + a, T.c_rep], ['GoPlus', 'https://gopluslabs.io/token-security/' + chain + '/' + a], ['Honeypot.is', 'https://honeypot.is/?address=' + a + '&chain=' + c[2]], ['Token Sniffer', 'https://tokensniffer.com/token/' + c[2] + '/' + a], ['Revoke.cash', 'https://revoke.cash/address/' + a, T.c_revoke]); }
  else if (k === 'tron') lk.push(['Tronscan', 'https://tronscan.org/#/address/' + a], ['Chainabuse', 'https://www.chainabuse.com/address/' + a, T.c_rep]);
  else if (k === 'btc') lk.push(['mempool.space', 'https://mempool.space/address/' + a], ['Chainabuse', 'https://www.chainabuse.com/address/' + a, T.c_rep]);
  else lk.push(['Solscan', 'https://solscan.io/account/' + a], ['Chainabuse', 'https://www.chainabuse.com/address/' + a, T.c_rep]);
  $('clk').innerHTML = linksHTML(lk); out.hidden = false;
  S.push(['info', 'c_kind', { x: k === 'evm' ? CH[chain][0] : { tron: 'TRON', btc: 'Bitcoin', sol: 'Solana' }[k] }]);
  const draw = () => { const v = S.some(s => s[0] === 'bad') ? 'bad' : S.some(s => s[0] === 'mid') ? 'mid' : 'ok'; $('cverd').innerHTML = badge(v) + ` <span class="note">${esc(v === 'mid' && S.every(s => s[0] !== 'mid' || s[1] === 'c_fail') ? '' : T['vc_' + v])}</span>`; $('csig').innerHTML = sigHTML(S); };
  if (k === 'btc') { S.push(['info', 'c_nobtc', {}]); draw(); return; }
  S.push(['info', 'loading', {}]); draw();
  const cid = k === 'evm' ? chain : k === 'tron' ? 'tron' : 'solana';
  const jobs = [getJ('https://api.gopluslabs.io/api/v1/address_security/' + e(a) + '?chain_id=' + cid)];
  if (k === 'evm') jobs.push(getJ('https://api.gopluslabs.io/api/v1/token_security/' + chain + '?contract_addresses=' + e(a)));
  const [ad, tk] = await Promise.allSettled(jobs); S.pop();
  if (ad.status === 'fulfilled' && ad.value && ad.value.result) {
    const r = ad.value.result, hit = AFLAGS.filter(f => f !== 'number_of_malicious_contracts_created' ? +r[f] === 1 : +r[f] > 0);
    if (hit.length) S.push(['bad', 'c_flag', { x: hit.map(f => (T.flags && T.flags[f]) || f.replace(/_/g, ' ')).join(', ') }]); else S.push(['ok', 'c_clean', {}]);
    if (+r.contract_address === 1) S.push(['info', 'c_contract', {}]);
  } else S.push(['mid', 'c_fail', {}]);
  if (tk && tk.status === 'fulfilled' && tk.value && tk.value.result && Object.keys(tk.value.result).length) {
    const t = Object.values(tk.value.result)[0] || {};
    S.push(['info', 'c_token', { x: [t.token_name, t.token_symbol].filter(Boolean).join(' · ') || '?', n: t.holder_count ? nf.format(+t.holder_count) : '?' }]);
    const b = TBAD.filter(f => +t[f] === 1), m = TMID.filter(f => +t[f] === 1);
    if (b.length) S.push(['bad', 't_bad', { x: b.map(f => (T.tflags && T.tflags[f]) || f).join(', ') }]);
    if (m.length) S.push(['mid', 't_mid', { x: m.map(f => (T.tflags && T.tflags[f]) || f).join(', ') }]);
    const st = parseFloat(t.sell_tax || 0), bt = parseFloat(t.buy_tax || 0); if (st > 0.1 || bt > 0.1) S.push(['bad', 't_tax', { b: Math.round(bt * 100) + '%', s: Math.round(st * 100) + '%' }]);
    if (t.is_open_source === '0') S.push(['mid', 't_closed', {}]);
    if (+t.trust_list === 1) S.push(['ok', 't_trust', {}]);
  }
  const i = S.findIndex(s => s[1] === 'c_clean'); if (i >= 0 && S.some(s => s[0] === 'bad')) S.splice(i, 1);
  draw();
});
$('caddr').addEventListener('keydown', ev => { if (ev.key === 'Enter') $('cgo').click(); });
$('caddr').addEventListener('input', () => { $('cchain').disabled = E.addrKind($('caddr').value) !== 'evm' && $('caddr').value.trim() !== ''; });

/* ---------- 5) apps oficiales ---------- */
const OFF = [['MetaMask', 'metamask.io'], ['Trust Wallet', 'trustwallet.com'], ['Phantom', 'phantom.com'], ['Exodus', 'exodus.com'], ['Ledger Live', 'ledger.com'], ['Trezor Suite', 'trezor.io'], ['TronLink', 'tronlink.org'], ['Binance', 'binance.com'], ['Coinbase', 'coinbase.com'], ['OKX', 'okx.com'], ['Bybit', 'bybit.com'], ['Kraken', 'kraken.com'], ['KuCoin', 'kucoin.com'], ['Uniswap', 'app.uniswap.org'], ['Lemon', 'lemon.me'], ['Belo', 'belo.app'], ['Ripio', 'ripio.com'], ['Buenbit', 'buenbit.com']];
$('offl').innerHTML = OFF.map(o => `<li><b>${esc(o[0])}</b> <a class="mono" href="https://${o[1]}/" target="_blank" rel="noopener noreferrer">${o[1]}</a></li>`).join('');

/* hash de la URL: #u=link o #t=texto para abrir directo (desde otras páginas de VQ) */
try { const h = new URLSearchParams(location.hash.slice(1)); if (h.get('u')) { $('lurl').value = h.get('u'); checkLink(); setTimeout(() => $('e-link').scrollIntoView(), 50); } if (h.get('t')) { $('ttxt').value = h.get('t'); $('tgo').click(); setTimeout(() => $('ttxt').scrollIntoView(), 50); } if (h.get('a')) { $('caddr').value = h.get('a'); $('cgo').click(); } } catch (_) {}
})();
