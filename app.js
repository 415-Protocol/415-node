const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const openBlocks = new Set([3]);
let myAddress = '';
const PRIMARY_RPC = 'https://xianllwyd-415-node.hf.space/rpc';
const FOLLOWER_RPC = 'https://xianllwyd-415-node-follower.hf.space/rpc';
const rpc = () => document.getElementById('rpcCustom').value.trim();

function setActiveBadge(url, failedOver = false) {
  const badge = document.getElementById('rpcActiveBadge');
  if (!badge) return;
  if (url === PRIMARY_RPC) {
    badge.textContent = '● Primary Validator';
    badge.style.color = '#34d399';
    badge.style.borderColor = 'rgba(16,185,129,0.4)';
  } else if (url === FOLLOWER_RPC) {
    badge.textContent = failedOver ? '↻ Failover: Follower' : '● Follower Sync Node';
    badge.style.color = failedOver ? '#fbbf24' : '#38bdf8';
    badge.style.borderColor = failedOver ? 'rgba(245,158,11,0.4)' : 'rgba(56,189,248,0.4)';
  } else {
    badge.textContent = '● Custom RPC';
    badge.style.color = '#a78bfa';
    badge.style.borderColor = 'rgba(167,139,250,0.4)';
  }
}

function applyPreset() {
  const v = document.getElementById('rpcPreset').value;
  const input = document.getElementById('rpcCustom');
  if (v === 'auto') {
    input.value = PRIMARY_RPC;
    refresh();
  } else if (v !== 'custom') {
    input.value = v;
    refresh();
  }
}

function onCustomRpcChange() {
  document.getElementById('rpcPreset').value = 'custom';
  refresh();
}

async function fetchRpcWithTimeout(url, payload, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: ctrl.signal
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function callRpc(method, params) {
  const payload = params && Object.keys(params).length > 0 ? { method, params } : { method };
  const mode = document.getElementById('rpcPreset')?.value || 'auto';
  const urls = mode === 'auto' ? [PRIMARY_RPC, FOLLOWER_RPC] : [rpc()];

  let lastErr;
  for (let i = 0; i < urls.length; i++) {
    try {
      const data = await fetchRpcWithTimeout(urls[i], payload);
      setActiveBadge(urls[i], mode === 'auto' && i > 0);
      return data;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function initWallet() {
  const w = await callRpc('getWalletAddress');
  if (w.status === 'ok') {
    myAddress = w.address;
    const b = await callRpc('getBalance', { address: myAddress });
    document.getElementById('myWalletInfo').textContent = `${myAddress} · Bal: ${(b.balance || 0).toLocaleString()}`;
  }
}

async function sendFromBrowser() {
  const recipient = document.getElementById('sendTo').value.trim();
  const amount = Number(document.getElementById('sendAmt').value);
  const fee = Number(document.getElementById('sendFee').value);
  document.getElementById('sendStatus').textContent = 'Signing with Dilithium2 & broadcasting...';
  const res = await callRpc('walletSend', { recipient, amount, fee });
  document.getElementById('sendStatus').textContent = JSON.stringify(res);
  refresh();
}

async function faucetMyWallet() {
  if (!myAddress) await initWallet();
  document.getElementById('sendStatus').textContent = JSON.stringify(await callRpc('faucet', { address: myAddress }));
  refresh();
}

function toggleBlock(num) {
  openBlocks.has(num) ? openBlocks.delete(num) : openBlocks.add(num);
  refresh();
}

function renderTx(env, idx) {
  const tx = env.tx;
  return `<div class="tx-box">
    <div style="display:flex;justify-content:space-between;margin-bottom:0.4rem;">
      <strong>Tx #${idx + 1} · Nonce ${tx.nonce}</strong>
      <span class="badge">ML-DSA-44 (${env.signature_hex.length / 2}B sig / ${env.public_key_hex.length / 2}B pk)</span>
    </div>
    <div class="mono" style="color:#8b949e;">From: <span style="color:#e6edf3">${esc(tx.sender)}</span></div>
    <div class="mono" style="color:#8b949e;">To:   <span style="color:#e6edf3">${esc(tx.recipient)}</span></div>
    <div class="mono" style="margin-top:0.35rem;color:#7ee787;">Amount: ${tx.amount.toLocaleString()} · Fee: ${tx.fee.toLocaleString()}</div>
    <div class="label" style="margin-top:0.5rem;">Dilithium2 Signature (Hex)</div>
    <div class="mono sig-box">${esc(env.signature_hex)}</div>
    <div class="label" style="margin-top:0.5rem;">Dilithium2 Public Key (Hex)</div>
    <div class="mono sig-box" style="color:#d2a8ff;">${esc(env.public_key_hex)}</div>
  </div>`;
}

async function refresh() {
  try {
    await initWallet();
    const info = await callRpc('getChainInfo');
    if (info.status !== 'ok') return;
    document.getElementById('height').textContent = '#' + info.height;
    document.getElementById('accounts').textContent = info.account_count;
    document.getElementById('pending').textContent = info.pending_txs;
    document.getElementById('scheme').textContent = info.crypto_scheme;
    document.getElementById('stateRoot').textContent = info.latest_state_root;

    let html = '';
    for (let i = info.height; i >= Math.max(0, info.height - 9); i--) {
      const bRes = await callRpc('getBlock', { number: i });
      if (bRes.status !== 'ok') continue;
      const b = bRes.block;
      const isOpen = openBlocks.has(b.header.number);
      const txsHtml = b.transactions.length
        ? b.transactions.map(renderTx).join('')
        : `<div class="tx-box mono" style="color:#8b949e;">${b.header.faucet_mint ? 'Faucet Mint: +' + b.header.faucet_mint[1].toLocaleString() : 'Genesis Block'}</div>`;

      html += `<div class="block-item">
        <div class="block-header" onclick="toggleBlock(${b.header.number})">
          <div><strong>Block #${b.header.number}</strong> · Txs: ${b.transactions.length} · <span class="mono">${esc(b.block_hash)}</span>
          <div class="mono" style="color:#8b949e;margin-top:0.25rem;">State Root: ${esc(b.header.state_root)}</div></div>
          <span class="badge">${isOpen ? '▲ Collapse' : '▼ Inspect'}</span>
        </div>
        ${isOpen ? `<div class="drawer">
          <div class="mono" style="color:#8b949e;">Parent: <span style="color:#e6edf3">${esc(b.header.parent_hash)}</span></div>
          <div class="mono" style="color:#8b949e;">Proposer: <span style="color:#e6edf3">${esc(b.header.proposer)}</span></div>
          ${txsHtml}
        </div>` : ''}
      </div>`;
    }
    document.getElementById('blocksList').innerHTML = html;
  } catch (_) { document.getElementById('stateRoot').textContent = 'Node offline on ' + rpc(); }
}

async function checkAccount() {
  const address = document.getElementById('addrInput').value.trim();
  const [b, n] = await Promise.all([callRpc('getBalance', { address }), callRpc('getNonce', { address })]);
  document.getElementById('acctResult').textContent = `Balance: ${b.balance} | Nonce: ${n.nonce}`;
}

refresh();
setInterval(refresh, 3000);

async function refreshAccounts() {
  const res = await callRpc('getAccounts');
  if (res.status !== 'ok') return;
  const rows = res.accounts.map(a => {
    const tag = a.address === myAddress ? ' <span class="badge">My Wallet</span>'
      : a.address.endsWith('1415') ? ' <span class="badge" style="color:#d2a8ff;border-color:#d2a8ff66;">Validator</span>' : '';
    return `<tr style="border-top:1px solid #30363d;">
      <td class="mono" style="padding:0.5rem 0;">${esc(a.address)}${tag}</td>
      <td class="mono" style="text-align:right;color:#7ee787;">${a.balance.toLocaleString()}</td>
      <td class="mono" style="text-align:right;color:#8b949e;">${a.nonce}</td>
    </tr>`;
  }).join('');
  document.getElementById('accountsTable').innerHTML = `<table style="width:100%;border-collapse:collapse;">
    <thead><tr style="color:#8b949e;font-size:0.75rem;text-transform:uppercase;">
      <th style="text-align:left;padding-bottom:0.4rem;">Address</th>
      <th style="text-align:right;padding-bottom:0.4rem;">Balance</th>
      <th style="text-align:right;padding-bottom:0.4rem;">Nonce</th>
    </tr></thead><tbody>${rows}</tbody></table>`;
}
setInterval(refreshAccounts, 3000);
refreshAccounts();

async function universalSearch() {
  const q = document.getElementById('addrInput').value.trim();
  if (!q) return;
  if (q.length === 66) {
    const res = await callRpc('getTx', { hash: q });
    if (res.status === 'ok' && res.tx_type === 'agent_settlement' && res.settlement) {
      const s = res.settlement;
      const badge = s.proof_id ? `<span class="badge" style="color:#10b981;border-color:#10b98166;">✓ PROOF-GATED</span>` : `<span class="badge" style="color:#c084fc;">AGENT TX</span>`;
      const proofLine = s.proof_id ? `<br>Bound ZK Proof: <b style="color:#10b981;">${esc(s.proof_id)}</b>` : '';
      document.getElementById('acctResult').innerHTML = `<div class="tx-box" style="border-color:#10b98166;">${badge} Amount: <b>${s.amount}</b> (fee: ${s.fee}) · Session: ${esc(s.session_id)}<br>Agent: ${esc(s.agent)} → Recipient: ${esc(s.recipient)}${proofLine}</div>`;
    } else if (res.status === 'ok') {
      openBlocks.add(res.block_number);
      document.getElementById('acctResult').textContent = `Found Tx in Block #${res.block_number} (${res.block_hash}) — expanded below!`;
      refresh();
    } else {
      await lookupProof(q); document.getElementById('acctResult').innerHTML = document.getElementById('stage3Result').innerHTML;
    }
  } else {
    if (q.length === 34) { await lookupSession(q); document.getElementById('acctResult').innerHTML = document.getElementById('stage3Result').innerHTML; } else { await checkAccount(); }
  }
}

async function lookupProof(id) {
  const pid = (id || document.getElementById('proofInput').value).trim();
  if (!pid) return;
  const r = await callRpc('getProof', { proof_id: pid });
  const out = document.getElementById('stage3Result');
  if (r.status === 'ok' && (r.receipt || r.proof)) {
    const p = r.receipt || r.proof;
    out.innerHTML = `<div class="tx-box" style="border-color:#10b98166;"><span class="badge" style="color:#10b981;">✓ ${esc(p.proof_type)} (${p.verify_micros} µs)</span><br>Subject: <b>${esc(p.subject)}</b> · Prover: ${esc(p.prover)}<br>Commitment: ${esc(p.commitment)}</div>`;
  } else { out.innerHTML = `<span style="color:#f59e0b;">${esc(r.message || 'Proof not found')}</span>`; }
}
async function lookupSession(id) {
  const sid = (id || document.getElementById('sessionInput').value).trim();
  if (!sid) return;
  const r = await callRpc('getSessionKey', { session_id: sid });
  const out = document.getElementById('stage3Result');
  if (r.status === 'ok' && r.session) {
    const s = r.session;
    out.innerHTML = `<div class="tx-box" style="border-color:#c084fc66;"><span class="badge" style="color:#c084fc;">AGENT SESSION</span> Spent: <b>${s.spent} / ${s.spend_cap}</b> · Expires: ${new Date(s.expires_at*1000).toLocaleString()}<br>Agent: ${esc(s.session_address)} · Owner: ${esc(s.owner)}</div>`;
  } else { out.innerHTML = `<span style="color:#f59e0b;">${esc(r.message || 'Session not found')}</span>`; }
}


async function runLiveStage3Demo() {
  const btn = document.getElementById('runStage3DemoBtn');
  const out = document.getElementById('stage3Result');
  if (btn) { btn.disabled = true; btn.textContent = 'Running ML-DSA-44 + Attestation-TLS-PQ...'; }
  out.innerHTML = '<div style="margin-top:0.6rem;color:var(--cyan);">1/4 Generating Attestation-TLS-PQ web attestation &amp; registering proof-gated session key...</div>';
  try {
    const res = await callRpc('runStage3Demo');
    if (res.status !== 'settled') {
      out.innerHTML = `<div style="margin-top:0.6rem;color:#ef4444;">Demo error: ${esc(res.message || JSON.stringify(res))}</div>`;
      return;
    }
    const pid = res.proof.proof_id;
    const sid = res.session_id;
    const txh = res.tx_hash;
    document.getElementById('proofInput').value = pid;
    document.getElementById('sessionInput').value = sid;
    document.getElementById('addrInput').value = txh;
    out.innerHTML = `
      <div style="margin-top:0.65rem;padding:0.65rem;border-radius:6px;background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.35);font-size:0.78rem;line-height:1.55;">
        <div><span style="color:var(--green);font-weight:700;">✓ LIVE PROOF-GATED SETTLEMENT EXECUTED</span> · Attestation-TLS-PQ verified in <span style="color:var(--cyan);">${esc(res.proof.verify_micros)} µs</span></div>
        <div><span style="color:#f59e0b;">✓ Adversarial Check:</span> Unproven spend blocked (<code>${esc(res.blocked_reason)}</code>)</div>
        <div><span style="color:var(--muted);">Proof ID:</span> <span style="color:var(--cyan);">${esc(pid)}</span></div>
        <div><span style="color:var(--muted);">Session ID:</span> <span>${esc(sid)}</span> · <span style="color:var(--muted);">Amount:</span> ${esc(res.amount)} (Fee: ${esc(res.fee)})</div>
        <div><span style="color:var(--muted);">Settled Tx Hash:</span> <a href="#" style="color:var(--green);" onclick="document.getElementById('addrInput').value='${esc(txh)}';universalSearch();return false;">${esc(txh)}</a></div>
      </div>`;
    refresh();
  } catch (err) {
    out.innerHTML = `<div style="margin-top:0.6rem;color:#ef4444;">RPC Error: ${esc(err.message)}</div>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Run Live Proof-Gated Demo'; }
  }
}
