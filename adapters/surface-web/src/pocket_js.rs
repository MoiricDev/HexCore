//! Mobile Pocket Deck progressive module (`pocket.js`): Swipeable Diff Hunk Deck,
//! Tap-Line-to-Steer (`@file:L#`), `@file` & Posture/`MAX` native `<dialog>` Bottom Sheets,
//! server-challenged WebAuthn `P-256` Passkey warrants, and durable offline Submission Outbox.

/// Self-contained ES2022 Pocket Deck controller (`window.__HX_POCKET__`).
pub const POCKET_DECK_JS: &str = r##"(() => {
  const OUTBOX_KEY = "hx_pocket_outbox_v1";
  const PASSKEY_KEY = "hx_pocket_passkey_id";
  const P256_SPKI_PREFIX = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
  ];
  let steerAnchor = "";
  let wsFiles = [];
  let passkeyCredId = "";
  try {
    passkeyCredId = localStorage.getItem(PASSKEY_KEY) || "";
    const el = document.getElementById("hx-ws-files");
    if (el && el.textContent) wsFiles = JSON.parse(el.textContent);
  } catch (_) {}

  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const b64u = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fromB64u = (str) => {
    const clean = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  };
  const isHex64 = (hex) => /^[0-9a-fA-F]{64}$/.test(String(hex || "").trim());

  function readOutbox() {
    try { return JSON.parse(localStorage.getItem(OUTBOX_KEY) || "[]"); } catch (_) { return []; }
  }
  function writeOutbox(items) {
    try { localStorage.setItem(OUTBOX_KEY, JSON.stringify(items.slice(-32))); } catch (_) {}
    const pill = document.getElementById("hx-outbox-pill");
    if (pill) {
      pill.hidden = items.length === 0;
      pill.textContent = items.length ? `Outbox (${items.length})` : "";
    }
  }

  function parseUnifiedHunks(rawDiff, fallbackPath) {
    const hunks = [];
    let curFile = (fallbackPath || "workspace").replace(/^[ab]\//, "");
    let oLn = 1, nLn = 1;
    for (const raw of String(rawDiff || "").split(/\r?\n/)) {
      if (raw.startsWith("+++ ")) {
        const p = raw.slice(4).split("\t")[0].trim().replace(/^[ab]\//, "");
        if (p && p !== "/dev/null") curFile = p;
        continue;
      }
      if (raw.startsWith("--- ") || raw.startsWith("diff --git") || raw.startsWith("index ")) continue;
      if (raw.startsWith("@@")) {
        const m = raw.match(/-(\d+)(?:,\d+)?\s+\+(\d+)/);
        oLn = m ? Math.max(1, Number(m[1])) : 1;
        nLn = m ? Math.max(1, Number(m[2])) : 1;
        hunks.push({ file: curFile, header: raw, add: 0, del: 0, lines: [] });
        continue;
      }
      if (!hunks.length && (raw.startsWith("+") || raw.startsWith("-"))) {
        hunks.push({ file: curFile, header: "@@ -1 +1 @@", add: 0, del: 0, lines: [] });
      }
      const h = hunks[hunks.length - 1];
      if (!h) continue;
      if (raw.startsWith("+")) {
        h.add++; h.lines.push({ k: "is-add", s: "+", o: "", n: nLn, a: nLn, c: raw.slice(1) }); nLn++;
      } else if (raw.startsWith("-")) {
        h.del++; h.lines.push({ k: "is-del", s: "-", o: oLn, n: "", a: oLn, c: raw.slice(1) }); oLn++;
      } else if (raw.length) {
        h.lines.push({ k: "", s: " ", o: oLn, n: nLn, a: nLn, c: raw.startsWith(" ") ? raw.slice(1) : raw });
        oLn++; nLn++;
      }
    }
    return hunks.filter((h) => h.lines.length > 0);
  }

  function buildHunkDeckHtml(turnId, ap) {
    if (!ap || !ap.unified_diff) return "";
    const hunks = parseUnifiedHunks(ap.unified_diff, ap.target_path);
    if (!hunks.length) return "";
    const panels = hunks.map((h, i) => {
      const rows = h.lines.map((ln) =>
        `<tr class="hx-diff-row ${ln.k}" data-steer-anchor="@${esc(h.file)}:L${ln.a}"><td class="hx-diff-ln">${ln.o}</td><td class="hx-diff-ln">${ln.n}</td><td class="hx-diff-sig">${ln.s}</td><td class="hx-diff-code">${esc(ln.c)}</td></tr>`
      ).join("");
      return `<div class="hx-hunk-panel" data-hunk-slide="${i}"${i > 0 ? " hidden" : ""}><div class="hx-hunk-hdr"><span class="b">${esc(h.file)}</span><span class="mut">Hunk ${i + 1}/${hunks.length} · +${h.add} -${h.del}</span></div><div class="hx-diff-scroll"><table class="hx-diff-tbl"><tbody>${rows}</tbody></table></div></div>`;
    }).join("");
    const nav = hunks.length > 1
      ? `<div class="hx-hunk-nav"><button type="button" class="btn" data-hunk-prev="1">← Prev</button><span class="mut" data-hunk-counter="1">1 / ${hunks.length}</span><button type="button" class="btn" data-hunk-next="1">Next →</button></div>`
      : "";
    return `<div class="hx-hunk-deck" data-hunk-deck="${turnId}" data-hunk-count="${hunks.length}" data-hunk-idx="0"><div class="hx-hunk-top"><span class="b pt">Swipeable Hunk Deck</span><span class="mut" style="font-size:0.8rem">Tap line to steer</span></div>${panels}${nav}</div>`;
  }

  function stepDeck(deck, delta) {
    if (!deck) return;
    const count = Number(deck.dataset.hunkCount || "1");
    const next = Math.max(0, Math.min(count - 1, Number(deck.dataset.hunkIdx || "0") + delta));
    deck.dataset.hunkIdx = String(next);
    deck.querySelectorAll("[data-hunk-slide]").forEach((p) => { p.hidden = Number(p.dataset.hunkSlide) !== next; });
    const ctr = deck.querySelector("[data-hunk-counter]");
    if (ctr) ctr.textContent = `${next + 1} / ${count}`;
  }

  function setSteerAnchor(anchor) {
    steerAnchor = anchor || "";
    const bar = document.getElementById("hx-steer-anchor");
    const lbl = document.getElementById("hx-steer-anchor-txt");
    if (bar && lbl) {
      bar.hidden = !steerAnchor;
      lbl.textContent = steerAnchor;
    }
  }

  function closeSheet() {
    const sheet = document.getElementById("hx-pocket-sheet");
    if (sheet && sheet.open) sheet.close();
  }

  function openSheet(mode, submitCmd) {
    const sheet = document.getElementById("hx-pocket-sheet");
    const body = document.getElementById("hx-pocket-sheet-body");
    if (!sheet || !body) return;
    if (mode === "files") {
      const renderFiles = (q) => {
        const low = q.trim().toLowerCase();
        const hits = wsFiles.filter((f) => {
          if (!low) return true;
          let qi = 0;
          const fl = f.toLowerCase();
          for (let i = 0; i < fl.length && qi < low.length; i++) if (fl[i] === low[qi]) qi++;
          return qi === low.length;
        }).slice(0, 24);
        const list = document.getElementById("hx-file-results");
        if (list) list.innerHTML = hits.map((f) =>
          `<div style="display:flex;gap:6px"><button type="button" class="btn" style="flex:1;text-align:left;overflow:hidden;text-overflow:ellipsis" data-pick-file="${esc(f)}">@${esc(f)}</button><button type="button" class="btn" data-pin-file="${esc(f)}">Pin</button></div>`
        ).join("") || `<div class="mut">No matching workspace files.</div>`;
      };
      body.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center"><h2 style="margin:0;font-size:1rem">@file Workspace Picker</h2><button type="button" class="btn" data-sheet-close="1">Done</button></div><input id="hx-file-q" type="search" autofocus placeholder="Fuzzy filter files…" class="hx-sheet-search" aria-label="Filter workspace files"><div id="hx-file-results" style="display:flex;flex-direction:column;gap:6px;max-height:46dvh;overflow-y:auto"></div>`;
      renderFiles("");
      const qInp = document.getElementById("hx-file-q");
      if (qInp) qInp.addEventListener("input", () => renderFiles(qInp.value));
    } else {
      body.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center"><h2 style="margin:0;font-size:1rem">Pocket Deck Controls</h2><button type="button" class="btn" data-sheet-close="1" autofocus>Done</button></div><div class="mut" style="font-size:0.82rem">Reasoning Strength</div><div style="display:grid;grid-template-columns:repeat(4,1fr);gap:6px">${["low","medium","high","max"].map((e) => `<button type="button" class="btn" data-quick-cmd="reasoning" data-val="${e}">${e.toUpperCase()}</button>`).join("")}</div><div class="mut" style="font-size:0.82rem">Edit Posture</div><div style="display:grid;grid-template-columns:repeat(2,1fr);gap:6px">${["read-only","ask-edits","auto-workspace","no-bars"].map((p) => `<button type="button" class="btn" data-quick-cmd="posture" data-val="${p}">${p}</button>`).join("")}</div><div style="display:grid;grid-template-columns:repeat(3,1fr);gap:6px"><button type="button" class="btn" data-quick-cmd="compact">Compact 45%</button><button type="button" class="btn" data-quick-cmd="fork">Fork Session</button><button type="button" class="btn" data-quick-cmd="undo">Undo Turn</button></div>`;
    }
    if (!sheet.open) sheet.showModal();
    body.onclick = async (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      if (b.dataset.sheetClose) { closeSheet(); }
      else if (b.dataset.pickFile) {
        const inp = document.getElementById("hx-composer-input");
        if (inp) { inp.value = (inp.value.replace(/@$/, "") + (inp.value && !inp.value.endsWith(" ") && !inp.value.endsWith("@") ? " " : "") + "@" + b.dataset.pickFile + " "); inp.focus(); }
        closeSheet();
      } else if (b.dataset.pinFile && submitCmd) {
        closeSheet();
        await submitCmd({ kind: "control", command: { op: "pin_fact", pin_kind: "file", value: b.dataset.pinFile } });
      } else if (b.dataset.quickCmd && submitCmd) {
        const c = b.dataset.quickCmd, v = b.dataset.val || "";
        closeSheet();
        if (c === "reasoning") await submitCmd({ kind: "control", command: { op: "set_reasoning", effort: v } });
        else if (c === "posture") await submitCmd({ kind: "control", command: { op: "set_posture", posture: v, confirmed_nobars: v === "no-bars" } }, v === "no-bars" ? { scope: "no_bars" } : null);
        else if (c === "compact") await submitCmd({ kind: "control", command: { op: "compact_zone2", target_pct: 45 } });
        else if (c === "fork") await submitCmd({ kind: "control", command: { op: "session_fork", name: `fork-${Date.now() % 1000}` } });
        else if (c === "undo") await submitCmd({ kind: "control", command: { op: "undo_turn" } });
      }
    };
  }

  async function enrollPasskey() {
    if (!window.PublicKeyCredential || !navigator.credentials) return { ok: false, error: "WebAuthn requires HTTPS / Tailscale Serve" };
    const chall = new Uint8Array(32);
    crypto.getRandomValues(chall);
    const uid = new Uint8Array(16);
    crypto.getRandomValues(uid);
    let cred;
    try {
      cred = await navigator.credentials.create({
        publicKey: {
          rp: { name: "HexCore Pocket Deck", id: location.hostname },
          user: { id: uid, name: "operator", displayName: "HexCore Operator" },
          challenge: chall,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required" }
        }
      });
    } catch (err) {
      return { ok: false, error: err && err.name === "NotAllowedError" ? "Passkey enrollment cancelled" : String(err && err.message || err) };
    }
    const rawSpki = cred && cred.response && typeof cred.response.getPublicKey === "function" ? cred.response.getPublicKey() : null;
    if (!rawSpki) return { ok: false, error: "Browser did not expose P-256 SPKI public key" };
    const spki = new Uint8Array(rawSpki);
    const prefixOk = spki.length === 91 && P256_SPKI_PREFIX.every((v, i) => spki[i] === v);
    if (!prefixOk) return { ok: false, error: "Authenticator returned non-P256 public key" };
    const sec1 = spki.slice(26);
    const credId = b64u(cred.rawId);
    const res = await fetch("/api/v1/passkey/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cred_id: credId, rp_id: location.hostname, pubkey_sec1_b64: b64u(sec1) })
    });
    const body = await res.json();
    if (body && body.ok) {
      passkeyCredId = credId;
      try { localStorage.setItem(PASSKEY_KEY, credId); } catch (_) {}
    }
    return body;
  }

  async function signWarrantHeader(spec) {
    if (!spec || !spec.scope) return { needed: false, header: null };
    if (spec.scope === "resolve_park" && !isHex64(spec.digest)) return { needed: false, header: null };
    const chRes = await fetch("/api/v1/warrant/challenge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(spec.scope === "resolve_park" ? { scope: "resolve_park", digest: spec.digest } : { scope: "no_bars" })
    });
    if (chRes.status === 404 || chRes.status === 401) return { needed: false, header: null };
    const ch = await chRes.json();
    if (!ch || !ch.ok || !ch.challenge || !ch.rp_id || !ch.cred_id) {
      return { needed: true, error: (ch && ch.error) || "Failed to mint warrant challenge" };
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      return { needed: true, error: "WebAuthn unavailable for enrolled Passkey" };
    }
    try {
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: fromB64u(ch.challenge),
          rpId: ch.rp_id,
          allowCredentials: [{ type: "public-key", id: fromB64u(ch.cred_id) }],
          userVerification: "required"
        }
      });
      return {
        needed: true,
        header: JSON.stringify({
          cred_id: ch.cred_id,
          auth_data: b64u(assertion.response.authenticatorData),
          client_data: b64u(assertion.response.clientDataJSON),
          sig: b64u(assertion.response.signature)
        })
      };
    } catch (err) {
      return { needed: true, error: err && err.name === "NotAllowedError" ? "Passkey biometric cancelled" : String(err && err.message || err) };
    }
  }

  const sheetEl = document.getElementById("hx-pocket-sheet");
  if (sheetEl && !("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = sheetEl.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOut = false;
    sheetEl.addEventListener("pointerdown", (e) => { pressedOut = outside(e); });
    sheetEl.addEventListener("pointerup", (e) => { if (pressedOut && outside(e)) sheetEl.close(); });
  }

  let touchStartX = 0, touchStartY = 0, activeDeck = null;
  document.addEventListener("pointerdown", (e) => {
    const d = e.target.closest("[data-hunk-deck]");
    if (d) { activeDeck = d; touchStartX = e.clientX; touchStartY = e.clientY; }
  });
  document.addEventListener("pointerup", (e) => {
    if (!activeDeck) return;
    const dx = e.clientX - touchStartX, dy = e.clientY - touchStartY;
    const deck = activeDeck;
    activeDeck = null;
    if (Math.abs(dx) > 52 && Math.abs(dx) > Math.abs(dy) * 1.4) stepDeck(deck, dx < 0 ? 1 : -1);
  });
  document.addEventListener("click", (e) => {
    const row = e.target.closest("[data-steer-anchor]");
    if (row) {
      setSteerAnchor(row.dataset.steerAnchor);
      const inp = document.getElementById("hx-composer-input");
      if (inp) inp.focus();
      return;
    }
    if (e.target.closest("[data-hunk-prev]")) stepDeck(e.target.closest("[data-hunk-deck]"), -1);
    else if (e.target.closest("[data-hunk-next]")) stepDeck(e.target.closest("[data-hunk-deck]"), 1);
    else if (e.target.closest("[data-clear-anchor]")) setSteerAnchor("");
  });

  writeOutbox(readOutbox());
  window.__HX_POCKET__ = {
    buildHunkDeckHtml, openSheet, closeSheet, enrollPasskey, signWarrantHeader,
    consumeAnchorPrefix: () => { const p = steerAnchor ? `[${steerAnchor}] ` : ""; setSteerAnchor(""); return p; },
    enqueueOffline: (body) => { const q = readOutbox(); q.push(body); writeOutbox(q); },
    flushOutbox: async (sendRaw) => {
      const q = readOutbox();
      if (!q.length) return;
      const rem = [];
      for (const item of q) {
        try { await sendRaw(item); } catch (_) { rem.push(item); }
      }
      writeOutbox(rem);
    }
  };
})();
"##;
