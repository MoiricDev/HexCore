//! Progressive-enhancement ES2022 client script connecting SSE, slash controls, and `/api/v1/snapshot` resync.

/// Client-side `EventSource` (`Last-Event-ID` delta resync) + `requestAnimationFrame` 60 Hz
/// streaming hydration script (`app.js`). Zero external libraries.
pub const APP_CLIENT_JS: &str = r##"(() => {
  const WORK_ITEM_ID = "1";
  let lastSeq = Number(document.documentElement.dataset.cursorSeq || "0");
  let activeLane = "auto";
  let activeWorkflow = "generalist";
  let activeMode = "engineer";
  let turnStatus = document.documentElement.dataset.turnStatus || "idle";
  let activeTurnId = 0;
  let nextSessionIdx = 2;
  let resyncChain = Promise.resolve();
  let pendingTextDelta = "";
  let pendingReasoningDelta = "";
  let rafScheduled = false;
  let lastEventAt = Date.now();

  const $ = (id) => document.getElementById(id);

  function scheduleTailFlush() {
    if (rafScheduled) return;
    rafScheduled = true;
    requestAnimationFrame(() => {
      rafScheduled = false;
      if (!pendingTextDelta && !pendingReasoningDelta) return;
      let streamCard = document.querySelector('[data-streaming="true"]');
      const tl = $("hx-timeline");
      if (!streamCard && tl) {
        streamCard = document.createElement("article");
        streamCard.className = "sf";
        streamCard.dataset.streaming = "true";
        streamCard.innerHTML = '<header><span class="b pt">HexCore</span> <span class="mut">· now</span></header><div class="mut" data-role="reasoning" style="font-size:0.87rem"></div><div data-role="body"></div>';
        tl.appendChild(streamCard);
      }
      if (streamCard) {
        if (pendingReasoningDelta) {
          const r = streamCard.querySelector('[data-role="reasoning"]');
          if (r) r.textContent += pendingReasoningDelta;
          pendingReasoningDelta = "";
        }
        if (pendingTextDelta) {
          const b = streamCard.querySelector('[data-role="body"]');
          if (b) b.textContent += pendingTextDelta;
          pendingTextDelta = "";
        }
        if (tl) tl.scrollTop = tl.scrollHeight;
      }
    });
  }

  async function submitPayload(payload) {
    const reqId = String(Date.now()) + String(Math.floor(Math.random() * 1000));
    const res = await fetch("/api/v1/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ request_id: reqId, work_item_id: WORK_ITEM_ID, ...payload })
    });
    return res.json();
  }

  function appendCard(html) {
    const tl = $("hx-timeline");
    if (!tl) return;
    const wrap = document.createElement("div");
    wrap.innerHTML = html;
    if (wrap.firstElementChild) tl.appendChild(wrap.firstElementChild);
    tl.scrollTop = tl.scrollHeight;
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function buildApprovalCardHtml(turnId, reasonSummary, digest, ap) {
    const d = digest || "";
    const detailHtml = ap ? `<pre class="mut" style="font-size:0.82rem;margin:6px 0;white-space:pre-wrap">${escapeHtml([ap.target_path ? "path: " + ap.target_path : "", ap.command_preview ? "cmd: " + ap.command_preview : "", ap.unified_diff || ""].filter(Boolean).join("\n"))}</pre>` : "";
    return `<section class="sf approval-card" data-park-turn="${turnId}"><div class="b pt">Approval required</div><div>${escapeHtml(reasonSummary)}</div>${detailHtml}<div class="mut" style="font-size:0.87rem">${d ? "SHA-256 " + d.slice(0, 10) + "…" : "Execution paused pending confirmation."}</div><div style="display:flex;gap:8px;margin-top:10px"><button type="button" class="btn btn-pri" data-approve="${turnId}" data-digest="${d}">Approve ✓</button><button type="button" class="btn" data-approve-session="${turnId}" data-digest="${d}">Allow Session</button><button type="button" class="btn" data-reject="${turnId}" data-digest="${d}">Reject ✕</button><button type="button" class="btn" data-review="${turnId}">Review</button></div></section>`;
  }

  function parseSlashControl(raw) {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("/")) return null;
    const parts = trimmed.split(/\s+/);
    const head = parts[0];
    const arg1 = parts[1];
    if (head === "/mode") {
      if (!arg1) {
        return { localNotice: `Active mode: ${activeMode} (options: chat, research, engineer)` };
      }
      const m = arg1.toLowerCase();
      if (!["chat", "research", "engineer"].includes(m)) {
        return { localError: `Unknown mode '${arg1}' (expected: chat, research, engineer)` };
      }
      activeMode = m;
      return { localNotice: `Mode set to ${m}` };
    }
    if (head === "/session") {
      const sub = arg1 || "list";
      const name = parts[2];
      if (sub === "new") return { command: { op: "session_new", name: name || `session-${nextSessionIdx++}` } };
      if ((sub === "switch" || sub === "resume") && name) return { command: { op: "session_switch", name } };
      if (sub === "switch" || sub === "resume") return { localError: "Usage: /session switch <name>" };
      if (sub === "fork") return { command: { op: "session_fork", name: name || `fork-${nextSessionIdx++}` } };
      return null;
    }
    if (head === "/compact") {
      const parsed = arg1 !== undefined ? Number.parseInt(arg1, 10) : 45;
      const pct = Number.isFinite(parsed) ? Math.min(90, Math.max(10, parsed)) : 45;
      return { command: { op: "compact_zone2", target_pct: pct } };
    }
    if (head === "/model") {
      return arg1 ? { command: { op: "switch_model", model_id: arg1 } } : { localError: "Usage: /model <model_id>" };
    }
    if (head === "/posture" && arg1) {
      const confirmed = ["confirm", "--confirm", "yes"].includes((parts[2] || "").toLowerCase());
      return { command: { op: "set_posture", posture: arg1, confirmed_nobars: confirmed } };
    }
    if (head === "/phase" && arg1) return { command: { op: "set_phase", phase: arg1 } };
    if (head === "/pin" && arg1) {
      if ((arg1 === "fact" || arg1 === "file") && parts.length > 2) {
        return { command: { op: "pin_fact", pin_kind: arg1, value: parts.slice(2).join(" ") } };
      }
      return { command: { op: "pin_fact", pin_kind: "fact", value: parts.slice(1).join(" ") } };
    }
    if ((head === "/reasoning" || head === "/effort") && arg1) {
      return { command: { op: "set_reasoning", effort: arg1 } };
    }
    if (head === "/undo") return { command: { op: "undo_turn" } };
    return null;
  }

  async function resyncTimelineFromSnapshot(keepApproval = false) {
    const res = await fetch(`/api/v1/snapshot?work_item_id=${WORK_ITEM_ID}`);
    if (!res.ok) return;
    const snap = await res.json();
    const tl = $("hx-timeline");
    if (!tl || !Array.isArray(snap.visible_records)) return;
    const preservedApproval = keepApproval && snap.turn_status === "parked" ? tl.querySelector(".approval-card") : null;
    pendingTextDelta = "";
    pendingReasoningDelta = "";
    tl.innerHTML = "";
    turnStatus = snap.turn_status || "idle";
    let maxTurnId = 0;
    for (const rec of snap.visible_records) {
      if (typeof rec.turn_id === "number" && rec.turn_id > maxTurnId) maxTurnId = rec.turn_id;
      if (rec.kind === "user_message") {
        appendCard(`<article class="sf"><span class="b">You</span><div>${escapeHtml(rec.content || "")}</div></article>`);
      } else if (rec.kind === "assistant_message") {
        const r = rec.reasoning_content ? `<div class="mut" style="font-size:0.87rem">${escapeHtml(rec.reasoning_content)}</div>` : "";
        appendCard(`<article class="sf"><header><span class="b pt">HexCore</span></header>${r}<div>${escapeHtml(rec.visible_text || "")}</div></article>`);
      } else if (rec.kind === "tool_call_settled") {
        const cls = rec.is_error ? "warn-txt" : "mut";
        appendCard(`<section class="sf"><span class="b">Tool #${rec.tool_call_id}</span> <span class="${cls}">· ${escapeHtml(rec.inline_preview || "")}</span></section>`);
      } else if (rec.kind === "compaction_summary") {
        appendCard(`<section class="sf"><span class="b">Zone-2 Compacted</span> <span class="mut">· ${escapeHtml(rec.summary_text || "")}</span></section>`);
      }
    }
    if (turnStatus === "parked") {
      if (preservedApproval) {
        tl.appendChild(preservedApproval);
        activeTurnId = Number(preservedApproval.dataset.parkTurn || maxTurnId || 1);
      } else {
        activeTurnId = maxTurnId || 1;
        appendCard(`<section class="sf approval-card" data-park-pending="true"><div class="b pt">Approval required</div><div class="mut">Session parked awaiting signed approval payload…</div></section>`);
      }
    } else if (turnStatus === "active") {
      activeTurnId = maxTurnId;
    } else {
      activeTurnId = 0;
    }
    const badge = $("hx-run-status");
    if (badge) {
      badge.textContent = turnStatus === "parked" ? "Approval" : turnStatus === "active" ? "Running" : "Idle";
    }
  }

  function enqueueSnapshotResync(keepApproval = false) {
    resyncChain = resyncChain.then(() => resyncTimelineFromSnapshot(keepApproval)).catch(() => {});
    return resyncChain;
  }

  function applySurfaceEventImmediate(ev) {
    lastEventAt = Date.now();
    lastSeq = Math.max(lastSeq, Number(ev.seq || 0));
    const conn = $("hx-conn-pill");
    if (conn) { conn.textContent = "● Connected"; conn.className = "pill ok-txt b"; }

    if (ev.type === "turn_started") {
      turnStatus = "active";
      activeTurnId = Number(ev.turn_id || 0);
      const badge = $("hx-run-status");
      if (badge) badge.textContent = "Running";
    } else if (ev.type === "reasoning_delta") {
      pendingReasoningDelta += ev.delta || "";
      scheduleTailFlush();
    } else if (ev.type === "text_delta") {
      pendingTextDelta += ev.delta || "";
      scheduleTailFlush();
    } else if (ev.type === "workflow_progress") {
      const pct = ev.total_steps ? Math.round((ev.completed_steps * 100) / ev.total_steps) : 100;
      const bar = $("hx-insp-bar");
      if (bar) bar.style.width = pct + "%";
      const chips = (ev.steps || []).map((s) =>
        `<div class="step-chip ${s.state === "active" ? "is-active" : ""}">${s.state === "done" ? "✓" : s.state === "active" ? "◔" : "○"} ${escapeHtml(s.label)}</div>`
      ).join("");
      let wfCard = document.querySelector(`[data-wf-turn="${ev.turn_id}"]`);
      const inner = `<div style="display:flex;justify-content:space-between"><span class="b">Workflow execution · ${escapeHtml(ev.label)}</span><span class="pill pill-accent">${pct}%</span></div><div class="bar" style="margin:8px 0 10px"><i style="width:${pct}%"></i></div><div class="stepper">${chips}</div>`;
      if (wfCard) { wfCard.innerHTML = inner; }
      else { appendCard(`<section class="sf" data-wf-turn="${ev.turn_id}">${inner}</section>`); }
    } else if (ev.type === "runtime_telemetry") {
      const tok = $("hx-kv-tokens");
      if (tok) tok.textContent = `${typeof ev.input_tokens === "number" ? `${ev.input_tokens} in / ${ev.output_tokens || 0} out` : ev.total_tokens} · ${ev.tokens_per_sec}/s`;
      const kv = $("hx-kv-pct");
      const z2Ctx = typeof ev.zone2_ctx_pct === "number" ? ` · Ctx ${ev.zone2_ctx_pct}%` : "";
      if (kv) kv.textContent = `${ev.kv_total_pct}% (${typeof ev.cached_tokens === "number" ? `${ev.cached_tokens} hit · ` : ""}Z1 ${ev.kv_z1_pct}% · Z2 ${ev.kv_z2_pct}% · Z3 ${ev.kv_z3_pct}%${z2Ctx})`;
      const kvBar = $("hx-kv-bar");
      if (kvBar) kvBar.style.width = `${ev.kv_total_pct}%`;
    } else if (ev.type === "evidence_published") {
      appendCard(`<section class="sf" style="display:flex;justify-content:space-between;align-items:center"><div><span class="b">Evidence</span> · ${escapeHtml(ev.title)} <span class="mut">· ${escapeHtml(ev.summary)}</span></div><button type="button" class="btn" onclick="document.getElementById('hx-inspector').classList.toggle('is-sheet-open')">View</button></section>`);
    } else if (ev.type === "turn_parked") {
      turnStatus = "parked";
      activeTurnId = Number(ev.turn_id || activeTurnId || 0);
      const badge = $("hx-run-status");
      if (badge) badge.textContent = "Approval";
      const existing = document.querySelector(`[data-park-turn="${ev.turn_id}"]`) || document.querySelector(".approval-card");
      if (existing) existing.remove();
      appendCard(buildApprovalCardHtml(ev.turn_id, ev.reason_summary, ev.prompt_digest || "", ev.approval || null));
      if ("Notification" in window && Notification.permission === "granted") {
        new Notification("HexCore Approval Required", { body: ev.reason_summary });
      }
    } else if (ev.type === "control_applied") {
      const tone = ev.ok === false ? "warn-txt" : "mut";
      const op = ev.command && ev.command.op;
      const isSwitch = op === "session_new" || op === "session_switch" || op === "session_fork";
      const card = `<section class="sf"><span class="b">Control</span> <span class="${tone}">· ${escapeHtml(ev.summary || "")}</span></section>`;
      if (ev.ok !== false && (isSwitch || op === "undo_turn")) {
        enqueueSnapshotResync(!isSwitch).then(() => appendCard(card));
      } else {
        appendCard(card);
      }
    } else if (ev.type === "turn_finished") {
      turnStatus = ev.status || "sealed";
      activeTurnId = 0;
      const s = document.querySelector('[data-streaming="true"]');
      if (s) s.removeAttribute("data-streaming");
      const p = document.querySelector(`[data-park-turn="${ev.turn_id}"]`);
      if (p) p.remove();
      const badge = $("hx-run-status");
      if (badge) badge.textContent = turnStatus === "interrupted" ? "Stopped" : "Idle";
    }
  }

  function handleSurfaceEvent(ev) {
    resyncChain = resyncChain.then(() => applySurfaceEventImmediate(ev)).catch(() => {});
  }

  function connectSse() {
    const es = new EventSource(`/api/v1/events?work_item_id=${WORK_ITEM_ID}&since_seq=${lastSeq}`);
    es.addEventListener("surface", (msg) => {
      try { handleSurfaceEvent(JSON.parse(msg.data)); } catch (_) {}
    });
    es.onerror = () => {
      es.close();
      const age = Math.max(1, Math.round((Date.now() - lastEventAt) / 1000));
      const conn = $("hx-conn-pill");
      if (conn) { conn.textContent = `Stale (${age}s) · Retry`; conn.className = "pill warn-txt"; }
      setTimeout(connectSse, 1500);
    };
  }

  document.addEventListener("click", async (e) => {
    const t = e.target.closest("button");
    if (!t) return;
    if (t.dataset.lane) {
      activeLane = t.dataset.lane;
      document.querySelectorAll("[data-lane]").forEach((b) => b.classList.toggle("pill-accent", b.dataset.lane === activeLane));
    } else if (t.id === "hx-send-btn") {
      const inp = $("hx-composer-input");
      if (!inp || !inp.value.trim()) return;
      const text = inp.value.trim();
      inp.value = "";
      const ctrl = parseSlashControl(text);
      if (ctrl && ctrl.localNotice) {
        appendCard(`<section class="sf"><span class="b">Mode</span> <span class="mut">· ${escapeHtml(ctrl.localNotice)}</span></section>`);
        return;
      }
      if (ctrl && ctrl.localError) {
        appendCard(`<section class="sf"><span class="b">Control</span> <span class="warn-txt">· ${escapeHtml(ctrl.localError)}</span></section>`);
        return;
      }
      if (ctrl && ctrl.command) {
        await submitPayload({ kind: "control", command: ctrl.command });
        return;
      }
      appendCard(`<article class="sf"><span class="b">You</span> <span class="mut">· just now</span><div>${escapeHtml(text)}</div></article>`);
      const busy = turnStatus === "active" || turnStatus === "parked";
      if (busy && activeLane === "followup") await submitPayload({ kind: "followup", text });
      else if (busy) await submitPayload({ kind: "steer", text });
      else await submitPayload({ kind: "new_turn", text, workflow: activeWorkflow });
    } else if (t.id === "hx-stop-btn") {
      if (activeTurnId > 0) await submitPayload({ kind: "abort_turn", turn_id: activeTurnId });
    } else if (t.dataset.approve) {
      t.disabled = true;
      t.textContent = "Applying…";
      await submitPayload({ kind: "resolve_park", turn_id: Number(t.dataset.approve), approved: true, approved_digest: t.dataset.digest || undefined });
    } else if (t.dataset.approveSession) {
      t.disabled = true;
      t.textContent = "Applying…";
      await submitPayload({ kind: "resolve_park", turn_id: Number(t.dataset.approveSession), approved: true, note: "session", approved_digest: t.dataset.digest || undefined });
    } else if (t.dataset.reject) {
      t.disabled = true;
      await submitPayload({ kind: "resolve_park", turn_id: Number(t.dataset.reject), approved: false, approved_digest: t.dataset.digest || undefined });
    } else if (t.dataset.review || t.dataset.mobileNav === "system") {
      const insp = $("hx-inspector");
      if (insp) insp.classList.toggle("is-sheet-open");
    } else if (t.dataset.themeToggle) {
      const root = document.documentElement;
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    } else if (t.dataset.motionToggle) {
      const root = document.documentElement;
      root.dataset.reducedMotion = root.dataset.reducedMotion === "true" ? "false" : "true";
    } else if (t.dataset.scaleStep) {
      const cur = Number(document.documentElement.style.getPropertyValue("--hx-scale") || "1");
      const next = cur >= 1.5 ? 1.0 : Number((cur + 0.15).toFixed(2));
      document.documentElement.style.setProperty("--hx-scale", String(next));
    }
  });

  const wfSel = $("hx-workflow-select");
  if (wfSel) wfSel.addEventListener("change", () => { activeWorkflow = wfSel.value; });

  const inp = $("hx-composer-input");
  if (inp) inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || !e.shiftKey)) {
      e.preventDefault();
      const btn = $("hx-send-btn");
      if (btn) btn.click();
    }
  });

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
  connectSse();
})();
"##;
