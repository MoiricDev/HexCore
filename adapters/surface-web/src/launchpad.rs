//! Empty-timeline launchpad: names each workflow and shows the real bounded-RSI loop.

/// `(workflow key, title, one-line mechanism)` for each selectable workflow composite.
const WORKFLOWS: [(&str, &str, &str); 5] = [
    (
        "generalist",
        "Generalist",
        "One brain, read-only tools, answers with evidence.",
    ),
    (
        "planning",
        "Planning",
        "Breaks a goal into a checked DAG before touching files.",
    ),
    (
        "research",
        "Research",
        "Grounded web and repo reads, cited back to sources.",
    ),
    (
        "engineering",
        "Engineering",
        "Edits inside a sandbox; you approve each diff.",
    ),
    (
        "bounded_rsi",
        "Bounded RSI",
        "Improves a target repo, then proves it with receipts.",
    ),
];

/// `(step, what it physically does)` for the `/improve <target>` loop (matches the live stepper).
const RSI_LOOP: [(&str, &str); 4] = [
    (
        "Baseline",
        "inspect the target and capture current receipts",
    ),
    ("Propose", "minimal edit, or forge a reusable tool"),
    ("Pareto Gate", "keep only changes that win on every metric"),
    (
        "Seal",
        "verify with cargo_verify, cite the ExecutionReceipt",
    ),
];

/// Appends the launchpad shown while the conversation timeline has no cards yet.
pub(crate) fn push_launchpad(out: &mut String) {
    out.push_str("<section class=\"hx-launch\" aria-label=\"Start a workflow\">");
    out.push_str("<h2 class=\"hx-launch-h\">What should HexCore work on?</h2>");
    out.push_str("<p class=\"mut hx-launch-p\">Pick a workflow, then describe the goal. Runs stay sandboxed, budgeted, and end in a receipt.</p>");
    out.push_str("<div class=\"hx-launch-grid\">");
    for (key, title, desc) in WORKFLOWS {
        let rsi = if key == "bounded_rsi" { " is-rsi" } else { "" };
        out.push_str("<button type=\"button\" class=\"hx-wf-card");
        out.push_str(rsi);
        out.push_str("\" data-wf-pick=\"");
        out.push_str(key);
        out.push_str("\"><span class=\"b\">");
        out.push_str(title);
        out.push_str("</span><span class=\"mut\">");
        out.push_str(desc);
        out.push_str("</span></button>");
    }
    out.push_str("</div><div class=\"hx-rsi\"><div class=\"b\">Bounded RSI loop <code>/improve &lt;target&gt;</code></div><ol class=\"hx-rsi-loop\">");
    for (step, what) in RSI_LOOP {
        out.push_str("<li><span class=\"b pt\">");
        out.push_str(step);
        out.push_str("</span><span class=\"mut\">");
        out.push_str(what);
        out.push_str("</span></li>");
    }
    out.push_str("</ol></div></section>");
}

/// Appends the lane-aware composer (steer anchor, textarea, lanes, send).
pub(crate) fn push_composer(out: &mut String) {
    out.push_str("<section class=\"sf hx-composer\"><div id=\"hx-steer-anchor\" class=\"hx-anchor-bar\" hidden><span><strong class=\"pt\">Steer Anchor:</strong> <code id=\"hx-steer-anchor-txt\"></code></span><button type=\"button\" class=\"btn\" style=\"min-height:28px;padding:0 8px\" data-clear-anchor=\"1\">✕</button></div><textarea id=\"hx-composer-input\" class=\"hx-composer-in\" rows=\"1\" aria-label=\"Message\" placeholder=\"Describe a goal, or /improve <repo>…\"></textarea><div class=\"hx-composer-row\"><div class=\"hx-lanes\"><button type=\"button\" class=\"btn\" data-lane=\"steer\">Steer</button><button type=\"button\" class=\"btn\" data-lane=\"followup\">Follow-up</button><button type=\"button\" class=\"btn\" data-sheet-open=\"files\">@file</button><button type=\"button\" class=\"btn\" data-sheet-open=\"controls\">/cmd</button></div><button type=\"button\" id=\"hx-send-btn\" class=\"btn btn-pri\">Send</button></div></section></main>");
}

/// Shows the launchpad only on an empty conversation timeline.
pub(crate) fn push_launchpad_if_empty(out: &mut String, empty: bool, tab: hexcore_ui::StageTab) {
    if empty && tab == hexcore_ui::StageTab::Conversation {
        push_launchpad(out);
    }
}
