/* Blazar live dashboard client — plain ES2020, no build step, no CDN.
 *
 * Data path: SSE /events (primary) → JSON snapshots from `build_state`.
 * Fallback: poll /api/state if EventSource is unavailable or keeps failing.
 *
 * Read-only by construction: this file only GETs /events, /api/state and
 * /healthz. It never POSTs and never triggers work in the agent.
 */
(function () {
  "use strict";

  var POLL_FALLBACK_MS = 5000;
  var RECONNECT_MAX_MS = 15000;
  var STALE_TICK_MS = 1000;

  var state = null;              // latest snapshot from the producer
  var receivedAt = 0;            // performance.now() when it landed
  var staleThresholdS = 10;      // from payload.stale.threshold_s
  var source = null;
  var reconnectDelay = 1000;
  var reconnectTimer = null;
  var pollTimer = null;
  var usingFallback = false;

  // ---------------------------------------------------------------- helpers

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function num(value, fallback) {
    var n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function pct(value) {
    var n = Number(value);
    return Number.isFinite(n) ? Math.max(0, Math.min(100, n)) : 0;
  }

  function duration(seconds) {
    var s = Math.max(0, Math.round(num(seconds, 0)));
    if (s < 60) return s + "s";
    if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
    if (s < 86400) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
    return Math.floor(s / 86400) + "d " + Math.floor((s % 86400) / 3600) + "h";
  }

  function ago(seconds) {
    if (seconds === null || seconds === undefined) return "—";
    return duration(seconds) + " ago";
  }

  function show(node, visible) {
    if (!node) return;
    if (visible) node.removeAttribute("hidden");
    else node.setAttribute("hidden", "");
  }

  // ------------------------------------------------------------- connection

  function setConn(kind, text) {
    var conn = $("conn");
    if (!conn) return;
    conn.className = "conn conn-" + kind;
    $("conn-text").textContent = text;
  }

  function tickStaleness() {
    if (!state) {
      setConn("wait", "waiting for producer");
      return;
    }
    var ageS = (performance.now() - receivedAt) / 1000;
    var updated = $("updated");
    updated.textContent = "last update " + duration(ageS) + " ago";

    var producerAge = state.stale && num(state.stale.age_s, null);
    var worst = producerAge === null ? ageS : Math.max(ageS, producerAge);
    var isStale = worst > staleThresholdS;
    var isDead = ageS > staleThresholdS * 3;

    updated.classList.toggle("is-stale", isStale && !isDead);
    updated.classList.toggle("is-dead", isDead);

    if (isDead) {
      setConn("down", "producer stopped — data stale");
    } else if (isStale) {
      setConn("stale", "stale · " + duration(worst) + " old");
    } else if (usingFallback) {
      setConn("wait", "polling /api/state");
    } else {
      setConn("live", "live");
    }
  }

  function connect() {
    if (typeof window.EventSource !== "function") {
      startPolling();
      return;
    }
    try {
      source = new EventSource("/events");
    } catch (err) {
      startPolling();
      return;
    }

    source.onopen = function () {
      usingFallback = false;
      stopPolling();
      reconnectDelay = 1000;
      setConn("live", "live");
    };

    source.addEventListener("state", function (evt) {
      var payload;
      try {
        payload = JSON.parse(evt.data);
      } catch (err) {
        return;
      }
      applyState(payload);
    });

    source.onerror = function () {
      // EventSource reconnects on its own; we just surface the state.
      setConn("wait", "reconnecting");
      if (!source || source.readyState === 2) {
        scheduleReconnect();
      }
    };
  }

  function scheduleReconnect() {
    if (reconnectTimer) return;
    var delay = Math.min(RECONNECT_MAX_MS, reconnectDelay);
    reconnectDelay = Math.min(RECONNECT_MAX_MS, reconnectDelay * 1.7);
    reconnectTimer = setTimeout(function () {
      reconnectTimer = null;
      if (source) {
        try { source.close(); } catch (err) { /* ignore */ }
        source = null;
      }
      connect();
      // After repeated failures, also poll so the page is never blank.
      if (reconnectDelay >= RECONNECT_MAX_MS) startPolling();
    }, delay);
  }

  function startPolling() {
    if (pollTimer) return;
    usingFallback = true;
    pollTimer = setInterval(fetchOnce, POLL_FALLBACK_MS);
    fetchOnce();
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    usingFallback = false;
  }

  function fetchOnce() {
    fetch("/api/state", { headers: { Accept: "application/json" } })
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (payload) { if (payload) applyState(payload); })
      .catch(function () { /* staleness tick handles the UI */ });
  }

  function applyState(payload) {
    if (!payload || typeof payload !== "object") return;
    if (state && typeof payload.rev === "number" && typeof state.rev === "number") {
      if (payload.rev < state.rev) return; // ignore out-of-order frames
    }
    state = payload;
    receivedAt = performance.now();
    var threshold = payload.stale && num(payload.stale.threshold_s, null);
    if (threshold) staleThresholdS = threshold;
    render(payload);
    tickStaleness();
  }

  // ---------------------------------------------------------------- render

  function render(s) {
    renderHeader(s);
    renderChips(s);
    renderAgent(s);
    renderAlerts(s);
    renderWorkers(s);
    renderWaves(s);
    renderCoverage(s);
    renderAttribution(s);
    renderLabs(s);
    renderTests(s);
    renderGit(s);
    renderTodos(s);
    renderTools(s);
  }

  function renderHeader(s) {
    var agent = s.agent || {};
    $("primary").textContent = agent.primary || "—";

    var stage = $("stage-badge");
    var stageNum = num(agent.stage, 0);
    stage.textContent = stageNum ? "stage " + stageNum : "stage —";
    stage.className = "badge badge-stage";

    $("mode-badge").textContent = "mode " + (agent.mode || "—");

    var scope = $("scope-badge");
    if (agent.scope_cleared) {
      scope.textContent = "scope set";
      scope.className = "badge badge-ok";
    } else {
      scope.textContent = "no scope";
      scope.className = "badge badge-bad";
    }
  }

  function renderChips(s) {
    var box = $("chips");
    clear(box);
    var chips = Array.isArray(s.chips) ? s.chips : [];
    if (!chips.length) {
      box.appendChild(el("span", "empty-inline", "no hot signals"));
      return;
    }
    chips.forEach(function (chip) {
      var node = el("span", "chip");
      node.appendChild(el("b", null, chip.id));
      node.appendChild(document.createTextNode(" " + (chip.label || "")));
      box.appendChild(node);
    });
  }

  function kvItem(label, value, tone) {
    var wrap = el("div", "item");
    wrap.appendChild(el("span", "label", label));
    var val = el("div", "val" + (tone ? " " + tone : ""));
    val.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
    val.title = val.textContent;
    wrap.appendChild(val);
    return wrap;
  }

  function renderAgent(s) {
    var agent = s.agent || {};
    var brain = agent.brain || {};
    var kv = $("agent-kv");
    clear(kv);

    kv.appendChild(kvItem("action brain", (brain.backend || "ollama") + " · " + (brain.model || "—"),
      brain.healthy ? "good" : "warn"));
    kv.appendChild(kvItem("brain health", brain.healthy ? "ok" : "down",
      brain.healthy ? "good" : "bad"));
    kv.appendChild(kvItem("stage / mode",
      "stage " + (agent.stage || "—") + " · " + (agent.mode || "—")));
    kv.appendChild(kvItem("profiles",
      "recon " + (agent.recon_profile || "—") + " · attack " + (agent.attack_profile || "—")));
    kv.appendChild(kvItem("http", agent.http_status || "unknown"));
    kv.appendChild(kvItem("attack gate", agent.gate || "open",
      agent.gate && agent.gate !== "open" ? "warn" : "good"));
    kv.appendChild(kvItem("breaker", agent.drain_paused ? (agent.breaker || "paused") + " · drain paused"
      : (agent.breaker || "ok"), agent.drain_paused ? "warn" : "good"));
    kv.appendChild(kvItem("coverage", pct(agent.coverage_pct) + "%"));
    kv.appendChild(kvItem("findings / routes",
      num(agent.findings_count, 0) + " / " + num(agent.routes_open, 0)));
    kv.appendChild(kvItem("next tip", agent.next_tip || "—"));

    renderBudgets(agent.budget || {});

    var thought = agent.thought || {};
    var box = $("thought");
    if (thought.rationale || thought.ptt_next) {
      clear(box);
      if (thought.rationale) {
        var why = el("div", "why", thought.rationale);
        box.appendChild(why);
      }
      var metaBits = [];
      if (thought.ptt_next) metaBits.push("next leaf: " + thought.ptt_next);
      if (thought.ptt_last_closed) metaBits.push("closed: " + thought.ptt_last_closed);
      if (metaBits.length) box.appendChild(el("div", "ptt", metaBits.join(" · ")));
      show(box, true);
    } else {
      show(box, false);
    }
  }

  function meter(label, usedText, ratio, tone, note) {
    var wrap = el("div", "meter");
    var head = el("div", "meter-head");
    head.appendChild(el("span", "label", label));
    head.appendChild(el("span", "mono", usedText));
    wrap.appendChild(head);
    var track = el("div", "meter-track");
    var fill = el("div", "meter-fill" + (tone ? " " + tone : ""));
    fill.style.width = pct(ratio * 100) + "%";
    track.appendChild(fill);
    wrap.appendChild(track);
    if (note) wrap.appendChild(el("div", "meter-note", note));
    return wrap;
  }

  function renderBudgets(budget) {
    var box = $("budgets");
    clear(box);
    var step = num(budget.step_budget, 0);
    var walk = budget.walk_budget === null || budget.walk_budget === undefined
      ? num(budget.walk_cap_active, 0) : num(budget.walk_budget, 0);
    var executed = num(budget.commands_executed, 0);

    // Step: caps + lifetime executed commands (approximate by design — the agent
    // persists no per-request step counter).
    box.appendChild(meter(
      "step budget",
      "approx",
      step > 0 ? Math.min(1, executed / step) : 0,
      executed >= step && step > 0 ? "warn" : "ok",
      "cap " + (step || "—") + " · " + executed + " lifetime commands"
    ));

    // Walk: exact consumption derived from live_trace executed==true rows since
    // the last walk boundary. Lower bound when null intent rows are in the walk.
    var wk = budget.walk || {};
    var hasWalk = !!wk.available;
    var consumed = num(wk.consumed, 0);
    var isLower = !!wk.lower_bound;
    var ratio = walk > 0 ? Math.min(1, consumed / walk) : 0;
    var head = hasWalk
      ? (isLower ? "≥ " + consumed + " / " + (walk || "—") : consumed + " / " + (walk || "—"))
      : (walk > 0 ? "— / " + walk : "—");
    var note;
    if (!hasWalk) {
      note = "walk budget cap · no trace rows yet";
    } else if (isLower) {
      note = "lower bound · exact would need rc/step rows (stage-1 intent rows are executed:null)";
    } else {
      note = "exact · executed rows since walk start" +
        (wk.boundary ? " (since " + (wk.boundary_ts || "boundary") + ")" : " (no boundary yet)");
    }
    box.appendChild(meter(
      "walk budget",
      hasWalk ? (isLower ? "lower bound" : "exact") : "—",
      ratio,
      walk > 0 && consumed >= walk ? "warn" : "",
      head + " · " + note
    ));
  }

  function renderAlerts(s) {
    var box = $("alerts");
    var panel = document.querySelector('[data-panel="alerts"]');
    clear(box);
    var alerts = Array.isArray(s.alerts) ? s.alerts : [];
    $("alerts-count").textContent = String(alerts.length);
    var hasCritical = alerts.some(function (a) { return a.severity === "critical"; });
    panel.classList.toggle("has-critical", hasCritical);

    if (!alerts.length) {
      box.appendChild(el("p", "empty", "No mishaps or blocks recorded."));
      return;
    }
    alerts.forEach(function (a) {
      var row = el("div", "alert " + (a.severity || "warn"));
      row.appendChild(el("span", "kind", a.kind || "mishap"));
      row.appendChild(el("span", "reason", a.reason || "—"));
      var meta = [];
      if (a.command) meta.push(a.command);
      if (a.detail) meta.push(a.detail);
      if (a.origin) meta.push(a.origin);
      row.appendChild(el("span", "meta", meta.join(" · ")));
      box.appendChild(row);
    });
  }

  function renderWorkers(s) {
    var box = $("workers");
    clear(box);
    var workers = Array.isArray(s.workers) ? s.workers : [];
    $("workers-count").textContent = workers.length + " process" + (workers.length === 1 ? "" : "es");

    if (!workers.length) {
      box.appendChild(el("p", "empty", "No Blazar processes observed."));
    } else {
      workers.forEach(function (w) {
        var row = el("div", "worker");
        row.appendChild(el("span", "kind", w.kind || "process"));
        var cmd = el("span", "cmd", w.command || "");
        cmd.title = w.command || "";
        row.appendChild(cmd);
        row.appendChild(el("span", "elapsed", duration(w.elapsed_s)));
        box.appendChild(row);
      });
    }

    var out = s.last_output || {};
    $("output-cmd").textContent = out.command || "—";
    $("output-cmd").title = out.command || "";
    $("output-tail").textContent = out.tail || "no tool output captured yet";

    // The agent does not persist ExecutionResult.returncode, so a real exit code
    // cannot be shown for the last command. Say so instead of inventing one.
    var exitEl = $("output-exit");
    if (exitEl) {
      exitEl.textContent = "exit n/a";
      exitEl.className = "pill pill-skip";
      exitEl.title = "exit code is not persisted by the agent yet (see docs/live-dashboard.md)";
    }
  }

  function renderWaves(s) {
    var waves = s.waves || {};
    // Recon-beta: no Access capability — pass/fail only, no mean-access stop bar / FA.
    var stop = $("stopbar");
    clear(stop);

    var rowsBox = $("wave-rows");
    clear(rowsBox);
    var stats = $("wave-stats");
    clear(stats);

    $("waves-source").textContent = waves.available
      ? String(waves.source || "").split("/").pop()
      : "no run recorded";

    if (!waves.available) {
      stop.appendChild(el("p", "empty", "No eval run recorded yet."));
      return;
    }

    [
      ["wave", (num(waves.wave_index, 0) + "/" + num(waves.wave_total, 0))],
      ["pass", String(num(waves.pass_count, 0))],
      ["fail", String(num(waves.fail_count, 0))],
      ["pass rate", num(waves.pass_rate, 0).toFixed(1) + "%"]
    ].forEach(function (pair) {
      var cell = el("div", "stat");
      cell.appendChild(el("span", "label", pair[0]));
      var tone = "";
      if (pair[0] === "fail" && pair[1] !== "0") tone = "bad";
      if (pair[0] === "pass") tone = "good";
      cell.appendChild(el("span", "num" + (tone ? " " + tone : ""), pair[1]));
      stats.appendChild(cell);
    });

    var rows = Array.isArray(waves.rows) ? waves.rows : [];
    rows.slice(0, 40).forEach(function (r) {
      var li = el("li");
      li.appendChild(el("span", "name", r.id));
      li.appendChild(el("span", "pill " + (r.passed ? "pill-pass" : "pill-fail"),
        r.passed ? "pass" : "fail"));
      rowsBox.appendChild(li);
    });
  }

  var BUCKET_CLASS = {
    proven: "state-proven",
    evidence: "state-evidence",
    attempted: "state-attempted",
    blocked: "state-blocked",
    uncovered: "state-uncovered"
  };
  var BUCKET_ORDER = ["proven", "evidence", "attempted", "blocked", "uncovered"];

  function renderCoverage(s) {
    var cov = s.coverage || {};
    var counts = cov.counts || {};
    $("coverage-pct").textContent = pct(cov.pct) + "%";

    var bars = $("coverage-bars");
    clear(bars);
    var total = Math.max(1, num(cov.total, 0));
    BUCKET_ORDER.forEach(function (key) {
      var value = num(counts[key], 0);
      var row = el("div", "bar-row");
      row.appendChild(el("span", "name", key));
      var track = el("div", "bar-track");
      var fill = el("div", "bar-fill " + (BUCKET_CLASS[key] || ""));
      fill.style.width = pct((value / total) * 100) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "num", String(value)));
      bars.appendChild(row);
    });

    var countsBox = $("coverage-counts");
    clear(countsBox);
    countsBox.appendChild(el("span", "c", "total " + num(cov.total, 0)));
    countsBox.appendChild(el("span", "c", "covered " + num(cov.covered, 0)));

    var cells = $("coverage-cells");
    clear(cells);
    var list = Array.isArray(cov.cells) ? cov.cells.slice(0, 40) : [];
    if (!list.length) {
      var li = el("li");
      li.appendChild(el("span", "name muted", "matrix empty — no paths seeded yet"));
      cells.appendChild(li);
      return;
    }
    list.forEach(function (c) {
      var row = el("li");
      var label = (c.path || "?") + (c.param ? " ?" + c.param : "") + " · " + (c.vector || "—");
      if (c.role) label += " · " + c.role;
      row.appendChild(el("span", "name", label));
      row.appendChild(el("span", "pill " + (c.state === "proven" ? "pill-pass" : ""), c.state));
      cells.appendChild(row);
    });
    if (cov.truncated) {
      var more = el("li");
      more.appendChild(el("span", "name muted", "… truncated at " + list.length + " cells"));
      cells.appendChild(more);
    }
  }

  function renderAttribution(s) {
    var attr = s.attribution || {};
    var gate = $("attribution-gate");
    var total = num(attr.total, 0);
    if (!total) {
      gate.textContent = "no events";
      gate.classList.remove("is-bad");
      clear($("attribution-bars"));
      clear($("attribution-sites"));
      $("attribution-bars").appendChild(
        el("p", "empty", "No skip / block / pause events stamped yet.")
      );
      return;
    }
    var ratio = num(attr.unknown_ratio, 0) * 100;
    var within = !!attr.unknown_ok;
    var reopenN = num(attr.reopen, 0);
    gate.textContent = total + " events · unknown " + ratio.toFixed(1) + "%" +
      (within ? " · within ≤5%" : " · ABOVE ≤5% bar") +
      (reopenN ? " · " + reopenN + " reopen (excluded)" : "");
    gate.classList.toggle("is-bad", !within);

    var counts = attr.counts || {};
    var order = Object.keys(counts).sort(function (a, b) {
      return num(counts[b], 0) - num(counts[a], 0) || a.localeCompare(b);
    });
    var bars = $("attribution-bars");
    clear(bars);
    order.forEach(function (key) {
      var value = num(counts[key], 0);
      if (!value) return;
      var row = el("div", "bar-row");
      row.appendChild(el("span", "name", key));
      var track = el("div", "bar-track");
      var fill = el("div", "bar-fill" + (key === "unknown" ? " state-uncovered" : ""));
      fill.style.width = pct((value / total) * 100) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "num", String(value)));
      bars.appendChild(row);
    });

    var sitesBox = $("attribution-sites");
    clear(sitesBox);
    sitesBox.appendChild(el("span", "c", "origin " + (attr.origin || "—")));
    sitesBox.appendChild(el("span", "c", "top " + (attr.top_class || "—")));
    var sites = Array.isArray(attr.sites) ? attr.sites.slice(0, 6) : [];
    sites.forEach(function (row) {
      sitesBox.appendChild(el("span", "c", (row.site || "?") + " " + num(row.count, 0)));
    });
    renderArgvLine(s);
    renderReopenLine(s);
  }

  function renderArgvLine(s) {
    var box = $("attribution-argv");
    if (!box) return;
    clear(box);
    var argv = s.argv || {};
    var blocks = num(argv.blocks, 0);
    var warns = num(argv.warns, 0);
    if (!blocks && !warns) {
      box.appendChild(el("span", "c", "argv pre-check · no blocks or warns"));
      return;
    }
    var tag = el("span", "c", "argv pre-check · blocked " + blocks + " · warned " + warns);
    if (blocks) tag.classList.add("is-bad");
    box.appendChild(tag);
    if (argv.last_issue) {
      box.appendChild(el("span", "c", argv.last_issue));
    }
    var closed = Array.isArray(argv.closed_flag_tools) ? argv.closed_flag_tools : [];
    if (closed.length) {
      box.appendChild(el("span", "c", "closed-flag " + closed.join(", ")));
    }
  }

  function renderReopenLine(s) {
    var box = $("attribution-reopen");
    if (!box) return;
    clear(box);
    var ro = s.reopen || {};
    var total = num(ro.reopened_total, 0);
    if (!total && !num(ro.blocked, 0)) {
      box.appendChild(el("span", "c", "blocked-cell re-open · none yet"));
      return;
    }
    var tag = el("span", "c", "blocked-cell re-open · " + total + " cell" +
      (total === 1 ? "" : "s") + " returned to pending");
    box.appendChild(tag);
    if (ro.last_reason) {
      box.appendChild(el("span", "c", "last " + ro.last_reason +
        " · " + num(ro.last_reopened, 0) + " · cap " + num(ro.cap, 0)));
    }
    box.appendChild(el("span", "c", "blocked " + num(ro.blocked, 0) +
      " · pending " + num(ro.pending, 0)));
    var unknown = Array.isArray(ro.unrecognised) ? ro.unrecognised : [];
    unknown.forEach(function (row) {
      box.appendChild(el("span", "c", "unclassified " + row.reason + " " + num(row.count, 0)));
    });
  }

  function renderLabs(s) {
    var box = $("labs");
    clear(box);
    var labs = Array.isArray(s.labs) ? s.labs : [];
    $("labs-count").textContent = labs.length + " manifest" + (labs.length === 1 ? "" : "s");
    if (!labs.length) {
      box.appendChild(el("p", "empty", "No eval/scenarios/*.json manifests found."));
      return;
    }
    labs.forEach(function (lab) {
      var row = el("div", "lab");
      row.appendChild(el("span", "id", lab.id));
      row.appendChild(el("span", "tier", lab.tier || "suite"));
      var tags = (lab.expected_access_tags || []).join(", ");
      row.appendChild(el("span", "tags",
        (lab.scenario_count || 1) + " scenario" + ((lab.scenario_count || 1) === 1 ? "" : "s") +
        (tags ? " · access: " + tags : " · no access tags")));
      var res = lab.last_result;
      var resText = res
        ? ((num(res.access_rate, 0) * 100).toFixed(0) + "%" + (res.false_access ? " · FA" : "") +
           (res.passed ? " · pass" : " · fail"))
        : "no result";
      row.appendChild(el("span", "result", resText));
      box.appendChild(row);
    });
  }

  function renderTests(s) {
    var box = $("tests");
    clear(box);
    var tests = s.tests || {};
    var rows = Array.isArray(tests.rows) ? tests.rows : [];
    var evals = Array.isArray(tests.eval) ? tests.eval : [];

    if (!rows.length && !evals.length) {
      box.appendChild(el("p", "empty", "No test summary in logs/ yet."));
      return;
    }
    rows.forEach(function (t) {
      var row = el("div", "test-row");
      row.appendChild(el("span", "pill " + (t.ok ? "pill-pass" : "pill-fail"), t.ok ? "pass" : "fail"));
      row.appendChild(el("span", "name", t.summary || t.name));
      row.appendChild(el("span", "muted small", t.age || ""));
      box.appendChild(row);
    });
    evals.forEach(function (e) {
      var bits = [];
      if (e.access_rate) bits.push(e.access_rate);
      if (e.false_access_rate) bits.push(e.false_access_rate);
      if (bits.length) box.appendChild(el("div", "eval-line", bits.join(" · ")));
    });
  }

  function renderGit(s) {
    var git = s.git || {};
    var box = $("git");
    clear(box);
    $("git-branch").textContent = git.available ? (git.branch || "detached") : "git n/a";

    if (!git.available) {
      box.appendChild(el("p", "empty", "git unavailable in this environment."));
      return;
    }

    var stateRow = el("div", "git-state");
    stateRow.appendChild(el("span", "badge " + (git.dirty ? "badge-warn" : "badge-ok"),
      git.dirty ? "dirty " + num(git.dirty_count, 0) : "clean"));
    if (git.ahead !== null && git.ahead !== undefined) {
      stateRow.appendChild(el("span", "badge", "ahead " + num(git.ahead, 0)));
    }
    if (git.behind !== null && git.behind !== undefined) {
      stateRow.appendChild(el("span", "badge", "behind " + num(git.behind, 0)));
    }
    if (git.prs_available) {
      stateRow.appendChild(el("span", "badge badge-muted", num((git.prs || []).length, 0) + " open PRs"));
    } else {
      stateRow.appendChild(el("span", "badge badge-muted", "gh unavailable"));
    }
    box.appendChild(stateRow);

    var commits = el("div", "git-commits");
    (git.commits || []).forEach(function (c) {
      var row = el("div", "commit");
      row.appendChild(el("span", "sha", c.sha || ""));
      var subj = el("span", "subj", c.subject || "");
      subj.title = c.subject || "";
      row.appendChild(subj);
      row.appendChild(el("span", "age", c.age || ""));
      commits.appendChild(row);
    });
    if (!(git.commits || []).length) {
      commits.appendChild(el("p", "empty", "No commits read."));
    }
    box.appendChild(commits);

    if (git.prs_available && (git.prs || []).length) {
      (git.prs || []).slice(0, 5).forEach(function (pr) {
        var row = el("div", "pr");
        row.appendChild(el("span", "num", "#" + pr.number));
        var title = el("span", "title", (pr.draft ? "[draft] " : "") + (pr.title || ""));
        title.title = pr.title || "";
        row.appendChild(title);
        box.appendChild(row);
      });
    }
  }

  function renderTodos(s) {
    var panel = document.querySelector('[data-panel="todos"]');
    var list = $("todos");
    var todos = Array.isArray(s.todos) ? s.todos : [];
    clear(list);
    if (!todos.length) {
      show(panel, false);   // hide the panel cleanly rather than an empty box
      return;
    }
    todos.forEach(function (t) { list.appendChild(el("li", null, t)); });
    $("todos-count").textContent = String(todos.length);
    show(panel, true);
  }

  function renderTools(s) {
    var tools = s.tools || {};
    var used = Array.isArray(tools.used) ? tools.used : [];
    $("tools-count").textContent = num(tools.used_count, used.length) + "/" + num(tools.catalog_count, 0);
    var box = $("tools");
    clear(box);
    if (!used.length) {
      box.appendChild(el("li", null, "no catalog tool executed yet"));
      return;
    }
    used.slice(0, 24).forEach(function (t) {
      var row = el("li");
      row.appendChild(el("span", "name", (t.name || "?") + " ×" + num(t.count, 0)));
      row.appendChild(el("span", "muted", t.last_cmd || ""));
      box.appendChild(row);
    });
  }

  // ------------------------------------------------------------- keyboard

  var PANEL_KEYS = ["agent", "alerts", "workers", "waves", "coverage", "labs", "tests", "git"];

  function focusPanel(index) {
    var name = PANEL_KEYS[index];
    if (!name) return;
    var node = document.querySelector('[data-panel="' + name + '"]');
    if (!node || node.hasAttribute("hidden")) return;
    node.focus({ preventScroll: false });
    node.classList.remove("flash");
    // Re-trigger the flash animation.
    void node.offsetWidth;
    node.classList.add("flash");
  }

  document.addEventListener("keydown", function (evt) {
    if (evt.metaKey || evt.ctrlKey || evt.altKey) return;
    var tag = (evt.target && evt.target.tagName) || "";
    if (tag === "INPUT" || tag === "TEXTAREA") return;

    if (/^[1-9]$/.test(evt.key)) {
      focusPanel(Number(evt.key) - 1);
      evt.preventDefault();
      return;
    }
    if (evt.key === "0" || evt.key === "Escape") {
      $("help").hidden = true;
      if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
      return;
    }
    if (evt.key === "?") {
      $("help").hidden = !$("help").hidden;
      evt.preventDefault();
      return;
    }
    if (evt.key === "r") {
      if (source) { try { source.close(); } catch (err) { /* ignore */ } source = null; }
      connect();
      fetchOnce();
    }
  });

  $("help-close").addEventListener("click", function () { $("help").hidden = true; });
  $("help").addEventListener("click", function (evt) {
    if (evt.target === $("help")) $("help").hidden = true;
  });

  // ----------------------------------------------------------------- boot

  // `?nostream=1` renders one snapshot and stops: used for screenshots and
  // deterministic checks where an open SSE socket would block page-load idle.
  var NO_STREAM = new URLSearchParams(window.location.search).get("nostream") === "1";

  setInterval(tickStaleness, STALE_TICK_MS);
  if (NO_STREAM) {
    fetchOnce();
    setConn("wait", "single snapshot (nostream)");
  } else {
    connect();
    fetchOnce();          // paint immediately, before the first SSE frame
  }
  window.addEventListener("beforeunload", function () {
    if (source) { try { source.close(); } catch (err) { /* ignore */ } }
    if (pollTimer) clearInterval(pollTimer);
  });
})();
