"use strict";
// All server-derived data is rendered with textContent. No HTML injection,
// third-party scripts, analytics, or browser-storage credentials.
const $ = (selector) => document.querySelector(selector);
const names = {
  overview: "Overview",
  findings: "Findings",
  index: "Fleet index",
  patches: "OS patches",
  processes: "Processes",
  containers: "Containers",
  calls: "Agent calls",
  settings: "AI settings",
  audit: "Activity log",
};
let csrf = "",
  data = null,
  view = "overview",
  loading = false;
let severity = "ALL",
  status = "ALL",
  query = "",
  page = 0;
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}
function button(text, action, cls = "") {
  const b = el("button", text, cls);
  b.type = "button";
  b.addEventListener("click", action);
  return b;
}
function badge(text, cls = "") {
  return el("span", text, "pill " + cls);
}
function pillSeverity(s) {
  return badge(s, (s || "unknown").toLowerCase());
}
function bytes(n) {
  if (n == null) return "—";
  const units = ["B", "KiB", "MiB", "GiB"];
  let i = 0;
  while (n >= 1024 && i < 3) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function date(s) {
  if (!s || s.startsWith("0001-")) return "Not supplied";
  return new Date(s).toLocaleString();
}
function age(s) {
  if (!s || s.startsWith("0001-")) return "No events yet";
  const n = Math.max(0, Math.floor((Date.now() - new Date(s)) / 1000));
  return n < 60
    ? `${n}s ago`
    : n < 3600
      ? `${Math.floor(n / 60)}m ago`
      : `${Math.floor(n / 3600)}h ago`;
}
function toast(text) {
  $("#toast").textContent = text;
  $("#toast").hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => ($("#toast").hidden = true), 6500);
}
async function api(path, body) {
  const options = { credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    options.method = "POST";
    options.headers = {
      "Content-Type": "application/json",
      "X-Kiwi-CSRF": csrf,
    };
    options.body = JSON.stringify(body);
  }
  const res = await fetch("/api/" + path, options);
  let result;
  try {
    result = await res.json();
  } catch {
    throw Error("Unexpected portal response");
  }
  if (!res.ok) {
    if (res.status === 401 && path !== "login") signedOut();
    throw Error(result.error || `Request failed (${res.status})`);
  }
  return result;
}
function signedOut() {
  csrf = "";
  data = null;
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#detail").close();
}
function signedIn(result) {
  csrf = result.csrf;
  $("#login").hidden = true;
  $("#app").hidden = false;
  $("#admin-token").value = "";
  load();
}
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = $("#login-form button");
  submit.disabled = true;
  $("#login-error").textContent = "";
  try {
    signedIn(await api("login", { token: $("#admin-token").value }));
  } catch (error) {
    $("#login-error").textContent = error.message;
  } finally {
    $("#admin-token").value = "";
    submit.disabled = false;
  }
});
$("#logout").addEventListener("click", async () => {
  try {
    await api("logout", {});
    signedOut();
  } catch (error) {
    toast(error.message);
  }
});
$("#refresh").addEventListener("click", () => load());
$("#close-detail").addEventListener("click", () => $("#detail").close());
for (const nav of document.querySelectorAll("[data-view]"))
  nav.addEventListener("click", () => (location.hash = nav.dataset.view));
window.addEventListener("hashchange", () => {
  view = names[location.hash.slice(1)] ? location.hash.slice(1) : "overview";
  page = 0;
  query = "";
  if (data) render();
});
async function load() {
  if (loading || !csrf) return;
  loading = true;
  try {
    data = await api("overview");
    view = names[location.hash.slice(1)] ? location.hash.slice(1) : "overview";
    render();
  } catch (error) {
    $("#connection").textContent = "Connection unavailable";
    toast(error.message);
  } finally {
    loading = false;
  }
}
function heading(title, description, action) {
  const wrap = el("div", undefined, "page-heading"),
    left = el("div");
  left.append(
    el("p", "LOCAL WORKSPACE / " + names[view].toUpperCase(), "eyebrow"),
    el("h1", title),
    el("p", description),
  );
  wrap.append(left);
  if (action) {
    const right = el("div", undefined, "heading-actions");
    right.append(action);
    wrap.append(right);
  }
  return wrap;
}
function notice(text, warn = false) {
  return el("div", text, "notice" + (warn ? " warn" : ""));
}
function card(title, description) {
  const c = el("section", undefined, "card");
  const head = el("div", undefined, "card-heading");
  const copy = el("div");
  copy.append(el("h2", title));
  if (description) copy.append(el("p", description));
  head.append(copy);
  c.append(head);
  return c;
}
function empty(title, text, action) {
  const n = el("div", undefined, "empty");
  n.append(el("h3", title), el("p", text));
  if (action) n.append(action);
  return n;
}
function table(headers, rows) {
  const wrap = el("div", undefined, "table-wrap"),
    t = el("table"),
    head = el("tr");
  headers.forEach((h) => head.append(el("th", h)));
  const thead = el("thead");
  thead.append(head);
  const tbody = el("tbody");
  rows.forEach((row) => {
    const tr = el("tr");
    row.forEach((value) => {
      const td = el("td");
      if (value instanceof Node) td.append(value);
      else td.textContent = value == null ? "—" : String(value);
      tr.append(td);
    });
    tbody.append(tr);
  });
  t.append(thead, tbody);
  wrap.append(t);
  return wrap;
}
function twoLines(top, bottom) {
  const n = el("div", undefined, "ellipsis");
  n.title = `${top || ""} ${bottom || ""}`;
  n.append(el("strong", top || "—"));
  if (bottom) n.append(el("small", bottom));
  return n;
}
function tags(value) {
  return Object.entries(value || {})
    .map(([k, v]) => `${k}=${v}`)
    .join(" ");
}
function details(items) {
  const n = el("div", undefined, "detail-list");
  items.forEach(([k, v]) => {
    const r = el("div", undefined, "detail-row");
    r.append(el("span", k), el("strong", v));
    n.append(r);
  });
  return n;
}
function stat(title, value, note, cls = "") {
  const n = el("div", undefined, "stat " + cls);
  n.append(
    el("div", title, "stat-title"),
    el("div", value, "stat-number"),
    el("div", note, "stat-note"),
  );
  return n;
}
function render() {
  const content = $("#content");
  content.replaceChildren();
  $("#breadcrumb").textContent = names[view];
  for (const b of document.querySelectorAll("[data-view]")) {
    b.classList.toggle("active", b.dataset.view === view);
    b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false");
  }
  const fresh =
    data.telemetry.source_available &&
    Date.now() - new Date(data.telemetry.last_event_at) < 120000;
  $("#connection").textContent = fresh
    ? "Telemetry connected"
    : "Telemetry idle / unavailable";
  if (!data.storage_healthy)
    content.append(
      notice(
        "Portal storage is unhealthy. Stop changes and investigate before restarting.",
        true,
      ),
    );
  if (view === "overview") overview(content);
  else if (view === "findings") findings(content);
  else if (view === "index") fleetIndex(content);
  else if (view === "patches") osPatches(content);
  else if (view === "settings") settings(content);
  else if (view === "audit") audit(content);
  else runtime(content);
}
function overview(c) {
  c.append(
    heading(
      "Your security, in focus.",
      "Host activity, container context, and centrally indexed scanner findings.",
    ),
  );
  const open = data.findings.filter(
    (f) => !["resolved", "accepted_risk"].includes(f.status),
  );
  const critical = open.filter((f) => f.severity === "CRITICAL").length,
    high = open.filter((f) => f.severity === "HIGH").length;
  const stats = el("div", undefined, "stats");
  stats.append(
    stat(
      "CRITICAL / HIGH",
      `${critical} / ${high}`,
      "Unresolved scanner findings",
      "urgent",
    ),
    stat("NEEDS REVIEW", open.length, "Open or investigating"),
    stat(
      "OBSERVED PROCESSES",
      data.telemetry.processes.length,
      "Recent two-minute window",
    ),
    stat(
      "RUNNING CONTAINERS",
      data.telemetry.containers.filter((x) => x.state === "running").length,
      "Recently observed",
      "accent",
    ),
  );
  c.append(stats);
  if (!data.scans.length)
    c.append(
      notice(
        "Waiting for KiwiDefender appliances. No scan coverage is available yet.",
        true,
      ),
    );
  else
    c.append(
      notice(
        `${data.scans.length} indexed appliance artifact${data.scans.length === 1 ? "" : "s"} available. Check scan timestamps and coverage warnings before making decisions.`,
      ),
    );
  const grid = el("div", undefined, "grid-two");
  const priority = card(
    "Findings to investigate",
    "Ordered by scanner-reported severity",
  );
  if (open.length) priority.append(findingTable(open.slice(0, 5), true));
  else
    priority.append(
      empty(
        "No open findings in current scans",
        "This only covers the artifacts and package ecosystems listed by the scanner. It is not a whole-system all-clear.",
        button("View findings", () => (location.hash = "findings")),
      ),
    );
  const health = card("Workspace status", "Visibility and limits, at a glance");
  const body = el("div", undefined, "card-body");
  body.append(
    details([
      [
        "Event source",
        data.telemetry.source_available ? "Readable" : "Not available",
      ],
      ["Latest event", age(data.telemetry.last_event_at)],
      ["Indexed artifacts", data.scans.length],
      ["Portal storage", data.storage_healthy ? "Healthy" : "Unavailable"],
      ["Invalid / unreadable records", data.telemetry.read_errors],
      [
        "Recent-view limit reached",
        data.telemetry.truncated ? "Yes — history may be incomplete" : "No",
      ],
      ["AI providers enabled", data.providers.filter((p) => p.enabled).length],
    ]),
    el(
      "p",
      "The portal reads collector telemetry and the central scan index; it has no Docker socket or process-execution access.",
      "small",
    ),
  );
  health.append(body);
  grid.append(priority, health);
  c.append(grid);
  const recent = card(
    "Recent agent calls",
    "Explicitly instrumented activity — not intercepted prompts",
  );
  const calls = data.telemetry.calls.slice(0, 5);
  recent.append(
    calls.length
      ? callTable(calls)
      : empty(
          "Your agent activity will appear here",
          "Instrument your application with pkg/agentcall and connect the portal to the collector’s data directory.",
        ),
  );
  c.append(recent);
}
function findingTable(list, compact = false) {
  return table(
    compact
      ? ["Advisory / package", "Severity", "Action"]
      : [
          "Advisory",
          "Severity",
          "Package / installed",
          "Appliance / artifact",
          "Fix version",
          "Status",
          "Action",
        ],
    list.map((f) =>
      compact
        ? [
            twoLines(f.advisory, f.package),
            pillSeverity(f.severity),
            button("Review →", () => showFinding(f)),
          ]
        : [
            twoLines(f.advisory, f.title),
            pillSeverity(f.severity),
            twoLines(f.package, f.installed),
            twoLines(f.appliance_id || "legacy-local", f.artifact),
            f.fixed || "No fix reported",
            f.status.replaceAll("_", " "),
            button("Review →", () => showFinding(f)),
          ],
    ),
  );
}
function selectFilter(values, value, change) {
  const select = el("select");
  select.dataset.filter = "true";
  values.forEach(([v, label]) => {
    const option = el("option", label);
    option.value = v;
    option.selected = v === value;
    select.append(option);
  });
  select.addEventListener("change", () => change(select.value));
  return select;
}
function findings(c) {
  c.append(
    heading(
      "Evidence before assumptions.",
      "Search vulnerabilities by appliance, tag, package, artifact, or advisory.",
    ),
  );
  const filters = el("div", undefined, "filters");
  const input = el("input");
  input.type = "search";
  input.placeholder = "Search appliance, tag, advisory, package, or artifact";
  input.value = query;
  input.setAttribute("aria-label", "Search findings");
  input.dataset.filter = "true";
  input.addEventListener("input", () => {
    query = input.value;
    page = 0;
    renderFindingResults(results);
  });
  const sev = selectFilter(
    ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((v) => [
      v,
      v === "ALL" ? "All severities" : v,
    ]),
    severity,
    (v) => {
      severity = v;
      page = 0;
      renderFindingResults(results);
    },
  );
  sev.setAttribute("aria-label", "Severity");
  const st = selectFilter(
    [
      ["ALL", "All statuses"],
      ["open", "Open"],
      ["investigating", "Investigating"],
      ["accepted_risk", "Accepted risk"],
      ["resolved", "Resolved (operator)"],
    ],
    status,
    (v) => {
      status = v;
      page = 0;
      renderFindingResults(results);
    },
  );
  st.setAttribute("aria-label", "Status");
  filters.append(input, sev, st);
  c.append(filters);
  const results = el("div");
  c.append(results);
  renderFindingResults(results);
  const scans = card(
    "Automatic scan coverage",
    "Latest scanner result per appliance and artifact.",
  );
  const body = el("div", undefined, "card-body");
  if (!data.scans.length)
    body.append(
      empty(
        "Scanner results pending",
        "Connect an appliance to the central ingestion endpoint.",
      ),
    );
  data.scans.forEach((sc) => {
    const row = el("div", undefined, "scan-line");
    const copy = el("div");
    copy.append(
      el("p", `${sc.appliance_id || "legacy-local"} · ${sc.artifact}`),
      el(
        "small",
        `${tags(sc.tags) || "no tags"} · Scanned: ${date(sc.scanned_at)} · Received: ${date(sc.received_at)} · ${sc.packages || 0} packages${sc.warnings?.length ? ` · ${sc.warnings.length} coverage warning(s)` : ""}`,
      ),
    );
    copy.append(
      el(
        "small",
        `Vulnerability matching: ${sc.coverage || "legacy coverage not reported"}`,
      ),
    );
    if (sc.warnings?.length) {
      const coverage = el("details");
      coverage.append(el("summary", "Coverage warnings"));
      for (const warning of sc.warnings)
        coverage.append(el("p", warning, "small"));
      copy.append(coverage);
    }
    row.append(copy);
    body.append(row);
  });
  scans.append(body);
  c.append(scans);
}
async function renderFindingResults(target) {
  const request = (target.searchRequest = (target.searchRequest || 0) + 1);
  const params = new URLSearchParams({
    kind: "finding",
    q: query,
    offset: page * 25,
    limit: 25,
  });
  if (severity !== "ALL") params.set("severity", severity);
  if (status !== "ALL") params.set("status", status);
  try {
    const result = await api("search?" + params);
    if (target.searchRequest !== request || !target.isConnected) return;
    const panel = card(
      "Indexed vulnerabilities",
      `${result.total} matching findings · “Resolved” is an operator decision, not proof of remediation`,
    );
    if (result.items.length)
      panel.append(findingTable(result.items.map((item) => item.data)));
    else
      panel.append(
        empty(
          "No matching findings",
          "Search terms match complete words. Use key=value for an exact tag. Review scan coverage before drawing conclusions.",
        ),
      );
    if (result.total) panel.append(pagination(result.total));
    target.replaceChildren(panel);
  } catch (error) {
    if (target.searchRequest === request)
      target.replaceChildren(notice(error.message, true));
  }
}
function pagination(count) {
  const n = el("div", undefined, "pagination");
  n.append(
    el(
      "span",
      `Showing ${page * 25 + 1}–${Math.min(count, (page + 1) * 25)} of ${count}`,
    ),
  );
  const controls = el("div");
  const previous = button("Previous", () => {
      page--;
      render();
    }),
    next = button("Next", () => {
      page++;
      render();
    });
  previous.disabled = page === 0;
  next.disabled = (page + 1) * 25 >= count;
  controls.append(previous, next);
  n.append(controls);
  return n;
}
function callTable(calls) {
  return table(
    [
      "Operation / tool",
      "Agent / model",
      "Status",
      "Duration",
      "Process correlation",
      "Completed",
    ],
    calls.map((x) => [
      twoLines(x.operation, x.tool || x.name),
      twoLines(x.agent || x.provider, x.model),
      badge(x.status, x.status === "ok" ? "good" : "high"),
      `${(x.duration_ns / 1e6).toFixed(1)} ms`,
      x.matched_process ? "Matched (self-reported)" : "Unmatched",
      age(x.ended_at),
    ]),
  );
}
function runtime(c) {
  const t = data.telemetry;
  const descriptions = {
    processes:
      "Recently observed host processes. Entries expire after two minutes without a sample.",
    containers:
      "Container inventory and counters from the collector. The portal has no Docker control privileges.",
    calls:
      "A bounded recent history of explicitly instrumented calls. Identity is self-reported, not attested.",
  };
  c.append(heading(names[view], descriptions[view]));
  if (!t.source_available || Date.now() - new Date(t.last_event_at) > 120000)
    c.append(
      notice(
        "Telemetry is unavailable or stale. Check the collector and the portal’s --events-dir permissions.",
        true,
      ),
    );
  if (t.truncated)
    c.append(
      notice(
        "This is a bounded recent view, not a complete historical inventory. Rotation, capacity limits, or startup tailing can omit earlier records.",
        true,
      ),
    );
  let list, headers, rows;
  if (view === "processes") {
    list = t.processes;
    headers = [
      "PID / parent",
      "Process",
      "CPU",
      "Resident memory",
      "Threads",
      "Container",
    ];
    rows = list
      .slice(page * 25, (page + 1) * 25)
      .map((x) => [
        twoLines(x.pid, `Parent ${x.ppid}`),
        twoLines(x.name, x.state),
        x.cpu_percent == null ? "—" : `${x.cpu_percent.toFixed(1)}%`,
        bytes(x.rss_bytes),
        x.threads,
        x.container_id ? x.container_id.slice(0, 12) : "Host / unknown",
      ]);
  } else if (view === "containers") {
    list = t.containers;
    headers = [
      "Container",
      "Image",
      "State",
      "Memory",
      "PIDs",
      "Network RX / TX",
    ];
    rows = list
      .slice(page * 25, (page + 1) * 25)
      .map((x) => [
        twoLines(x.name, x.container_id.slice(0, 12)),
        twoLines(x.image),
        badge(x.state, x.state === "running" ? "good" : ""),
        x.stats_available ? bytes(x.memory_bytes) : "Unavailable",
        x.stats_available ? x.pids : "—",
        x.stats_available ? `${bytes(x.rx_bytes)} / ${bytes(x.tx_bytes)}` : "—",
      ]);
  } else list = t.calls;
  const panel = card(
    `Recent ${names[view].toLowerCase()}`,
    `${list.length} available in this portal window`,
  );
  panel.append(
    list.length
      ? view === "calls"
        ? callTable(list.slice(page * 25, (page + 1) * 25))
        : table(headers, rows)
      : empty(
          "No observations yet",
          "Keep the collector running and verify its data directory is readable by the portal. No demo data is shown.",
        ),
  );
  if (list.length) panel.append(pagination(list.length));
  c.append(panel);
}
function settings(c) {
  c.append(
    heading(
      "AI assistance. Your rules.",
      "Use a detected local CLI login by default, or configure a provider API key.",
    ),
  );
  c.append(
    notice(
      "Keys are encrypted on the server and never returned by the API. Each test or explanation needs confirmation. AI output is advisory and never changes findings or executes actions.",
    ),
  );
  const grid = el("div", undefined, "settings-grid");
  data.providers.forEach((p) => {
    if (p.local) {
      const panel = card(
        p.id === "codex" ? "Codex" : p.id === "claude" ? "Claude" : "Gemini",
        "Local CLI · uses the portal user's existing login",
      );
      const body = el("div", undefined, "card-body");
      body.append(
        badge(
          p.configured ? "LOGIN DETECTED" : "LOGIN NOT DETECTED",
          p.configured ? "good" : "",
        ),
        el(
          "p",
          p.configured
            ? "No API key needed. Uses the CLI's default model and your account's access and limits."
            : `Sign in with ${p.id} as the user running this portal, then restart the portal.`,
          "small",
        ),
      );
      if (p.configured) {
        const test = button("Test local AI", async () => {
          if (
            !confirm(
              `Send a short test prompt through ${p.id} using its current login? This uses your account's allowance.`,
            )
          )
            return;
          test.disabled = true;
          try {
            await api("providers/test", { provider: p.id, consent: true });
            toast("Local AI responded successfully");
          } catch (e) {
            toast(e.message);
          } finally {
            test.disabled = false;
          }
        });
        body.append(test);
      }
      panel.append(body);
      grid.append(panel);
      return;
    }
    const panel = el("form", undefined, "card");
    const body = el("div", undefined, "card-body");
    const head = el("div", undefined, "provider-head");
    head.append(el("div", p.id === "openai" ? "O" : "A", "letter"));
    const title = el("div", undefined, "provider-name");
    title.append(
      el("h2", p.id === "openai" ? "OpenAI" : "Anthropic"),
      el("small", p.id === "openai" ? "Responses API" : "Claude Messages API"),
    );
    head.append(
      title,
      badge(
        p.configured ? "KEY SAVED" : "NOT CONFIGURED",
        p.configured ? "good" : "",
      ),
    );
    body.append(head);
    const model = el("input");
    model.type = "text";
    model.id = p.id + "-model";
    model.value = p.model;
    model.placeholder = "Model ID available to your API account";
    model.required = true;
    model.maxLength = 128;
    const ml = el("label", "Model ID");
    ml.htmlFor = model.id;
    const key = el("input");
    key.id = p.id + "-key";
    key.type = "password";
    key.maxLength = 4096;
    key.autocomplete = "off";
    key.spellcheck = false;
    key.placeholder = p.configured
      ? "Leave blank to keep the saved key"
      : "Paste a provider API key";
    key.required = !p.configured;
    const kl = el("label", p.configured ? "Replace API key" : "API key");
    kl.htmlFor = key.id;
    const enabled = el("input");
    enabled.type = "checkbox";
    enabled.checked = p.enabled;
    const check = el("label", undefined, "check");
    check.append(
      enabled,
      el("span", "Allow explicitly requested model checks and AI explanations"),
    );
    body.append(
      ml,
      model,
      kl,
      key,
      el(
        "p",
        "The saved secret cannot be revealed from this console.",
        "key-note",
      ),
      check,
    );
    const actions = el("div", undefined, "form-actions");
    const save = el("button", "Save settings", "primary");
    save.type = "submit";
    const test = button("Test model access", async () => {
      if (
        !confirm(
          "Contact this provider using the saved key and model to verify access? No finding metadata will be sent. Save changes first.",
        )
      )
        return;
      test.disabled = true;
      try {
        await api("providers/test", { provider: p.id, consent: true });
        toast("Provider confirmed access to the saved model");
      } catch (e) {
        toast(e.message);
      } finally {
        test.disabled = false;
      }
    });
    test.disabled = !p.configured || !p.enabled;
    const remove = button(
      "Delete key",
      async () => {
        if (
          !confirm(
            "Delete the locally stored provider key? This does not revoke the key at the provider.",
          )
        )
          return;
        try {
          await api("providers", { id: p.id, remove: true });
          await load();
          toast("Local key deleted. Revoke it at the provider when needed.");
        } catch (e) {
          toast(e.message);
        }
      },
      "quiet danger",
    );
    remove.disabled = !p.configured;
    actions.append(save, test, remove);
    body.append(
      actions,
      el(
        "p",
        p.configured
          ? `Updated ${date(p.updated_at)}`
          : "No provider requests have been made by saving this form.",
        "status-note muted",
      ),
    );
    panel.append(body);
    panel.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = true;
      try {
        await api("providers", {
          id: p.id,
          key: key.value,
          model: model.value.trim(),
          enabled: enabled.checked,
        });
        key.value = "";
        await load();
        toast("Provider settings saved");
      } catch (e) {
        toast(e.message);
      } finally {
        key.value = "";
        save.disabled = false;
      }
    });
    grid.append(panel);
  });
  c.append(grid);
  const privacy = card(
    "Before you enable AI",
    "Keep provider policies, permissions, and usage budgets in mind.",
  );
  const body = el("div", undefined, "card-body");
  body.append(
    el(
      "p",
      "Only the selected finding’s advisory ID, package name, installed/fixed versions, severity, and severity source are sent for an explanation. You can preview this payload before approving it. Artifact names, paths, raw reports, event logs, and other saved keys are excluded.",
    ),
    el(
      "p",
      "OpenAI requests set store=false. This is not a universal no-retention guarantee; your provider’s policies still apply. Explanations may incur provider charges. Model checks verify API access, not billing configuration or model suitability.",
      "small",
    ),
  );
  privacy.append(body);
  c.append(privacy);
}
function audit(c) {
  c.append(
    heading(
      "A record of your changes.",
      "The latest 500 local administrative operations. This is not a tamper-evident security audit.",
    ),
  );
  const entries = (data.audit || []).slice().reverse(),
    panel = card(
      "Recent administration",
      "Provider changes, scan updates, triage, and outbound AI intent",
    );
  panel.append(
    entries.length
      ? table(
          ["Time", "Action", "Object"],
          entries
            .slice(page * 25, (page + 1) * 25)
            .map((x) => [date(x.at), x.action, el("span", x.object, "mono")]),
        )
      : empty(
          "No administrative changes yet",
          "Actions that change configuration or initiate AI requests will appear here. Secrets and AI outputs are never included.",
        ),
  );
  if (entries.length) panel.append(pagination(entries.length));
  c.append(panel);
}
function showFinding(f) {
  const body = $("#detail-content");
  body.replaceChildren();
  body.append(
    el("h1", f.advisory),
    el("p", f.title || "Scanner-reported package vulnerability", "break"),
    pillSeverity(f.severity),
  );
  const summary = el("div", undefined, "dialog-summary");
  summary.append(
    details([
      ["Appliance", f.appliance_id || "legacy-local"],
      ["Tags", tags(f.tags) || "None"],
      ["Package", f.package],
      ["Installed version", f.installed || "Not reported"],
      ["Reported fixed version", f.fixed || "No fix reported"],
      ["Artifact", f.artifact],
      ["Target", f.target],
      ["Severity source", f.severity_source || "Not reported"],
    ]),
  );
  body.append(summary);
  if (f.url) {
    const link = el("a", "Open source advisory ↗");
    link.href = f.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    body.append(link);
  }
  const triage = el("div", undefined, "inline-actions");
  const select = selectFilter(
    [
      ["open", "Open"],
      ["investigating", "Investigating"],
      ["accepted_risk", "Accepted risk"],
      ["resolved", "Resolved (operator)"],
    ],
    f.status,
    () => {},
  );
  select.setAttribute("aria-label", "Finding triage status");
  triage.append(
    el("label", "Review status"),
    select,
    button(
      "Save status",
      async () => {
        try {
          await api("findings/triage", { id: f.id, status: select.value });
          $("#detail").close();
          await load();
          toast("Finding status saved; no workload changes were made");
        } catch (e) {
          toast(e.message);
        }
      },
      "primary",
    ),
  );
  body.append(
    triage,
    el(
      "p",
      "Operator status does not prove a fix. Re-scan and review the affected workload to verify remediation.",
      "small",
    ),
    el("h2", "Optional AI explanation"),
  );
  const evidence = {
    advisory: f.advisory,
    package: f.package,
    installed_version: f.installed,
    fixed_version: f.fixed || "",
    severity: f.severity,
    severity_source: f.severity_source,
  };
  body.append(
    el(
      "p",
      "The following metadata is the complete finding payload sent to your selected provider.",
      "small",
    ),
    el("pre", JSON.stringify(evidence, null, 2), "evidence"),
  );
  const providers = data.providers.filter((x) => x.configured && x.enabled);
  if (!providers.length) {
    body.append(
      notice(
        "No AI provider is enabled. Configure one in AI settings to request an explanation.",
      ),
    );
  } else {
    const choose = selectFilter(
      providers.map((x) => [x.id, `${x.id} · ${x.model}`]),
      providers[0].id,
      () => {},
    );
    choose.setAttribute("aria-label", "AI provider");
    const consent = el("input");
    consent.type = "checkbox";
    const label = el("label", undefined, "check");
    label.append(
      consent,
      el(
        "span",
        "I approve sending the metadata above to this provider. Charges and provider data policies may apply.",
      ),
    );
    const output = el("div");
    const request = button(
      "Request explanation",
      async () => {
        if (!consent.checked) {
          toast("Approve the data-sharing checkbox first");
          return;
        }
        request.disabled = true;
        output.replaceChildren(
          el("p", "Requesting an advisory explanation…", "small"),
        );
        try {
          const r = await api("findings/explain", {
            provider: choose.value,
            finding_id: f.id,
            consent: true,
          });
          output.replaceChildren(
            el(
              "p",
              `${r.provider} · ${r.model} · AI suggestion, not verified evidence${r.truncated ? " · Output truncated" : ""}`,
              "small",
            ),
            el("div", r.text, "explanation"),
          );
        } catch (e) {
          output.replaceChildren(el("p", e.message, "error"));
        } finally {
          request.disabled = false;
          consent.checked = false;
        }
      },
      "primary",
    );
    body.append(choose, label, request, output);
  }
  $("#detail").showModal();
}
api("session")
  .then(signedIn)
  .catch(() => signedOut());
