"use strict";

let recordKind = "",
  applianceFilter = "",
  exactTag = "";

function fleetIndex(content) {
  content.append(
    heading(
      "Search your fleet.",
      "Packages, scan history, processes, containers and agent calls from connected appliances.",
    ),
  );
  const appliances = card(
    "Appliances",
    "No heartbeat for five minutes means an appliance is stale.",
  );
  const states = data.appliances || [];
  appliances.append(
    states.length
      ? table(
          ["Appliance", "Tags", "Last received", "Status"],
          states.map((a) => [
            a.id,
            tags(a.tags),
            date(a.last_seen),
            badge(a.stale ? "STALE" : "CONNECTED", a.stale ? "high" : "good"),
          ]),
        )
      : empty(
          "Waiting for appliances",
          "Provision an appliance credential and start its service.",
        ),
  );
  content.append(appliances);

  const filters = el("form", undefined, "filters");
  const input = el("input");
  input.type = "search";
  input.value = query;
  input.placeholder = "Search complete words or key=value";
  input.setAttribute("aria-label", "Search fleet records");
  input.dataset.filter = "true";
  const kind = selectFilter(
    [
      "",
      "package",
      "scan",
      "scan.history",
      "scan.removed",
      "os.package.changed",
      "finding",
      "process.observed",
      "process.sample",
      "process.disappeared",
      "docker.sample",
      "docker.event",
      "agent.call",
    ].map((k) => [k, k || "All record types"]),
    recordKind,
    (value) => {
      recordKind = value;
    },
  );
  kind.setAttribute("aria-label", "Record type");
  const appliance = selectFilter(
    [["", "All appliances"], ...states.map((a) => [a.id, a.id])],
    applianceFilter,
    (value) => {
      applianceFilter = value;
    },
  );
  appliance.setAttribute("aria-label", "Appliance");
  const tag = el("input");
  tag.value = exactTag;
  tag.placeholder = "Exact tag, e.g. environment=production";
  tag.setAttribute("aria-label", "Exact tag");
  tag.dataset.filter = "true";
  const submit = el("button", "Search", "primary");
  submit.type = "submit";
  filters.append(input, kind, appliance, tag, submit);
  const results = el("div");
  filters.addEventListener("submit", (event) => {
    event.preventDefault();
    query = input.value;
    exactTag = tag.value;
    page = 0;
    loadFleetResults(results);
  });
  content.append(filters, results);
  loadFleetResults(results);
}

async function loadFleetResults(target) {
  const request = (target.searchRequest = (target.searchRequest || 0) + 1);
  const params = new URLSearchParams({
    q: query,
    offset: page * 25,
    limit: 25,
  });
  if (recordKind) params.set("kind", recordKind);
  if (applianceFilter) params.set("appliance", applianceFilter);
  if (exactTag) params.set("tag", exactTag);
  try {
    const result = await api("search?" + params);
    if (!target.isConnected || target.searchRequest !== request) return;
    const panel = card(
      "Fleet records",
      `${result.total} matches · runtime and history retained for seven days, within storage limits`,
    );
    panel.append(
      result.items.length
        ? table(
            ["Type", "Appliance", "Record", "Tags", "Observed", "Details"],
            result.items.map((item) => {
              const record = item.data,
                pkg = record.package;
              const title =
                typeof pkg === "object"
                  ? `${pkg.name} ${pkg.version}`
                  : record.name ||
                    record.artifact ||
                    record.advisory ||
                    record.operation ||
                    record.key ||
                    item.kind;
              return [
                item.kind,
                item.appliance_id,
                twoLines(title, record.target || ""),
                tags(item.tags),
                date(item.observed_at),
                button("Inspect", () => inspectRecord(item)),
              ];
            }),
          )
        : empty(
            "No matching records",
            "Adjust the record type, appliance, tag or search terms.",
          ),
    );
    if (result.total) panel.append(pagination(result.total));
    const facets = el(
      "p",
      Object.entries(result.facets.kind)
        .map(([kind, count]) => `${kind}: ${count}`)
        .join(" · "),
      "small",
    );
    panel.append(facets);
    target.replaceChildren(panel);
  } catch (error) {
    if (target.searchRequest === request)
      target.replaceChildren(notice(error.message, true));
  }
}

function inspectRecord(item) {
  const body = $("#detail-content");
  body.replaceChildren(
    el("h1", item.kind),
    details([
      ["Appliance", item.appliance_id],
      ["Tags", tags(item.tags) || "None"],
      ["Observed", date(item.observed_at)],
    ]),
    el("pre", JSON.stringify(item.data, null, 2), "evidence"),
  );
  $("#detail").showModal();
}

function osPatches(content) {
  const scans = data.scans.filter(
    (scan) => scan.artifact_type === "linux_host",
  );
  const hostKeys = new Set(
    scans.map((scan) => JSON.stringify([scan.appliance_id, scan.artifact])),
  );
  const findings = data.findings.filter((f) =>
    hostKeys.has(JSON.stringify([f.appliance_id, f.artifact])),
  );
  const fixes = findings.filter((f) => f.fixed);
  content.append(
    heading(
      "Track OS security patches.",
      "Installed package versions and advisory-reported fixes from Linux host scans. Updates are never installed automatically.",
    ),
  );
  content.append(
    notice(
      "A reported fix may not be available in the host's configured repositories. Missing coverage or zero findings does not mean the OS is fully patched. Manual triage does not clear a scanner-reported patch.",
    ),
  );
  const hosts = card(
    "Host patch status",
    "Use Refresh after a new appliance scan. Coverage and scan age apply to every result.",
  );
  hosts.append(
    scans.length
      ? table(
          [
            "Appliance / host",
            "Packages inventoried",
            "Findings with fixes",
            "Without a known fix",
            "Coverage",
            "Last scan",
          ],
          scans.map((scan) => {
            const matching = findings.filter(
              (f) =>
                f.appliance_id === scan.appliance_id &&
                f.artifact === scan.artifact,
            );
            return [
              twoLines(scan.appliance_id, scan.artifact),
              scan.packages,
              matching.filter((f) => f.fixed).length,
              matching.filter((f) => !f.fixed).length,
              badge(
                (scan.coverage || "unknown").toUpperCase(),
                scan.coverage === "complete" ? "good" : "medium",
              ),
              date(scan.scanned_at),
            ];
          }),
        )
      : empty(
          "No host scans yet",
          "Connect an appliance to inventory its OS packages and identify known security fixes.",
        ),
  );
  content.append(hosts);
  const pending = card(
    "Known security fixes",
    `${fixes.length} advisory findings have a reported fixed version. Re-scan after patching to verify the finding is gone.`,
  );
  pending.append(
    fixes.length
      ? table(
          [
            "Appliance",
            "Package",
            "Installed",
            "Reported fix",
            "Severity",
            "Advisory",
            "Details",
          ],
          fixes
            .slice(page * 25, (page + 1) * 25)
            .map((f) => [
              f.appliance_id,
              f.package,
              f.installed,
              f.fixed,
              pillSeverity(f.severity),
              f.advisory,
              button("Review →", () => showFinding(f)),
            ]),
        )
      : empty(
          "No known fixes reported",
          "Review coverage and findings without a published fix before assessing patch status.",
        ),
  );
  if (fixes.length) pending.append(pagination(fixes.length));
  content.append(pending);
  const history = card(
    "Observed package changes",
    "Latest 25 version changes between host scans. These can include upgrades or downgrades; the timestamp is when the change was observed.",
  );
  const results = el("div");
  history.append(
    results,
    button("Search all patch history", () => {
      recordKind = "os.package.changed";
      location.hash = "index";
    }),
  );
  content.append(history);
  api("search?kind=os.package.changed&limit=25")
    .then((result) => {
      if (!results.isConnected) return;
      results.replaceChildren(
        result.items.length
          ? table(
              [
                "Appliance",
                "Package",
                "Manager",
                "Previous",
                "Current",
                "Observed",
              ],
              result.items.map((item) => [
                item.appliance_id,
                item.data.name,
                item.data.manager,
                item.data.before,
                item.data.after,
                date(item.observed_at),
              ]),
            )
          : empty(
              "No version changes observed yet",
              "Changes appear when a later scan reports a different installed version of the same OS package.",
            ),
      );
    })
    .catch((error) => {
      if (results.isConnected)
        results.replaceChildren(notice(error.message, true));
    });
}
