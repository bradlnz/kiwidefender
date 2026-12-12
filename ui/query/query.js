import * as monaco from "monaco-editor/editor/editor.api";
import "monaco-editor/languages/definitions/sql/register";

self.MonacoEnvironment = {
  getWorker: () => new Worker("/query/editor.worker.js", {type: "module"}),
};

const run = document.getElementById("run");
const cancel = document.getElementById("cancel");
const status = document.getElementById("status");
const error = document.getElementById("error");
const results = document.getElementById("results");
let controller;

const editor = monaco.editor.create(document.getElementById("editor"), {
  value: "SELECT id, kind, appliance_id, observed_at, data\nFROM fleet\nORDER BY observed_at DESC\nLIMIT 100;",
  language: "sql",
  ariaLabel: "Fleet SQL query",
  automaticLayout: true,
  minimap: {enabled: false},
  scrollBeyondLastLine: false,
  fontSize: 14,
  tabSize: 2,
  tabFocusMode: true,
  wordWrap: "on",
});
run.disabled = false;
status.textContent = "Ready. Up to 500 rows / 4 MiB per result; queries time out after 10 seconds.";

async function json(url, options = {}) {
  const response = await fetch(url, {...options, credentials: "same-origin", signal: controller.signal});
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
  return body;
}

async function execute() {
  if (controller) return;
  const sql = editor.getValue();
  if (!sql.trim()) {
    error.textContent = "Enter a SQL query first.";
    return;
  }
  controller = new AbortController();
  run.disabled = true;
  cancel.hidden = false;
  results.hidden = true;
  error.textContent = "";
  status.textContent = "Running query…";
  const started = performance.now();
  try {
    const session = await json("/api/session");
    const result = await json("/api/query", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Kiwi-CSRF": session.csrf},
      body: JSON.stringify({sql}),
    });
    const heading = document.createElement("tr");
    for (const name of result.columns) {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = name;
      heading.append(th);
    }
    document.getElementById("columns").replaceChildren(heading);
    const rows = document.createDocumentFragment();
    for (const values of result.rows) {
      const tr = document.createElement("tr");
      for (const [column, value] of values.entries()) {
        const td = document.createElement("td");
        if (typeof value === "string" && /^\s*[\[{]/.test(value)) {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = "View JSON";
          button.setAttribute("aria-label", `View JSON: ${result.columns[column]}`);
          button.addEventListener("click", () => {
            window.parent.postMessage({type: "kiwi-query-json", column: result.columns[column], value}, location.origin);
          });
          td.append(button);
        } else {
          td.textContent = value === null ? "NULL" : String(value);
        }
        if (value === null) td.className = "null";
        tr.append(td);
      }
      rows.append(tr);
    }
    document.getElementById("rows").replaceChildren(rows);
    results.hidden = false;
    status.textContent = `${result.rows.length} rows · ${((performance.now() - started) / 1000).toFixed(2)}s` +
      (result.truncated ? " · Result limit reached. Narrow your query or use LIMIT/OFFSET." : result.rows.length ? "" : " · No matching rows.");
  } catch (e) {
    status.textContent = controller.signal.aborted ? "Query cancelled." : "Query failed.";
    if (!controller.signal.aborted) error.textContent = e.message;
  } finally {
    controller = null;
    run.disabled = false;
    cancel.hidden = true;
  }
}

run.addEventListener("click", execute);
cancel.addEventListener("click", () => controller?.abort());
editor.addAction({id: "run-query", label: "Run query", keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter], run: execute});
window.addEventListener("pagehide", () => { controller?.abort(); editor.dispose(); });

// Iframe input does not bubble to the portal's outside-click/Escape handlers.
document.addEventListener("click", event => {
  if (!event.target.closest("#rows button")) window.parent.postMessage({type:"kiwi-query-close"}, location.origin);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") window.parent.postMessage({type:"kiwi-query-close"}, location.origin);
});

const applyTheme = () => monaco.editor.setTheme(document.documentElement.dataset.theme === 'dark' ? 'vs-dark' : 'vs');
applyTheme();
window.addEventListener('kiwi-theme', applyTheme);
