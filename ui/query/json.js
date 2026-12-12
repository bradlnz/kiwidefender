import * as monaco from "monaco-editor/editor/editor.api";
import {jsonDefaults} from "monaco-editor/languages/features/json/register";

self.MonacoEnvironment = {getWorker: (_, label) => new Worker(label === "json" ? "/query/json.worker.js" : "/query/editor.worker.js", {type:"module"})};
jsonDefaults.setDiagnosticsOptions({validate:true, allowComments:false, enableSchemaRequest:false, schemas:[]});
const status = document.getElementById("status");
const editor = monaco.editor.create(document.getElementById("editor"), {
  value:"", language:"json", readOnly:true, domReadOnly:true, ariaLabel:"Read-only JSON",
  automaticLayout:true, minimap:{enabled:false}, scrollBeyondLastLine:false,
  fontSize:13, tabSize:2, tabFocusMode:true, wordWrap:"on", links:false,
});
window.addEventListener("message", event => {
  if (event.origin !== location.origin || event.source !== parent || event.data?.type !== "kiwi-json" || typeof event.data.text !== "string") return;
  if (event.data.text.length > 4 * 1024 * 1024) {
    editor.setValue(""); status.textContent = "JSON exceeds the 4 MiB viewer limit."; return;
  }
  editor.setValue(event.data.text);
  status.textContent = "Read-only JSON · Tab to leave editor · Esc to close details";
});
window.addEventListener("keydown", event => {
  if (event.key === "Escape") { event.preventDefault(); parent.postMessage({type:"kiwi-json-close"}, location.origin); }
});
const applyTheme = () => monaco.editor.setTheme(document.documentElement.dataset.theme === "dark" ? "vs-dark" : "vs");
applyTheme();
window.addEventListener("kiwi-theme", applyTheme);
window.addEventListener("pagehide", () => { const model = editor.getModel(); editor.dispose(); model?.dispose(); }, {once:true});
parent.postMessage({type:"kiwi-json-ready"}, location.origin);
