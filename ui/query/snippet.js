import * as monaco from "monaco-editor/editor/editor.api";
import "monaco-editor/languages/definitions/csharp/register";
import "monaco-editor/languages/definitions/go/register";
import "monaco-editor/languages/definitions/python/register";
import "monaco-editor/languages/definitions/javascript/register";
import "monaco-editor/languages/definitions/typescript/register";
import "monaco-editor/languages/definitions/ruby/register";
self.MonacoEnvironment = {getWorker: () => new Worker('/query/editor.worker.js', {type:'module'})};
const status = document.getElementById('status');
const params = new URLSearchParams(location.search);
try {
  const response = await fetch('/api/code/snippet?id='+encodeURIComponent(params.get('id') || ''), {credentials:'same-origin'});
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || 'Source context could not be loaded.');
  const snippet = body.snippet;
  if (!snippet?.text) throw new Error('This report has no source context. Rebuild with snippet collection enabled and submit a fresh scan.');
  const target = params.get('target') || '';
  const extension = target.replace(/:\d+$/, '').split('.').pop();
  const language = {cs:'csharp',go:'go',py:'python',js:'javascript',jsx:'javascript',ts:'typescript',tsx:'typescript',rb:'ruby'}[extension] || 'plaintext';
  const editor = monaco.editor.create(document.getElementById('editor'), {
    value:snippet.text, language, readOnly:true, domReadOnly:true,
    ariaLabel:'Read-only code snippet', automaticLayout:true,
    lineNumbers:n=>String(snippet.start_line+n-1), minimap:{enabled:false},
    scrollBeyondLastLine:false, fontSize:13, tabSize:4, tabFocusMode:true,
    wordWrap:'off', renderLineHighlight:'none', contextmenu:false,
  });
  const line = Number(target.match(/:(\d+)$/)?.[1]) - snippet.start_line + 1;
  if (line>=1 && line<=editor.getModel().getLineCount()) {
    editor.createDecorationsCollection([{range:new monaco.Range(line,1,line,1),options:{isWholeLine:true,className:'finding-line'}}]);
    editor.revealLineInCenter(line);
  }
  status.textContent = 'Read-only source at scan time · Tab to leave editor';
  window.addEventListener('pagehide',()=>editor.dispose(),{once:true});
} catch (error) { status.textContent = error.message; status.setAttribute('role','alert'); }

const applyTheme = () => monaco.editor.setTheme(document.documentElement.dataset.theme === 'dark' ? 'vs-dark' : 'vs');
applyTheme();
window.addEventListener('kiwi-theme', applyTheme);
