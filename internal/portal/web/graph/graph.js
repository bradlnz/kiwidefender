const $ = id => document.getElementById(id);
const canvas = $('graph');
const worker = new Worker('/graph/worker.js', {type: 'module'});
let selected = 'fleet', scope = 'fleet', page = 0, history = [], debounce;
const send = (type, value = {}) => worker.postMessage({type, ...value});
function explore(id) {
  if (id !== scope) history.push({id:scope,query:$('search').value});
  scope = id; page = 0; $('search').value = '';
  send('explore', {id}); $('back').disabled = !history.length;
}
worker.onmessage = ({data}) => {
  if (data.type === 'error') { $('error').textContent = data.message; $('status').textContent = 'Graph could not load. Use Reload graph to retry.'; return; }
  if (data.type === 'loading') { $('status').textContent = 'Loading scanner relationships…'; $('error').textContent = ''; return; }
  if (data.type === 'view') {
    scope = data.scope; page = data.page;
    $('title').textContent = data.title;
    $('status').textContent = `${data.findings.toLocaleString()} findings across ${data.count.toLocaleString()} nodes · ${data.total ? `Connections ${page * 25 + 1}–${Math.min(page * 25 + 25, data.total)} of ${data.total}` : 'No further finding relationships'} · Drag to pan / scroll to zoom`;
    $('previous').disabled = page === 0;
    $('next').disabled = (page + 1) * 25 >= data.total;
    $('nodes').replaceChildren(...data.nodes.map(node => {
      const option = document.createElement('option'); option.value = node.id;
      option.textContent = `${node.kind}: ${node.label}`; return option;
    }));
  }
  if (data.type === 'selected') {
    selected = data.node.id;
    $('nodes').value = selected;
    $('node-title').textContent = data.node.label;
    $('node-kind').textContent = [data.node.kind, data.node.severity, data.node.status].filter(Boolean).join(' · ');
    $('explore').disabled = selected === 'search';
    const entries = Object.entries({...data.node.detail, 'Incoming relationships': String(data.incoming), 'Outgoing relationships': String(data.outgoing)});
    $('details').replaceChildren(...entries.filter(([,v])=>v).flatMap(([key,value])=>{
      const term=document.createElement('dt'), detail=document.createElement('dd'); term.textContent=key; detail.textContent=value; return [term,detail];
    }));
  }
  if (data.type === 'explore') explore(data.id);
};
worker.onerror = () => { $('error').textContent = 'Graph worker failed. Reload the graph to retry.'; };
if (canvas.transferControlToOffscreen) {
  const offscreen = canvas.transferControlToOffscreen(); worker.postMessage({type:'init',canvas:offscreen},[offscreen]);
} else { canvas.hidden=true; send('init'); $('error').textContent='Canvas is unavailable in this browser. The node selector still supports graph exploration.'; }
new ResizeObserver(()=>send('resize',{width:canvas.clientWidth,height:canvas.clientHeight,dpr:devicePixelRatio})).observe(canvas);
$('home').onclick=()=>{history=[]; scope='fleet'; $('back').disabled=true; $('search').value=''; send('explore',{id:'fleet'});};
$('back').onclick=()=>{const previous=history.pop(); if(previous){scope=previous.id; $('search').value=previous.query; send(previous.query?'search':'explore',previous.query?{query:previous.query}:{id:previous.id});} $('back').disabled=!history.length;};
$('nodes').onchange=()=>send('select',{id:$('nodes').value});
$('explore').onclick=()=>explore(selected);
$('refresh').onclick=()=>send('load');
$('in').onclick=()=>send('zoom',{factor:1.25}); $('out').onclick=()=>send('zoom',{factor:0.8}); $('fit').onclick=()=>send('fit');
$('previous').onclick=()=>send('page',{page:page-1}); $('next').onclick=()=>send('page',{page:page+1});
$('search').oninput=()=>{clearTimeout(debounce); debounce=setTimeout(()=>send('search',{query:$('search').value}),150);};
for (const type of ['pointerdown','pointermove','pointerup','pointercancel','dblclick']) canvas.addEventListener(type,event=>{
  if(type==='pointerdown') canvas.setPointerCapture(event.pointerId);
  const bounds=canvas.getBoundingClientRect(); send(type,{x:event.clientX-bounds.left,y:event.clientY-bounds.top});
});
canvas.addEventListener('wheel',event=>{event.preventDefault(); const r=canvas.getBoundingClientRect(); send('zoom',{factor:Math.exp(-Math.max(-100,Math.min(100,event.deltaY))*0.002),x:event.clientX-r.left,y:event.clientY-r.top});},{passive:false});
canvas.addEventListener('keydown',event=>{
  const moves={ArrowLeft:[40,0],ArrowRight:[-40,0],ArrowUp:[0,40],ArrowDown:[0,-40]};
  if(moves[event.key]){event.preventDefault();send('pan',{dx:moves[event.key][0],dy:moves[event.key][1]});}
  if(event.key==='Enter'){event.preventDefault();explore(selected);}
});
window.addEventListener('pagehide',()=>{clearTimeout(debounce);worker.terminate();});

const updateTheme = () => send('theme', {dark: document.documentElement.dataset.theme === 'dark'});
updateTheme();
window.addEventListener('kiwi-theme', updateTheme);
