let dark=false;
let canvas, ctx, width=800, height=520, dpr=1, graph, nodes=new Map(), incoming=new Map(), outgoing=new Map();
let scope='fleet', query='', page=0, visible=[], links=[], selected='fleet', scale=1, panX=0, panY=0, drag, controller;
const colors={fleet:'#237b59',appliance:'#2871a8',artifact:'#7256a8',dependency:'#338774',source:'#8b6a39',finding:'#b54748',search:'#687181'};
const severity={CRITICAL:'#b13249',HIGH:'#b0661e',MEDIUM:'#8a730c',LOW:'#376c9e'};
const send=(type,value={})=>postMessage({type,...value});
const current=()=>scope==='search'?{id:'search',kind:'search',label:`Search: ${query}`} : nodes.get(scope);
function choose(id) {
  const node=nodes.get(id) || (id==='search'?current():null); if(!node)return;
  selected=id; send('selected',{node,incoming:(incoming.get(id)||[]).length,outgoing:(outgoing.get(id)||[]).length}); draw();
}
async function load() {
  controller?.abort(); const request=controller=new AbortController(); send('loading');
  try {
    const response=await fetch('/api/graph',{credentials:'same-origin',signal:request.signal});
    if(!response.ok)throw new Error(response.status===401?'Session expired. Sign in again.':`Graph request failed (${response.status}).`);
    const result=await response.json(); if(request!==controller)return;
    graph=result; nodes=new Map(graph.nodes.map(n=>[n.id,n])); incoming=new Map();outgoing=new Map();
    for(const edge of graph.edges){
      if(!nodes.has(edge.source)||!nodes.has(edge.target))continue;
      if(!outgoing.has(edge.source))outgoing.set(edge.source,[]);
      if(!incoming.has(edge.target))incoming.set(edge.target,[]);
      outgoing.get(edge.source).push(edge);incoming.get(edge.target).push(edge);
    }
    if(!nodes.has(scope)&&scope!=='search')scope='fleet'; build();
  }catch(error){if(!request.signal.aborted)send('error',{message:error.message});}
}
function build() {
  if(!graph)return;
  const focus=current(); if(!focus)return;
  let peers;
  if(query) peers=graph.nodes.filter(n=>`${n.label} ${n.severity||''} ${Object.values(n.detail||{}).join(' ')}`.toLowerCase().includes(query.toLowerCase()));
  else peers=[...new Set([...(incoming.get(scope)||[]).map(e=>e.source),...(outgoing.get(scope)||[]).map(e=>e.target)])].map(id=>nodes.get(id));
  peers.sort((a,b)=>a.kind.localeCompare(b.kind)||a.label.localeCompare(b.label)||a.id.localeCompare(b.id));
  page=Math.max(0,Math.min(page,Math.max(0,Math.ceil(peers.length/25)-1)));
  const subset=peers.slice(page*25,page*25+25).filter(n=>n.id!==focus.id);
  visible=[{...focus,x:20,y:Math.min(3,Math.max(0,subset.length-1)/2)*88},...subset.map((n,i)=>({...n,x:300+Math.floor(i/7)*230,y:(i%7)*88}))];
  const ids=new Set(visible.map(n=>n.id));links=graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target));
  send('view',{scope,page,title:focus.label,nodes:visible.map(({x,y,...n})=>n),total:peers.length,findings:graph.findings,count:graph.nodes.length});
  fit();choose(focus.id);
}
function fit(){
  if(!visible.length)return;
  const right=Math.max(...visible.map(n=>n.x))+205, bottom=Math.max(...visible.map(n=>n.y))+80;
  scale=Math.min(1.2,Math.max(0.15,Math.min((width-32)/right,(height-32)/bottom)));
  panX=(width-right*scale)/2+8;panY=(height-bottom*scale)/2+8;draw();
}
function draw(){
  if(!ctx)return;
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,width,height);ctx.translate(panX,panY);ctx.scale(scale,scale);
  const lookup=new Map(visible.map(n=>[n.id,n]));
  ctx.lineWidth=1.4/scale;ctx.strokeStyle='#c6d2cd';ctx.fillStyle='#c6d2cd';
  for(const edge of links){
    const a=lookup.get(edge.source),b=lookup.get(edge.target);const right=b.x>a.x;
    const x1=a.x+(right?194:0),x2=b.x+(right?0:194),y1=a.y+32,y2=b.y+32;
    ctx.beginPath();ctx.moveTo(x1,y1);ctx.bezierCurveTo((x1+x2)/2,y1,(x1+x2)/2,y2,x2,y2);ctx.stroke();
    ctx.beginPath();ctx.moveTo(x2,y2);ctx.lineTo(x2+(right?-6:6),y2-4);ctx.lineTo(x2+(right?-6:6),y2+4);ctx.fill();
  }
  for(const node of visible){
    const color=severity[node.severity]||colors[node.kind]||'#687181';
    ctx.fillStyle=node.id===selected?(dark?'#15352b':'#edf7f0'):(dark?'#141414':'#fff');ctx.strokeStyle=node.id===selected?'#237b59':(dark?'#414141':'#dce3df');ctx.lineWidth=node.id===selected?2:1;
    ctx.beginPath();ctx.roundRect(node.x,node.y,194,64,9);ctx.fill();ctx.stroke();
    ctx.fillStyle=color;ctx.beginPath();ctx.arc(node.x+16,node.y+19,4,0,Math.PI*2);ctx.fill();
    if(dark)ctx.fillStyle='#d2d2d2';ctx.font='10px system-ui';ctx.fillText(node.kind.toUpperCase()+(node.severity?' · '+node.severity:''),node.x+27,node.y+23);
    ctx.fillStyle=dark?'#f5f5f5':'#202532';ctx.font='12px system-ui';let label=node.label;
    while(label.length>1&&ctx.measureText(label).width>170)label=label.slice(0,-2)+'…';
    ctx.fillText(label,node.x+12,node.y+45);
  }
}
function hit(x,y){const px=(x-panX)/scale,py=(y-panY)/scale;return visible.find(n=>px>=n.x&&px<=n.x+194&&py>=n.y&&py<=n.y+64);}
onmessage=({data:m})=>{
  switch(m.type){
    case 'init':canvas=m.canvas;ctx=canvas?.getContext('2d');load();break;
    case 'load':load();break;
    case 'theme':dark=m.dark===true;draw();break;
    case 'resize':width=m.width||800;height=m.height||520;dpr=Math.min(m.dpr||1,2);if(canvas){canvas.width=width*dpr;canvas.height=height*dpr;}fit();break;
    case 'explore':if(nodes.has(m.id)){scope=m.id;query='';page=0;build();}break;
    case 'select':choose(m.id);break;
    case 'search':query=m.query.trim().slice(0,256);scope=query?'search':'fleet';page=0;build();break;
    case 'page':page=m.page;build();break;
    case 'fit':fit();break;
    case 'zoom':{const next=Math.min(3,Math.max(0.1,scale*m.factor)),x=m.x??width/2,y=m.y??height/2;panX=x-(x-panX)*next/scale;panY=y-(y-panY)*next/scale;scale=next;draw();break;}
    case 'pan':panX+=m.dx;panY+=m.dy;draw();break;
    case 'pointerdown':drag={x:m.x,y:m.y,startX:m.x,startY:m.y};break;
    case 'pointermove':if(drag){panX+=m.x-drag.x;panY+=m.y-drag.y;drag.x=m.x;drag.y=m.y;draw();}break;
    case 'pointerup':if(drag&&Math.hypot(m.x-drag.startX,m.y-drag.startY)<5){const n=hit(m.x,m.y);if(n)choose(n.id);}drag=null;break;
    case 'pointercancel':drag=null;break;
    case 'dblclick':{const n=hit(m.x,m.y);if(n&&n.id!=='search')send('explore',{id:n.id});break;}
  }
};
