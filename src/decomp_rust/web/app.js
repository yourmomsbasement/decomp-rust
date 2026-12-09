const el = id => document.getElementById(id);
let initialized = false, startingTeam = false, startError = "", state;
function route() {
  const pages=['overview','map','functions','replay','agents'];
  const tab=pages.includes(location.hash.slice(1))?location.hash.slice(1):'overview';
  for (const id of pages) el(id).hidden = id !== tab && !(id==='map' && tab==='overview');
  for (const a of document.querySelectorAll('.ptabs a,.nav-item')) {
    a.classList.toggle('on',a.hash==='#'+tab);
    if (a.hash === '#'+tab) a.setAttribute('aria-current','page'); else a.removeAttribute('aria-current');
  }
  el('notice').textContent = '';
  requestAnimationFrame(paint);
}
let draft = {};
const label = name => name.startsWith('solver-') ? 'Solver '+name.slice(7) : name[0].toUpperCase()+name.slice(1);
function cards(){
  const box=el('agList'); box.replaceChildren();
  const slots=Object.keys(draft).filter(n=>n.startsWith('solver-'));
  el('slot').replaceChildren(...slots.map(n=>new Option(label(n),n)));
  for(const name of ['orchestrator',...slots,'tooler']){
    const card=document.createElement('section'); card.className='agent-row';
    const title=document.createElement('h3'); title.textContent=label(name);
    const field=document.createElement('label'); field.textContent='Codex model';
    const input=document.createElement('input'); input.setAttribute('list','choices'); input.value=draft[name];
    input.placeholder='Codex default'; input.oninput=()=>{draft[name]=input.value.trim();refreshButtons();};field.append(input);
    const status=document.createElement('output'); status.dataset.worker=name;
    const start=document.createElement('button');start.textContent='Start '+label(name);start.dataset.start=name;
    start.onclick=()=>post('/launch',{name});
    card.append(title,field,status,start);
    if(slots.includes(name)&&slots.length>1){
      const remove=document.createElement('button');remove.className='secondary';remove.textContent='Remove';
      remove.onclick=()=>{delete draft[name];cards();};card.append(remove);
    }
    box.append(card);
  }
  refreshButtons();
}
function refreshButtons(){
  const dirty=JSON.stringify(draft)!==JSON.stringify(state.roster);
  el('startTeam').disabled=startingTeam||!state.ready||state.team_active||Object.values(state.workers).some(w=>w.status==='Running');
  el('stopTeam').disabled=!state.team_active||state.team_stopping;
  el('teamProgress').textContent=state.team_stopping?'Stopping team…':startingTeam?'Starting team…':startError||
    (!state.ready?'Load the title to start a team.':dirty?'Start team will save your roster and launch it.':state.team_message||'');
  el('saveTeam').disabled=!dirty||state.team_active;
  el('addSolver').disabled=Object.keys(draft).length>=26;
  for(const b of document.querySelectorAll('[data-start]')){
    const n=b.dataset.start, worker=state.workers[n];
    const job=state.assignments.find(j=>j.solver===n && j.state!=='done');
    const waiting=n==='tooler' && !state.tickets.some(t=>t.stage==='queued'||(t.stage==='claimed'&&t.owner==='Tooler'));
    const message=worker?.status==='Running' ? 'Running · '+(worker.model||'Codex default') :
      worker?.status || (waiting?'Waiting for a blocker':n.startsWith('solver-')&&!job?'Waiting for assignment':'Ready');
    b.parentNode.querySelector('output').textContent=message;
    b.disabled=state.team_active||dirty||!state.ready||worker?.status==='Running'||waiting||(n.startsWith('solver-')&&!job);
  }
  el('assign').querySelector('button').disabled=dirty||!state.ready;
}
function tableRows(id, rows, empty, columns) {
  const body=el(id);
  const elements=rows.map(values=>{
    const row=document.createElement('tr');
    for(const value of values) row.insertCell().textContent=value;
    return row;
  });
  if(!elements.length){
    const row=document.createElement('tr'), cell=row.insertCell();
    cell.colSpan=columns; cell.textContent=empty; elements.push(row);
  }
  body.replaceChildren(...elements);
}
function draw(s) {
  state = s;
  if (!initialized) {
    draft={...s.roster};
    for (const id of s.options) el('choices').append(new Option(id,id));
    initialized=true;cards();
  }
  refreshButtons();
  const fixtures=Object.entries(s.fixtures||{});
  paint();
  const matched=fixtures.filter(([,f])=>f.matched_at).sort((a,b)=>b[1].matched_at-a[1].matched_at).slice(0,10);
  tableRows('matchesBody',matched.map(([name,f])=>[name,f.instructions.toLocaleString(),
    new Date(f.matched_at).toLocaleString()]),'No verified matches yet.',3);
  const solvers=Object.keys(s.roster).filter(name=>name.startsWith('solver-')).sort((a,b)=>Number(a.slice(7))-Number(b.slice(7)));
  tableRows('solversBody',solvers.flatMap(name=>{
    const job=s.assignments.find(j=>j.solver===name && j.state!=='done');
    if(!job) return [[label(name),'—','Idle']];
    return (job.functions?.length?job.functions:[job.task]).map(fn=>[label(name),fn,job.state]);
  }),'No solvers configured.',3);
  tableRows('functionsBody',fixtures.sort(([a],[b])=>a.localeCompare(b)).map(([name,f])=>[
    name,f.instructions?.toLocaleString()??'—',f.attempts??'—',
    f.latest_verdict?f.latest_verdict.replaceAll('_',' '):'No recorded attempt',f.status
  ]),'No fixtures registered.',5);
  const jobs=document.createElement('ul');
  for(const j of s.assignments){const row=document.createElement('li');row.textContent=label(j.solver)+' · '+j.state+' · '+j.task+(j.result?' — '+j.result:'');jobs.append(row);}
  el('jobs').replaceChildren(s.assignments.length?jobs:'No assignments yet.');
  const list = document.createElement('ul');
  for (const t of s.tickets) { const li=document.createElement('li'); li.textContent=t.id.slice(0,12)+' · '+t.stage+(t.owner?' · '+t.owner:''); list.append(li); }
  el('queue').replaceChildren(s.tickets.length ? list : 'No blockers reported.');
  el('report').textContent = s.report ? s.report.scenario+' · '+s.report.replay+' · '+(s.report.action_samples+s.report.additional_cases)+' comparisons · '+s.report.original_calls_on_candidate_path+' original calls on the Rust path' : 'No replay yet.';
  el('latest').textContent=el('report').textContent;
}
async function request(path, options) {
  const r = await fetch(path, options); const s = await r.json();
  if (!r.ok) throw new Error(s.error || 'Request failed');
  draw(s);
}
function error(e){el('notice').textContent=e.message;}
async function post(path,body){try{await request(path,{method:'POST',body:JSON.stringify(body)});el('notice').textContent=path==='/roster'?'Team saved.':path==='/assign'?'Assignment queued.':'Agent started.';return true;}catch(e){error(e);return false;}}
el('stopTeam').onclick=async()=>{
  el('stopTeam').disabled=true;
  try{await request('/team/stop',{method:'POST',body:'{}'});}
  catch(e){error(e);refreshButtons();}
};
el('startTeam').onclick=async()=>{
  if(startingTeam)return;
  startingTeam=true;startError='';refreshButtons();
  try{
    if(JSON.stringify(draft)!==JSON.stringify(state.roster)){
      await request('/roster',{method:'POST',body:JSON.stringify(draft)});
    }
    await request('/team/start',{method:'POST',body:'{}'});
  }catch(e){startError=e.message;error(e);}
  finally{startingTeam=false;refreshButtons();}
};
el('addSolver').onclick=()=>{let i=1;while(('solver-'+i) in draft)i++;draft['solver-'+i]='';cards();};
el('saveTeam').onclick=()=>post('/roster',draft);
el('assign').onsubmit=async e=>{e.preventDefault();if(await post('/assign',{solver:el('slot').value,task:el('task').value}))el('task').value='';};
async function upload(f){if(!f)return;el('notice').textContent='Running replay…';try{await request('/replay',{method:'POST',body:f});el('notice').textContent='Replay complete.';}catch(e){error(e);}}
el('file').onchange=e=>upload(e.target.files[0]);
el('drop').ondragover=e=>{e.preventDefault();el('drop').classList.add('over');};
el('drop').ondragleave=()=>el('drop').classList.remove('over');
el('drop').ondrop=e=>{e.preventDefault();el('drop').classList.remove('over');upload(e.dataTransfer.files[0]);};
const palette={blocked:"#ee866e",c_matched:'#74bafa',open:'#414957',complete:'#67d29c',working:'#ffc469',aside:'#ae94dd'};
const captions={blocked:"Waiting for Tooler",c_matched:'C matched',open:'Open',complete:'Rust verified',working:'Working',aside:'Set aside'};
let inventory=[],symbolIndex=new Map(),mapStatus={},focusIndex=0,filter='',cols=1,cell=4;
const fmt=n=>n.toLocaleString('en-US');
function inspectCell(){
  const fn=inventory[focusIndex];if(!fn)return;
  const status=mapStatus[fn]||'open';
  el('selected').textContent=fn+' · '+captions[status];
  el('defer').disabled=!state?.ready||status==='c_matched'||status==='complete'||status==='working';
  el('defer').textContent=status==='aside'?'Restore to open':'Set aside';
}
function paint(){
  if(!inventory.length||!state)return;
  mapStatus=state.map_states||{};
  const counts={blocked:0,c_matched:0,open:inventory.length,complete:0,working:0,aside:0};
  for(const [fn,status] of Object.entries(mapStatus))if(symbolIndex.has(fn)){counts.open--;counts[status]++;}
  el('completion').textContent=fmt(state.coverage?.either??counts.complete)+' / '+fmt(inventory.length)+' covered · '+fmt(state.coverage?.c??0)+' C matched · '+fmt(counts.complete)+' Rust verified';
  el('progressMeter').max=inventory.length;el('progressMeter').value=state.coverage?.either??counts.complete;
  for(const [key,count] of Object.entries(counts)){
    let btn=el('legend').querySelector('[data-filter="'+key+'"]');
    if(!btn){btn=document.createElement('button');btn.dataset.filter=key;btn.onclick=()=>{filter=filter===key?'':key;paint();};el('legend').append(btn);}
    btn.textContent=captions[key]+' '+fmt(count);btn.setAttribute('aria-pressed',String(key===filter));
  }
  inspectCell();
  const cv=el('grid'),w=cv.clientWidth;if(!w)return;
  cols=Math.max(1,Math.floor(w/cell));cv.width=w;cv.height=Math.ceil(inventory.length/cols)*cell;
  const ctx=cv.getContext('2d');
  for(let i=0;i<inventory.length;i++){const status=mapStatus[inventory[i]]||'open';ctx.fillStyle=filter&&status!==filter?'#20242b':palette[status];ctx.fillRect(i%cols*cell,Math.floor(i/cols)*cell,cell-1,cell-1);}
  ctx.strokeStyle='white';ctx.strokeRect(focusIndex%cols*cell-.5,Math.floor(focusIndex/cols)*cell-.5,cell,cell);
}
el('grid').onclick=e=>{const x=Math.floor(e.offsetX/cell),i=Math.floor(e.offsetY/cell)*cols+x;if(x<cols&&i<inventory.length){focusIndex=i;paint();}};
el('grid').onkeydown=e=>{const moves={ArrowRight:1,ArrowLeft:-1,ArrowDown:cols,ArrowUp:-cols};if(e.key in moves){e.preventDefault();focusIndex=Math.max(0,Math.min(inventory.length-1,focusIndex+moves[e.key]));paint();}};
el('findFn').oninput=e=>{let q=e.target.value.trim().toLowerCase();if(!q)return; if(/^(?:0x)?[0-9a-f]+$/.test(q))q='func_'+q.replace(/^0x/,'').padStart(8,'0');const i=inventory.findIndex(fn=>fn.toLowerCase().includes(q));if(i>=0){focusIndex=i;paint();}else{el('selected').textContent='No matching function';el('defer').disabled=true;}};
el('polish').onclick=async()=>{try{
  await request('/polish',{method:'POST',body:JSON.stringify({function:inventory[focusIndex]})});
  el('notice').textContent='Subsystem polish queued.';
}catch(e){error(e);}};
el('defer').onclick=async()=>{const fn=inventory[focusIndex];try{await request('/set-aside',{method:'POST',body:JSON.stringify({function:fn,aside:mapStatus[fn]!=='aside'})});}catch(e){error(e);}};
window.addEventListener('resize',paint);
fetch('/functions.json').then(r=>r.json()).then(data=>{inventory=data.addresses.map(a=>data.names[a]||'func_'+a.toString(16).toUpperCase().padStart(8,'0'));symbolIndex=new Map(inventory.map((fn,i)=>[fn,i]));paint();}).catch(error);
window.onhashchange=route;route();request('/state').catch(error);
setInterval(()=>{if(document.visibilityState==='visible')request('/state').catch(error);},5000);
