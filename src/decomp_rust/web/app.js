const el = id => document.getElementById(id);
let initialized = false, startingTeam = false, startError = "", state;
function route() {
  const pages=['overview','map','functions','renames','winvulkan','replay','agents','work','library'];
  const tab=pages.includes(location.hash.slice(1))?location.hash.slice(1):'overview';
  for (const id of pages) el(id).hidden = id !== tab && !(id==='map' && tab==='overview');
  for (const a of document.querySelectorAll('.ptabs a,.nav-item')) {
    a.classList.toggle('on',a.hash==='#'+tab);
    if (a.hash === '#'+tab) a.setAttribute('aria-current','page'); else a.removeAttribute('aria-current');
  }
  el('notice').textContent = '';
  if(tab==="library" && !el("codeName").value) loadCode(inventory[focusIndex]||"func_0000B310");
  if(tab==="functions" && state){ renderFunctionsTable(); renderFixtureGen(state.fixture_gen); }
  if(tab==="renames") loadPolish();
  if(tab==="winvulkan") loadWinVulkan();
  if(tab==="agents"){ loadDuetStatus(); loadArchitectStatus(); }
  if(tab==="work") loadWork();
  requestAnimationFrame(paint);
}
let draft = {}, efforts = {}, solverModes = {};
function solverOnly(obj){
  const out={};
  for(const [k,v] of Object.entries(obj||{})) if(k.startsWith('solver-')) out[k]=v;
  return out;
}
function normMode(v){return v==='hard'?'hard':'standard';}
function teamChanged(){
  const cleanRoster=solverOnly(state.roster);
  const cleanEfforts=solverOnly(state.efforts);
  const cleanModes=solverOnly(state.solver_modes);
  return el("autoRoute").checked!==Boolean(state.auto_route) || Number(el("sessionLimit").value)!==(state.session_limit??3) || JSON.stringify(draft)!==JSON.stringify(cleanRoster) ||
    Object.keys({...efforts,...cleanEfforts}).some(k=>efforts[k]!==cleanEfforts?.[k]) ||
    Object.keys({...draft,...solverModes,...cleanModes}).some(k=>normMode(solverModes[k])!==normMode(cleanModes[k]));
}
function teamPayload(){
  const cleanModes={};
  for(const k of Object.keys(draft)) if(normMode(solverModes[k])==='hard') cleanModes[k]='hard';
  return {roster:draft,efforts,solver_modes:cleanModes,auto_route:el("autoRoute").checked,session_limit:Number(el("sessionLimit").value)};
}
const label = name => name==='cegar-architect' ? 'CEGAR Architect' : name==='cegar-scout' ? 'CEGAR Scout' : name.startsWith('solver-') ? 'Solver '+name.slice(7) : name[0].toUpperCase()+name.slice(1);
const preset = id => id.startsWith('preset:') ? state.presets?.[id.slice(7)] : undefined;
function presetFields(){
  const kind=el('presetKind').value, custom=['api','ollama'].includes(kind);
  el('baseLabel').hidden=!custom;el('presetBase').disabled=!custom;el('presetBase').required=custom;
  el('presetModel').placeholder={claude:'claude-sonnet-5-5 (or sonnet / opus)',agy:'gemini-4-hydrogen-medium (or gemini-3.8-flash-high / default)',api:'Model ID',ollama:'model:tag',openrouter:'provider/model'}[kind];
  el('presetKey').disabled=kind==='agy';
  if(kind==='agy') el('presetKey').value='';
  el('presetKey').placeholder=kind==='agy'?'Not used · authenticates via local `agy` CLI login':preset('preset:'+el('presetId').value)?.has_key?'Saved · leave blank to keep':kind==='claude'?'Optional · uses CLI login if blank':kind==='openrouter'?'Required':'Optional';
}
function editPreset(){
  const p=state.presets[el('presetId').value];
  el('presetName').value=p?.name||'';el('presetKind').value=p?.kind||'claude';
  el('presetModel').value=p?.model||'';el('presetBase').value=p?.base||'';
  el('presetKey').value='';el('presetClear').checked=false;el('clearLabel').hidden=!p?.has_key;
  el('deletePreset').disabled=!p;el('presetNotice').textContent='';presetFields();
}
function presetList(id=''){
  el('presetId').replaceChildren(new Option('New preset',''),...Object.entries(state.presets||{}).map(([i,p])=>new Option(p.name,i)));
  el('presetId').value=id;editPreset();
}
el('presetId').onchange=editPreset;
el('presetKind').onchange=()=>{
  el('presetBase').value=el('presetKind').value==='ollama'?'http://127.0.0.1:11434/v1':'';
  el('presetKey').value='';presetFields();
};
async function storePreset(remove){
  const id=el('presetId').value,name=el('presetName').value.trim();
  if(remove && (!id||Object.values(draft).includes('preset:'+id))){
    el('presetNotice').textContent='Reassign this preset and save the team first.';return;
  }
  if(remove&&!confirm('Delete this preset and its saved key?'))return;
  const data=remove?{id,action:'delete'}:{id,name,kind:el('presetKind').value,model:el('presetModel').value,
    base:el('presetBase').value,key:el('presetKey').value,clear:el('presetClear').checked?'yes':'no'};
  try{
    await request('/presets',{method:'POST',body:JSON.stringify(data)});
    presetList(remove?'':Object.keys(state.presets).find(i=>state.presets[i].name===name));cards();populateArchProviderOptions();
    el('presetNotice').textContent=remove?'Preset deleted.':'Preset saved. Choose it under Provider and save the team.';
  }catch(e){el('presetNotice').textContent=e.message;}
}
el('presetForm').onsubmit=e=>{e.preventDefault();storePreset(false);};
el('deletePreset').onclick=()=>storePreset(true);
function cards(){
  const box=el('agList'); box.replaceChildren();
  const slots=Object.keys(draft).filter(n=>n.startsWith('solver-')).sort((a,b)=>Number(a.slice(7))-Number(b.slice(7)));
  el('slot').replaceChildren(...slots.map(n=>new Option(label(n),n)));
  for(const name of slots){
    const card=document.createElement('section'); card.className='agent-row';
    const title=document.createElement('h3'); title.textContent=label(name);
    const field=document.createElement('label'); field.textContent='Model ID';
    const provider=document.createElement('select');
    provider.setAttribute('aria-label',label(name)+' provider');
    const prefix=draft[name].split(':')[0];
    const current=preset(draft[name])?draft[name]:draft[name].includes(':') && Object.hasOwn(state.providers,prefix)?prefix:'codex';
    for(const [key,text] of Object.entries(state.providers)) provider.append(new Option(text,key));
    for(const [id,p] of Object.entries(state.presets||{}))provider.append(new Option('Preset · '+p.name,'preset:'+id));
    provider.value=current;
    const providerLabel=document.createElement('label');providerLabel.textContent='Provider';providerLabel.append(provider);
    const hint=document.createElement('small');providerLabel.append(hint);
    const input=document.createElement('input'); input.value=current==='codex'?draft[name]:draft[name].slice(current.length+1);
    function updateModel(){
      draft[name]=preset(provider.value)?provider.value:(provider.value==='codex'?'':provider.value+':')+input.value.trim();
      refreshButtons();
    }
    input.oninput=updateModel;field.append(input);
    function providerUI(){
      const k=provider.value,p=preset(k);
      input.readOnly=Boolean(p);
      if(p){input.value=p.model;hint.textContent=state.providers[p.kind]+(p.has_key?' · Key saved':'');return;}
      input.placeholder={codex:'Codex default',claude:'claude-sonnet-5-5 (or sonnet / opus)',agy:'gemini-4-hydrogen-medium (or default)',opencode:'provider/model',ollama:'model:tag',openrouter:'provider/model',api:'Model ID'}[k];
      if(k==='codex')input.setAttribute('list','choices');else input.removeAttribute('list');
      hint.textContent={codex:'',claude:'Uses Claude Code CLI login (regular single-model agent)',agy:'Uses official Google `agy` CLI login (Google ToS compliant · sandboxed MCP-only)',opencode:'Uses OpenCode login',ollama:'DECOMP_OLLAMA_BASE_URL or localhost:11434/v1',openrouter:'OPENROUTER_API_KEY',api:'DECOMP_API_BASE_URL and optional DECOMP_API_KEY'}[k];
    }
    providerUI();
    provider.onchange=()=>{input.value='';delete efforts[name];providerUI();updateModel();levels();refreshButtons();};
    const effort=document.createElement('label'); effort.textContent='Reasoning effort';
    const select=document.createElement('select'); effort.append(select);
    function levels(){
      const options=state.provider_efforts[preset(provider.value)?.kind||provider.value]??state.model_efforts?.[draft[name]]??state.effort_levels??[];
      if(!options.includes(efforts[name])) delete efforts[name];
      select.disabled=!options.length; select.replaceChildren(new Option(provider.value==='codex' && name.startsWith('solver-')?'Automatic effort':'Use configured default',''),...options.map(v=>new Option(v,v)));
      select.value=efforts[name]||'';
    }
    levels();
    input.onchange=()=>{levels();refreshButtons();};
    select.onchange=()=>{if(select.value) efforts[name]=select.value; else delete efforts[name];refreshButtons();};
    const modeField=document.createElement('label'); modeField.textContent='Specialization';
    const modeSel=document.createElement('select');
    modeSel.setAttribute('aria-label',label(name)+' specialization');
    modeSel.append(
      new Option('Standard (general queue)','standard'),
      new Option('Hard & Holds Specialist (holds + failed only)','hard'),
    );
    modeSel.value=normMode(solverModes[name]);
    modeSel.onchange=()=>{if(modeSel.value==='hard') solverModes[name]='hard'; else delete solverModes[name]; refreshButtons();};
    modeField.append(modeSel);
    const status=document.createElement('output'); status.dataset.worker=name;
    const start=document.createElement('button');start.textContent='Start '+label(name);start.dataset.start=name;
    start.onclick=()=>post('/launch',{name});
    card.append(title,providerLabel,field,effort,modeField,status,start);
    if(slots.includes(name)){
      const activeJob=state?.assignments?.find(j=>j.solver===name && j.state!=='done');
      if(activeJob){
        const clr=document.createElement('button');clr.className='secondary';clr.textContent='Clear queue';
        clr.title='Stop this solver if running and release its queued work back to the open pool';
        clr.onclick=async()=>{
          if(await post('/solver/clear',{solver:name})){
            el('notice').textContent=label(name)+' queue cleared and released.';
            cards();
          }
        };
        card.append(clr);
      }
    }
    if(slots.includes(name)&&slots.length>1){
      const remove=document.createElement('button');remove.className='secondary';remove.textContent='Remove';
      remove.title='Remove solver from roster (stops worker & releases any queued work when applied)';
      remove.onclick=()=>{delete draft[name];delete efforts[name];delete solverModes[name];cards();};card.append(remove);
    }
    box.append(card);
  }
  refreshButtons();
}
function refreshButtons(){
  const dirty=teamChanged();
  const blockers=state.blockers||[];
  el('blockedTotal').textContent=blockers.reduce((total,b)=>total+b.count,0).toLocaleString()+' blocked · top 10 shown';
  el('blockerRows').replaceChildren(...blockers.slice(0,10).map(b=>{
    const row=document.createElement('tr');
    for(const text of [b.label,b.count.toLocaleString(),b.example])row.insertCell().textContent=text;
    return row;
  }));
  el('startTeam').disabled=startingTeam||!state.ready||state.team_active||Object.values(state.workers).some(w=>w.status==='Running');
  el('stopTeam').disabled=!state.team_active||state.team_stopping;
  const arch=state.architect;
  const archBtn=el('architectToggleBtn');
  if(archBtn){
    const aRun=Boolean(arch?.active);
    const aStop=Boolean(arch?.stopping);
    archBtn.disabled=!state.ready||aStop;
    archBtn.classList.toggle('arch-running',aRun&&!aStop);
    archBtn.textContent=aStop?'Stopping Architect…':aRun?'Stop Architect':'Start Architect';
    archBtn.title=aRun
      ? `CEGAR Architect running (${arch?.phase||'active'}) · ${arch?.accepted||0} accepted / ${arch?.rounds||0} rounds. Click to stop.`
      : 'Start standalone CEGAR Architect loop to unlock blocked fixtures independently of the solver team.';
  }
  const pl=state.polish_link;
  const plRunning=pl&&pl.status==='running';
  if(el('polishLinkBtn'))el('polishLinkBtn').disabled=!state.ready||plRunning;
  const utBtn=el('updateToolsBtn');
  if(utBtn&&state.tools){
    const t=state.tools;
    const pend=t.pending_count||0;
    const drifted=(t.frozen_drifted||[]).length;
    const core=(t.core_changed||[]).length;
    utBtn.classList.toggle('tools-pending',pend>0&&!drifted);
    utBtn.classList.toggle('tools-warn',drifted>0);
    if(drifted>0){
      utBtn.textContent='Frozen drift ('+drifted+')';
      utBtn.title='Blocked: frozen replay runner modified ('+t.frozen_drifted.join(', ')+')';
    }else if(pend>0){
      utBtn.textContent='Update tools ('+pend+')';
      const changed=[...(t.native_changed||[]),...(t.py_changed||[]),...(t.web_changed||[])];
      utBtn.title='Ready to hot-swap (epoch '+t.epoch+'): '+changed.join(', ');
    }else if(core>0){
      utBtn.textContent='Update tools · restart';
      utBtn.title='Core server file changed ('+t.core_changed.join(', ')+') — app restart needed for core routes';
    }else{
      utBtn.textContent='Update tools';
      utBtn.title='All tools up to date (epoch '+(t.epoch||1)+'). Click to check & recycle idle workers.';
    }
    const drBtn=el('drainRestartBtn');
    if(drBtn){
      const draining=Boolean(state.draining);
      drBtn.hidden=!(core>0||draining);
      drBtn.classList.toggle('tools-pending',core>0&&!draining);
      drBtn.classList.toggle('tools-warn',draining);
      drBtn.textContent=draining?'Cancel drain':'Drain & restart';
      drBtn.title=draining?'Cancel pending graceful restart':'Stop launching new tasks, let active solvers finish cleanly, then restart on the same port';
    }
  }
  el('teamProgress').textContent=state.team_stopping?'Stopping team…':startingTeam?'Starting team…':startError||
    (!state.ready?'Load the title to start a team.':dirty?(state.team_active?'Unsaved roster changes — click Apply live changes to add/remove solvers without stopping the team.':'Start team will save your roster and launch it.'):state.team_message||'');
  if(state.team_active && state.fixture_queue && !state.team_stopping){
    const q=state.fixture_queue;
    el('teamProgress').textContent+=' · Fixtures '+q.state+' · '+q.ready+'/'+q.target+' ready · '+q.in_flight+' checking · '+q.registered+' prepared · '+q.declined+' declined'+(q.error?' · '+q.error:'');
    if(state.synthesis?.registered?.length)el('teamProgress').textContent+=' · Local synthesis unlocked '+state.synthesis.registered.length;
  }
  if(pl&&pl.message&&!el('teamProgress').textContent.includes(pl.message)){
    el('teamProgress').textContent+=(el('teamProgress').textContent?' · ':'')+pl.message;
  }
  el('saveTeam').disabled=!dirty;
  el('saveTeam').textContent=(state.team_active&&dirty)?'Apply live changes':'Save team';
  el('addSolver').disabled=Object.keys(draft).length>=24;
  for(const b of document.querySelectorAll('[data-start]')){
    const n=b.dataset.start, worker=state.workers[n];
    const job=state.assignments.find(j=>j.solver===n && j.state!=='done');
    const message=worker?.status==='Running' ? 'Running · '+(worker.model||'Codex default') :
      worker?.status || (n.startsWith('solver-')&&!job?'Waiting for assignment':'Ready');
    b.parentNode.querySelector('output').textContent=message;
    b.disabled=state.team_active||dirty||!state.ready||worker?.status==='Running'||(n.startsWith('solver-')&&!job);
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
    const limit=el('sessionLimit');
    for(let i=1;i<=12;i++) limit.append(new Option(String(i),String(i)));
    limit.value=String(s.session_limit??3);
    limit.onchange=refreshButtons;
    el("autoRoute").checked=Boolean(s.auto_route);
    el("autoRoute").onchange=refreshButtons;
    draft=solverOnly(s.roster); efforts=solverOnly(s.efforts); solverModes=solverOnly(s.solver_modes);
    if(!Object.keys(draft).length) draft={'solver-1':''};
    for (const id of s.options) el('choices').append(new Option(id,id));
    initialized=true;presetList();cards();
  }
  refreshButtons();
  if(s.architect) renderArchitectSummary(s.architect);
  const fixtures=Object.entries(s.fixtures||{});
  paint();
  const matched=fixtures.filter(([,f])=>f.matched_at).sort((a,b)=>b[1].matched_at-a[1].matched_at).slice(0,10);
  tableRows('matchesBody',matched.map(([name,f])=>[name,f.instructions.toLocaleString(),
    new Date(f.matched_at).toLocaleString()]),'No verified matches yet.',3);
  const solvers=Object.keys(s.roster).filter(name=>name.startsWith('solver-')).sort((a,b)=>Number(a.slice(7))-Number(b.slice(7)));
  const sBody=el('solversBody');
  const sRows=solvers.flatMap(name=>{
    const job=s.assignments.find(j=>j.solver===name && j.state!=='done');
    const disp=label(name)+(s.solver_modes?.[name]==='hard'?' · Hard':'');
    const entries=job?(job.functions?.length?job.functions:[job.task]).map(fn=>[name,disp,fn,job.state]):[[name,disp,'—','Idle']];
    return entries;
  });
  if(!sRows.length){
    tableRows('solversBody',[],'No solvers configured.',3);
  }else{
    sBody.replaceChildren(...sRows.map(([rawName,disp,fn,st])=>{
      const row=document.createElement('tr');
      row.className='solver-click'+(inspectedSolver===rawName?' selected':'');
      row.onclick=()=>openSolverInspector(rawName);
      for(const v of [disp,fn,st])row.insertCell().textContent=v;
      return row;
    }));
  }
  renderPipeline(s.pipeline);
  if(location.hash==='#functions'){ renderFunctionsTable(); renderFixtureGen(state.fixture_gen); }
  const jobs=document.createElement('ul');
  for(const j of s.assignments){const row=document.createElement('li');row.textContent=label(j.solver)+' · '+j.state+' · '+j.task+(j.result?' — '+j.result:'');jobs.append(row);}
  el('jobs').replaceChildren(s.assignments.length?jobs:'No assignments yet.');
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
if(el('polishLinkBtn'))el('polishLinkBtn').onclick=async()=>{
  el('polishLinkBtn').disabled=true;
  try{await request('/polish-link',{method:'POST',body:JSON.stringify({auto_abi_fix:true,skip_build:false})});el('notice').textContent='Phase 3 Polish & PS4 Hybrid Linking started.';}
  catch(e){error(e);refreshButtons();}
};
if(el('winVulkanBtn'))el('winVulkanBtn').onclick=async()=>{
  el('winVulkanBtn').disabled=true;
  try{await request('/port-windows-vulkan',{method:'POST',body:JSON.stringify({queue_solvers:100})});el('notice').textContent='Phase 4 Windows x86-64 + Vulkan workspace build & solver rewrite queue started.';}
  catch(e){error(e);refreshButtons();}
};
if(el('updateToolsBtn'))el('updateToolsBtn').onclick=async()=>{
  const btn=el('updateToolsBtn');
  btn.disabled=true;
  el('notice').textContent='Hot-swapping tools & recycling idle workers…';
  try{
    const res=await fetch('/tools/update',{method:'POST',body:'{}'});
    const data=await res.json();
    el('notice').textContent=data.message||data.error||'Tools updated.';
    if(res.ok&&data.ui_changed){
      setTimeout(()=>location.reload(),600);
      return;
    }
    await pollState();
  }catch(e){error(e);}
  finally{btn.disabled=false;refreshButtons();}
};
el('startTeam').onclick=async()=>{
  if(startingTeam)return;
  startingTeam=true;startError='';refreshButtons();
  try{
    if(teamChanged()){
      await request('/roster',{method:'POST',body:JSON.stringify(teamPayload())});
    }
    await request('/team/start',{method:'POST',body:'{}'});
  }catch(e){startError=e.message;error(e);}
  finally{startingTeam=false;refreshButtons();}
};
el('addSolver').onclick=()=>{let i=1;while(('solver-'+i) in draft)i++;draft['solver-'+i]='';cards();};
el('saveTeam').onclick=async()=>{
  const wasLive=Boolean(state?.team_active);
  if(await post('/roster',teamPayload())){
    draft=solverOnly(state.roster); efforts=solverOnly(state.efforts); solverModes=solverOnly(state.solver_modes);
    cards();
    el('notice').textContent=wasLive?'Live team roster updated — added solvers will start automatically and removed solvers were stopped & released.':'Team saved.';
  }
};
el('assign').onsubmit=async e=>{e.preventDefault();if(await post('/assign',{solver:el('slot').value,task:el('task').value}))el('task').value='';};
async function upload(f){if(!f)return;el('notice').textContent='Running replay…';try{await request('/replay',{method:'POST',body:f});el('notice').textContent='Replay complete.';}catch(e){error(e);}}
el('file').onchange=e=>upload(e.target.files[0]);
el('drop').ondragover=e=>{e.preventDefault();el('drop').classList.add('over');};
el('drop').ondragleave=()=>el('drop').classList.remove('over');
el('drop').ondrop=e=>{e.preventDefault();el('drop').classList.remove('over');upload(e.dataTransfer.files[0]);};
const palette={blocked:"#ee866e",c_matched:'#74bafa',open:'#414957',complete:'#67d29c',working:'#ffc469',aside:'#ae94dd',plt_import:'#2a3240'};
const captions={blocked:"Blocked (CEGAR)",c_matched:'C matched',open:'Open',complete:'Rust verified',working:'Working',aside:'Set aside',plt_import:'PLT import'};
let inventory=[],symbolIndex=new Map(),mapStatus={},focusIndex=0,filter='',cols=1,cell=4;
const fmt=n=>n.toLocaleString('en-US');
function inspectCell(){
  const fn=inventory[focusIndex];if(!fn)return;
  const status=mapStatus[fn]||'open';
  el('selected').textContent=fn+' · '+(status==='plt_import'?'PLT import (PS4 PRX stub, non-game)':captions[status]);
  el('defer').disabled=!state?.ready||status==='c_matched'||status==='complete'||status==='working'||status==='plt_import';
  el('defer').textContent=status==='aside'?'Restore to open':'Set aside';
}
function paint(){
  if(!inventory.length||!state)return;
  mapStatus=state.map_states||{};
  const counts={blocked:0,c_matched:0,open:inventory.length,complete:0,working:0,aside:0,plt_import:0};
  for(const [fn,status] of Object.entries(mapStatus))if(symbolIndex.has(fn)){counts.open--;counts[status]=(counts[status]||0)+1;}
  const gameTotal=state.coverage?.game_total??(inventory.length-counts.plt_import);
  const covered=state.coverage?.either??counts.complete;
  const pct=gameTotal?((covered*100)/gameTotal).toFixed(1):'0.0';
  el('completion').textContent=fmt(covered)+' / '+fmt(gameTotal)+' game funcs covered ('+pct+'%) · '+fmt(state.coverage?.c??0)+' C matched · '+fmt(counts.complete)+' Rust verified'+(counts.plt_import?' · '+fmt(counts.plt_import)+' PLT imports':'');
  el('progressMeter').max=Math.max(1,gameTotal);el('progressMeter').value=covered;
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
let codeRequest=0;
async function loadCode(name,run=''){
  const id=++codeRequest;
  el('codeName').value=name;
  try{
    const res=await fetch('/library?'+new URLSearchParams({function:name,run}));
    const data=await res.json();
    if(id!==codeRequest)return;
    if(!res.ok)throw Error(data.error);
    el('notice').textContent='';
    el('codeTitle').textContent=data.name+' · '+fmt(data.size)+' bytes';
    el('codeAsm').textContent=data.assembly;
    el('codeRuns').replaceChildren(...data.builds.map(b=>new Option(
      new Date(b.finished*1000).toLocaleString()+' · '+b.agent+' · '+b.verdict,b.run)));
    el('codeRuns').disabled=!data.builds.length;
    if(run)el('codeRuns').value=run;
    el('codeResult').textContent=data.result?.detail||'No recorded build';
    el('codeSource').textContent=data.source||'No saved Rust source';
    el('codeNotes').replaceChildren(...data.notes.map(n=>{
      const row=document.createElement('p');
      row.textContent=n.agent+' · '+new Date(n.created*1000).toLocaleString()+' — '+n.note;
      return row;
    }));
    if(!data.notes.length)el('codeNotes').textContent='No notes yet.';
  }catch(e){error(e);}
}
el('codeSearch').onsubmit=e=>{e.preventDefault();loadCode(el('codeName').value.trim());};
el('codeRuns').onchange=e=>loadCode(el('codeTitle').textContent.split(' ')[0],e.target.value);
el('viewCode').onclick=()=>{loadCode(inventory[focusIndex]);location.hash='library';};
let workPending=false;
const DEFAULT_WEB_API_RATES={
  'gpt-6.3-astra':{rates:[8.0,0.40,40.0],note:'OpenAI Standard API ($8.00 / $0.40 / $40.00)'},
  'gpt-6.2-astra':{rates:[8.0,0.40,40.0],note:'OpenAI Standard API ($8.00 / $0.40 / $40.00)'},
  'gpt-6-astra':{rates:[8.0,0.40,40.0],note:'OpenAI Standard API ($8.00 / $0.40 / $40.00)'},
  'gpt-6.2-sol':{rates:[2.0,0.10,10.0],note:'OpenAI Standard API ($2.00 / $0.10 / $10.00)'},
  'gpt-6.1-sol':{rates:[2.0,0.10,10.0],note:'OpenAI Standard API ($2.00 / $0.10 / $10.00)'},
  'gpt-6.1-terra':{rates:[1.0,0.05,5.0],note:'OpenAI Standard API ($1.00 / $0.05 / $5.00)'},
  'gpt-6-luna':{rates:[0.10,0.01,0.50],note:'OpenAI Standard API ($0.10 / $0.01 / $0.50)'},
  'claude-opus-5-5':{rates:[4.0,0.20,20.0],note:'Anthropic API ($4.00 / $0.20 / $20.00)'},
  'claude-sonnet-5-5':{rates:[2.0,0.10,10.0],note:'Anthropic API ($2.00 / $0.10 / $10.00)'},
  'deepseek-flash':{rates:[0.15,0.003,0.60],note:'DeepSeek Off-Peak API ($0.15 / $0.003 / $0.60; peak 2x)'},
  'deepseek-v4-pro':{rates:[0.66,0.022,1.98],note:'DeepSeek Off-Peak API ($0.66 / $0.022 / $1.98; peak 2x)'},
  'gemini-3.8-flash':{rates:[0.75,0.075,3.75],note:'Google Gemini Flash API ($0.75 / $0.075 / $3.75)'},
  'gemini-3.7-flash':{rates:[0.75,0.075,3.75],note:'Google Gemini Flash API ($0.75 / $0.075 / $3.75)'},
  'gemini-3.6-flash':{rates:[0.75,0.075,3.75],note:'Google Gemini Flash API ($0.75 / $0.075 / $3.75)'},
  'gemini-3.5-flash':{rates:[1.50,0.15,9.00],note:'Google Gemini 3.5 Flash API ($1.50 / $0.15 / $9.00)'},
  'gemini-3.1-pro':{rates:[2.00,0.20,12.00],note:'Google Gemini 3.1 Pro API ($2.00 / $0.20 / $12.00)'},
  'gemini-4-argon':{rates:[0.75,0.075,3.75],note:'Google Antigravity / Gemini Flash tier ($0.75 / $0.075 / $3.75)'},
  'gemini-4-hydrogen':{rates:[2.00,0.20,12.00],note:'Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)'},
  'gemini-4-carbon':{rates:[2.00,0.20,12.00],note:'Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)'},
  'gemini-4-neon':{rates:[2.00,0.20,12.00],note:'Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)'},
};
const WORK_EFFORT_ORDER={low:0,medium:1,high:2,xhigh:3,max:4,default:5};
function splitWorkModel(raw){
  const map={api:'API',claude:'Claude CLI',agy:'Antigravity CLI',codex:'Codex CLI',openrouter:'OpenRouter',opencode:'OpenCode',ollama:'Ollama'};
  const idx=(raw||'').indexOf(':');
  if(idx>0){
    const p=raw.slice(0,idx),rest=raw.slice(idx+1);
    if(map[p]&&rest)return [map[p],rest];
  }
  return ['Codex CLI',raw||'unknown'];
}
function lookupWorkRate(raw,customRates){
  const [,canon]=splitWorkModel(raw);
  if(customRates&&customRates[raw])return {rates:customRates[raw],source:'custom',note:'Custom rate override'};
  if(customRates&&customRates[canon])return {rates:customRates[canon],source:'custom',note:'Custom rate override'};
  let norm=canon.toLowerCase().trim();
  if(norm.includes('/'))norm=norm.slice(norm.lastIndexOf('/')+1);
  norm=norm.replace(/-\d{8}$/,'').replace(/-(?:xhigh|high|medium|low|max)$/,'');
  if(DEFAULT_WEB_API_RATES[norm])return {rates:DEFAULT_WEB_API_RATES[norm].rates,source:'api_default',note:DEFAULT_WEB_API_RATES[norm].note};
  for(const [k,v] of Object.entries(DEFAULT_WEB_API_RATES).sort((a,b)=>b[0].length-a[0].length)){
    if(norm.startsWith(k))return {rates:v.rates,source:'api_default',note:v.note};
  }
  return {rates:null,source:'unset',note:'No default API pricing'};
}
function calcTokenCost(inp,cached,out,rates){
  if(!rates||rates.length!==3)return null;
  const uncached=Math.max(0,(inp||0)-(cached||0));
  return (uncached*rates[0]+(cached||0)*rates[1]+(out||0)*rates[2])/1e6;
}
function fmtCompactTokens(n){
  const v=Number(n||0);
  if(v>=1e9)return (v/1e9).toFixed(2)+'B';
  if(v>=1e6)return (v/1e6).toFixed(2)+'M';
  if(v>=1e3)return (v/1e3).toFixed(1)+'K';
  return v.toLocaleString();
}
function fmtUsd(v){
  if(v==null||Number.isNaN(v))return '—';
  if(v===0)return '$0.00';
  if(v<0.01)return '$'+v.toFixed(4);
  if(v<1)return '$'+v.toFixed(3);
  return '$'+v.toLocaleString(undefined,{minimumFractionDigits:2,maximumFractionDigits:2});
}
function fmtUsdPerFn(v){
  if(v==null||Number.isNaN(v))return '—';
  if(v<0.01)return '$'+v.toFixed(4);
  return '$'+v.toFixed(3);
}
function fmtRateTag(r){
  if(!r||r.length!==3)return 'Unpriced';
  const f=x=>x<0.01?'$'+x.toFixed(3):'$'+x.toFixed(2);
  return `${f(r[0])} / ${f(r[1])} / ${f(r[2])} per 1M`;
}
function normalizeWorkPayload(data){
  if(Array.isArray(data.by_model)&&data.grand_total)return data;
  // Client fallback when live server hasn't restarted onto updated work.py yet
  const customRates=data.rates||{};
  const totals=data.totals||[];
  const completed=data.completed||[];
  const effRates={...customRates};
  const fnByModel=new Map(),fnByModelEffort=new Map(),allFns=new Set();
  for(const row of completed){
    const [,canon]=splitWorkModel(row.model);
    const eff=row.effort||'default';
    if(!fnByModel.has(canon))fnByModel.set(canon,new Set());
    fnByModel.get(canon).add(row.function);
    const ke=canon+'\0'+eff;
    if(!fnByModelEffort.has(ke))fnByModelEffort.set(ke,new Set());
    fnByModelEffort.get(ke).add(row.function);
    allFns.add(row.function);
  }
  const map=new Map();
  for(const r of totals){
    const [prov,canon]=splitWorkModel(r.model);
    const eff=r.effort||'default';
    const lr=lookupWorkRate(r.model,customRates);
    if(lr.rates)effRates[r.model]=lr.rates;
    if(!map.has(canon))map.set(canon,{model:canon,providers:new Set(),raw_models:new Set(),roles:new Set(),sessions:0,unreported:0,input:0,cached:0,output:0,efforts:new Map()});
    const m=map.get(canon);
    m.providers.add(prov);m.raw_models.add(r.model);
    m.roles.add(r.agent.startsWith('solver-')?'solver':r.agent);
    m.sessions+=r.sessions||0;m.unreported+=r.unreported||0;
    m.input+=r.input||0;m.cached+=r.cached||0;m.output+=r.output||0;
    if(!m.efforts.has(eff))m.efforts.set(eff,{effort:eff,sessions:0,unreported:0,input:0,cached:0,output:0,roles:new Set()});
    const e=m.efforts.get(eff);
    e.sessions+=r.sessions||0;e.unreported+=r.unreported||0;
    e.input+=r.input||0;e.cached+=r.cached||0;e.output+=r.output||0;
    e.roles.add(r.agent.startsWith('solver-')?'solver':r.agent);
  }
  const by_model=[];
  const rate_meta={};
  let gSess=0,gIn=0,gCached=0,gOut=0,gCost=0,gAll=true;
  for(const [canon,m] of map.entries()){
    let lr=lookupWorkRate(canon,customRates);
    if(lr.source!=='custom'){
      for(const rm of m.raw_models){
        const cand=lookupWorkRate(rm,customRates);
        if(cand.source==='custom'){lr=cand;break;}
      }
    }
    if(lr.rates)effRates[canon]=lr.rates;
    rate_meta[canon]={rates:lr.rates,source:lr.source,note:lr.note,providers:[...m.providers].sort(),raw_models:[...m.raw_models].sort()};
    const efforts=[...m.efforts.values()].sort((a,b)=>(WORK_EFFORT_ORDER[a.effort]??99)-(WORK_EFFORT_ORDER[b.effort]??99)||a.effort.localeCompare(b.effort)).map(e=>{
      const fns=(fnByModelEffort.get(canon+'\0'+e.effort)||new Set()).size;
      const cost=calcTokenCost(e.input,e.cached,e.output,lr.rates);
      return {...e,roles:[...e.roles].sort(),functions:fns,uncached:Math.max(0,e.input-e.cached),total_tokens:e.input+e.output,cache_pct:e.input?Math.round(1000*e.cached/e.input)/10:null,cost_usd:cost,cost_per_fn:cost!=null&&fns>0?cost/fns:null};
    });
    const fns=(fnByModel.get(canon)||new Set()).size;
    const cost=calcTokenCost(m.input,m.cached,m.output,lr.rates);
    if(cost!=null)gCost+=cost;else gAll=false;
    gSess+=m.sessions;gIn+=m.input;gCached+=m.cached;gOut+=m.output;
    by_model.push({model:canon,providers:[...m.providers].sort(),raw_models:[...m.raw_models].sort(),roles:[...m.roles].sort(),sessions:m.sessions,unreported:m.unreported,functions:fns,input:m.input,cached:m.cached,uncached:Math.max(0,m.input-m.cached),output:m.output,total_tokens:m.input+m.output,cache_pct:m.input?Math.round(1000*m.cached/m.input)/10:null,rate:lr.rates,rate_source:lr.source,rate_note:lr.note,cost_usd:cost,cost_per_fn:cost!=null&&fns>0?cost/fns:null,efforts});
  }
  by_model.sort((a,b)=>(a.functions>0?0:1)-(b.functions>0?0:1)||b.functions-a.functions||(b.cost_usd||0)-(a.cost_usd||0)||b.sessions-a.sessions||a.model.localeCompare(b.model));
  const gFns=allFns.size;
  const metrics={...(data.metrics||{})};
  if(metrics.cost==null&&gFns>0&&gAll)metrics.cost=Math.round((gCost/gFns)*10000)/10000;
  return {...data,rates:effRates,custom_rates:customRates,rate_meta,pricing_updated:'2026-12-16',by_model,grand_total:{sessions:gSess,functions:gFns,input:gIn,cached:gCached,uncached:Math.max(0,gIn-gCached),output:gOut,total_tokens:gIn+gOut,cache_pct:gIn?Math.round(1000*gCached/gIn)/10:null,cost_usd:gCost,all_priced:gAll,cost_per_fn:gFns>0?gCost/gFns:null},metrics};
}
function renderWork(rawData){
  const data=normalizeWorkPayload(rawData);
  const gt=data.grand_total||{};
  const pt=data.project_totals||{};
  const kpiWrap=el('workKpis');
  if(kpiWrap){
    const fnSub=pt.verified_total
      ? `${fmt(gt.sessions||0)} sessions · ${fmt(pt.verified_total)} total verified (+${fmt((pt.c_converted||0)+(pt.local_verified||0))} C/local)`
      : `${fmt(gt.sessions||0)} finished sessions`;
    const cards=[
      ['Total Est. API Cost',fmtUsd(gt.cost_usd),gt.all_priced===false?'Some models unpriced':`API rates · ${data.pricing_updated||'2026-12-16'}`,'accent'],
      ['Agent Functions Solved',fmt(gt.functions||0),fnSub,''],
      ['Avg Cost / Function',fmtUsdPerFn(gt.cost_per_fn),'Across all linked solver solves',''],
      ['Cache Hit Rate',gt.cache_pct!=null?gt.cache_pct.toFixed(1)+'%':'—',`${fmtCompactTokens(gt.cached||0)} of ${fmtCompactTokens(gt.input||0)} input`,''],
      ['Total Tokens',fmtCompactTokens(gt.total_tokens||0),`${fmtCompactTokens(gt.input||0)} in · ${fmtCompactTokens(gt.output||0)} out`,''],
    ];
    kpiWrap.replaceChildren(...cards.map(([lbl,val,sub,cls])=>{
      const d=document.createElement('div');d.className='work-kpi';
      const l=document.createElement('span');l.className='work-kpi-label';l.textContent=lbl;
      const v=document.createElement('span');v.className='work-kpi-val'+(cls?' '+cls:'');v.textContent=val;
      const s=document.createElement('span');s.className='work-kpi-sub';s.textContent=sub;
      d.append(l,v,s);return d;
    }));
  }
  const pricingNote=el('workPricingNote');
  if(pricingNote)pricingNote.textContent=`Official API pricing · updated ${data.pricing_updated||'2026-12-16'}`;

  // Primary grouped Model -> Effort breakdown table
  const mb=el('modelUsageBody');
  if(mb){
    const rows=[];
    const models=data.by_model||[];
    if(!models.length){
      const tr=document.createElement('tr');const td=document.createElement('td');td.colSpan=7;td.textContent='No finished model sessions yet.';tr.append(td);rows.push(tr);
    }else{
      for(const m of models){
        const tr=document.createElement('tr');tr.className='work-model-row';
        const td0=document.createElement('td');
        const name=document.createElement('span');name.className='work-model-name';name.textContent=m.model;td0.append(name);
        for(const p of (m.providers||[])){
          const pill=document.createElement('span');pill.className='work-pill';pill.textContent=p;td0.append(pill);
        }
        const nonSolverRoles=(m.roles||[]).filter(r=>r!=='solver');
        if(!m.roles?.includes('solver')&&nonSolverRoles.length){
          const rpill=document.createElement('span');rpill.className='work-pill';rpill.textContent=nonSolverRoles.join(' · ');td0.append(rpill);
        }
        if(m.rate_source==='api_default'||m.rate_source==='custom'){
          const sp=document.createElement('span');
          sp.className='work-pill '+(m.rate_source==='custom'?'custom':'api');
          sp.textContent=m.rate_source==='custom'?'Custom':'API';
          sp.title=m.rate_note||'';
          td0.append(sp);
        }
        const hint=document.createElement('span');hint.className='work-rate-hint';hint.textContent=fmtRateTag(m.rate);hint.title=m.rate_note||'';td0.append(hint);

        const tdFn=document.createElement('td');tdFn.textContent=fmt(m.functions||0);if((m.functions||0)>0)tdFn.className='work-solved-pos';
        const tdSess=document.createElement('td');tdSess.textContent=fmt(m.sessions||0)+(m.unreported?'*':'');if(m.unreported)tdSess.title=`${m.unreported} turns had unreported usage`;
        const tdIn=document.createElement('td');tdIn.textContent=fmtCompactTokens(m.input||0)+(m.cache_pct!=null?` (${Math.round(m.cache_pct)}%)`:'');tdIn.title=`Input: ${fmt(m.input||0)} | Cached: ${fmt(m.cached||0)} | Uncached: ${fmt(m.uncached||0)}`;
        const tdOut=document.createElement('td');tdOut.textContent=fmtCompactTokens(m.output||0);tdOut.title=`Output: ${fmt(m.output||0)}`;
        const tdCost=document.createElement('td');tdCost.className='work-cost-cell';tdCost.textContent=m.rate?fmtUsd(m.cost_usd):'Set rates';
        const tdCpf=document.createElement('td');tdCpf.textContent=fmtUsdPerFn(m.cost_per_fn);
        tr.append(td0,tdFn,tdSess,tdIn,tdOut,tdCost,tdCpf);
        rows.push(tr);

        for(const e of (m.efforts||[])){
          const etr=document.createElement('tr');etr.className='work-effort-row';
          const etd0=document.createElement('td');etd0.className='work-effort-cell';
          const arrow=document.createTextNode('↳ ');
          const epill=document.createElement('span');epill.className='work-pill effort';epill.textContent=e.effort;
          etd0.append(arrow,epill);
          const etdFn=document.createElement('td');etdFn.textContent=fmt(e.functions||0);if((e.functions||0)>0)etdFn.className='work-solved-pos';
          const etdSess=document.createElement('td');etdSess.textContent=fmt(e.sessions||0);
          const etdIn=document.createElement('td');etdIn.textContent=fmtCompactTokens(e.input||0)+(e.cache_pct!=null?` (${Math.round(e.cache_pct)}%)`:'');etdIn.title=`Input: ${fmt(e.input||0)} | Cached: ${fmt(e.cached||0)} | Uncached: ${fmt(e.uncached||0)}`;
          const etdOut=document.createElement('td');etdOut.textContent=fmtCompactTokens(e.output||0);etdOut.title=`Output: ${fmt(e.output||0)}`;
          const etdCost=document.createElement('td');etdCost.textContent=m.rate?fmtUsd(e.cost_usd):'—';
          const etdCpf=document.createElement('td');etdCpf.textContent=fmtUsdPerFn(e.cost_per_fn);
          etr.append(etd0,etdFn,etdSess,etdIn,etdOut,etdCost,etdCpf);
          rows.push(etr);
        }
      }
      const ftr=document.createElement('tr');ftr.className='work-total-row';
      const cells=[
        `Total (${models.length} model${models.length===1?'':'s'})`,
        fmt(gt.functions||0),
        fmt(gt.sessions||0),
        fmtCompactTokens(gt.input||0)+(gt.cache_pct!=null?` (${Math.round(gt.cache_pct)}%)`:''),
        fmtCompactTokens(gt.output||0),
        fmtUsd(gt.cost_usd),
        fmtUsdPerFn(gt.cost_per_fn),
      ];
      cells.forEach((txt,idx)=>{
        const td=document.createElement('td');td.textContent=txt;
        if(idx===1&&(gt.functions||0)>0)td.className='work-solved-pos';
        ftr.append(td);
      });
      rows.push(ftr);
    }
    mb.replaceChildren(...rows);
  }

  const m=data.metrics??{};
  const unit=(v,u='')=>v==null?'—':v.toLocaleString(undefined,{maximumFractionDigits:4})+u;
  tableRows('metricsBody',[
    ['New passes · 1h',unit(m.hour),'Instructions · 1h',unit(m.instructions)],
    ['First attempt passed',unit(m.first,'%'),'Solved locally',unit(m.local,'%')],
    ['Mean compile',unit(m.compile,' ms'),'Mean replay',unit(m.replay,' ms')],
    ['Compile cache hits',unit(m.cache,'%'),'Local repair wins',unit(m.repairs)],
    ['Tokens per completion',unit(m.tokens),'USD per completion',m.cost!=null?fmtUsdPerFn(m.cost):'—'],
    ['Last queue check',unit(m.checked),'Unblocked',unit(m.unblocked)]
  ],'No telemetry yet.',4);

  function usage(row){
    const rates=data.rates?.[row.model]??data.rates?.[row.canonical_model];
    const c=calcTokenCost(row.input,row.cached,row.output,rates);
    return [fmt(row.input),fmt(row.cached),fmt(row.output),c!=null?fmtUsd(c):'Set rates'];
  }
  const totals=data.totals||[];
  const agSum=el('workAgentsSummary');
  if(agSum)agSum.textContent=`(${totals.length} agent/model rows)`;
  tableRows('usageBody',totals.map(r=>[label(r.agent),r.model,r.effort,r.unreported?r.sessions+" (partial usage)":r.sessions,r.functions,...usage(r)]),'No finished sessions yet.',9);

  const completed=data.completed||[];
  const cmpLimit=150;
  const cmpSum=el('workCompletedSummary');
  if(cmpSum)cmpSum.textContent=completed.length>cmpLimit?`(latest ${cmpLimit} of ${fmt(completed.length)})`:`(${fmt(completed.length)})`;
  tableRows('workBody',completed.slice(0,cmpLimit).map(r=>[r.function,label(r.agent),r.canonical_model||r.model,r.effort,...usage(r)]),'No linked passes yet.',8);

  // Editable canonical model rates (preserving in-progress edits if user is typing)
  const rf=el('rateFields');
  if(rf&&!rf.contains(document.activeElement)){
    const meta=data.rate_meta||{};
    const modelNames=(data.by_model||[]).map(x=>x.model);
    const customCount=modelNames.filter(n=>meta[n]?.source==='custom').length;
    const rs=el('workRatesSummary');
    if(rs)rs.textContent=`(${modelNames.length} models · ${customCount?customCount+' custom override'+(customCount===1?'':'s'):'all synced to API defaults'})`;
    rf.replaceChildren(...modelNames.map(model=>{
      const info=meta[model]||{};
      const rVals=info.rates||data.rates?.[model]||[];
      const row=document.createElement('fieldset');row.dataset.model=model;
      const title=document.createElement('legend');
      title.append(document.createTextNode(model));
      const badge=document.createElement('span');
      badge.className='work-pill '+(info.source==='custom'?'custom':info.source==='api_default'?'api':'');
      badge.textContent=info.source==='custom'?'Custom':info.source==='api_default'?'API default':'Unset';
      badge.title=info.note||'';
      title.append(badge);
      if(info.note){
        const note=document.createElement('span');note.className='muted small';note.textContent=info.note;title.append(note);
      }
      row.append(title);
      ['Uncached input','Cached input','Output'].forEach((name,i)=>{
        const field=document.createElement('label');field.textContent=name;
        const input=document.createElement('input');input.type='number';input.min='0';input.step='any';
        input.value=rVals[i]??'';field.append(input);row.append(field);
      });
      return row;
    }));
  }
}
async function loadWork(){
  if(workPending)return;
  workPending=true;
  try{const res=await fetch('/work');renderWork(await res.json());}
  catch(e){error(e);}finally{workPending=false;}
}
el('ratesForm').onsubmit=async e=>{
  e.preventDefault();
  const rates={};
  for(const row of el('rateFields').children){
    const inputs=[...row.querySelectorAll('input')];
    if(inputs.every(i=>i.value===''))continue;
    if(inputs.some(i=>i.value==='')){el('notice').textContent='Enter all three rates for '+row.dataset.model;return;}
    rates[row.dataset.model]=inputs.map(i=>i.valueAsNumber);
  }
  try{
    const res=await fetch('/work/rates',{method:'POST',body:JSON.stringify(rates)});
    const data=await res.json();if(!res.ok)throw Error(data.error);
    renderWork(data);el('notice').textContent='Rates saved.';
  }catch(e){error(e);}
};
if(el('resetRatesBtn'))el('resetRatesBtn').onclick=async()=>{
  try{
    const res=await fetch('/work/rates',{method:'POST',body:JSON.stringify({})});
    const data=await res.json();if(!res.ok)throw Error(data.error);
    renderWork(data);el('notice').textContent='Rates reset to official API defaults.';
  }catch(e){error(e);}
};
function renderFunctionsTable(){
  if(!state)return;
  const entries=Object.entries(state.fixtures||{});
  // Prioritize open fixtures first, then most recently verified, capped at 500 rows so WebKitGTK never OOMs on 23k+ DOM rows
  const open=entries.filter(([,f])=>f.status!=='verified').sort(([a],[b])=>a.localeCompare(b));
  const recentVer=entries.filter(([,f])=>f.status==='verified').sort((a,b)=>(b[1].matched_at||0)-(a[1].matched_at||0));
  const shown=[...open,...recentVer].slice(0,500);
  tableRows('functionsBody',shown.map(([name,f])=>[
    name,f.instructions?.toLocaleString()??'—',f.attempts??'—',
    f.latest_verdict?f.latest_verdict.replaceAll('_',' '):'No recorded attempt',f.status,f.level??'—'
  ]),'No fixtures registered.',6);
}
let lastStateEtag='', inspectedSolver='';
function renderPipeline(pl){
  const grid=el('pipelineGrid'); if(!grid||!pl)return;
  const p3=pl.polish_link||{};
  const rq=pl.readability||{pending:0,done:0};
  const wv=pl.win_vulkan||{pending:0,done:0,by_domain:{}};
  const cc=pl.concurrency;
  const ac=pl.accuracy;
  const subs=wv.subsystems||[];
  const subDone=subs.filter(s=>s.status==='complete').length;
  const doms=subs.length
    ? (subDone+'/'+subs.length+' native subsystems · '+subs.slice(0,4).map(s=>s.subsystem+':'+s.status).join(' · '))
    : Object.entries(wv.by_domain||{}).map(([d,c])=>d.replace('_',' ')+': '+c.done+'/'+(c.done+c.pending)).join(' · ');
  const cardsData=[
    ['Phase 3 · PS4 Hybrid Link', p3.status||'idle', p3.message||'Ready (auto-starts at 100%)'],
    ['Readability & Naming', (rq.named||0)+' named · '+(rq.done||0)+' done · '+(rq.pending||0)+' queued', 'Function/variable naming, raw-asm rewrites & struct recovery'],
    ['Phase 4 · Windows/Vulkan', subs.length?(subDone+'/'+subs.length+' subsystems'):((wv.done||0)+' done · '+(wv.pending||0)+' queued'), doms||'Native Windows subsystems & Vulkan workspace']
  ];
  if(cc){
    const issues=(cc.racy_non_atomic||0)+(cc.dropped_fences||0)+(cc.dropped_pauses||0);
    cardsData.push([
      'Multithreading Audit',
      issues===0?'0 races · '+((cc.atomic_portable||0)+(cc.atomic_inline_asm||0))+' atomic':issues+' issue(s) remaining',
      (cc.atomic_portable||0)+' Atomic* · '+(cc.atomic_inline_asm||0)+' lock asm · '+(cc.tls_functions||0)+' per-thread TLS'
    ]);
  }
  if(ac){
    const bugs=(ac.asm_flagged||0)+(ac.ieee_divergences||0)+(ac.partial_counterexamples||0)+(ac.unmocked_failed||0);
    const rawAsm=ac.raw_asm_flagged||0;
    cardsData.push([
      'Deep Accuracy & Asm Audit',
      (bugs===0&&rawAsm===0)?'Clean · '+(ac.unmocked_passed||0)+' unmocked ok':(bugs+' accuracy · '+rawAsm+' raw-asm queued'),
      (ac.asm_checked||0)+' asm audited · '+(ac.cvtt_saturating||0)+' cvtt casts · '+(ac.unmocked_passed||0)+' unmocked pass'
    ]);
  }
  grid.replaceChildren(...cardsData.map(([t,v,sub])=>{
    const box=document.createElement('div'); box.className='pipe-item';
    const h=document.createElement('strong'); h.textContent=t;
    const val=document.createElement('span'); val.className='pipe-val'; val.textContent=v;
    const s=document.createElement('small'); s.className='muted'; s.textContent=sub;
    box.append(h,val,s);
    return box;
  }));
  if(el('pipelineSummary'))el('pipelineSummary').textContent=pl.draining?'Draining active solvers for restart…':'';
}
async function openSolverInspector(name){
  inspectedSolver=name;
  const box=el('solverInspector'); if(!box)return;
  box.hidden=false;
  el('inspTitle').textContent=label(name)+' · live activity';
  try{
    const res=await fetch('/solver-log?'+new URLSearchParams({name}));
    const d=await res.json();
    if(!res.ok)throw Error(d.error||'Failed to read solver log');
    const age=d.mtime?Math.max(0,Math.round(Date.now()/1000-d.mtime))+'s ago':'—';
    const kb=(d.size_bytes/1024).toFixed(0)+' KB';
    el('inspMeta').textContent=[d.status,d.model,age,kb,d.last_mcp].filter(Boolean).join(' · ');
    el('inspLog').textContent=d.lines.length?d.lines.join('\n'):'No log output yet.';
    el('inspLog').scrollTop=el('inspLog').scrollHeight;
  }catch(e){el('inspLog').textContent=e.message;}
}
if(el('inspRefresh'))el('inspRefresh').onclick=()=>{if(inspectedSolver)openSolverInspector(inspectedSolver);};
if(el('inspClose'))el('inspClose').onclick=()=>{inspectedSolver='';el('solverInspector').hidden=true;};
if(el('triageBlockedBtn'))el('triageBlockedBtn').onclick=async()=>{
  const b=el('triageBlockedBtn'); b.disabled=true;
  el('notice').textContent='Running parallel root-cause blocker triage…';
  try{
    const r=await fetch('/triage-blockers',{method:'POST',body:JSON.stringify({max_probe:400})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Triage failed');
    const ts=el('triageSummary');
    if(ts){
      ts.hidden=false;
      const holds=d.holds?.total||0;
      ts.textContent=`Triaged ${d.preflight_total} blocked (${d.fixable_in_cegar} fixable in CEGAR · ${d.frozen_vex_total} frozen VEX) + ${holds} paused holds in ${d.elapsed_s}s.`;
    }
    el('notice').textContent=`Blocker triage complete (${d.clusters?.length||0} clusters in ${d.elapsed_s}s).`;
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}finally{b.disabled=false;}
};
if(el('resynthHoldsBtn'))el('resynthHoldsBtn').onclick=async()=>{
  const b=el('resynthHoldsBtn'); b.disabled=true;
  el('notice').textContent='Re-synthesizing stale paused-hold fixtures with upgraded Round-7 + Callee-KB + Gen-17 CEGAR…';
  try{
    const r=await fetch('/holds/resynthesize',{method:'POST',body:JSON.stringify({limit:30,unhold_upgraded:true})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Hold refresh failed');
    const ts=el('triageSummary');
    if(ts){
      ts.hidden=false;
      ts.textContent=`Hold refresh: ${d.upgraded||0} upgraded & unheld, ${d.unchanged||0} unchanged, ${d.failed||0} skipped (of ${d.total_holds||0} holds) in ${d.elapsed_s||0}s.`;
    }
    el('notice').textContent=`Hold fixture refresh done: ${d.upgraded||0} upgraded & returned to open queue.`;
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}finally{b.disabled=false;}
};
if(el('selfImproveBtn'))el('selfImproveBtn').onclick=async()=>{
  const b=el('selfImproveBtn'); b.disabled=true;
  el('notice').textContent='Launching 4-gate CEGAR harness self-improvement round…';
  try{
    const r=await fetch('/harness/self-improve',{method:'POST',body:JSON.stringify({bootstrap_kb:true,min_unlocks:1})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Self-improve failed');
    el('notice').textContent=d.message||'Self-improvement round started.';
    const ts=el('triageSummary');
    if(ts){ts.hidden=false; ts.textContent=d.message||'Running Layer-1 KB refresh + 4-gate Architect…';}
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}finally{setTimeout(()=>{b.disabled=false;},4000);}
};
if(el('recheckBlockedBtn'))el('recheckBlockedBtn').onclick=async()=>{
  const b=el('recheckBlockedBtn'); b.disabled=true;
  try{
    const r=await fetch('/preflight/recheck',{method:'POST',body:'{}'});
    const d=await r.json();
    el('notice').textContent=d.message||d.error||'Blocked preflight cleared.';
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}finally{b.disabled=false;}
};
if(el('drainRestartBtn'))el('drainRestartBtn').onclick=async()=>{
  const draining=Boolean(state?.draining);
  try{
    const r=await fetch(draining?'/tools/cancel-drain':'/tools/drain-restart',{method:'POST',body:'{}'});
    const d=await r.json();
    el('notice').textContent=d.message||d.error||'';
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}
};
let statePending=false;
async function pollState(){
  if(statePending)return;
  statePending=true;
  try{
    const headers=lastStateEtag?{'If-None-Match':lastStateEtag}:{};
    const r=await fetch('/state',{headers});
    if(r.status===304){
      if(inspectedSolver&&!el('solverInspector')?.hidden)openSolverInspector(inspectedSolver);
      return;
    }
    const et=r.headers.get('ETag'); if(et)lastStateEtag=et;
    const s=await r.json();
    if(!r.ok)throw new Error(s.error||'Request failed');
    draw(s);
    if(inspectedSolver&&!el('solverInspector')?.hidden)openSolverInspector(inspectedSolver);
  }catch(e){error(e);}finally{statePending=false;}
}
let polishData=null, activePolishFn='', polishUnifiedMode=false, activePolishDiff=null;
function formatShortTime(ts){
  if(!ts)return '—';
  return new Date(ts*1000).toLocaleString();
}
function computeLineDiff(beforeText, afterText){
  const a=beforeText?beforeText.split('\n'):[];
  const b=afterText?afterText.split('\n'):[];
  // Guard very large diffs so the browser never stalls on O(N*M) LCS
  if(a.length*b.length>900000){
    const out=[];
    out.push({t:'hunk',s:`@@ Large diff (${a.length} → ${b.length} lines): showing removed then added @@`});
    for(const line of a)out.push({t:'del',s:'- '+line});
    for(const line of b)out.push({t:'add',s:'+ '+line});
    return out;
  }
  const n=a.length, m=b.length;
  const dp=new Uint32Array((n+1)*(m+1));
  const w=m+1;
  for(let i=n-1;i>=0;i--){
    const row=i*w, next=(i+1)*w;
    for(let j=m-1;j>=0;j--){
      dp[row+j]=a[i]===b[j]?dp[next+j+1]+1:Math.max(dp[next+j],dp[row+j+1]);
    }
  }
  const ops=[];
  let i=0,j=0;
  while(i<n&&j<m){
    if(a[i]===b[j]){ops.push({t:'ctx',s:'  '+a[i]});i++;j++;}
    else if(dp[(i+1)*w+j]>=dp[i*w+j+1]){ops.push({t:'del',s:'- '+a[i]});i++;}
    else{ops.push({t:'add',s:'+ '+b[j]});j++;}
  }
  while(i<n){ops.push({t:'del',s:'- '+a[i++]});}
  while(j<m){ops.push({t:'add',s:'+ '+b[j++]});}
  return ops;
}
function renderPolishDiffView(){
  if(!activePolishDiff)return;
  const d=activePolishDiff;
  el('polishSideBySide').hidden=polishUnifiedMode;
  el('polishUnifiedWrap').hidden=!polishUnifiedMode;
  el('polishDiffModeBtn').textContent=polishUnifiedMode?'Side-by-side':'Unified diff';
  if(!polishUnifiedMode)return;
  const ops=computeLineDiff(d.before?.source||'', d.after?.source||'');
  let adds=0, dels=0;
  const frag=document.createDocumentFragment();
  for(const op of ops){
    if(op.t==='add')adds++;
    else if(op.t==='del')dels++;
    const div=document.createElement('div');
    div.className='diff-line diff-'+op.t;
    div.textContent=op.s;
    frag.append(div);
  }
  el('polishUnifiedMeta').textContent=`+${adds} / -${dels} lines`;
  el('polishUnifiedSrc').replaceChildren(frag);
}
async function openPolishDiff(fn, beforeRun, afterRun){
  activePolishFn=fn;
  renderPolishTable();
  const panel=el('polishDiffPanel');
  if(!panel)return;
  panel.hidden=false;
  el('polishDiffTitle').textContent=fn+' · loading…';
  el('polishDiffSummary').textContent='';
  el('polishBeforeSrc').textContent='Loading…';
  el('polishAfterSrc').textContent='Loading…';
  try{
    const qs=new URLSearchParams({function:fn});
    if(beforeRun)qs.set('before',beforeRun);
    if(afterRun)qs.set('after',afterRun);
    const r=await fetch('/polish/diff?'+qs);
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Failed to load diff');
    activePolishDiff=d;
    el('polishDiffTitle').textContent=d.readable_name?`${d.function}  →  ${d.readable_name}`:d.function;
    const modEl=el('polishDiffModule');
    modEl.textContent=d.module||'';
    modEl.hidden=!d.module;
    const bs=d.before?d.before.score:null, as=d.after?d.after.score:null;
    el('polishDiffScore').textContent=bs!=null&&as!=null?`Readability ${bs} → ${as}`:(as!=null?`Readability ${as}/100`:'');
    el('polishDiffSummary').textContent=d.summary||'No doc summary recorded.';
    if(d.before){
      const btags=d.before.tags?.length?' · '+d.before.tags.join(', '):'';
      el('polishBeforeMeta').textContent=`${d.before.run.slice(0,12)} · ${d.before.lines} lines · score ${d.before.score}${btags}`;
      el('polishBeforeSrc').textContent=d.before.source;
    }else{
      el('polishBeforeMeta').textContent='No earlier verified run on disk';
      el('polishBeforeSrc').textContent='(Only one verified run exists for this function.)';
    }
    const atags=d.after.tags?.length?' · '+d.after.tags.join(', '):'';
    el('polishAfterMeta').textContent=`${d.after.run.slice(0,12)} · ${d.after.lines} lines · score ${d.after.score}${atags}`;
    el('polishAfterSrc').textContent=d.after.source;
    const runsWrap=el('polishDiffRuns');
    if(d.runs&&d.runs.length>1){
      runsWrap.hidden=false;
      const bSel=el('polishBeforeSelect'), aSel=el('polishAfterSelect');
      bSel.replaceChildren(...d.runs.map(x=>new Option(`${x.run.slice(0,12)} · ${formatShortTime(x.mtime)}`,x.run)));
      aSel.replaceChildren(...d.runs.map(x=>new Option(`${x.run.slice(0,12)} · ${formatShortTime(x.mtime)}`,x.run)));
      if(d.before)bSel.value=d.before.run;
      aSel.value=d.after.run;
    }else{
      runsWrap.hidden=true;
    }
    renderPolishDiffView();
    panel.scrollIntoView({behavior:'smooth',block:'nearest'});
  }catch(e){
    el('polishDiffTitle').textContent=fn;
    el('polishBeforeSrc').textContent=e.message;
    el('polishAfterSrc').textContent='';
  }
}
function renderPolishTable(){
  if(!polishData)return;
  const st=polishData.stats||{};
  const fns=polishData.functions||[];
  const scored=fns.filter(f=>f.before_score!=null&&f.after_score!=null);
  const avgGain=scored.length?Math.round(scored.reduce((a,f)=>a+(f.after_score-f.before_score),0)/scored.length):0;
  const cards=[
    ['Renamed functions',(st.named_functions||0).toLocaleString(),'Verified functions with semantic names'],
    ['Renamed globals',(st.named_globals||0).toLocaleString(),'D_XXXXXXXX constants & tables named'],
    ['Polish queue',(st.queue_pending||0).toLocaleString()+' pending',(st.queue_done||0).toLocaleString()+' polish passes completed'],
    ['Avg readability gain',scored.length?`+${avgGain} pts`:'—',scored.length?`Across ${scored.length} recent polished functions`:'Waiting for first polish pass'],
  ];
  const sg=el('polishStatsGrid');
  if(sg)sg.replaceChildren(...cards.map(([t,v,sub])=>{
    const box=document.createElement('div'); box.className='pipe-item';
    const h=document.createElement('strong'); h.textContent=t;
    const val=document.createElement('span'); val.className='pipe-val'; val.textContent=v;
    const s=document.createElement('small'); s.className='muted'; s.textContent=sub;
    box.append(h,val,s);
    return box;
  }));
  const q=(el('polishFilter')?.value||'').trim().toLowerCase();
  const filtered=q?fns.filter(f=>
    f.function.toLowerCase().includes(q)||
    (f.readable_name||'').toLowerCase().includes(q)||
    (f.module||'').toLowerCase().includes(q)||
    (f.summary||'').toLowerCase().includes(q)
  ):fns;
  const body=el('polishFnsBody');
  if(!filtered.length){
    tableRows('polishFnsBody',[],q?'No matching renamed functions.':'No renamed/polished functions yet. Solvers automatically start polishing once coverage reaches 75%.',7);
  }else{
    body.replaceChildren(...filtered.map(f=>{
      const row=document.createElement('tr');
      row.className='solver-click'+(activePolishFn===f.function?' selected':'');
      row.onclick=()=>openPolishDiff(f.function);
      const cFn=row.insertCell(); cFn.textContent=f.function;
      const cName=row.insertCell(); cName.className='polish-fn-name'; cName.textContent=f.readable_name||'—';
      const cMod=row.insertCell(); cMod.textContent=f.module||'—';
      const cSc=row.insertCell();
      cSc.textContent=f.before_score!=null&&f.after_score!=null?`${f.before_score} → ${f.after_score}`:(f.after_score!=null?`${f.after_score}/100`:'—');
      const cSum=row.insertCell(); cSum.className='polish-summary-cell';
      cSum.textContent=f.summary?(f.summary.length>110?f.summary.slice(0,110)+'…':f.summary):'—';
      const cUpd=row.insertCell(); cUpd.textContent=formatShortTime(f.updated);
      const cAct=row.insertCell();
      const btn=document.createElement('button');
      btn.type='button'; btn.className='polish-link';
      btn.textContent=f.has_previous?'View diff':'View source';
      btn.onclick=e=>{e.stopPropagation();openPolishDiff(f.function);};
      cAct.append(btn);
      return row;
    }));
  }
  const globs=polishData.globals||[];
  const gFiltered=q?globs.filter(g=>g.symbol.toLowerCase().includes(q)||(g.readable_name||'').toLowerCase().includes(q)):globs;
  if(el('polishGlobalsSummary'))el('polishGlobalsSummary').textContent=`Recently renamed globals (${(st.named_globals||globs.length).toLocaleString()} total)`;
  tableRows('polishGlobalsBody',gFiltered.map(g=>[g.symbol,g.readable_name,formatShortTime(g.updated)]),'No renamed globals yet.',3);
}
async function loadPolish(){
  try{
    const r=await fetch('/polish/recent?limit=150');
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Failed to load polish history');
    polishData=d;
    renderPolishTable();
  }catch(e){error(e);}
}
if(el('polishFilter'))el('polishFilter').oninput=renderPolishTable;
if(el('polishRefreshBtn'))el('polishRefreshBtn').onclick=loadPolish;
if(el('polishDiffCloseBtn'))el('polishDiffCloseBtn').onclick=()=>{activePolishFn='';activePolishDiff=null;el('polishDiffPanel').hidden=true;renderPolishTable();};
if(el('polishDiffModeBtn'))el('polishDiffModeBtn').onclick=()=>{polishUnifiedMode=!polishUnifiedMode;renderPolishDiffView();};
if(el('polishOpenLibraryBtn'))el('polishOpenLibraryBtn').onclick=()=>{if(!activePolishFn)return;location.hash='#library';loadCode(activePolishFn);};
if(el('polishBeforeSelect'))el('polishBeforeSelect').onchange=()=>{if(activePolishFn)openPolishDiff(activePolishFn,el('polishBeforeSelect').value,el('polishAfterSelect').value);};
if(el('polishAfterSelect'))el('polishAfterSelect').onchange=()=>{if(activePolishFn)openPolishDiff(activePolishFn,el('polishBeforeSelect').value,el('polishAfterSelect').value);};
let duetData=null;
function renderDuetStatus(d){
  duetData=d;
  if(!el('duetStatusBadge'))return;
  const hosts=(d.bound_hosts&&d.bound_hosts.length)?d.bound_hosts.join(', '):d.host;
  el('duetStatusBadge').textContent=d.running
    ? `Running on ${hosts}:${d.port} · ${d.verified_total} verified · ${d.claimed_active} claimed · ${d.total_calls} calls`
    : `Stopped (port ${d.port}) · ${d.verified_total} verified`;
  const btn=el('duetToggleBtn');
  if(btn){
    btn.textContent=d.running?'Stop Duet MCP':'Start Duet MCP';
    btn.className=d.running?'secondary':'primary';
  }
  if(el('duetTunnelCmd'))el('duetTunnelCmd').value=d.docker_bridge_origin||d.tunnel_cmd||'';
  if(el('duetPathSuffix'))el('duetPathSuffix').value=d.path_suffix||'';
  if(el('duetArchPathSuffix'))el('duetArchPathSuffix').value=d.architect_path_suffix||'';
  if(el('duetWvPathSuffix'))el('duetWvPathSuffix').value=d.win_vulkan_path_suffix||'';
  if(el('localOpsMcpUrl')){
    const lm=d.local_ops_mcp||{};
    el('localOpsMcpUrl').value=lm.running?`${lm.url} (${lm.tools||15} tools · loopback only)`:'Offline (re-launch dashboard to start 127.0.0.1:43721)';
  }
  if(el('duetPromptBox'))el('duetPromptBox').value=d.duet_prompt||'';
  if(el('duetArchPromptBox'))el('duetArchPromptBox').value=d.architect_prompt||'';
  if(el('duetWvPromptBox'))el('duetWvPromptBox').value=d.win_vulkan_prompt||'';
  if(el('duetMeta'))el('duetMeta').textContent=d.last_call_tool?`Last MCP call: ${d.last_call_tool} (${formatShortTime(d.last_call_at)})`:'No MCP calls yet.';
}
async function loadDuetStatus(){
  try{
    const r=await fetch('/duet/status');
    if(!r.ok)return;
    renderDuetStatus(await r.json());
  }catch(_){}
}
async function copyField(id, msg){
  const v=el(id)?.value||'';
  if(!v)return;
  try{await navigator.clipboard.writeText(v);el('notice').textContent=msg;}
  catch(_){el(id).select();el('notice').textContent='Selected — press Ctrl+C to copy.';}
}
if(el('duetToggleBtn'))el('duetToggleBtn').onclick=async()=>{
  const running=Boolean(duetData?.running);
  try{
    const r=await fetch(running?'/duet/stop':'/duet/start',{method:'POST',body:'{}'});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Duet MCP toggle failed');
    renderDuetStatus(d);
    el('notice').textContent=d.running?`Claude Duet MCP connector listening on 127.0.0.1:${d.port}.`:'Claude Duet MCP connector stopped.';
  }catch(e){error(e);}
};
if(el('duetRotateBtn'))el('duetRotateBtn').onclick=async()=>{
  if(!confirm('Rotate the Claude Duet MCP secret token? Any existing Custom Connector URL will need to be updated.'))return;
  try{
    const r=await fetch('/duet/rotate',{method:'POST',body:'{}'});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Token rotation failed');
    renderDuetStatus(d);
    el('notice').textContent='Claude Duet MCP token rotated.';
  }catch(e){error(e);}
};
if(el('duetCopyTunnelBtn'))el('duetCopyTunnelBtn').onclick=()=>copyField('duetTunnelCmd','Copied tunnel / Docker bridge origin.');
if(el('duetCopyPathBtn'))el('duetCopyPathBtn').onclick=()=>copyField('duetPathSuffix','Copied Duet MCP path.');
if(el('duetCopyArchPathBtn'))el('duetCopyArchPathBtn').onclick=()=>copyField('duetArchPathSuffix','Copied CEGAR Architect MCP path.');
if(el('duetCopyWvPathBtn'))el('duetCopyWvPathBtn').onclick=()=>copyField('duetWvPathSuffix','Copied Win/Vulkan MCP path.');
if(el('localOpsCopyBtn'))el('localOpsCopyBtn').onclick=()=>copyField('localOpsMcpUrl','Copied Local Ops MCP URL.');
if(el('duetCopyPromptBtn'))el('duetCopyPromptBtn').onclick=()=>copyField('duetPromptBox','Copied Claude Duet task prompt.');
if(el('duetCopyArchPromptBtn'))el('duetCopyArchPromptBtn').onclick=()=>copyField('duetArchPromptBox','Copied CEGAR Architect prompt.');
if(el('duetCopyWvPromptBtn'))el('duetCopyWvPromptBtn').onclick=()=>copyField('duetWvPromptBox','Copied Win/Vulkan Architect prompt.');

function renderWinVulkan(d){
  const subs=d.subsystems||[];
  const doneCount=subs.filter(s=>s.status==='complete').length;
  const readyCount=subs.filter(s=>s.ready_to_work).length;
  const totalBoundary=subs.reduce((a,s)=>a+(s.boundary_count||0),0);
  const doneBoundary=subs.filter(s=>s.status==='complete').reduce((a,s)=>a+(s.boundary_count||0),0);
  const totalInternal=subs.reduce((a,s)=>a+(s.internal_count||0),0);
  const man=d.manifest||{};
  const sc=man.shader_catalog||{};
  if(el('wvSummaryMeta')){
    el('wvSummaryMeta').textContent=`${doneCount} / ${subs.length} tiers complete · ${readyCount} ready to work`;
  }
  const grid=el('wvStatsGrid');
  if(grid){
    const cards=[
      ['Tiers complete', `${doneCount} / ${subs.length}`, readyCount?`${readyCount} tier(s) unblocked`:'All complete'],
      ['Boundary exports', `${doneBoundary.toLocaleString()} / ${totalBoundary.toLocaleString()}`, `${totalInternal.toLocaleString()} internal PS4 helpers`],
      ['PS4 PRX / PLT', `${(man.ps4_plt_stubs_decoded||0).toLocaleString()} stubs`, `${man.ps4_prx_libraries||0} PRX libs · ${man.ps4_prx_resolved_names||0} NIDs`],
      ['Wired SPIR-V shaders', (sc.spv_compiled_files||0).toLocaleString(), sc.stages?`VS ${sc.stages.vs||0} · PS ${sc.stages.ps||0} · CS ${sc.stages.cs||0}`:'Not cataloged'],
    ];
    grid.replaceChildren(...cards.map(([title,val,sub])=>{
      const c=document.createElement('div');
      c.className='pipeline-card';
      const h=document.createElement('strong'); h.textContent=title;
      const v=document.createElement('div'); v.className='pipeline-val'; v.textContent=val;
      const s=document.createElement('span'); s.className='muted small'; s.textContent=sub;
      c.append(h,v,s);
      return c;
    }));
  }
  const mGrid=el('wvMilestonesGrid');
  if(mGrid){
    const stages=(d.native_pc_roadmap&&d.native_pc_roadmap.stages)||[];
    mGrid.replaceChildren(...stages.map(st=>{
      const c=document.createElement('div');
      c.className='pipeline-card';
      const statusTxt=st.status==='complete'?'Complete':(st.status==='in_progress'?'In progress':'Pending');
      const h=document.createElement('strong'); h.textContent=`Stage ${st.stage} · ${st.name}`;
      const v=document.createElement('div'); v.className='pipeline-val'; v.textContent=`${statusTxt} · ${st.progress||''}`;
      const g=document.createElement('span'); g.className='muted small'; g.textContent=st.guidance||'';
      c.append(h,v,g);
      return c;
    }));
  }
  const tbody=el('wvTiersBody');
  if(tbody){
    tbody.replaceChildren();
    if(!subs.length){
      const tr=document.createElement('tr');
      const td=document.createElement('td'); td.colSpan=8; td.className='muted'; td.textContent='No Windows/Vulkan subsystems queued yet. Click "Win/Vulkan port" in the header to export.';
      tr.append(td); tbody.append(tr);
    } else {
      for(const s of subs){
        const tr=document.createElement('tr');
        const statusLabel = s.status==='complete' ? 'Complete'
          : s.status==='in_progress' ? 'In progress'
          : s.ready_to_work ? 'Ready' : 'Waiting';
        const cells=[
          `Tier ${s.tier}`,
          s.subsystem,
          (s.deps&&s.deps.length)?s.deps.join(', '):'—',
          `${s.boundary_count||0} / ${s.internal_count||0}`,
          s.prx_summary||s.goal||'—',
          (s.files&&s.files.length)?`${s.files.length} (.rs)`:'0',
          statusLabel,
        ];
        for(const txt of cells){
          const td=document.createElement('td');
          td.textContent=txt;
          tr.append(td);
        }
        const actTd=document.createElement('td');
        if(s.status==='in_progress'){
          const b=document.createElement('button');
          b.type='button'; b.className='ghost small-btn'; b.textContent='Reset to pending';
          b.onclick=async()=>{
            try{
              const r=await fetch('/win-vulkan/reset-subsystem',{method:'POST',body:JSON.stringify({subsystem:s.subsystem})});
              if(r.ok){ el('notice').textContent=`Reset ${s.subsystem} to pending.`; loadWinVulkan(); }
            }catch(e){error(e);}
          };
          actTd.append(b);
        } else {
          actTd.textContent=s.status==='complete'?'✓':(s.ready_to_work?'Unblocked':'Blocked on deps');
        }
        tr.append(actTd);
        tbody.append(tr);
      }
    }
  }
  if(el('wvMcpBadge'))el('wvMcpBadge').textContent=d.duet_running?'Endpoint active on port 43720':'Start Duet MCP on Agents tab to enable';
  if(el('wvPathSuffix'))el('wvPathSuffix').value=d.win_vulkan_path_suffix||'';
  if(el('wvDockerOrigin'))el('wvDockerOrigin').value=d.docker_bridge_origin||'http://172.17.0.1:43720';
  if(el('wvPromptBox'))el('wvPromptBox').value=d.win_vulkan_prompt||'';
}
async function loadWinVulkan(){
  try{
    const r=await fetch('/win-vulkan/status');
    if(!r.ok)return;
    renderWinVulkan(await r.json());
  }catch(_){}
}
if(el('wvRefreshBtn'))el('wvRefreshBtn').onclick=()=>loadWinVulkan();
if(el('wvCopyPathBtn'))el('wvCopyPathBtn').onclick=()=>copyField('wvPathSuffix','Copied Win/Vulkan MCP path.');
if(el('wvCopyDockerBtn'))el('wvCopyDockerBtn').onclick=()=>copyField('wvDockerOrigin','Copied Docker bridge origin.');
if(el('wvCopyPromptBtn'))el('wvCopyPromptBtn').onclick=()=>copyField('wvPromptBox','Copied Win/Vulkan Architect prompt.');

function renderFixtureGen(g){
  if(!g||!el('fixGenStatus'))return;
  const active=Boolean(g.active);
  if(el('fixGenPill'))el('fixGenPill').textContent=active?`Running (${g.state||'working'})`:(g.state==='done'?'Done':(g.state==='stopped'?'Stopped':'Idle'));
  if(el('fixGenNBtn'))el('fixGenNBtn').disabled=active;
  if(el('fixGenAllBtn'))el('fixGenAllBtn').disabled=active;
  if(el('fixGenStopBtn'))el('fixGenStopBtn').disabled=!active;
  const goal=g.limit&&g.limit>0?` / ${g.limit.toLocaleString()}`:' (all)';
  if(active||g.checked>0||g.registered>0){
    const errTxt=g.error?` · error: ${g.error}`:'';
    el('fixGenStatus').textContent=`Generated ${(g.registered||0).toLocaleString()}${goal} · checked ${(g.checked||0).toLocaleString()} · declined ${(g.declined||0).toLocaleString()} · in flight ${g.in_flight||0} · ${g.elapsed_s||0}s${errTxt}`;
  } else {
    el('fixGenStatus').textContent='Generate replay fixtures locally at $0 LLM tokens without starting the solver team.';
  }
}
async function startFixtureGen(count){
  const reprobe=Boolean(el('fixGenReprobe')?.checked);
  try{
    const r=await fetch('/fixtures/generate/start',{method:'POST',body:JSON.stringify({count,reprobe_blocked:reprobe})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Could not start fixture generator');
    renderFixtureGen(d);
    el('notice').textContent=count?`Started standalone fixture generation (${count} fixtures).`:'Started standalone fixture generation (all remaining).';
  }catch(e){error(e);}
}
if(el('fixGenNBtn'))el('fixGenNBtn').onclick=()=>{
  const n=Math.max(1,parseInt(el('fixGenCount')?.value||'50',10)||50);
  startFixtureGen(n);
};
if(el('fixGenAllBtn'))el('fixGenAllBtn').onclick=()=>startFixtureGen(0);
if(el('fixGenStopBtn'))el('fixGenStopBtn').onclick=async()=>{
  try{
    const r=await fetch('/fixtures/generate/stop',{method:'POST',body:'{}'});
    const d=await r.json();
    renderFixtureGen(d);
    el('notice').textContent='Stopping standalone fixture generator…';
  }catch(e){error(e);}
};
let archData=null, archFormInitialized=false;
function populateArchProviderSelect(selId, autoLabel, allowNone){
  const sel=el(selId);
  if(!sel||!state)return;
  const prev=sel.value;
  sel.replaceChildren(new Option(autoLabel,''));
  if(allowNone) sel.append(new Option('Disabled (skip Scout · single-model)','none'));
  for(const [k,txt] of Object.entries(state.providers||{})) sel.append(new Option(txt,k));
  for(const [id,p] of Object.entries(state.presets||{})) sel.append(new Option('Preset · '+p.name,'preset:'+id));
  if([...sel.options].some(o=>o.value===prev)) sel.value=prev;
}
function populateArchProviderOptions(){
  populateArchProviderSelect('archScoutProvider','Auto (cheapest configured)',true);
  populateArchProviderSelect('archProvider','Auto (strongest configured)',false);
}
function syncArchStageEffort(provId, effId, defaultLabel, selectedEffort){
  const prov=el(provId)?.value||'';
  const effSel=el(effId);
  if(!effSel)return;
  if(prov==='none'){
    effSel.replaceChildren(new Option('—',''));
    effSel.disabled=true;
    return;
  }
  effSel.disabled=false;
  const p=prov.startsWith('preset:')?preset(prov):null;
  const kind=p?p.kind:prov;
  const opts=kind?(state?.provider_efforts?.[kind]??state?.effort_levels??['low','medium','high']):(state?.effort_levels??['low','medium','high']);
  effSel.replaceChildren(new Option(defaultLabel,''),...opts.map(v=>new Option(v,v)));
  effSel.value=opts.includes(selectedEffort)?selectedEffort:'';
}
function syncArchStageModel(provId, modelId, autoPlaceholder, resetVal=false){
  const prov=el(provId)?.value||'';
  const inp=el(modelId);
  if(!inp)return;
  const p=prov.startsWith('preset:')?preset(prov):null;
  if(!prov||prov==='none'){
    inp.readOnly=true; inp.value=''; inp.placeholder=prov==='none'?'Scout disabled':autoPlaceholder;
    inp.removeAttribute('list');
  }else if(p){
    inp.readOnly=true; inp.value=p.model; inp.placeholder=p.model;
    inp.removeAttribute('list');
  }else{
    inp.readOnly=false;
    if(resetVal) inp.value='';
    inp.placeholder={codex:'gpt-6.2-sol (or blank for default)',claude:'claude-sonnet-5-5 (or sonnet / opus)',agy:'gemini-4-hydrogen-medium (or gemini-3.8-flash-high / default)',opencode:'provider/model',ollama:'model:tag',openrouter:'provider/model',api:'deepseek-flash / gpt-6-luna / gpt-6.2-sol'}[prov]||'Model ID';
    if(prov==='codex') inp.setAttribute('list','choices'); else inp.removeAttribute('list');
  }
}
function hydrateArchStage(provId, modelId, effId, rawModel, rawEffort, autoPlaceholder, defaultEffortLabel){
  const raw=rawModel||'';
  let prov='', modelVal='';
  if(raw==='none'){
    prov='none';
  }else if(raw.startsWith('preset:')){
    prov=raw; modelVal=preset(raw)?.model||'';
  }else if(raw){
    const idx=raw.indexOf(':');
    const pfx=idx>0?raw.slice(0,idx):'';
    if(pfx&&state?.providers&&Object.hasOwn(state.providers,pfx)){
      prov=pfx; modelVal=raw.slice(idx+1);
    }else{
      prov='codex'; modelVal=raw;
    }
  }
  if(el(provId)) el(provId).value=prov;
  syncArchStageModel(provId,modelId,autoPlaceholder,false);
  if(prov&&prov!=='none'&&!prov.startsWith('preset:')&&el(modelId)) el(modelId).value=modelVal;
  syncArchStageEffort(provId,effId,defaultEffortLabel,rawEffort||'');
}
function hydrateArchForm(cfg){
  if(!cfg||!el('archProvider'))return;
  const form=el('architectForm');
  if(form&&form.contains(document.activeElement)&&archFormInitialized)return;
  populateArchProviderOptions();
  hydrateArchStage('archScoutProvider','archScoutModel','archScoutEffort',cfg.scout_model,cfg.scout_effort,'Auto (cheapest configured)','Default (low)');
  hydrateArchStage('archProvider','archModel','archEffort',cfg.model,cfg.effort,'Auto (strongest configured)','Default (medium)');
  if(el('archInterval')) el('archInterval').value=String(cfg.interval_s??120);
  if(el('archCluster')) el('archCluster').value=cfg.cluster_query||'';
  archFormInitialized=true;
}
function readArchStageModel(provId, modelId){
  const prov=el(provId)?.value||'';
  const rawInp=(el(modelId)?.value||'').trim();
  if(!prov)return '';
  if(prov==='none')return 'none';
  if(prov.startsWith('preset:'))return prov;
  return prov==='codex'?rawInp:(rawInp?prov+':'+rawInp:'');
}
function renderArchitectSummary(a){
  if(!a)return;
  const active=Boolean(a.active), stopping=Boolean(a.stopping);
  const pill=el('archStatePill');
  if(pill){
    pill.textContent=stopping?'Stopping…':active?'Running':'Stopped';
    pill.className='work-pill '+(stopping?'custom':active?'api':'');
  }
  if(el('archStartBtn')) el('archStartBtn').disabled=!state?.ready||active;
  if(el('archStopBtn')) el('archStopBtn').disabled=!active||stopping;
  if(el('archStepBtn')) el('archStepBtn').disabled=!state?.ready||active;
  if(el('archPhaseText')) el('archPhaseText').textContent=a.phase||(active?'Running…':'Stopped');
  const statsParts=[`Rounds: ${a.rounds||0}`,`Accepted: ${a.accepted||0}`,`Rejected: ${a.rejected||0}`,`Sample unlocks: ${a.unlocked||0}`];
  if(a.kb?.callees) statsParts.push(`KB: ${fmt(a.kb.callees)} callees`);
  if(el('archStatsText')) el('archStatsText').textContent=statsParts.join(' · ');
  if(a.config) hydrateArchForm(a.config);
}
function renderArchitectStatus(d){
  archData=d;
  renderArchitectSummary(d);
  if(el('archLog')){
    const lines=d.log||[];
    el('archLog').textContent=lines.length?lines.join('\n'):'No architect activity yet.';
  }
  const hist=(d.history||[]).slice().reverse();
  if(el('archHistoryCount')) el('archHistoryCount').textContent=`(${hist.length} recent)`;
  if(el('archHistoryBody')){
    const shortM=m=>m?splitWorkModel(m)[1]:'';
    tableRows('archHistoryBody',hist.map(h=>{
      const sm=shortM(h.scout_model), em=shortM(h.model);
      const mPair=sm&&em?`${sm} → ${em}`:(sm?`${sm} (scout)`:em||'auto');
      const att=h.attempts>1?` (${h.attempts} tries)`:'';
      return [
        h.timestamp?formatShortTime(h.timestamp):'—',
        h.cluster||'—',
        mPair,
        (h.status||'—')+att,
        String((h.unlocked_samples||[]).length),
        (h.status==='accepted'?h.hypothesis:h.error||h.hypothesis||'').slice(0,120),
      ];
    }),'No CEGAR Architect rounds recorded yet.',6);
  }
}
async function loadArchitectStatus(){
  try{
    const r=await fetch('/architect/status');
    if(!r.ok)return;
    renderArchitectStatus(await r.json());
  }catch(_){}
}
if(el('archScoutProvider')) el('archScoutProvider').onchange=()=>{
  syncArchStageModel('archScoutProvider','archScoutModel','Auto (cheapest configured)',true);
  syncArchStageEffort('archScoutProvider','archScoutEffort','Default (low)','');
};
if(el('archProvider')) el('archProvider').onchange=()=>{
  syncArchStageModel('archProvider','archModel','Auto (strongest configured)',true);
  syncArchStageEffort('archProvider','archEffort','Default (medium)','');
};
if(el('architectForm')) el('architectForm').onsubmit=async e=>{
  e.preventDefault();
  const payload={
    scout_model:readArchStageModel('archScoutProvider','archScoutModel'),
    scout_effort:el('archScoutEffort')?.value||'',
    model:readArchStageModel('archProvider','archModel'),
    effort:el('archEffort')?.value||'',
    interval_s:Number(el('archInterval').value||120),
    cluster_query:el('archCluster').value.trim(),
    min_unlocks:1,
  };
  try{
    const r=await fetch('/architect/config',{method:'POST',body:JSON.stringify(payload)});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Failed to save config');
    archFormInitialized=false;
    renderArchitectStatus(d);
    if(el('archNotice')) el('archNotice').textContent='2-model CEGAR Architect configuration saved.';
  }catch(err){ if(el('archNotice')) el('archNotice').textContent=err.message; error(err); }
};
async function toggleArchitect(wantStart){
  try{
    const r=await fetch(wantStart?'/architect/start':'/architect/stop',{method:'POST',body:'{}'});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Architect toggle failed');
    renderArchitectStatus(d);
    el('notice').textContent=wantStart?'CEGAR Architect started (runs independently of solver team).':'Stopping CEGAR Architect cleanly…';
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}
}
if(el('archStartBtn')) el('archStartBtn').onclick=()=>toggleArchitect(true);
if(el('archStopBtn')) el('archStopBtn').onclick=()=>toggleArchitect(false);
if(el('architectToggleBtn')) el('architectToggleBtn').onclick=()=>toggleArchitect(!Boolean(state?.architect?.active));
if(el('archStepBtn')) el('archStepBtn').onclick=async()=>{
  try{
    const r=await fetch('/architect/step',{method:'POST',body:JSON.stringify({bootstrap_kb:true})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'Architect step failed');
    if(d.architect) renderArchitectStatus(d.architect);
    el('notice').textContent=d.message||'Started 1 CEGAR Architect round.';
    lastStateEtag=''; await pollState();
  }catch(e){error(e);}
};
setInterval(()=>{if(location.hash==='#agents'&&!document.hidden){loadDuetStatus();loadArchitectStatus();}},8000);
setInterval(()=>{if(location.hash==='#renames'&&!document.hidden)loadPolish();},15000);
setInterval(()=>{if(location.hash==='#work'&&!document.hidden)loadWork();},30000);
window.onhashchange=route;route();pollState();
setInterval(()=>{if(document.visibilityState==='visible')pollState();},8000);
