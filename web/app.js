async function post(path, body) {
  const r = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify(body),
  });
  const doc = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(doc.error || "Request failed");
  return doc;
}

const $ = id => document.getElementById(id);
let csrf, data, pending=false, version=0;
const slider=$("percent"), provider=$("provider"), drafts={};
function draw(){
  const p=provider.value, row=data.mine[p], left=row.reading;
  const pct=drafts[p]??row.pledge_bp/100;
  slider.value=pct;
  $("value").value=pct;
  $("bars").style.setProperty("--p",pct+"%");
  const state=!left?"No reading":left.blocked?"Blocked":!left.fresh?"Stale":left.remaining_bp/100+"% left";
  $("reading").textContent=state+" · "+(100-pct)+"% floor";
  const dirty=pct!==row.pledge_bp/100;
  $("save").disabled=!dirty||pending;
  $("save").textContent=dirty?"Save":pct?"Saved":"Off";
  const workers=(data.team.workers||{})[p]||0;
  const spare=((data.team.available_bp||{})[p]||0)/100;
  const parts=[];
  if(dirty)parts.push("Unsaved");
  else if(row.paused)parts.push("Paused");
  else if(row.reserved_bp)parts.push((row.reserved_bp/100)+"% in flight");
  else if(row.available_bp)parts.push((row.available_bp/100)+"% available");
  parts.push(workers+" worker"+(workers===1?"":"s"));
  $("note").textContent=parts.join(" · ");
  $("team").textContent=data.team.with_headroom[p]+" of "+data.team.members+" ready · "+spare+"% spare";
}
function expand(show){
  $("reporters").hidden=!show;
  $("toggle").setAttribute("aria-expanded",String(show));
}
async function load(){
  const id=++version;
  const r=await fetch("/api/me");
  if(!r.ok)throw Error("Pool unavailable");
  const doc=await r.json();
  if(id!==version)return;
  $("signed-out").hidden=doc.signed_in;
  $("account").hidden=$("signed-in").hidden=!doc.signed_in;
  const local=doc.auth==="local";
  $("login").hidden=!!doc.setup_pending||local;
  $("signin").hidden=!!doc.setup_pending||!local;
  $("setup-note").hidden=!doc.setup_pending;
  if(!doc.signed_in || (data && data.me!==doc.me)){
    data=null; csrf="";
    for(const key of Object.keys(drafts))delete drafts[key];
    $("admin").hidden=$("newlink").hidden=$("activity").hidden=true;
    $("link").value="";
    $("invites").replaceChildren();
    $("users").replaceChildren();
    $("jobs").replaceChildren();
    if(!doc.signed_in)return;
  }
  $("admin-toggle").hidden=!doc.admin;
  if(doc.admin)drawAdmin(doc.admin);
  const jobs=doc.recent_jobs||[];
  $("activity-toggle").hidden=!jobs.length;
  if(!jobs.length)$("activity").hidden=true;
  drawJobs(jobs);
  if(!data)expand(location.pathname==="/pair"||sessionStorage.getItem("pair")==="yes");
  data=doc;
  csrf=doc.csrf;
  $("me").textContent=doc.me;
  draw();
  $("devices").replaceChildren();
  for(const d of doc.devices){
    const line=document.createElement("div"), label=document.createElement("span"), btn=document.createElement("button");
    line.className="line";
    label.textContent=d.name;
    btn.className="link";
    btn.textContent="Revoke";
    btn.onclick=()=>act(()=>post("/api/devices/revoke",{id:d.id}));
    line.append(label,btn);
    $("devices").append(line);
  }
}
function row(text,buttons){
  const line=document.createElement("div"), label=document.createElement("span");
  line.className="line";
  label.textContent=text;
  line.append(label);
  for(const [name,fn] of buttons){
    const btn=document.createElement("button");
    btn.className="link";
    btn.textContent=name;
    btn.onclick=()=>act(fn);
    line.append(btn);
  }
  return line;
}
const day=t=>new Date(t*1000).toLocaleString([], {dateStyle:"medium",timeStyle:"short"});
function drawJobs(jobs){
  $("jobs").replaceChildren(...jobs.map(j=>{
    const l=row(j.donor?j.borrower+" ← "+j.donor:j.borrower,[]);
    const s=document.createElement("small");
    s.textContent=[j.provider,j.status].join(" · ");
    l.append(s);
    return l;
  }));
}
function showLink(doc,what){
  $("link").value=doc.url;
  $("newlink").hidden=false;
  $("copy").textContent="Copy";
  $("linknote").textContent=what+" link ready, single use, until "+day(doc.expires)+". It is shown only now.";
}
function drawAdmin(admin){
  $("invites").replaceChildren(...admin.invites.map(i=>row("Invite pending until "+day(i.expires),[["Revoke",()=>post("/api/admin/invite/revoke",{id:i.id})]])));
  $("users").replaceChildren(...admin.users.map(u=>{
    const buttons=[["Reset link",async()=>showLink(await post("/api/admin/user",{username:u.username,action:"reset"}),"Password reset")]];
    if(!u.admin)buttons.push(u.disabled?["Enable",()=>post("/api/admin/user",{username:u.username,action:"enable"})]:["Disable",()=>post("/api/admin/user",{username:u.username,action:"disable"})]);
    if(u.disabled)buttons.shift();
    return row(u.username+(u.admin?" · admin":"")+(u.disabled?" · disabled":""),buttons);
  }));
}
$("activity-toggle").onclick=()=>{const show=$("activity").hidden;$("activity").hidden=!show;$("activity-toggle").setAttribute("aria-expanded",String(show))};
$("admin-toggle").onclick=()=>{const show=$("admin").hidden;$("admin").hidden=!show;$("admin-toggle").setAttribute("aria-expanded",String(show))};
$("invite").onclick=()=>act(async()=>showLink(await post("/api/admin/invite",{}),"Invite"));
$("copy").onclick=async()=>{
  $("link").select();
  try{await navigator.clipboard.writeText($("link").value)}catch{document.execCommand("copy")}
  $("copy").textContent="Copied";
};
$("signin").onsubmit=e=>{
  e.preventDefault();
  act(async()=>{
    await post("/api/local/login",{username:$("user").value,password:$("pass").value});
    $("pass").value="";
  });
};
async function act(fn){
  if(pending)return;
  ++version;
  pending=slider.disabled=provider.disabled=true;
  $("error").textContent="";
  $("newlink").hidden=true;
  try{await fn();await load()}catch(e){$("error").textContent=e.message}
  finally{pending=slider.disabled=provider.disabled=false;if(data)draw()}
}
slider.oninput=()=>{drafts[provider.value]=slider.valueAsNumber;draw()};
provider.onchange=draw;
$("pledge").onsubmit=e=>{
  e.preventDefault();
  act(async()=>{
    const p=provider.value;
    const result=await post("/api/pledge",{provider:p,percent:slider.valueAsNumber});
    data.mine=result.mine;
    delete drafts[p];
  });
};
$("toggle").onclick=()=>expand($("reporters").hidden);
$("pair").onsubmit=e=>{
  e.preventDefault();
  act(async()=>{
    await post("/api/pair/approve",{code:$("code").value});
    sessionStorage.removeItem("pair");
    $("code").value="";
  });
};
$("logout").onclick=()=>act(async()=>{await post("/logout",{});location.replace("/")});
if(location.pathname==="/pair")sessionStorage.setItem("pair","yes");
function refresh(){
  if(!pending&&!document.hidden)load().catch(()=>{$("error").textContent="Pool unavailable. Reload to reconnect."});
}
refresh();
document.addEventListener("visibilitychange",refresh);
setInterval(refresh,15000);
