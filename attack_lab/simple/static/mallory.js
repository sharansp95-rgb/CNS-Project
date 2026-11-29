const API=document.body.dataset.api||"/api";
const $=id=>document.getElementById(id);let last="";
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const time=t=>new Date(t*1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
async function post(path,body){return fetch(path,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify(body||{})})}
async function poll(){try{let r=await fetch(API+"/state",{credentials:"same-origin"});
 if(r.status===401&&API!=="/api"){await post("/lab/session");r=await fetch(API+"/state",{credentials:"same-origin"})}
 const s=await r.json();
 document.querySelectorAll(".attacks button").forEach(b=>{const on=s.armed===b.dataset.a;b.classList.toggle("armed",on);b.setAttribute("aria-pressed",on)});
 $("armed").className=s.armed?"on":"";
 $("armed").textContent=s.armed?`Armed: ${s.armed.toUpperCase()} — waiting for next message`:"Nothing armed. Messages pass untouched.";
 const html=s.rows.length?s.rows.slice().reverse().map(r=>{
  const mark=r.status==="delivered"?"":` <span class="badge st-${r.status}">${r.status.toUpperCase()}</span>`;
  return `<div class="row"><div><span class="who">${esc(r.from)} → ${esc(r.to)}</span> <span class="meta">${time(r.ts)} · ${r.bytes} bytes</span>${mark}</div><div></div><div class="ct">${esc(r.ct)}</div></div>`}).join(""):'<div class="empty">Waiting for the first message…</div>';
 if(html!==last){last=html;$("rows").innerHTML=html}
 $("feed").innerHTML=s.feed.slice().reverse().map(f=>`<div class="${f.kind==="armed"?"armed-l":f.kind}">${time(f.t)} ${esc(f.text)}</div>`).join("")||'<div class="empty">Nothing yet. Arm TAMPER, DROP or REPLAY, then send a message.</div>';
}catch(e){}}
document.querySelector(".attacks").onclick=e=>{const b=e.target.closest("button");if(b)post(API+"/arm",{action:b.dataset.a}).then(poll)};
poll();setInterval(poll,400);
