const I={
 all:'<svg viewBox="0 0 24 24"><path d="M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5"/></svg>',
 web:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"/></svg>',
 app:'<svg viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>',
 card:'<svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/></svg>',
 file:'<svg viewBox="0 0 24 24"><path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5zM14 3v5h5M9 13h6M9 17h6"/></svg>',
 plus:'<svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
 copy:'<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 012-2h9"/></svg>',
 trash:'<svg viewBox="0 0 24 24"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>',
 eye:'<svg viewBox="0 0 24 24"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
 gen:'<svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 11-3-6.7M21 4v5h-5"/></svg>'
};
const TYPES={web:{n:"Websites",s:"Website"},app:{n:"Apps",s:"App"},card:{n:"Credit Cards",s:"Credit card"},file:{n:"Files",s:"File"}};
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));

/* hide the 5 middle characters of the name part of an email */
function maskEmail(e){
  const [u,d]=String(e).split("@");
  if(!d) return e;
  if(u.length<=5) return u[0]+"*".repeat(Math.max(u.length-1,1))+"@"+d;
  const s=Math.floor((u.length-5)/2);
  return u.slice(0,s)+"*****"+u.slice(s+5)+"@"+d;
}
const looksEmail=v=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);
const show=v=>looksEmail(v)?maskEmail(v):v;

let S={items:[],tab:"all",view:"vault",q:""};
let S={items:[],tab:"all",view:"vault",q:""};
let USER=null, KEY=null;               // current user and encryption key (memory only)

/* ---------- encryption (AES-GCM, key from the login password) ---------- */
const enc=new TextEncoder(), dec=new TextDecoder();
function b64(buf){let s="";const a=new Uint8Array(buf);for(let i=0;i<a.length;i+=8192)s+=String.fromCharCode.apply(null,a.subarray(i,i+8192));return btoa(s)}
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function deriveKey(password,salt){
  const base=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt:enc.encode(salt),iterations:310000,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function save(){                 // same name as before, so old calls still work
  if(!KEY||!USER)return;
  try{
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},KEY,enc.encode(JSON.stringify(S.items)));
    localStorage.setItem("vaultly:"+USER.id,JSON.stringify({iv:b64(iv),ct:b64(ct)}));
  }catch(e){toast("Could not save")}
}
async function loadVault(){
  S.items=[];
  try{
    const raw=localStorage.getItem("vaultly:"+USER.id);
    if(raw){
      const o=JSON.parse(raw);
      const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(o.iv)},KEY,unb64(o.ct));
      S.items=JSON.parse(dec.decode(pt));
    }
    return true;
  }catch(e){return false}              // wrong key or damaged data
}
const copy=async v=>{try{await navigator.clipboard.writeText(v);toast("Copied")}catch(e){toast("Copy not available")}};

/* ---------- login: email + password, then emailed code ---------- */
const SUPABASE_URL="https://YOUR-PROJECT.supabase.co";   // ← your Project URL
const SUPABASE_ANON_KEY="YOUR-ANON-PUBLIC-KEY";          // ← your anon public key (never the service_role key)
const sb=supabase.createClient(SUPABASE_URL,SUPABASE_ANON_KEY,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});

let mode="in", step="pw", pendEmail="", pendPw="";
const err=m=>{$("#authErr").textContent=m||""};

function setMode(m){
  mode=m;step="pw";err("");
  $("#stepPw").classList.remove("hide");$("#stepOtp").classList.add("hide");
  $("#ltitle").textContent=m==="in"?"Sign in to your vault":"Create your account";
  $("#authBtn").textContent=m==="in"?"Continue":"Create account";
  $("#swap").textContent=m==="in"?"Create an account":"I already have an account";
  $("#password").autocomplete=m==="in"?"current-password":"new-password";
  $("#swap").classList.remove("hide");
}
function setStep(s){
  step=s;err("");
  const otp=s==="otp";
  $("#stepPw").classList.toggle("hide",otp);
  $("#stepOtp").classList.toggle("hide",!otp);
  $("#swap").classList.toggle("hide",otp);
  $("#authBtn").textContent=otp?"Verify and open vault":"Continue";
  $("#ltitle").textContent=otp?"Check your email":"Sign in to your vault";
  if(otp){$("#sentTo").textContent=maskEmail(pendEmail);$("#code").value="";$("#code").focus()}
}
async function sendCode(email){
  const {error}=await sb.auth.signInWithOtp({email,options:{shouldCreateUser:false}});
  if(error){err(error.message);return false}
  return true;
}

$("#swap").onclick=()=>setMode(mode==="in"?"up":"in");
$("#resend").onclick=async()=>{err("");if(await sendCode(pendEmail))toast("Code sent")};

$("#authForm").onsubmit=async e=>{
  e.preventDefault();err("");
  const btn=$("#authBtn");btn.disabled=true;
  try{
    if(step==="pw"){
      const email=$("#email").value.trim().toLowerCase(), pw=$("#password").value;
      if(!looksEmail(email))return err("Enter a valid email address.");
      if(pw.length<8)return err("Password must be at least 8 characters.");
      if(mode==="up"){
        const {error}=await sb.auth.signUp({email,password:pw});
        if(error)return err(error.message);
        await sb.auth.signOut();
        setMode("in");toast("Account created. Sign in now.");return;
      }
      const {error}=await sb.auth.signInWithPassword({email,password:pw});
      if(error)return err(error.message);
      await sb.auth.signOut();                 // password is correct; now require the email code
      pendEmail=email;pendPw=pw;
      if(await sendCode(email))setStep("otp");
    }else{
      const token=$("#code").value.replace(/\s/g,"");
      if(!/^\d{6,8}$/.test(token))return err("Enter the code from your email.");
      const {data,error}=await sb.auth.verifyOtp({email:pendEmail,token,type:"email"});
      if(error)return err("Invalid or expired code.");
      USER=data.user;
      KEY=await deriveKey(pendPw,USER.id);
      pendPw="";
      if(!(await loadVault())){USER=null;KEY=null;setStep("pw");return err("Could not unlock this vault. The password may have changed.")}
      enterApp();
    }
  }catch(x){err("Something went wrong. Check your connection and try again.")}
  finally{btn.disabled=false}
};

function enterApp(){
  $("#aemail").textContent=maskEmail(USER.email);
  S.tab="all";S.view="vault";S.q="";
  $("#login").classList.add("hide");$("#app").classList.remove("hide");
  render();
}
$("#logout").onclick=async()=>{
  try{await sb.auth.signOut()}catch(e){}
  USER=null;KEY=null;pendPw="";S.items=[];$("#main").innerHTML="";
  $("#password").value="";$("#code").value="";
  $("#app").classList.add("hide");$("#login").classList.remove("hide");
  setMode("in");
};
setMode("in");
/* generator */
let G={len:16,up:true,lo:true,num:true,sym:true,pw:""};
function gen(){
  let set="";
  if(G.up)set+="ABCDEFGHJKLMNPQRSTUVWXYZ";
  if(G.lo)set+="abcdefghijkmnopqrstuvwxyz";
  if(G.num)set+="23456789";
  if(G.sym)set+="!@#$%^&*()-_=+?";
  if(!set){set="abcdefghijkmnopqrstuvwxyz";G.lo=true}
  const a=crypto.getRandomValues(new Uint32Array(G.len));
  G.pw=[...a].map(n=>set[n%set.length]).join("");
  return G.pw;
}
function strength(p){
  let k=0;if(/[a-z]/.test(p))k+=26;if(/[A-Z]/.test(p))k+=26;if(/\d/.test(p))k+=10;if(/[^A-Za-z0-9]/.test(p))k+=20;
  const bits=p.length*Math.log2(k||1);
  return bits>=90?["Very strong",100]:bits>=70?["Strong",78]:bits>=50?["Fair",52]:["Weak",25];
}
function genView(){
  if(!G.pw)gen();
  const [lbl,w]=strength(G.pw);
  return `<div class="head"><h1>Password Generator</h1></div>
  <div class="gen">
    <div class="out"><span id="gpw">${esc(G.pw)}</span><button class="ic" id="gcopy" aria-label="Copy">${I.copy}</button><button class="ic" id="gnew" aria-label="Generate again">${I.gen}</button></div>
    <div class="meter"><i style="width:${w}%"></i></div><div class="muted" style="font-size:13px">${lbl}</div>
    <label>Length: <b id="glen">${G.len}</b></label>
    <input type="range" id="grange" min="8" max="48" value="${G.len}">
    <div class="opts">
      <label><input type="checkbox" data-o="up" ${G.up?"checked":""}>Uppercase</label>
      <label><input type="checkbox" data-o="lo" ${G.lo?"checked":""}>Lowercase</label>
      <label><input type="checkbox" data-o="num" ${G.num?"checked":""}>Numbers</label>
      <label><input type="checkbox" data-o="sym" ${G.sym?"checked":""}>Symbols</label>
    </div>
    <button class="btn pri" id="gsave">${I.plus}Save to vault</button>
  </div>`;
}
function bindGen(){
  $("#gcopy").onclick=()=>copy(G.pw);
  $("#gnew").onclick=()=>{gen();render()};
  $("#grange").oninput=e=>{G.len=+e.target.value;gen();render()};
  document.querySelectorAll("[data-o]").forEach(c=>c.onchange=()=>{G[c.dataset.o]=c.checked;gen();render()});
  $("#gsave").onclick=()=>openCreate("web",G.pw);
}

/* vault */
function vaultView(){
  const tabs=[["all","All Items",I.all],["web","Websites",I.web],["app","Apps",I.app],["card","Credit Cards",I.card],["file","Files",I.file]];
  const list=S.items.filter(i=>(S.tab==="all"||i.type===S.tab)&&(!S.q||(i.title+" "+(i.user||"")+" "+(i.fname||"")).toLowerCase().includes(S.q)));
  const sub=i=>i.type==="card"?"•••• "+String(i.num||"").replace(/\s/g,"").slice(-4):i.type==="file"?i.fname:show(i.user||"");
  return `<div class="head"><h1>Vault</h1><button class="btn" id="create">${I.plus}Create Item</button></div>
  <div class="tabs">${tabs.map(t=>`<button class="tab ${S.tab===t[0]?"on":""}" data-t="${t[0]}">${t[2]}${t[1]}</button>`).join("")}</div>
  <div class="list"><div class="row th"><div>Title</div><div class="used">Last Used</div><div></div></div>
  ${list.length?list.map(i=>`<div class="row"><div class="cell"><div class="tile">${I[i.type]}</div><div><b>${esc(i.title)}</b><span>${esc(sub(i))}</span></div></div><div class="used muted">${esc(i.used)}</div><div class="acts"><button class="ic" data-v="${i.id}" aria-label="View">${I.eye}</button><button class="ic" data-d="${i.id}" aria-label="Delete">${I.trash}</button></div></div>`).join(""):`<div class="empty">Nothing here yet. Select Create Item to add one.</div>`}
  </div>`;
}
function bindVault(){
  $("#create").onclick=()=>openCreate(S.tab==="all"?"web":S.tab);
  document.querySelectorAll("[data-t]").forEach(b=>b.onclick=()=>{S.tab=b.dataset.t;render()});
  document.querySelectorAll("[data-v]").forEach(b=>{if(b.closest(".acts"))b.onclick=()=>openView(+b.dataset.v)});
  document.querySelectorAll("[data-d]").forEach(b=>b.onclick=()=>{if(confirm("Delete this item?")){S.items=S.items.filter(i=>i.id!==+b.dataset.d);save();render()}});
}
function render(){
  document.querySelectorAll(".nav").forEach(b=>b.classList.toggle("on",b.dataset.v===S.view));
  $("#main").innerHTML=S.view==="gen"?genView():vaultView();
  S.view==="gen"?bindGen():bindVault();
}

/* modal */
const closeM=()=>$("#modal").classList.add("hide");
$("#modal").onclick=e=>{if(e.target.id==="modal")closeM()};
function openM(h){$("#mbox").innerHTML=h;$("#modal").classList.remove("hide")}
function fields(t,pw){
  if(t==="card")return `<label>Title</label><input id="f_title" placeholder="e.g. Main Visa">
  <label>Cardholder name</label><input id="f_user">
  <label>Card number</label><input id="f_num" inputmode="numeric" maxlength="23" placeholder="0000 0000 0000 0000">
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px"><div><label>Expiry</label><input id="f_exp" placeholder="MM/YY" maxlength="5"></div><div><label>CVV</label><input id="f_cvv" inputmode="numeric" maxlength="4"></div></div>`;
  if(t==="file")return `<label>Title</label><input id="f_title" placeholder="e.g. Recovery codes">
  <label>File (.doc, .docx or .txt, up to 1 MB)</label><input type="file" id="f_file" accept=".doc,.docx,.txt">`;
  return `<label>${t==="app"?"App name":"Website"}</label><input id="f_title" placeholder="${t==="app"?"e.g. Netflix":"e.g. github.com"}">
  <label>Email or username</label><input id="f_user">
  <label>Password</label><div class="field"><input id="f_pass" value="${esc(pw||"")}"><button class="ic" type="button" id="f_gen" aria-label="Generate">${I.gen}</button></div>`;
}
function openCreate(t,pw){
  const draw=tp=>{
    openM(`<h2>Create item</h2><label>Type</label><select id="f_type">${Object.keys(TYPES).map(k=>`<option value="${k}" ${k===tp?"selected":""}>${TYPES[k].s}</option>`).join("")}</select><div id="ff">${fields(tp,pw)}</div><div class="mrow"><button class="btn" id="mc">Cancel</button><button class="btn pri" id="ms">Save item</button></div>`);
    $("#f_type").onchange=e=>{pw=undefined;draw(e.target.value)};
    $("#mc").onclick=closeM;
    if($("#f_gen"))$("#f_gen").onclick=()=>{G.len=20;$("#f_pass").value=gen()};
    $("#ms").onclick=()=>saveItem(tp);
  };
  draw(t);
}
function saveItem(t){
  const v=id=>($("#"+id)||{}).value||"";
  const base={id:Date.now(),type:t,title:v("f_title").trim(),used:"Just now"};
  if(!base.title)return toast("Add a title");
  if(t==="card"){Object.assign(base,{user:v("f_user"),num:v("f_num"),exp:v("f_exp"),cvv:v("f_cvv")})}
  else if(t==="file"){
    const f=$("#f_file").files[0];
    if(!f)return toast("Choose a file");
    if(!/\.(txt|doc|docx)$/i.test(f.name))return toast("Only .doc, .docx, .txt");
    if(f.size>1048576)return toast("File is over 1 MB");
    base.fname=f.name;base.size=Math.ceil(f.size/1024)+" KB";
    if(/\.txt$/i.test(f.name)){const r=new FileReader();r.onload=()=>{base.text=String(r.result);push(base)};r.readAsText(f)}else push(base);
    return;
  }else Object.assign(base,{user:v("f_user"),pass:v("f_pass")});
  push(base);
}
function push(it){S.items.unshift(it);save();closeM();S.view="vault";render();toast("Saved")}
function openView(id){
  const it=S.items.find(i=>i.id===id);if(!it)return;
  const fld=(l,v,secret)=>v?`<label>${l}</label><div class="field"><input readonly value="${esc(secret?"":v)}" ${secret?`data-s="${esc(v)}" placeholder="••••••••••"`:""}><button class="ic" data-c="${esc(v)}" aria-label="Copy">${I.copy}</button>${secret?`<button class="ic" data-r aria-label="Reveal">${I.eye}</button>`:""}</div>`:"";
  let b="";
  if(it.type==="card")b=fld("Cardholder",it.user)+fld("Card number",it.num,1)+fld("Expiry",it.exp)+fld("CVV",it.cvv,1);
  else if(it.type==="file")b=`<label>File</label><div class="muted">${esc(it.fname)} · ${esc(it.size)}</div>`+(it.text!=null?`<label>Content</label><pre style="white-space:pre-wrap;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:12px;max-height:240px;overflow:auto;margin:0">${esc(it.text)}</pre>`:`<p class="muted">Preview is available for .txt files only.</p>`);
  else b=`<label>Email or username</label><div class="field"><input readonly value="${esc(show(it.user))}"><button class="ic" data-c="${esc(it.user)}" aria-label="Copy">${I.copy}</button></div>`+fld("Password",it.pass,1);
  openM(`<h2>${esc(it.title)}</h2><div class="muted">${TYPES[it.type].s}</div>${b}<div class="mrow"><button class="btn" id="mc">Close</button></div>`);
  $("#mc").onclick=closeM;
  document.querySelectorAll("[data-c]").forEach(x=>x.onclick=()=>copy(x.dataset.c));
  document.querySelectorAll("[data-r]").forEach(x=>x.onclick=()=>{const i=x.parentNode.querySelector("input");i.value=i.value?"":i.dataset.s});
}
