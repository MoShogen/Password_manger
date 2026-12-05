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

function maskEmail(e){
  const [u,d]=String(e).split("@");
  if(!d) return e;
  if(u.length<=5) return u[0]+"*".repeat(Math.max(u.length-1,1))+"@"+d;
  const s=Math.floor((u.length-5)/2);
  return u.slice(0,s)+"*****"+u.slice(s+5)+"@"+d;
}
const looksEmail=v=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);
const show=v=>looksEmail(v)?maskEmail(v):v;

const toast=m=>{const t=document.createElement("div");t.className="toast";t.textContent=m;document.body.appendChild(t);setTimeout(()=>t.remove(),1600)};
const copy=async v=>{try{await navigator.clipboard.writeText(v);toast("Copied")}catch(e){toast("Copy not available")}};


const VK="vaultly_enc";         
const LEGACY_KEY="vaultly";      
const PBKDF2_ITER=600000;       
const te=new TextEncoder(), td=new TextDecoder();

function b64(u8){let s="";for(let i=0;i<u8.length;i+=0x8000)s+=String.fromCharCode.apply(null,u8.subarray(i,i+0x8000));return btoa(s)}
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));

async function deriveKey(password,salt,iter){
  const base=await crypto.subtle.importKey("raw",te.encode(password),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey(
    {name:"PBKDF2",salt,iterations:iter,hash:"SHA-256"},
    base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]
  );
}

let KEY=null, SALT=null, ACCOUNT="", ITER=PBKDF2_ITER, Q=Promise.resolve();

async function writeVault(){
  const iv=crypto.getRandomValues(new Uint8Array(12));      // new IV on EVERY save (never reuse with GCM)
  const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},KEY,te.encode(JSON.stringify(S.items)));
  localStorage.setItem(VK,JSON.stringify({v:1,email:ACCOUNT,iter:ITER,salt:b64(SALT),iv:b64(iv),ct:b64(new Uint8Array(ct))}));
}
const save=()=>{if(!KEY)return;Q=Q.then(writeVault).catch(()=>toast("Save failed"))};

async function unlockVault(email,password){
  const raw=localStorage.getItem(VK);
  if(raw){
    const r=JSON.parse(raw);
    if(r.email&&r.email!==email)return false;        
    const salt=unb64(r.salt), k=await deriveKey(password,salt,r.iter);
    try{
      const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(r.iv)},k,unb64(r.ct));
      S.items=JSON.parse(td.decode(pt));
      KEY=k;SALT=salt;ITER=r.iter;ACCOUNT=r.email||email;
      if(!r.email)await writeVault();   // upgrade an old record: store the email with it
      return true;
    }catch(e){return false}
  }
  ACCOUNT=email;
  SALT=crypto.getRandomValues(new Uint8Array(16));
  ITER=PBKDF2_ITER;
  KEY=await deriveKey(password,SALT,ITER);
  let old=[];
  try{const o=JSON.parse(localStorage.getItem(LEGACY_KEY));if(Array.isArray(o))old=o}catch(e){}
  S.items=old.length?old:[{id:1,type:"web",title:"github.com",user:email,pass:"Demo-Pass-9x!kQ2",used:"22 hours ago"}];
  await writeVault();
  localStorage.removeItem(LEGACY_KEY);   // wipe the old plaintext copy
  return true;
}
function lockVault(){KEY=null;SALT=null;ACCOUNT="";S.items=[];S.q="";Q=Promise.resolve()}

let S={items:[],tab:"all",view:"vault",q:""};

const loginMode=()=>localStorage.getItem(VK)?"signin":"create";
function setupLogin(){
  const create=loginMode()==="create";
  $("#ltitle").textContent=create?"Create your vault":"Sign in";
  $("#lsub").textContent=create
    ?"Choose an email and a strong password (10+ characters). Your vault is encrypted with this password and it cannot be recovered if you forget it."
    :"Enter your email and password to unlock your vault.";
  $("#lconfirmwrap").classList.toggle("hide",!create);
  $("#scanlbl").textContent=create?"Create vault":"Sign in";
  $("#lpass").autocomplete=create?"new-password":"current-password";
  $("#lpass").value="";$("#lpass2").value="";$("#lerr").textContent="";
  let em="";
  if(!create){try{em=JSON.parse(localStorage.getItem(VK)).email||""}catch(e){}}
  $("#lemail").value=em;
}
setupLogin();
$("#lform").onsubmit=async e=>{
  e.preventDefault();
  const err=m=>{$("#lerr").textContent=m};
  const create=loginMode()==="create";
  const email=$("#lemail").value.trim().toLowerCase(), pw=$("#lpass").value;
  if(!looksEmail(email))return err("Enter a valid email address");
  if(create){
    if(pw.length<10)return err("Use at least 10 characters");
    if(pw!==$("#lpass2").value)return err("Passwords don't match");
  }else if(!pw)return err("Enter your password");
  const btn=$("#scan");btn.disabled=true;err("");
  let ok=false;
  try{ok=await unlockVault(email,pw)}catch(x){}
  btn.disabled=false;
  $("#lpass").value="";$("#lpass2").value="";
  if(!ok)return err("Wrong email or password");
  $("#aemail").textContent=maskEmail(ACCOUNT);
  $("#login").classList.add("hide");$("#app").classList.remove("hide");
  S.tab="all";S.view="vault";render();
};
$("#logout").onclick=()=>{lockVault();$("#app").classList.add("hide");$("#login").classList.remove("hide");setupLogin()};
$("#q").oninput=e=>{S.q=e.target.value.toLowerCase();S.view="vault";render()};
document.addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key==="f"&&!$("#app").classList.contains("hide")){e.preventDefault();$("#q").focus()}});
document.querySelectorAll(".nav").forEach(b=>b.onclick=()=>{S.view=b.dataset.v;render()});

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

document.addEventListener("DOMContentLoaded",()=>{init();initModules()});