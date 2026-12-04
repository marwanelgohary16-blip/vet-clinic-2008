const courses = [
  {en:"Biology",ar:"الأحياء"},
  {en:"Anatomy And Embryology I",ar:"التشريح وعلم الأجنة ١"},
  {en:"General Histology",ar:"علم الأنسجة العام"},
  {en:"Biophysics",ar:"الفيزياء الحيوية"},
  {en:"Chemistry",ar:"الكيمياء"},
  {en:"Biostatistics",ar:"الإحصاء الحيوي"},
  {en:"Veterinary Terminology",ar:"المصطلحات البيطرية"},
  {en:"English Language I",ar:"اللغة الإنجليزية ١"},
  {en:"Pollutants And Environmental Management",ar:"الملوثات والإدارة البيئية"}
];
const enc = new TextEncoder();
const ttl = 12 * 60 * 60;
const wrap = value => Response.json(value, {headers: {"cache-control":"no-store"}});
const fail = (status, message) => { throw Object.assign(new Error(message), {status}); };
const hex = buffer => Array.from(new Uint8Array(buffer), b => b.toString(16).padStart(2,"0")).join("");
const uuid = () => crypto.randomUUID();
const hash = async value => hex(await crypto.subtle.digest("SHA-256", enc.encode(value)));
const sessionCookie = (value, maxAge) => "vet_session=" + value + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" + maxAge;
const equal = (a,b) => a.length === b.length && [...a].reduce((diff,c,i) => diff | (c.charCodeAt(0)^b.charCodeAt(i)),0) === 0;
async function derive(password, salt) {
  const base = await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},base,256));
}
function field(data, name, max=250) {
  const value = String(data.get(name) ?? "").trim();
  if (value.length > max) fail(400,"One of the fields is too long.");
  return value;
}
async function validatedFile(file, imageOnly=false) {
  if (!(file instanceof File) || !file.size || file.size > 15*1024*1024) fail(400,"Choose a file up to 15 MB.");
  const bytes = new Uint8Array(await file.slice(0,12).arrayBuffer());
  const signature = hex(bytes);
  const types = [["89504e470d0a1a0a","image/png"],["ffd8ff","image/jpeg"]];
  if (!imageOnly) types.push(["255044462d","application/pdf"]);
  const type = types.find(([prefix])=>signature.startsWith(prefix))?.[1];
  if (!type) fail(400,imageOnly ? "Use a PNG or JPEG image." : "Use a PDF, PNG, or JPEG file.");
  return type;
}
async function api(request, env, url, ctx) {
  const path = url.pathname;
  const method = request.method;
  const db = env.DB;
  const bucket = env.BUCKET;
  if (!db || !bucket) fail(503,"Site storage is unavailable.");
  const sql = (query,...params) => db.prepare(query).bind(...params);
  const rows = async (query,...params) => (await sql(query,...params).all()).results;
  const localPasswordMode = env.ADMIN_AUTH_MODE === "local-password";
  const passwordMode = localPasswordMode || env.ADMIN_AUTH_MODE === "password";
  const passwordAllowedHere = !localPasswordMode || (url.protocol === "http:" && url.hostname === "localhost");
  const minimumPasswordLength = localPasswordMode ? 12 : 24;
  const ownerSecret = passwordAllowedHere && typeof env.ADMIN_PASSWORD === "string" &&
    env.ADMIN_PASSWORD.length >= minimumPasswordLength && env.ADMIN_PASSWORD.length <= 128
    ? env.ADMIN_PASSWORD : null;
  const identity = passwordMode ? null : request.headers.get("oai-authenticated-user-id");
  const bearer = request.headers.get("cookie")?.match(/(?:^|; )vet_session=([^;]+)/)?.[1];
  const now = Math.floor(Date.now()/1000);
  const owner = passwordMode ? null : await sql("SELECT * FROM owner WHERE id=1").first();
  const sessionKey = session => hash(passwordMode ? JSON.stringify([ownerSecret, session]) : session);
  const token = bearer && await sessionKey(bearer);
  const authorizedIdentity = passwordMode ? Boolean(ownerSecret) : Boolean(identity && owner?.identity === identity);
  const admin = Boolean(authorizedIdentity && token &&
    await sql("SELECT token FROM sessions WHERE token=? AND expires>?",token,now).first());
  if (method !== "GET" && (method !== "POST" || request.headers.get("origin") !== url.origin)) fail(403,"Request denied.");
  if (path === "/api/state" && method === "GET") {
    const lectures = await rows(admin?"SELECT * FROM lectures ORDER BY kind,position,title":"SELECT * FROM lectures WHERE published=1 ORDER BY kind,position,title");
    const resources = await rows("SELECT r.* FROM resources r JOIN lectures l ON l.id=r.lecture WHERE l.published=1 OR ?=1", Number(admin));
    const questions = admin ? await rows("SELECT * FROM questions") : [];
    const counts = await rows("SELECT q.lecture,COUNT(*) AS total FROM questions q JOIN lectures l ON l.id=q.lecture WHERE l.published=1 OR ?=1 GROUP BY q.lecture",Number(admin));
    return wrap({lectures, resources, questions, counts, admin, setup:!passwordMode && !owner && !!identity,
      signedIn:passwordMode ? Boolean(ownerSecret) : Boolean(identity), passwordMode});
  }
  if (path === "/api/login" && method === "POST") {
    if (passwordMode && !ownerSecret) fail(503,"The administrator password has not been configured.");
    if (!passwordMode && (!identity || (owner && owner.identity!==identity))) fail(403,"Sign in with the owner's ChatGPT account.");
    const data = await request.formData();
    const password = String(data.get("password")??"");
    if (password.length < 12 || password.length > 128) fail(400,"Use a password between 12 and 128 characters.");
    if (passwordMode) {
      if (!equal(await hash(password), await hash(ownerSecret))) fail(401,"Incorrect password.");
    } else if (owner) {
      if (!equal(await derive(password,owner.salt),owner.password_hash)) fail(401,"Incorrect password.");
    } else {
      const salt = uuid();
      const result = await sql("INSERT OR IGNORE INTO owner VALUES(1,?,?,?)",identity,salt,await derive(password,salt)).run();
      if (result.meta.changes !== 1) fail(409,"The owner account was already set up.");
    }
    const session = uuid()+uuid();
    await db.batch([sql("DELETE FROM sessions WHERE expires<=?",now),sql("INSERT INTO sessions VALUES(?,?)",await sessionKey(session),now+ttl)]);
    return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":sessionCookie(session,ttl)}});
  }
  if (path === "/api/logout" && method === "POST") {
    if (admin) await sql("DELETE FROM sessions WHERE token=?",token).run();
    return new Response("{}",{headers:{"content-type":"application/json","set-cookie":sessionCookie("",0)}});
  }
  if (path.startsWith("/api/file/") && method === "GET") {
    const id = path.split("/").at(-1);
    const resource = await sql("SELECT r.mime,r.title FROM resources r JOIN lectures l ON l.id=r.lecture WHERE r.id=? AND (l.published=1 OR ?=1)",id,Number(admin)).first();
    const question = resource ? null : await sql("SELECT q.image_type AS mime FROM questions q JOIN lectures l ON l.id=q.lecture WHERE q.id=? AND (l.published=1 OR ?=1)",id,Number(admin)).first();
    const mime = resource?.mime ?? question?.mime;
    const object = mime && await bucket.get(id);
    if (!object) fail(404,"File not found.");
    return new Response(object.body,{headers:{"content-type":mime,"x-content-type-options":"nosniff","cache-control":"private, no-store","content-disposition":"inline"}});
  }
  if (path === "/api/quiz" && method === "POST") {
    const data = await request.json();
    const subject = Number(data.subject);
    const ids = [...new Set(Array.isArray(data.lectures) ? data.lectures : [])];
    if (!courses[subject] || !ids.length || ids.some(id=>typeof id!=="string" || id.length!==36)) fail(400,"Choose at least one lecture or section.");
    const questions = await rows("SELECT q.* FROM questions q JOIN lectures l ON l.id=q.lecture WHERE l.subject=? AND l.published=1 AND l.id IN (SELECT value FROM json_each(?)) ORDER BY RANDOM()",subject,JSON.stringify(ids));
    if (!questions.length) fail(404,"There are no questions in the selected lectures or sections yet.");
    const content = questions.map(q=>({...q,options:JSON.parse(q.options)}));
    const attempt = uuid();
    await db.batch([sql("DELETE FROM attempts WHERE expires<=?",now),sql("INSERT INTO attempts VALUES(?,?,?)",attempt,JSON.stringify(content),now+7200)]);
    return wrap({attempt,questions:content.map(({id,prompt,options,image_type})=>({id,prompt,options,image_type}))});
  }
  if (path === "/api/grade" && method === "POST") {
    const {attempt,answers} = await request.json();
    const record = await sql("SELECT content FROM attempts WHERE id=? AND expires>?",String(attempt),now).first();
    if (!record) fail(404,"This attempt has expired.");
    const questions = JSON.parse(record.content);
    const results = questions.map(q=>({...q, selected:Number.isInteger(answers?.[q.id])?answers[q.id]:null}));
    return wrap({results,score:results.filter(q=>q.answer===q.selected).length});
  }
  if (!path.startsWith("/api/admin/") || method !== "POST") fail(404,"Page not found.");
  if (!admin) fail(403,"Administrator sign-in required.");
  if (Number(request.headers.get("content-length"))>16*1024*1024) fail(413,"File too large.");
  const data = await request.formData();
  const id = field(data,"id");
  if (path === "/api/admin/lecture") {
    const subject = Number(data.get("subject"));
    const title = field(data,"title");
    const position = Number(data.get("position"));
    if (!courses[subject] || !title || !Number.isInteger(position) || position<1 || position>999) fail(400,"Enter a title and a lecture number from 1 to 999.");
    const published = data.has("published")?1:0;
    const kind = field(data,"kind") || "lecture";
    if (kind !== "lecture" && kind !== "section") fail(400,"Choose lecture or section.");
    if (id) await sql("UPDATE lectures SET title=?,position=?,published=?,kind=? WHERE id=? AND subject=?",title,position,published,kind,id,subject).run();
    else await sql("INSERT INTO lectures (id,subject,title,position,published,kind) VALUES(?,?,?,?,?,?)",uuid(),subject,title,position,published,kind).run();
    return wrap({ok:true});
  }
  if (path === "/api/admin/delete") {
    const type = field(data,"type");
    if (type==="lecture") {
      const refs=await rows("SELECT id FROM resources WHERE lecture=? UNION ALL SELECT id FROM questions WHERE lecture=? AND image_type IS NOT NULL",id,id);
      await db.batch([sql("DELETE FROM resources WHERE lecture=?",id),sql("DELETE FROM questions WHERE lecture=?",id),sql("DELETE FROM lectures WHERE id=?",id)]);
      ctx.waitUntil(Promise.allSettled(refs.map(row=>bucket.delete(row.id))));
    } else if (type==="resource" || type==="question") {
      await (type==="resource"?sql("DELETE FROM resources WHERE id=?",id):sql("DELETE FROM questions WHERE id=?",id)).run();
      ctx.waitUntil(bucket.delete(id));
    } else fail(400,"Invalid item.");
    return wrap({ok:true});
  }
  const lecture = field(data,"lecture");
  if (!await sql("SELECT id FROM lectures WHERE id=?",lecture).first()) fail(404,"Lecture not found.");
  if (path === "/api/admin/resource") {
    const section=Number(data.get("section"));
    const title=field(data,"title");
    const file=data.get("file");
    if (![0,1,2].includes(section) || !title) fail(400,"Add a file title and section.");
    const mime=await validatedFile(file);
    const key=uuid();
    await bucket.put(key,file.stream());
    try { await sql("INSERT INTO resources VALUES(?,?,?,?,?)",key,lecture,section,title,mime).run(); }
    catch (error) { await bucket.delete(key); throw error; }
    return wrap({ok:true});
  }
  if (path === "/api/admin/question") {
    const prompt=field(data,"prompt",1500), explanation=field(data,"explanation",2000);
    const options=[0,1,2,3].map(i=>field(data,"opt"+i,500));
    const answer=Number(data.get("answer"));
    if (!prompt || options.some(opt=>!opt) || new Set(options).size!==4 || ![0,1,2,3].includes(answer)) fail(400,"Enter a question, four distinct options and the correct answer.");
    const file=data.get("image");
    const previous=id && await sql("SELECT image_type FROM questions WHERE id=? AND lecture=?",id,lecture).first();
    if (id && !previous) fail(404,"Question not found.");
    const image=file?.size?await validatedFile(file,true):previous?.image_type??null;
    const key=id||uuid();
    if (file?.size) await bucket.put(key,file.stream());
    try {
      if (id) await sql("UPDATE questions SET prompt=?,options=?,answer=?,explanation=?,image_type=? WHERE id=?",prompt,JSON.stringify(options),answer,explanation,image,key).run();
      else await sql("INSERT INTO questions VALUES(?,?,?,?,?,?,?)",key,lecture,prompt,JSON.stringify(options),answer,explanation,image).run();
    } catch (error) { if (!id && image) await bucket.delete(key); throw error; }
    return wrap({ok:true});
  }
  fail(404,"Page not found.");
}

export default {async fetch(request,env,ctx) {
  const url=new URL(request.url);
  try {
    if (url.pathname.startsWith("/api/")) return await api(request,env,url,ctx);
    if (request.method!=="GET") return new Response(null,{status:405});
    const icon = /^\/icons\/([0-9])\.webp$/.exec(url.pathname);
    if (icon) {
      const bytes=Uint8Array.from(atob(iconPayloads[Number(icon[1])]),c=>c.charCodeAt(0));
      return new Response(bytes,{headers:{"content-type":"image/webp","cache-control":"public, max-age=3600","x-content-type-options":"nosniff"}});
    }
    if (url.pathname==="/app.js") return new Response(client,{headers:{"content-type":"text/javascript; charset=utf-8","x-content-type-options":"nosniff"}});
    if (url.pathname==="/style.css") return new Response(css,{headers:{"content-type":"text/css; charset=utf-8","x-content-type-options":"nosniff"}});
    return new Response(page,{headers:{"content-type":"text/html; charset=utf-8","content-security-policy":"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'","referrer-policy":"strict-origin-when-cross-origin"}});
  } catch (error) {
    if (!error.status) console.error(error.message);
    return Response.json({error:error.status?error.message:"Please try again in a moment."},{status:error.status||500});
  }
}};
const page = `<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#101c1a"><title>Vet Clinic</title><link rel="stylesheet" href="/style.css"><script src="/app.js" defer></script></head><body><div id="site"></div><div id="toast" role="status"></div><noscript>Enable JavaScript to use Vet Clinic.</noscript></body></html>`;
const css = `
:root{color-scheme:dark;--bg:#0e1716;--panel:#142321;--surface:#182d28;--ink:#f0f6ee;--muted:#a6bcb2;--line:#2b443c;--accent:#a7dcc5;--on-accent:#10241c;--mist:#8fceb2;--hero:#19352c}
:root[data-theme=day]{color-scheme:light;--bg:#e8ede7;--panel:#f7f9f3;--surface:#dfeae0;--ink:#142b24;--muted:#485f55;--line:#bacdc2;--accent:#245b49;--on-accent:#fff;--mist:#acf0d0;--hero:#214b3c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,Arial,sans-serif}a{color:inherit;text-decoration:none}button,input,select,textarea{font:inherit}button,.action{cursor:pointer}button:disabled{cursor:wait;opacity:.6}:focus-visible{outline:3px solid var(--accent);outline-offset:4px}.shell{max-width:1192px;margin:auto;padding-inline:28px}header{border-bottom:1px solid var(--line);background:var(--bg)}.nav{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:74px}.brand{display:flex;align-items:center;gap:10px;font-size:22px;letter-spacing:-.7px;font-weight:800;white-space:nowrap}.controls,.social,.section-head,.crumbs,.row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.control,.button,.social a{display:inline-flex;justify-content:center;align-items:center;gap:8px;padding:8px 13px;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:8px;font-size:14px;font-weight:650;min-height:42px}.button.primary{background:var(--accent);color:var(--on-accent);border-color:transparent}.control:hover,.button:hover,.social a:hover{border-color:var(--accent)}main{min-height:66vh;padding-block:30px 52px}.hero{color:#f1faf3;position:relative;overflow:hidden;background:radial-gradient(ellipse at 15% 0%,#3b6a53 0%,transparent 64%),linear-gradient(115deg,#142720,var(--hero));border:1px solid #3c6352;border-radius:20px;padding:48px 42px;min-height:258px;display:flex;align-items:center;isolation:isolate}.hero h1{font-size:clamp(40px,6vw,76px);line-height:1;margin:0 0 14px;letter-spacing:-.06em}.hero p{max-width:460px;color:#d0e6d8;margin:0;font-size:clamp(16px,2vw,20px)}.hero-art{position:absolute;width:340px;height:340px;inset-inline-end:38px;top:50%;transform:translateY(-50%);z-index:-1;display:grid;place-items:center}.orbit,.orbit:before,.orbit:after{position:absolute;inset:10px;border:1px solid #a3cfb64b;border-radius:50%;content:""}.orbit:before{inset:26px}.orbit:after{inset:50px;border-style:dashed}.cross{position:absolute;color:#a7dbc0;font-size:210px;line-height:1;opacity:.19}.paw{width:105px;height:125px;position:relative;transform:rotate(-21deg);filter:drop-shadow(0 9px 22px #0a3024);opacity:.86}.paw i{position:absolute;background:linear-gradient(135deg,#d1f0da,#75a58a);border-radius:50%;width:23px;height:33px}.paw i:nth-child(1){left:4px;top:34px;transform:rotate(-25deg)}.paw i:nth-child(2){left:28px;top:13px;transform:rotate(-10deg)}.paw i:nth-child(3){left:57px;top:13px;transform:rotate(12deg)}.paw i:nth-child(4){left:80px;top:34px;transform:rotate(28deg)}.paw b{position:absolute;bottom:14px;left:20px;width:70px;height:53px;border-radius:55% 55% 35% 35%;background:linear-gradient(135deg,#d1f0da,#75a58a)}.section-head{justify-content:space-between;margin:28px 0 15px}h2,h3,p{margin-block-start:0}.section-head h2{margin:0;font-size:25px}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px}.card{display:flex;align-items:center;gap:14px;min-height:94px;background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:17px;transition:background .18s,border .18s}.card:hover{background:var(--surface);border-color:var(--accent)}.course-title{font-size:16px;font-weight:730;text-align:start;line-height:1.35;flex:1}.glyph{display:grid;place-items:center;flex:0 0 43px;height:43px;border-radius:10px;background:var(--surface);border:1px solid var(--line);color:var(--accent);font-size:22px}.chev{color:var(--muted);font-size:25px}html[dir=rtl] .chev{transform:scaleX(-1)}footer{border-top:1px solid var(--line)}.foot{display:flex;align-items:center;justify-content:space-between;gap:18px;min-height:106px;padding-block:18px}.foot small{color:var(--muted);display:block}.foot strong{font-size:24px}.crumbs{font-size:14px;color:var(--muted);margin-bottom:20px}.crumbs a:hover{text-decoration:underline}.title{font-size:clamp(29px,5vw,51px);line-height:1.18;margin:0 0 20px;letter-spacing:-.03em}.panel,.empty,.quiz-question{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:20px;margin-bottom:14px}.empty{padding-block:34px;color:var(--muted)}.lecture-tabs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin-bottom:14px}.lecture-tabs .button[aria-current]{background:var(--accent);color:var(--on-accent)}.stack{display:grid;gap:12px}.stack .card{min-height:65px}.muted,.help{color:var(--muted)}label{display:grid;gap:5px}input:not([type=checkbox]):not([type=radio]),select,textarea{width:100%;padding:9px 11px;border:1px solid var(--line);border-radius:8px;color:var(--ink);background:var(--bg)}input[type=checkbox],input[type=radio]{accent-color:var(--accent);width:20px;height:20px}.tick{display:flex;align-items:center;gap:8px;padding:8px;border-radius:8px}.tick:hover{background:var(--surface)}.form{display:grid;gap:12px}.form .button{justify-self:start}.compact{max-width:650px}.question-image{display:block;max-width:100%;max-height:480px;object-fit:contain;margin:10px auto;border-radius:8px}.file-body{width:100%;height:min(72vh,780px);border:0;border-radius:10px}.admin-item{border-top:1px solid var(--line);padding-block:12px}.danger{color:#f6afa3}.result-correct{border-inline-start:4px solid #72bb95}.result-wrong{border-inline-start:4px solid #db947b}.badge{font-size:14px;color:var(--muted)}#toast:not(:empty){position:fixed;z-index:5;bottom:18px;inset-inline-start:18px;max-width:calc(100% - 36px);padding:12px 16px;border-radius:10px;background:var(--ink);color:var(--bg);box-shadow:0 8px 30px #0004}
.nav,.controls{direction:ltr}.nav .controls{flex-wrap:nowrap;margin-left:auto}.brand-icon,.subject-icon{display:block;flex:none;object-fit:contain;border-radius:10px;border:1px solid #507769}.brand-icon{width:43px;height:43px}.subject-card{gap:10px}.subject-arrow{font-size:22px;line-height:1;color:var(--accent);flex:none}.course-head .title{margin:0}.course-group{margin-block:28px}.course-group h2{font-size:22px;margin-bottom:10px}.quiz-sources{min-inline-size:0;margin:0;border:1px solid var(--line);border-radius:10px;padding:8px 12px}.quiz-sources legend{padding-inline:5px;color:var(--muted)}.quiz-sources .badge{margin-inline-start:auto;white-space:nowrap}.tick:has(input:disabled){opacity:.6}.controls .control{min-inline-size:68px}.section-head>.button{min-inline-size:140px}
@media(max-width:760px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.shell{padding-inline:17px}.nav{min-height:67px;flex-wrap:wrap;padding-block:9px}.hero{min-height:215px;padding:30px 22px}.hero-art{inset-inline-end:-100px;opacity:.55}.hero p{max-width:72%}.lecture-tabs{grid-template-columns:repeat(2,minmax(0,1fr))}.foot{flex-wrap:wrap}.social{gap:7px}}
@media(max-width:430px){.grid{grid-template-columns:1fr}.card{min-height:72px}.controls{gap:5px}.controls .control{padding-inline:7px;min-inline-size:58px}.brand{font-size:19px;gap:6px}.brand-icon{width:35px;height:35px}.hero h1{font-size:48px}}
`;
function application(courses, previewIcons) {
  const readPreference=key=>{try {return localStorage.getItem(key);} catch {return null;}};
  const writePreference=(key,value)=>{try {localStorage.setItem(key,value);} catch {}};
  const iconSrc=index=>previewIcons?.[index]??"/icons/"+index+".webp";
  let language=readPreference("vet-language")==="ar"?"ar":"en";
  let theme=readPreference("vet-theme")==="day"?"day":"night";
  let state={lectures:[],resources:[],questions:[],counts:[]};
  let quiz=null, result=null, noticeTimer, storageError=false;
  const root=document.querySelector("#site");
  const t=(ar,en)=>language==="ar"?ar:en;
  const courseName=index=>courses[index][language];
  const esc=value=>String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const sectionNames=()=>[t("المحاضرة الأساسية","Lecture files"),t("السكشن العملي","Practical section"),t("المخططات والخرائط","Diagrams & mind maps"),t("الأسئلة","Questions")];
  const groupType=kind=>kind==="section"?t("سكشن","Section"):t("محاضرة","Lecture");
  const lectureName=l=>groupType(l.kind)+" "+l.position+(l.title?" · "+l.title:"");
  const questionCount=id=>state.counts.find(q=>q.lecture===id)?.total||0;
  const groupTitle=kind=>kind==="section"?t("السكاشن","Sections"):t("المحاضرات","Lectures");
  const types=["lecture","section"];
  const empty=(ar,en)=>'<div class="empty">'+t(ar,en)+'</div>';
  const button=(label,href,primary=false)=>'<a class="button '+(primary?"primary":"")+'" href="'+href+'">'+label+'</a>';
  const courseLink=i=>"#/course/"+i;
  const paths=()=>location.hash.replace(/^#\/?/,"").split("/");
  const title=s=>'<h1 class="title">'+esc(s)+'</h1>';
  const hideQuiz=()=>{quiz=null;result=null;};
  async function request(path,body) {
    const json=body && !(body instanceof FormData);
    const response=await fetch(path,body?{method:"POST",body:json?JSON.stringify(body):body,headers:json?{"Content-Type":"application/json"}:{}}:undefined);
    const data=await response.json();
    if (!response.ok) throw new Error(data.error || "Request failed");
    return data;
  }
  async function refresh() {
    if (previewIcons) return;
    try {state=await request("/api/state");storageError=false;}
    catch {storageError=true;}
  }
  function toast(message) {
    const node=document.querySelector("#toast");
    node.textContent=message;
    clearTimeout(noticeTimer);
    noticeTimer=setTimeout(()=>node.textContent="",6500);
  }
  function crumbs(sub,lecture) {
    return '<div class="crumbs"><a href="#/">'+t("المواد","Subjects")+'</a>'+(sub!==undefined?' <span>/</span> <a href="'+courseLink(sub)+'" dir="ltr">'+esc(courseName(sub))+'</a>':'')+(lecture?' <span>/</span> <span>'+esc(lectureName(lecture))+'</span>':'')+'</div>';
  }
  function home() {
    return '<section class="hero"><div><h1 dir="ltr">Vet Clinic</h1><p><bdi>“'+t("وراء كل رعايةٍ أفضل، فهمٌ أعمق.","Better care begins with deeper understanding.")+'”</bdi></p></div><div class="hero-art" aria-hidden="true"><span class="orbit"></span><span class="cross">+</span><span class="paw"><i></i><i></i><i></i><i></i><b></b></span></div></section><div class="section-head"><h2>'+t("مواد الفرقة الأولى","First-year subjects")+'</h2></div><div class="grid">'+courses.map((_,i)=>'<a class="card subject-card" dir="ltr" href="'+courseLink(i)+'"><img class="subject-icon" src="'+iconSrc(i+1)+'" width="47" height="47" alt=""><span class="subject-arrow" aria-hidden="true">›</span><span class="course-title" dir="ltr">'+esc(courseName(i))+'</span></a>').join("")+'</div>';
  }
  function course(sub) {
    const items=state.lectures.filter(l=>l.subject===sub&&l.published);
    const sections=types.map(kind=>{
      const matches=items.filter(l=>l.kind===kind);
      const list=matches.length?'<div class="stack">'+matches.map(l=>
        '<a class="card" href="#/lecture/'+l.id+'/0"><span class="glyph">'+l.position+'</span><b>'+esc(lectureName(l))+'</b></a>').join("")+'</div>':
        empty("لسه مفيش محتوى منشور في القسم ده.","Nothing published in this section yet.");
      return '<section class="course-group"><h2>'+groupTitle(kind)+'</h2>'+list+'</section>';
    }).join("");
    return crumbs(sub)+'<div class="section-head course-head">'+title(courseName(sub))+button(t("كوّن اختبار","Build a Quiz"),"#/quizzes/"+sub,true)+'</div>'+sections;
  }
  function lectureView(l,section) {
    const entries=state.resources.filter(r=>r.lecture===l.id&&r.section===section);
    const count=questionCount(l.id);
    const content=section===3?(count?'<div class="panel">'+button(t("ابدأ الاختبار","Start Quiz"),"#/quizzes/"+l.subject+"/"+l.id,true)+'</div>':empty("لسه مفيش أسئلة للمحاضرة دي.","No questions have been added to this lecture yet.")):
    (entries.length?'<div class="stack">'+entries.map(r=>'<a class="card" href="#/file/'+r.id+'"><span class="glyph">'+(r.mime==="application/pdf"?"▤":"▪")+'</span><b>'+esc(r.title)+'</b></a>').join("")+'</div>':empty("لسه مفيش ملفات في القسم ده.","No files have been added to this section yet."));
    return crumbs(l.subject,l)+title(lectureName(l))+'<nav class="lecture-tabs">'+sectionNames().map((name,i)=>'<a class="button" '+(i===section?'aria-current="page"':'')+' href="#/lecture/'+l.id+'/'+i+'">'+name+'</a>').join("")+'</nav>'+content;
  }
  function quizzes(sub,chosen) {
    if (result) return title(t("نتيجة الاختبار","Quiz results"))+'<div class="panel"><h2>'+result.score+" / "+result.results.length+'</h2>'+button(t("اختبار جديد","New quiz"),"#/quizzes/"+sub+(chosen?"/"+chosen:""),true)+'</div>'+result.results.map(q=>'<article class="quiz-question '+(q.answer===q.selected?"result-correct":"result-wrong")+'"><h3>'+esc(q.prompt)+'</h3><p>'+t("إجابتك","Your answer")+" · "+esc(q.options[q.selected]??t("بدون إجابة","Unanswered"))+'</p><p>'+t("الإجابة الصحيحة","Correct answer")+" · "+esc(q.options[q.answer])+'</p>'+(q.explanation?'<p class="muted">'+esc(q.explanation)+'</p>':'')+'</article>').join("");
    if (quiz) return title(t("الاختبار","Quiz"))+'<form id="answers">'+quiz.questions.map((q,i)=>'<fieldset class="quiz-question"><legend>'+t("سؤال ","Question ")+(i+1)+'</legend><h3>'+esc(q.prompt)+'</h3>'+(q.image_type?'<img class="question-image" src="/api/file/'+q.id+'" alt="'+t("صورة السؤال","Question image")+'">':'')+q.options.map((op,j)=>'<label class="tick"><input type="radio" name="'+q.id+'" value="'+j+'">'+esc(op)+'</label>').join("")+'</fieldset>').join("")+'<button class="button primary">'+t("سلّم الاختبار","Submit quiz")+'</button></form>';
    const items=state.lectures.filter(l=>l.subject===sub&&l.published);
    const current=items.find(l=>l.id===chosen);
    const heading=crumbs(sub,current)+title(current?lectureName(current):t("كوّن اختبار","Build a Quiz"));
    const submit='<button class="button primary">'+t("ابدأ الاختبار","Start Quiz")+'</button>';
    const form='<form id="quiz-setup" class="panel compact form"><input type="hidden" name="subject" value="'+sub+'">';
    if (chosen) {
      if (!current || !questionCount(chosen)) return heading+empty("لسه مفيش أسئلة متاحة.","No questions are available yet.");
      return heading+form+'<input type="hidden" name="lecture" value="'+current.id+'"><p>'+questionCount(current.id)+' '+t("سؤال","questions")+'</p>'+submit+'</form>';
    }
    const available=items.some(l=>questionCount(l.id));
    const choices=types.map(kind=>{
      const matches=items.filter(l=>l.kind===kind);
      if (!matches.length) return "";
      return '<fieldset class="quiz-sources"><legend>'+groupTitle(kind)+'</legend>'+matches.map(l=>{
        const count=questionCount(l.id);
        return '<label class="tick"><input type="checkbox" name="lecture" value="'+l.id+'" '+(count?"":"disabled")+'><span>'+esc(lectureName(l))+'</span><span class="badge">'+count+' '+t("سؤال","questions")+'</span></label>';
      }).join("")+'</fieldset>';
    }).join("");
    return heading+form+(available?'<label class="tick"><input type="checkbox" id="select-all">'+t("اختيار الكل","Select All")+'</label>':"")+choices+
      (available?submit:empty("لسه مفيش أسئلة منشورة في المادة دي.","No questions have been published in this subject yet."))+'</form>';
  }
  function deleteForm(id,type) {
    return '<form data-api="delete" data-delete><input type="hidden" name="id" value="'+id+'"><input type="hidden" name="type" value="'+type+'"><button class="button danger">'+t("حذف","Delete")+'</button></form>';
  }
  function lectureForm(sub,l) {
    return '<form class="form" data-api="lecture"><input type="hidden" name="subject" value="'+sub+'"><input type="hidden" name="id" value="'+(l?.id||"")+'"><label>'+t("النوع","Type")+'<select name="kind">'+types.map(kind=>'<option value="'+kind+'" '+(l?.kind===kind?"selected":"")+'>'+groupType(kind)+'</option>').join("")+'</select></label><label>'+t("العنوان","Title")+'<input name="title" maxlength="250" required value="'+esc(l?.title)+'"></label><label>'+t("الرقم","Number")+'<input name="position" type="number" min="1" max="999" required value="'+(l?.position??"")+'"></label><label class="tick"><input type="checkbox" name="published" '+(l?.published?"checked":"")+'>'+t("ظاهرة للطلاب","Visible to students")+'</label><button class="button primary">'+(l?t("حفظ التعديلات","Save changes"):t("إضافة","Add"))+'</button></form>';
  }
  function questionForm(l,q) {
    const opts=q?JSON.parse(q.options):[];
    return '<form class="form" data-api="question"><input type="hidden" name="lecture" value="'+l.id+'"><input type="hidden" name="id" value="'+(q?.id||"")+'"><label>'+t("السؤال","Question")+'<textarea name="prompt" required maxlength="1500">'+esc(q?.prompt)+'</textarea></label>'+[0,1,2,3].map(i=>'<label>'+t("اختيار ","Option ")+(i+1)+'<input name="opt'+i+'" maxlength="500" required value="'+esc(opts[i])+'"></label>').join("")+'<label>'+t("رقم الإجابة الصحيحة","Correct option")+'<select name="answer">'+[0,1,2,3].map(i=>'<option value="'+i+'" '+(q?.answer===i?"selected":"")+'>'+(i+1)+'</option>').join("")+'</select></label><label>'+t("شرح الإجابة","Explanation")+'<textarea name="explanation" maxlength="2000">'+esc(q?.explanation)+'</textarea></label><label>'+t("صورة اختيارية للسؤال","Optional question image")+'<input name="image" type="file" accept="image/png,image/jpeg"></label><button class="button primary">'+t("حفظ السؤال","Save question")+'</button></form>';
  }
  function admin(sub,id) {
    const heading=crumbs()+title(t("لوحة الإدارة","Administration"));
    if (previewIcons) return heading+'<div class="panel compact"><p>'+t("شغّل الموقع بملف تشغيل الموقع.cmd، وبعدها افتح لوحة الإدارة المحلية.","Start the site with تشغيل الموقع.cmd, then open the local administration page.")+'</p>'+button(t("افتح لوحة الإدارة المحلية","Open local administration"),"http://localhost:8787/#/admin",true)+'</div>';
    if (storageError) return heading+empty("لوحة الإدارة غير متاحة مؤقتًا.","Administration is temporarily unavailable.");
    if (state.passwordMode && !state.signedIn) return heading+empty("اضبط كلمة مرور الإدارة في إعدادات الخادم.","Configure the administrator password in the server settings.");
    if (!state.signedIn) return heading+'<div class="panel">'+button(t("تسجيل الدخول بحساب ChatGPT","Sign in with ChatGPT"),"/signin-with-chatgpt?return_to=%2F%23%2Fadmin",true)+'</div>';
    if (!state.admin) return heading+'<form id="login" class="panel compact form"><h2>'+(state.setup?t("إعداد حساب المالك","Set up the owner account"):t("دخول المالك","Owner sign-in"))+'</h2><label>'+t("كلمة السر","Password")+'<input type="password" name="password" minlength="12" maxlength="128" required autocomplete="'+(state.setup?"new-password":"current-password")+'"></label><p class="help">'+t("١٢ حرفًا على الأقل.","At least 12 characters.")+'</p><button class="button primary">'+(state.setup?t("تعيين كلمة السر","Set password"):t("دخول","Sign in"))+'</button></form>';
    const l=state.lectures.find(l=>l.id===id&&l.subject===sub);
    const intro='<div class="panel compact"><details><summary>'+t("إزاي أضيف محتوى؟","How do I add content?")+'</summary><p>'+t("اختار المادة، وحدد النوع «محاضرة» أو «سكشن»، وأضف العنوان والرقم. افتح العنصر من القائمة وارفع الملفات وأضف الأسئلة. لما تجهز فعّل «ظاهرة للطلاب» واحفظ.","Choose a subject and select Lecture or Section. Enter a title and number, then open it to upload files and add questions. When ready, check “Visible to students” and save.")+'</p></details></div>';
    const select='<label class="compact">'+t("المادة","Subject")+'<select id="admin-course"><option value="">'+t("اختار مادة","Choose a subject")+'</option>'+courses.map((_,i)=>'<option value="'+i+'" '+(i===sub?"selected":"")+'>'+esc(courseName(i))+'</option>').join("")+'</select></label>';
    const settings='<div class="section-head">'+select+'<button id="logout" class="button">'+t("خروج من الإدارة","Sign out of admin")+'</button></div>';
    if (sub===undefined) return heading+settings+intro;
    if (!l) {
      return heading+settings+intro+'<div class="panel compact"><h2>'+t("محاضرة أو سكشن جديد","New lecture or section")+'</h2>'+lectureForm(sub)+'</div><div class="stack">'+state.lectures.filter(l=>l.subject===sub).map(l=>'<a class="card" href="#/admin/'+sub+'/'+l.id+'"><b>'+esc(lectureName(l))+'</b><span class="badge">'+(l.published?t("منشورة","Published"):t("مسودة","Draft"))+'</span></a>').join("")+'</div>';
    }
    const files=state.resources.filter(r=>r.lecture===l.id);
    const questions=state.questions.filter(q=>q.lecture===l.id);
    const fileForm='<form class="form" data-api="resource"><input type="hidden" name="lecture" value="'+l.id+'"><label>'+t("القسم","Section")+'<select name="section">'+sectionNames().slice(0,3).map((name,i)=>'<option value="'+i+'">'+name+'</option>').join("")+'</select></label><label>'+t("اسم الملف","File title")+'<input name="title" required maxlength="250"></label><label>PDF / PNG / JPEG<input name="file" type="file" accept="application/pdf,image/png,image/jpeg" required></label><span class="help">'+t("حد أقصى ١٥ ميجابايت.","Maximum 15 MB.")+'</span><button class="button primary">'+t("رفع الملف","Upload file")+'</button></form>';
    return heading+settings+button(t("المحاضرات والسكاشن","Lectures and sections"),"#/admin/"+sub)+'<div class="section-head"><h2>'+esc(lectureName(l))+'</h2>'+(l.published?button(t("عرض صفحة المحاضرة","View lecture"),"#/lecture/"+l.id+"/0"):"")+'</div><div class="panel compact">'+lectureForm(sub,l)+'<div class="admin-item">'+deleteForm(l.id,"lecture")+'</div></div><div class="panel compact"><h2>'+t("الملفات","Files")+'</h2>'+fileForm+files.map(r=>'<div class="admin-item row"><a href="/api/file/'+r.id+'" target="_blank" rel="noopener">'+esc(r.title)+'</a><span class="badge">'+sectionNames()[r.section]+'</span>'+deleteForm(r.id,"resource")+'</div>').join("")+'</div><div class="panel compact"><h2>'+t("بنك الأسئلة","Question bank")+'</h2><details><summary>'+t("إضافة سؤال","Add a question")+'</summary>'+questionForm(l)+'</details>'+questions.map(q=>'<details class="admin-item"><summary>'+esc(q.prompt)+'</summary>'+questionForm(l,q)+deleteForm(q.id,"question")+'</details>').join("")+'</div>';
  }
  function render() {
    const [view,a,b]=paths();
    const index=/^[0-8]$/.test(a)?Number(a):undefined;
    document.documentElement.lang=language;
    document.documentElement.dataset.theme=theme;
    let body;
    if(view==="course"&&index!==undefined) body=course(index);
    else if(view==="lecture") {
      const l=state.lectures.find(l=>l.id===a&&l.published);
      body=l?lectureView(l,/^[0-3]$/.test(b)?Number(b):0):empty("المحاضرة غير متاحة.","This lecture is unavailable.");
    } else if(view==="file") {
      const r=state.resources.find(r=>r.id===a);
      const l=r&&state.lectures.find(l=>l.id===r.lecture&&l.published);
      body=l?crumbs(l.subject,l)+title(r.title)+button(t("رجوع للمحاضرة","Back to lecture"),"#/lecture/"+l.id+"/"+r.section)+'<div class="section-head">'+button(t("افتح الملف في صفحة مستقلة","Open file in a new view"),"/api/file/"+r.id)+'</div>'+(r.mime==="application/pdf"?'<iframe class="file-body" title="'+esc(r.title)+'" src="/api/file/'+r.id+'"></iframe>':'<img class="question-image" src="/api/file/'+r.id+'" alt="'+esc(r.title)+'">'):empty("الملف غير متاح.","This file is unavailable.");
    } else if(view==="quizzes"&&index!==undefined) body=quizzes(index,b);
    else if(view==="admin") body=admin(index,b);
    else body=home();
    root.innerHTML='<header><div class="shell nav"><a class="brand" href="#/" dir="ltr"><img class="brand-icon" src="'+iconSrc(0)+'" width="43" height="43" alt="">Vet Clinic</a><div class="controls"><button class="control" id="language" lang="'+(language==="ar"?"en":"ar")+'">'+t("English","عربي")+'</button><button class="control" id="theme">'+(theme==="night"?"☀ "+t("صباحي","Day"):"☾ "+t("مسائي","Night"))+'</button><a href="#/admin" class="control">'+t("الإدارة","Admin")+'</a></div></div></header><main class="shell">'+body+'</main><footer><div class="shell foot"><div><small>'+t("إنشاء","Created by")+'</small><strong>'+t("مروان الجوهري","Marwan Elgohary")+'</strong></div><nav class="social" aria-label="'+t("روابط التواصل","Social links")+'"><a href="https://t.me/marwan_elgohary" target="_blank" rel="noopener noreferrer">'+t("تيليجرام","Telegram")+'</a><a href="https://www.instagram.com/marwan_elgohary11/" target="_blank" rel="noopener noreferrer">'+t("إنستجرام","Instagram")+'</a><a href="https://wa.me/201027490611" target="_blank" rel="noopener noreferrer">'+t("واتساب","WhatsApp")+'</a></nav></div></footer>';
  }
  function rememberAnswers() {
    const form=document.querySelector("#answers");
    return form?[...new FormData(form)]:null;
  }
  function restoreAnswers(answers) {
    if (answers) for(const [name,value] of answers) {
      const option=document.querySelector('input[name="'+name+'"][value="'+value+'"]');
      if(option) option.checked=true;
    }
  }
  document.addEventListener("click",async e=>{
    const item=e.target.closest("button,a");
    if(item?.id==="language"||item?.id==="theme") {
      const answers=rememberAnswers();
      if(item.id==="language") {language=language==="ar"?"en":"ar";writePreference("vet-language",language);}
      else {theme=theme==="night"?"day":"night";writePreference("vet-theme",theme);}
      render();restoreAnswers(answers);document.getElementById(item.id)?.focus();
    }
    if(item?.getAttribute("href")===location.hash&&location.hash.startsWith("#/quizzes/")&&(quiz||result)) {hideQuiz();render();window.scrollTo(0,0);}
    if(item?.id==="logout") {
      item.disabled=true;
      try {await request("/api/logout",{}); await refresh();render();}
      catch(error) {item.disabled=false;toast(error.message);}
    }
  });
  document.addEventListener("change",e=>{
    const item=e.target;
    if(item.id==="admin-course") location.hash="/admin"+(item.value!==""?"/"+item.value:"");
    if(item.id==="select-all") document.querySelectorAll('input[type="checkbox"][name="lecture"]:enabled').forEach(el=>el.checked=item.checked);
    if(item.name==="lecture") {
      const all=document.querySelector("#select-all");
      if(all) all.checked=[...document.querySelectorAll('input[type="checkbox"][name="lecture"]:enabled')].every(el=>el.checked);
    }
  });
  document.addEventListener("submit",async e=>{
    const form=e.target;
    if(!form.dataset.api&&!["login","quiz-setup","answers"].includes(form.id)) return;
    e.preventDefault();
    if (form.hasAttribute("data-delete")&&!confirm(t("متأكد إنك عايز تحذف العنصر ده؟","Delete this item?"))) return;
    const btn=e.submitter;
    if(btn) btn.disabled=true;
    const data=new FormData(form);
    try {
      if(form.id==="quiz-setup") {
        const selected=data.getAll("lecture");
        if (!selected.length) {toast(t("اختار محاضرة أو سكشن الأول.","Choose a lecture or section first."));return;}
        quiz=await request("/api/quiz",{subject:data.get("subject"),lectures:selected});
        render();window.scrollTo(0,0);
      }
      else if(form.id==="answers") {
        if([...data].length<quiz.questions.length&&!confirm(t("فيه أسئلة من غير إجابة. تسلّم الاختبار؟","Some questions are unanswered. Submit anyway?"))) return;
        result=await request("/api/grade",{attempt:quiz.attempt,answers:Object.fromEntries([...data].map(([k,v])=>[k,Number(v)]))});render();window.scrollTo(0,0);
      } else {
        await request(form.id==="login"?"/api/login":"/api/admin/"+form.dataset.api,data);
        await refresh();
        render();
        toast(t("تم الحفظ","Saved"));
      }
    } catch(error) {toast(error.message);}
    finally {if(btn) btn.disabled=false;}
  });
  window.addEventListener("hashchange",()=>{hideQuiz();render();window.scrollTo(0,0);});
  render();
  refresh().then(render);
}
const client = "("+application.toString()+")("+JSON.stringify(courses)+");";

const iconPayloads = ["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"];
