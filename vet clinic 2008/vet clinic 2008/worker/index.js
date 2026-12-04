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
