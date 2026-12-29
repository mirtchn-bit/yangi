// Yangi hayot food — server (Node.js 18+, qo'shimcha paketsiz). Ishga tushirish: node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const E=process.env, PORT=E.PORT||3000, DB=path.join(E.DATA_DIR||__dirname,'db.json');
const id=()=>crypto.randomBytes(8).toString('hex');
const hash=(p,s=id())=>s+':'+crypto.scryptSync(p,s,64).toString('hex');
const check=(p,h)=>crypto.timingSafeEqual(Buffer.from(hash(p,h.split(':')[0])),Buffer.from(h));
const ADMIN=E.ADMIN_PASSWORD?hash(E.ADMIN_PASSWORD):'d6946d425f21c9119b44962ca318158f:bdf2a2501258bfc4d167e195093d192662bb75f93687b781b8f2fb4b05fa200edbb3234c573acdcd9c3839d63bfb29fe4ab017a6fa002f64cc242c0e071b417b';
const P=(name,cat,price,desc)=>({id:id(),name,cat,price,desc,img:'',on:true});
let db=fs.existsSync(DB)?JSON.parse(fs.readFileSync(DB)):{users:[],orders:[],msgs:[],pay:"Naqd pul yoki kuryerga karta orqali.",products:[
P('Burger kichik','Burger',20000,'Mol go‘shti, pomidor, bodring, sous'),P('Burger o‘rta','Burger',28000,'Kotlet, pishloq, salat, maxsus sous'),P('Burger katta','Burger',38000,'Ikki kotlet, ikki pishloq'),
P('Lavash kichik','Lavash',24000,'Go‘sht, chips, sabzavot'),P('Lavash o‘rta','Lavash',30000,'Ko‘proq go‘sht va sous'),P('Lavash katta','Lavash',36000,'To‘yimli katta lavash'),
P('Pitsa kichik','Pitsa',45000,'25 sm, pishloq va pepperoni'),P('Pitsa o‘rta','Pitsa',70000,'30 sm'),P('Pitsa katta','Pitsa',95000,'35 sm'),
P('Hot-dog','Boshqa',15000,'Sosiska, sous, sabzi'),P('Kartoshka fri','Boshqa',14000,'Qarsildoq'),P('Cola 0,5 l','Ichimlik',9000,'Muzdek')]};
const save=()=>{fs.writeFileSync(DB+'.tmp',JSON.stringify(db));fs.renameSync(DB+'.tmp',DB)};
const sessions=new Map(), hits=new Map(), codes=new Map();
function limit(k,max,ms){const n=Date.now(),a=(hits.get(k)||[]).filter(t=>n-t<ms);if(a.length>=max)throw [429,'Juda ko‘p urinish. Birozdan so‘ng qayta urining.'];a.push(n);hits.set(k,a)}
const bad=(m,c=400)=>{throw [c,m]};
const str=(v,min,max,m)=>{v=String(v??'').trim();if(v.length<min||v.length>max)bad(m);return v};
function phone(v){const p=String(v||'').replace(/[\s()-]/g,'');
 if(!/^\+998(20|33|50|77|87|88|90|91|93|94|95|97|98|99)\d{7}$/.test(p)||/(\d)\1{6}$/.test(p)||p.endsWith('1234567'))bad('Raqam noto‘g‘ri. Namuna: +998 93 123 45 67');return p}
// SMS (Eskiz.uz): ESKIZ_EMAIL, ESKIZ_PASSWORD, ADMIN_PHONE o'rnatilsa ishlaydi
async function sms(to,message){if(!E.ESKIZ_EMAIL)return;
 const f=o=>new URLSearchParams(o), api='https://notify.eskiz.uz/api/';
 const a=await (await fetch(api+'auth/login',{method:'POST',body:f({email:E.ESKIZ_EMAIL,password:E.ESKIZ_PASSWORD})})).json();
 const r=await fetch(api+'message/sms/send',{method:'POST',headers:{Authorization:'Bearer '+a.data.token},body:f({mobile_phone:to.replace('+',''),message,from:'4546'})});
 if(!r.ok)throw new Error('SMS '+r.status)}
function login(res,req,u){const t=crypto.randomBytes(32).toString('hex');sessions.set(t,{...u,exp:Date.now()+864e5});
 res.setHeader('Set-Cookie',`s=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400${req.headers['x-forwarded-proto']==='https'?'; Secure':''}`);return {me:u}}
const routes={
 'GET /api/state':(b,me)=>{const admin=me?.admin;return {me,otp:!!E.ESKIZ_EMAIL,pay:db.pay,products:db.products.filter(p=>admin||p.on),
  orders:admin?db.orders:db.orders.filter(o=>o.uid===me?.id),msgs:admin?db.msgs:db.msgs.filter(m=>m.uid===me?.id)}},
 'POST /api/code':async(b,me,req,res,ip)=>{const p=phone(b.phone);limit('c'+p,3,6e5);limit('ci'+ip,6,36e5);const c=String(crypto.randomInt(100000,1000000));codes.set(p,{c,exp:Date.now()+3e5,n:0});await sms(p,'Yangi hayot food tasdiqlash kodi: '+c);return {}},
 'POST /api/register':(b,me,req,res,ip)=>{limit('r'+ip,5,36e5);const name=str(b.name,2,40,'Ismingizni yozing'),p=phone(b.phone),pw=str(b.password,8,72,'Parol kamida 8 belgi bo‘lsin');
  if(db.users.some(u=>u.phone===p))bad('Bu raqam ro‘yxatdan o‘tgan');
  if(E.ESKIZ_EMAIL){const c=codes.get(p);if(!c||c.exp<Date.now()||++c.n>5||c.c!==String(b.code))bad('SMS kod noto‘g‘ri yoki eskirgan');codes.delete(p)}
  const u={id:id(),name,phone:p,pw:hash(pw)};db.users.push(u);save();return login(res,req,{id:u.id,name,phone:p})},
 'POST /api/login':(b,me,req,res,ip)=>{limit('l'+ip,8,6e5);const l=String(b.login||'').trim(),pw=String(b.password||'').slice(0,72);
  if(l==='Amir'){if(!check(pw,ADMIN))bad('Login yoki parol xato');return login(res,req,{id:'admin',name:'Amir',admin:true})}
  const u=db.users.find(u=>u.phone===l.replace(/[\s()-]/g,''));if(!u||!check(pw,u.pw))bad('Login yoki parol xato');return login(res,req,{id:u.id,name:u.name,phone:u.phone})},
 'POST /api/logout':(b,me,req,res)=>{sessions.delete(req.token);return {}},
 'POST /api/order':(b,me)=>{if(!me||me.admin)bad('Avval mijoz sifatida kiring',401);limit('o'+me.id,5,6e5);
  const address=str(b.address,8,200,'Manzilni to‘liq yozing');
  const items=(Array.isArray(b.items)?b.items:[]).slice(0,30).map(i=>{const p=db.products.find(p=>p.id===i.id&&p.on),q=Number(i.q);if(!p||!Number.isInteger(q)||q<1||q>20)bad('Savatni tekshiring');return {name:p.name,q,price:p.price}});
  if(!items.length)bad('Savat bo‘sh');const total=items.reduce((s,i)=>s+i.q*i.price,0);
  db.orders.unshift({id:id().slice(0,6),uid:me.id,name:me.name,phone:me.phone,address,items,total,status:'Yangi',paid:false,date:new Date().toISOString()});save();
  if(E.ADMIN_PHONE)sms(E.ADMIN_PHONE,`Yangi buyurtma: ${total} so'm, ${me.phone}`).catch(console.error);return {}},
 'POST /api/msg':(b,me)=>{if(!me)bad('Avval kiring',401);limit('m'+me.id,20,6e5);const uid=me.admin?String(b.uid):me.id;
  db.msgs.push({uid,from:me.admin?'Yordamchi':me.name,text:str(b.text,1,500,'Xabar yozing'),date:new Date().toISOString()});db.msgs=db.msgs.slice(-1000);save();return {}},
 'POST /api/admin/product':(b)=>{const old=db.products.find(p=>p.id===b.id);
  if(b.remove){db.products=db.products.filter(p=>p!==old);save();return {}}
  const price=Number(b.price),img=String(b.img||old?.img||'');if(!Number.isInteger(price)||price<1000||price>1e7)bad('Narx noto‘g‘ri');
  if(img&&(!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(img)||img.length>7e5))bad('Rasm JPG/PNG/WEBP, 500 KB gacha bo‘lsin');
  const d={name:str(b.name,2,60,'Nomini yozing'),cat:str(b.cat,2,30,'Turini yozing'),desc:str(b.desc,0,200,'Tavsif uzun'),price,img,on:!!b.on};
  old?Object.assign(old,d):db.products.push({id:id(),...d});save();return {}},
 'POST /api/admin/order':(b)=>{const o=db.orders.find(o=>o.id===b.id);if(!o)bad('Topilmadi');if(['Yangi','Tayyorlanmoqda','Yo‘lda','Yetkazildi','Bekor'].includes(b.status))o.status=b.status;if('paid'in b)o.paid=!!b.paid;save();return {}},
 'POST /api/admin/pay':(b)=>{db.pay=str(b.pay,3,400,'To‘lov ma’lumotini yozing');save();return {}}
};
http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');
 res.setHeader('Content-Security-Policy',"default-src 'self';script-src 'self' 'unsafe-inline';style-src 'self' 'unsafe-inline';img-src 'self' data:");
 const url=req.url.split('?')[0], fn=routes[req.method+' '+url];
 if(!fn){if(url!=='/'){res.writeHead(404);return res.end()}res.setHeader('Content-Type','text/html; charset=utf-8');return res.end(fs.readFileSync(path.join(__dirname,'public/index.html')))}
 const send=(c,o)=>{res.writeHead(c,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(o))};
 try{let raw='';if(req.method==='POST'){if(!String(req.headers['content-type']).startsWith('application/json'))bad('Noto‘g‘ri so‘rov');
   for await(const c of req){raw+=c;if(raw.length>8e5)bad('Fayl juda katta',413)}}
  req.token=/(?:^|; )s=([a-f0-9]+)/.exec(req.headers.cookie||'')?.[1];let s=sessions.get(req.token);if(s&&s.exp<Date.now())s=null;
  const me=s?{id:s.id,name:s.name,phone:s.phone,admin:s.admin}:null;
  if(url.startsWith('/api/admin/')&&!me?.admin)bad('Ruxsat yo‘q',403);
  // Proksi (hosting) ortida TRUST_PROXY=1 qiling
  const ip=(E.TRUST_PROXY&&req.headers['x-forwarded-for']?.split(',').pop().trim())||req.socket.remoteAddress;
  send(200,await fn(raw?JSON.parse(raw)||{}:{},me,req,res,ip))
 }catch(e){if(Array.isArray(e))send(e[0],{error:e[1]});else{console.error(e);send(500,{error:'Xatolik yuz berdi'})}}
}).listen(PORT,()=>console.log('http://localhost:'+PORT));
