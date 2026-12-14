require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");

const app = express();
const db = new Database(path.join(__dirname, "ksp.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, full_name TEXT NOT NULL, rank TEXT NOT NULL DEFAULT 'Kursant',
 role TEXT NOT NULL DEFAULT 'officer', active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS shifts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 started_at TEXT NOT NULL, ended_at TEXT, note TEXT,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS tickets (
 id INTEGER PRIMARY KEY AUTOINCREMENT, citizen TEXT NOT NULL, reason TEXT NOT NULL,
 amount INTEGER NOT NULL, points INTEGER NOT NULL DEFAULT 0, officer_id INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, status TEXT NOT NULL DEFAULT 'Aktywny',
 FOREIGN KEY(officer_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS sentences (
 id INTEGER PRIMARY KEY AUTOINCREMENT, citizen TEXT NOT NULL, reason TEXT NOT NULL,
 minutes INTEGER NOT NULL, officer_id INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, status TEXT NOT NULL DEFAULT 'Do odbycia',
 FOREIGN KEY(officer_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, category TEXT NOT NULL,
 body TEXT NOT NULL, officer_id INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(officer_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS tariff (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 amount INTEGER NOT NULL DEFAULT 0, points INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, action TEXT NOT NULL,
 details TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const count = db.prepare("SELECT COUNT(*) n FROM users").get().n;
if (!count) {
 const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || "ZmienToHaslo123!", 12);
 db.prepare("INSERT INTO users(username,password_hash,full_name,rank,role) VALUES(?,?,?,?,?)")
   .run(process.env.ADMIN_USERNAME || "admin", hash, "Administrator KSP", "Komendant", "admin");
 db.prepare("INSERT INTO tariff(name,description,amount,points) VALUES(?,?,?,?)").run("Przekroczenie prędkości", "Przykładowa pozycja RP", 500, 3);
 db.prepare("INSERT INTO tariff(name,description,amount,points) VALUES(?,?,?,?)").run("Niestosowanie się do poleceń", "Przykładowa pozycja RP", 800, 4);
}
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
 secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
 resave:false, saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite",dir:__dirname}),
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000}
}));
app.use(express.static(path.join(__dirname,"public")));

const clean = v => String(v ?? "").trim().slice(0,2000);
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"Zaloguj się."});
const requireAdmin = (req,res,next) => req.session.user?.role==="admin" ? next() : res.status(403).json({error:"Brak uprawnień administratora."});
const audit = (uid,action,details) => db.prepare("INSERT INTO audit(actor_id,action,details) VALUES(?,?,?)").run(uid,action,details);
const userSafe = u => ({id:u.id,username:u.username,full_name:u.full_name,rank:u.rank,role:u.role,active:!!u.active});

app.post("/api/login",(req,res)=>{
 const username=clean(req.body.username), password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(username);
 if(!u || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:"Nieprawidłowy login lub hasło."});
 req.session.regenerate(err=>{
  if(err) return res.status(500).json({error:"Nie udało się rozpocząć sesji."});
  req.session.user=userSafe(u); audit(u.id,"LOGOWANIE","Użytkownik zalogował się.");
  res.json({user:req.session.user});
 });
});
app.post("/api/logout",requireAuth,(req,res)=>{req.session.destroy(()=>res.json({ok:true}));});
app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.session.user}));

app.get("/api/dashboard",requireAuth,(req,res)=>{
 const active=db.prepare("SELECT COUNT(*) n FROM shifts WHERE ended_at IS NULL").get().n;
 const tickets=db.prepare("SELECT COUNT(*) n FROM tickets WHERE date(created_at)=date('now','localtime')").get().n;
 const reports=db.prepare("SELECT COUNT(*) n FROM reports").get().n;
 const hours=db.prepare("SELECT COALESCE(SUM((julianday(COALESCE(ended_at,datetime('now')))-julianday(started_at))*24),0) h FROM shifts").get().h;
 res.json({active,tickets,reports,hours:Number(hours.toFixed(1))});
});
app.get("/api/officers",requireAuth,(req,res)=>{
 res.json(db.prepare(`SELECT u.id,u.username,u.full_name,u.rank,u.role,u.active,
 (SELECT started_at FROM shifts s WHERE s.user_id=u.id AND s.ended_at IS NULL ORDER BY s.id DESC LIMIT 1) on_duty
 FROM users u ORDER BY u.full_name`).all().map(x=>({...x,active:!!x.active})));
});
app.get("/api/shifts",requireAuth,(req,res)=>{
 res.json(db.prepare(`SELECT s.*,u.full_name,u.rank FROM shifts s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 100`).all());
});
app.post("/api/shifts/start",requireAuth,(req,res)=>{
 const existing=db.prepare("SELECT id FROM shifts WHERE user_id=? AND ended_at IS NULL").get(req.session.user.id);
 if(existing) return res.status(409).json({error:"Masz już rozpoczętą służbę."});
 const info=db.prepare("INSERT INTO shifts(user_id,started_at,note) VALUES(?,datetime('now','localtime'),?)").run(req.session.user.id,clean(req.body.note));
 audit(req.session.user.id,"START SŁUŻBY",`ID zmiany ${info.lastInsertRowid}`); res.json({ok:true});
});
app.post("/api/shifts/end",requireAuth,(req,res)=>{
 const shift=db.prepare("SELECT id FROM shifts WHERE user_id=? AND ended_at IS NULL").get(req.session.user.id);
 if(!shift) return res.status(409).json({error:"Nie masz aktywnej służby."});
 db.prepare("UPDATE shifts SET ended_at=datetime('now','localtime') WHERE id=?").run(shift.id);
 audit(req.session.user.id,"KONIEC SŁUŻBY",`ID zmiany ${shift.id}`); res.json({ok:true});
});
app.get("/api/my-shift",requireAuth,(req,res)=>{
 res.json(db.prepare("SELECT * FROM shifts WHERE user_id=? AND ended_at IS NULL ORDER BY id DESC LIMIT 1").get(req.session.user.id)||null);
});

app.get("/api/tickets",requireAuth,(req,res)=>res.json(db.prepare("SELECT t.*,u.full_name officer FROM tickets t JOIN users u ON u.id=t.officer_id ORDER BY t.id DESC LIMIT 300").all()));
app.post("/api/tickets",requireAuth,(req,res)=>{
 const citizen=clean(req.body.citizen),reason=clean(req.body.reason),amount=Number(req.body.amount),points=Number(req.body.points||0);
 if(!citizen||!reason||!Number.isInteger(amount)||amount<0||amount>1000000||!Number.isInteger(points)||points<0||points>100) return res.status(400).json({error:"Sprawdź dane mandatu."});
 const r=db.prepare("INSERT INTO tickets(citizen,reason,amount,points,officer_id) VALUES(?,?,?,?,?)").run(citizen,reason,amount,points,req.session.user.id);
 audit(req.session.user.id,"WYSTAWIENIE MANDATU",`Mandat #${r.lastInsertRowid}`);res.json({ok:true});
});
app.get("/api/sentences",requireAuth,(req,res)=>res.json(db.prepare("SELECT s.*,u.full_name officer FROM sentences s JOIN users u ON u.id=s.officer_id ORDER BY s.id DESC LIMIT 300").all()));
app.post("/api/sentences",requireAuth,(req,res)=>{
 const citizen=clean(req.body.citizen),reason=clean(req.body.reason),minutes=Number(req.body.minutes);
 if(!citizen||!reason||!Number.isInteger(minutes)||minutes<0||minutes>100000) return res.status(400).json({error:"Sprawdź dane wyroku."});
 const r=db.prepare("INSERT INTO sentences(citizen,reason,minutes,officer_id) VALUES(?,?,?,?)").run(citizen,reason,minutes,req.session.user.id);
 audit(req.session.user.id,"DODANIE WYROKU",`Wyrok #${r.lastInsertRowid}`);res.json({ok:true});
});
app.get("/api/reports",requireAuth,(req,res)=>res.json(db.prepare("SELECT r.*,u.full_name officer FROM reports r JOIN users u ON u.id=r.officer_id ORDER BY r.id DESC LIMIT 300").all()));
app.post("/api/reports",requireAuth,(req,res)=>{
 const title=clean(req.body.title),category=clean(req.body.category),body=clean(req.body.body);
 if(!title||!body) return res.status(400).json({error:"Tytuł i treść są wymagane."});
 const r=db.prepare("INSERT INTO reports(title,category,body,officer_id) VALUES(?,?,?,?)").run(title,category||"Raport",body,req.session.user.id);
 audit(req.session.user.id,"NOWY RAPORT",`Raport #${r.lastInsertRowid}`);res.json({ok:true});
});
app.get("/api/tariff",requireAuth,(req,res)=>res.json(db.prepare("SELECT * FROM tariff ORDER BY name").all()));
app.get("/api/audit",requireAuth,requireAdmin,(req,res)=>res.json(db.prepare("SELECT a.*,u.full_name actor FROM audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 300").all()));

app.post("/api/admin/users",requireAuth,requireAdmin,(req,res)=>{
 const username=clean(req.body.username),password=String(req.body.password||""),full=clean(req.body.full_name),rank=clean(req.body.rank)||"Kursant",role=req.body.role==="admin"?"admin":"officer";
 if(!username||password.length<10||!full) return res.status(400).json({error:"Login, imię i nazwisko oraz hasło (min. 10 znaków) są wymagane."});
 try{
  const hash=bcrypt.hashSync(password,12);
  const r=db.prepare("INSERT INTO users(username,password_hash,full_name,rank,role) VALUES(?,?,?,?,?)").run(username,hash,full,rank,role);
  audit(req.session.user.id,"DODANIE KONTA",`Utworzono konto #${r.lastInsertRowid}`);res.json({ok:true});
 }catch(e){res.status(409).json({error:"Login jest już zajęty."});}
});
app.patch("/api/admin/users/:id",requireAuth,requireAdmin,(req,res)=>{
 const id=Number(req.params.id),rank=clean(req.body.rank),active=req.body.active===false?0:1,role=req.body.role==="admin"?"admin":"officer";
 if(id===req.session.user.id && (!active||role!=="admin")) return res.status(400).json({error:"Nie możesz odebrać uprawnień ani wyłączyć własnego konta."});
 db.prepare("UPDATE users SET rank=COALESCE(NULLIF(?,''),rank),active=?,role=? WHERE id=?").run(rank,active,role,id);
 audit(req.session.user.id,"ZMIANA KONTA",`Zmieniono konto #${id}`);res.json({ok:true});
});
app.delete("/api/admin/records/:type/:id",requireAuth,requireAdmin,(req,res)=>{
 const tables={tickets:"tickets",sentences:"sentences",reports:"reports",shifts:"shifts"};
 const table=tables[req.params.type],id=Number(req.params.id);
 if(!table||!Number.isInteger(id)) return res.status(400).json({error:"Nieprawidłowy rekord."});
 db.prepare(`DELETE FROM ${table} WHERE id=?`).run(id);
 audit(req.session.user.id,"USUNIĘCIE REKORDU",`${table} #${id}`);res.json({ok:true});
});
app.patch("/api/admin/records/:type/:id",requireAuth,requireAdmin,(req,res)=>{
 const type=req.params.type,id=Number(req.params.id);
 if(type==="tickets"){
  const amount=Number(req.body.amount),points=Number(req.body.points),status=clean(req.body.status);
  if(!Number.isInteger(amount)||amount<0||!Number.isInteger(points)||points<0)return res.status(400).json({error:"Nieprawidłowe wartości."});
  db.prepare("UPDATE tickets SET amount=?,points=?,status=? WHERE id=?").run(amount,points,status,id);
 }else if(type==="sentences"){
  const minutes=Number(req.body.minutes),status=clean(req.body.status);
  if(!Number.isInteger(minutes)||minutes<0)return res.status(400).json({error:"Nieprawidłowy czas."});
  db.prepare("UPDATE sentences SET minutes=?,status=? WHERE id=?").run(minutes,status,id);
 }else if(type==="shifts"){
  const started=clean(req.body.started_at),ended=clean(req.body.ended_at);
  db.prepare("UPDATE shifts SET started_at=?,ended_at=? WHERE id=?").run(started,ended||null,id);
 }else return res.status(400).json({error:"Tego typu nie można edytować."});
 audit(req.session.user.id,"EDYCJA REKORDU",`${type} #${id}`);res.json({ok:true});
});
app.post("/api/admin/tariff",requireAuth,requireAdmin,(req,res)=>{
 const name=clean(req.body.name),description=clean(req.body.description),amount=Number(req.body.amount),points=Number(req.body.points||0);
 if(!name||!Number.isInteger(amount)||amount<0||!Number.isInteger(points)||points<0)return res.status(400).json({error:"Sprawdź dane taryfikatora."});
 const r=db.prepare("INSERT INTO tariff(name,description,amount,points) VALUES(?,?,?,?)").run(name,description,amount,points);
 audit(req.session.user.id,"ZMIANA TARYFIKATORA",`Dodano pozycję #${r.lastInsertRowid}`);res.json({ok:true});
});
app.delete("/api/admin/tariff/:id",requireAuth,requireAdmin,(req,res)=>{
 db.prepare("DELETE FROM tariff WHERE id=?").run(Number(req.params.id));
 audit(req.session.user.id,"USUNIĘCIE TARYFIKATORA",`Pozycja #${req.params.id}`);res.json({ok:true});
});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=Number(process.env.PORT)||3000;
app.listen(port,()=>console.log(`KSP RP działa: http://localhost:${port}`));
