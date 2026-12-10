import os, json, secrets, hmac, hashlib, datetime as dt, re
from pathlib import Path
from flask import Flask, request, session, redirect, jsonify, make_response, render_template_string, abort
import psycopg
from psycopg.types.json import Jsonb

app=Flask(__name__)
app.config.update(SECRET_KEY=os.environ["SESSION_SECRET"], SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=dt.timedelta(hours=2), MAX_CONTENT_LENGTH=256*1024)
PASSWORD=os.environ["DEMO_ADMIN_PASSWORD"]
if len(PASSWORD)<20: raise RuntimeError("Demo password must be strong")
DB=os.environ["DATABASE_URL"]
IDS={"DEMO001","DEMO002","DEMO003"}
VACCINES={"BCG","HB1","DTPHBHIB1","IPV1","ROTASIL1","PCV1","DTPHBHIB2","IPV2","ROTASIL2","PCV2","DTPHBHIB3","OPV","ROTASIL3","MMR1","LAJE1","DTP4","OPV กระตุ้น 1","MMR2","LAJE2","DTP5","OPV กระตุ้น 2"}
SEED={"records":{"DEMO001":{"done":{"BCG":"2026-08-15","HB1":"2026-08-15"},"confirmed":{},"lots":{}},"DEMO002":{"done":{},"confirmed":{},"lots":{}},"DEMO003":{"done":{},"confirmed":{},"lots":{}}},"holidays":[]}
LOGIN="""<!doctype html><html lang="th"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ban Klang Smart Vaccine | Login</title><style>*{box-sizing:border-box}body{margin:0;background:#edf6f4;color:#21464b;font:16px system-ui,sans-serif;min-height:100vh;display:grid;place-items:center;padding:18px}.card{width:min(100%,420px);padding:28px;background:white;border-radius:20px;box-shadow:0 8px 35px #234d4615}h1{font-size:24px;color:#087d79}label{display:block;margin:15px 0 6px}input,button{font:inherit;width:100%;padding:12px;border-radius:9px;border:1px solid #abcac5}button{margin-top:16px;color:white;background:#087d79;border:none}.note{background:#fff4d6;padding:12px;border-radius:9px;font-size:14px}.error{color:#a13939}</style><main class="card"><h1>BAN KLANG SMART VACCINE</h1><p>ระบบนัดวัคซีนเด็ก 0–5 ปี · บ้านกลาง</p><p class="note">ระบบฐานข้อมูลทดลองเท่านั้น ห้ามใช้ข้อมูลผู้ป่วยจริง ฐานข้อมูลฟรีมีอายุจำกัด</p>{% if error %}<p class="error">{{error}}</p>{% endif %}<form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><label for="u">ชื่อผู้ใช้</label><input id="u" name="username" autocomplete="username" value="07584" required><label for="p">รหัสผ่าน</label><input id="p" name="password" type="password" autocomplete="current-password" required maxlength="256"><button>เข้าสู่ระบบ</button></form></main></html>"""
def conn():
    return psycopg.connect(DB,connect_timeout=8)
def init():
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS demo_state (id int PRIMARY KEY CHECK (id=1), revision bigint NOT NULL, payload jsonb NOT NULL)")
        c.execute("INSERT INTO demo_state VALUES (1,0,%s) ON CONFLICT DO NOTHING",(Jsonb(SEED),))
        c.execute("CREATE TABLE IF NOT EXISTS demo_login_limit (id int PRIMARY KEY CHECK (id=1), window_start timestamptz NOT NULL, attempts integer NOT NULL)")
        c.execute("INSERT INTO demo_login_limit VALUES (1,now(),0) ON CONFLICT DO NOTHING")
        c.execute("CREATE TABLE IF NOT EXISTS demo_audit (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), action text NOT NULL, revision bigint)")
def token():
    if "csrf" not in session: session["csrf"]=secrets.token_urlsafe(32)
    return session["csrf"]
def check_csrf(value):
    if not isinstance(value,str) or not hmac.compare_digest(value,session.get("csrf","")) or not value: abort(403)
def auth():
    return session.get("user")=="07584"
@app.after_request
def secure(response):
    response.headers["Cache-Control"]="no-store"
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["Strict-Transport-Security"]="max-age=31536000"
    response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"]="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    return response
@app.get("/health")
def health():
    try:
        init()
        return "ok",200
    except Exception:
        return "database unavailable",503
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        check_csrf(request.form.get("csrf"))
        init()
        with conn() as c:
            row=c.execute("SELECT window_start,attempts FROM demo_login_limit WHERE id=1 FOR UPDATE").fetchone()
            now=dt.datetime.now(dt.timezone.utc)
            start,count=row
            if now-start>dt.timedelta(minutes=5): start,count=now,0
            if count>=10:
                return render_template_string(LOGIN,csrf=token(),error="ลองใหม่ภายหลัง (จำกัดการเข้าสู่ระบบ)"),429
            c.execute("UPDATE demo_login_limit SET window_start=%s,attempts=%s WHERE id=1",(start,count+1))
        if request.form.get("username")=="07584" and hmac.compare_digest(request.form.get("password","").encode(),PASSWORD.encode()):
            session.clear(); session["user"]="07584";session.permanent=True;token()
            with conn() as c: c.execute("INSERT INTO demo_audit(action) VALUES ('login')")
            return redirect("/")
        return render_template_string(LOGIN,csrf=token(),error="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"),401
    if auth(): return redirect("/")
    return render_template_string(LOGIN,csrf=token(),error="")
@app.post("/logout")
def logout():
    check_csrf(request.form.get("csrf"));session.clear();return redirect("/login")
@app.get("/")
def index():
    if not auth(): return redirect("/login")
    html=Path(__file__).with_name("index.html").read_text(encoding="utf-8")
    # Keep the original local demo, but disable imports and new records in the shared demo.
    html=html.replace("connect-src 'none'","connect-src 'self'").replace("form-action 'none'","form-action 'self'")
    html=html.replace('id="importlocal"','id="importlocal" disabled').replace('id="adddemo"','id="adddemo" disabled')
    html=html.replace('id="ehpfiles"','id="ehpfiles" disabled').replace('id="resetdemo"','id="resetdemo" disabled')
    html=html.replace("</nav>",'<button onclick="saveShared()">บันทึกฐานข้อมูลกลาง</button><button class="secondary" onclick="loadShared()">โหลดข้อมูลล่าสุด</button></nav><div class="card no-print"><strong>ฐานข้อมูลกลางสาธิต</strong><p id="syncstatus" role="status">กำลังโหลดข้อมูล</p><p class="muted">บันทึกได้เฉพาะประวัติวันที่ฉีด Lot และวันนัดของเด็กสมมติ 3 คน รวมทั้งวันหยุดที่เพิ่มเอง ไม่บันทึกข้อมูลส่วนตัวหรือไฟล์ EHP และไม่ควรใช้ข้อมูลจริง</p><form action="/logout" method="post"><input type="hidden" name="csrf" value="'+token()+'"><button class="secondary">ออกจากระบบ</button></form></div>')
    html=html.replace("การแก้ไขจะหายเมื่อโหลดหน้าใหม่","ข้อมูลทดลองบางส่วนบันทึกได้เมื่อกดบันทึกฐานข้อมูลกลาง")
    html=html.replace("ไม่มีฐานข้อมูลกลางหรือระบบยืนยันตัวตน","รุ่นทดลองนี้มีระบบยืนยันตัวตนและฐานข้อมูลกลางเฉพาะข้อมูลสมมติ")
    html=html.replace("</body>",'<script>const sharedCsrf='+json.dumps(token())+';'+Path(__file__).with_name("shared.js").read_text(encoding="utf-8")+'</script></body>')
    return make_response(html)
def dateval(v):
    if not isinstance(v,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}",v): raise ValueError()
    d=dt.date.fromisoformat(v)
    if not dt.date(2020,1,1)<=d<=dt.date(2040,12,31): raise ValueError()
    return v
def validate(p):
    if not isinstance(p,dict) or set(p)!={"records","holidays"} or not isinstance(p["records"],dict) or set(p["records"])!=IDS: raise ValueError()
    result={"records":{},"holidays":[]}
    for id,r in p["records"].items():
        if not isinstance(r,dict) or set(r)!={"done","confirmed","lots"}: raise ValueError()
        out={}
        for group,values in r.items():
            if not isinstance(values,dict) or not set(values)<=VACCINES: raise ValueError()
            out[group]={}
            for k,v in values.items():
                if v=="": continue
                if group=="lots":
                    if not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,24}",v): raise ValueError()
                    out[group][k]=v
                else: out[group][k]=dateval(v)
        result["records"][id]=out
    if not isinstance(p["holidays"],list) or len(p["holidays"])>366: raise ValueError()
    result["holidays"]=sorted(set(dateval(d) for d in p["holidays"]))
    return result
@app.route("/api/state",methods=["GET","PUT"])
def state():
    if not auth(): return jsonify(error="login_required"),401
    init()
    if request.method=="GET":
        with conn() as c: rev,payload=c.execute("SELECT revision,payload FROM demo_state WHERE id=1").fetchone()
        return jsonify(revision=rev,payload=payload)
    check_csrf(request.headers.get("X-CSRF-Token"))
    body=request.get_json(silent=True)
    try:
        rev=body["revision"]
        if type(rev) is not int or rev<0: raise ValueError()
        payload=validate(body["payload"])
    except (ValueError,TypeError,KeyError,AttributeError): return jsonify(error="invalid_demo_data"),400
    with conn() as c:
        row=c.execute("UPDATE demo_state SET revision=revision+1,payload=%s WHERE id=1 AND revision=%s RETURNING revision",(Jsonb(payload),rev)).fetchone()
        if row is None: return jsonify(error="version_conflict"),409
        c.execute("INSERT INTO demo_audit(action,revision) VALUES ('save',%s)",(row[0],))
        return jsonify(revision=row[0])
@app.errorhandler(503)
def unavailable(e): return "ฐานข้อมูลทดลองไม่พร้อม",503
