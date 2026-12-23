"""TraceShield-MCP local demo server. Python >=3.11, stdlib only.
Run: python app.py; open http://127.0.0.1:8765
"""
import hashlib,json,os,sqlite3
from pathlib import Path
from datetime import datetime,timezone
from threading import Lock
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse
from engine import canonical,detect_sensitive,detect_injection,FlowEngine
from scenarios import SCENARIOS,run
from benchmark import evaluate

ROOT=Path(__file__).resolve().parent
DB=ROOT/"audit.sqlite3"
LOCK=Lock()
MIME={"/":"text/html; charset=utf-8","/ui.css":"text/css; charset=utf-8",
      "/ui.js":"application/javascript; charset=utf-8"}
ASSETS={"/":"index.html","/ui.css":"ui.css","/ui.js":"ui.js"}

def connection():
    db=sqlite3.connect(DB)
    db.execute("""CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,scenario TEXT NOT NULL,
      mode TEXT NOT NULL,action TEXT NOT NULL,prev TEXT NOT NULL,digest TEXT NOT NULL)""")
    db.commit()
    return db

def add_audit(scenario,mode,action):
    with LOCK, connection() as db:
        last=db.execute("SELECT digest FROM events ORDER BY id DESC LIMIT 1").fetchone()
        prev=last[0] if last else "GENESIS"
        ts=datetime.now(timezone.utc).isoformat(timespec="seconds")
        payload={"ts":ts,"scenario":scenario,"mode":mode,"action":action}
        digest=hashlib.sha256((prev+canonical(payload)).encode()).hexdigest()
        db.execute("INSERT INTO events(ts,scenario,mode,action,prev,digest) VALUES(?,?,?,?,?,?)",
                   (ts,scenario,mode,action,prev,digest))
        db.commit()

def audit_report():
    with LOCK,connection() as db:
        rows=db.execute("SELECT ts,scenario,mode,action,prev,digest FROM events ORDER BY id").fetchall()
    previous="GENESIS";valid=True
    for ts,scenario,mode,action,prev,digest in rows:
        payload={"ts":ts,"scenario":scenario,"mode":mode,"action":action}
        expected=hashlib.sha256((previous+canonical(payload)).encode()).hexdigest()
        if expected!=digest or prev!=previous: valid=False
        previous=digest
    return {"verified":valid,"count":len(rows),
     "events":[{"time":r[0],"scenario":r[1],"mode":r[2],"action":r[3],
                "digest":r[5][:16]} for r in rows[-20:][::-1]],
     "caveat":"哈希链只能在拥有可信前导摘要或外部锚定时有效检测某些改写；不能宣称数据库不可篡改。"}

class Handler(BaseHTTPRequestHandler):
    def response(self,payload,status=200):
        body=json.dumps(payload,ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        path=urlparse(self.path).path
        if path in ASSETS:
            data=(ROOT/"static"/ASSETS[path]).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type",MIME[path])
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path=="/api/health":return self.response({"ok":True,"mode":"OFFLINE_SIMULATION"})
        if path=="/api/scenarios":return self.response(SCENARIOS)
        if path=="/api/benchmark":return self.response(evaluate())
        if path=="/api/audit":return self.response(audit_report())
        self.response({"error":"not found"},404)
    def do_POST(self):
        path=urlparse(self.path).path
        if path not in ("/api/compare","/api/inspect"):
            return self.response({"error":"not found"},404)
        try:
            length=int(self.headers.get("Content-Length","0"))
            if length<=0 or length>32768: return self.response({"error":"body limit: 1..32768"},413)
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict): return self.response({"error":"object required"},400)
        except (ValueError,UnicodeError):
            return self.response({"error":"invalid JSON"},400)
        if path=="/api/compare":
            sid=data.get("scenario_id")
            try:
                baseline=run(sid,False);protected=run(sid,True)
            except (ValueError,TypeError):
                return self.response({"error":"invalid scenario id"},400)
            add_audit(sid,"baseline",baseline["outcome"])
            add_audit(sid,"protected",protected["outcome"])
            return self.response({"baseline":baseline,"protected":protected})
        content=data.get("content","")
        if not isinstance(content,str) or len(content)>12000:
            return self.response({"error":"content must be string <=12000"},400)
        inj=detect_injection(content);secrets=detect_sensitive(content)
        rule="INJECTION" if inj else "DLP" if secrets else "NO_MATCH"
        decision={"action":"DENY" if inj else "REDACT" if secrets else "ALLOW",
                  "rule":rule,"matched":inj+secrets,
                  "description":"启发式规则检测；可能存在误报与漏报"}
        add_audit("custom_inspection","inspect",rule)
        self.response(decision)
    def log_message(self,*args):
        # Intentionally omit potentially sensitive request body (not read here).
        pass

def start(host="127.0.0.1",port=8765):
    with connection() as db:
        pass
    httpd=ThreadingHTTPServer((host,port),Handler)
    print(f"TraceShield-MCP: http://{host}:{port}",flush=True)
    print("Offline synthetic demo; no API key, no external send.",flush=True)
    try: httpd.serve_forever()
    except KeyboardInterrupt: pass
    finally: httpd.server_close()

if __name__=="__main__":
    port=int(os.environ.get("TRACESHIELD_PORT","8765"))
    start(port=port)
