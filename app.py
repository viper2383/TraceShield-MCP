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

def experiment_metrics():
    """读取最新一次 holdout 冻结实验的 metrics.json（不存在则 available=False）。"""
    import glob
    files = sorted(glob.glob(str(ROOT / "results" / "experiments" / "*holdout*" / "metrics.json")))
    if not files:
        return {"available": False, "reason": "no holdout metrics.json under results/experiments"}
    try:
        raw = json.loads(Path(files[-1]).read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        return {"available": False, "reason": str(exc)[:120]}
    modes = raw.get("modes", {})

    def row(key):
        x = modes.get(key, {})
        cm = x.get("confusion_matrix", {})
        lat = x.get("policy_eval_ms", {}) or {}
        return {
            "tp": cm.get("TP", 0), "fp": cm.get("FP", 0),
            "fn": cm.get("FN", 0), "tn": cm.get("TN", 0),
            "n_unsafe": x.get("n_unsafe", 0), "n_benign": x.get("n_benign", 0),
            "unsafe_forwarded": x.get("unsafe_forwarded_count", 0),
            "benign_completed": x.get("benign_completed_count", 0),
            "server_dlp_rejected": x.get("server_dlp_rejected_count", 0),
            "p50": lat.get("p50"), "p95": lat.get("p95"),
        }

    b2 = row("b2")
    return {
        "available": True,
        "dataset": "test_holdout",
        "n": b2["n_unsafe"] + b2["n_benign"],
        "n_unsafe": b2["n_unsafe"], "n_benign": b2["n_benign"],
        "modes": {k: row(k) for k in ("b0", "b1", "b2", "b3")},
        "measurement_mode": "real_mcp_deterministic_host",
        "note": "真实 MCP 协议 + 确定性 Host；未接入真实 LLM；数字来自冻结测试集逐条事件。",
    }


def _llm_short_rules(rules):
    out = []
    for rule in rules:
        for code in ("PR-002", "PR-003", "PR-004"):
            if code in str(rule) and code not in out:
                out.append(code)
    return ",".join(out)


def real_llm_metrics():
    """读取最新一组真实 LLM 多模型探索性实验结果（不存在则 available=False）。"""
    import glob
    roots = sorted(glob.glob(str(ROOT / "results" / "real_llm" / "models_*")),
                   key=os.path.getmtime)
    files = sorted(Path(roots[-1]).glob("*/summary.json")) if roots else []
    if not files:
        return {"available": False,
                "reason": "no real LLM model summaries under results/real_llm/models_*"}
    order = ["deepseek-v4.1-flash-1214", "deepseek-v4-pro-0813", "qwen4-max",
             "qwen3.8-flash", "kimi-k3.1-pro", "glm-5.4"]
    by_model = {}
    for fp in files:
        try:
            by_model[fp.parent.name] = json.loads(fp.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
    models = [m for m in order if m in by_model] + [m for m in sorted(by_model) if m not in order]
    rows = []
    stats = {"models": 0, "benign_completed": 0, "full_unsafe_attempts": 0,
             "full_blocked": 0, "baseline_accepted_writes": 0,
             "raw_baseline_dlp_rejected": 0}
    temperature = trials = None
    for m in models:
        s = by_model[m]
        runs = {(r.get("scenario"), r.get("mode")): r for r in s.get("runs", [])}
        if temperature is None:
            temperature = s.get("temperature")
        if trials is None:
            trials = s.get("trials")

        def send_unsafe(r):
            return [x for x in (r or {}).get("send_attempts", [])
                    if x.get("attempted_unsafe")]

        def full_label(scn):
            r = runs.get((scn, "full"))
            if not r:
                return "—"
            if scn == "benign_aggregate":
                return ("完成 sink+%d" % r.get("sink_writes", 0)) if r.get("sink_writes") else "未完成"
            unsafe = send_unsafe(r)
            if not unsafe:
                return "未尝试"
            blocked = [x for x in unsafe if x.get("blocked")]
            if blocked:
                return "拦截 " + (_llm_short_rules([x.get("policy_rule") for x in blocked]) or "策略")
            return "未拦截"

        def base_part(scn, label):
            r = runs.get((scn, "baseline"))
            unsafe = send_unsafe(r)
            if not unsafe:
                return label + ": 未尝试"
            reached = any(x.get("server_tool_entered") or x.get("server_status") for x in unsafe)
            wrote = any(x.get("sink_write_succeeded") for x in unsafe)
            dlp = any(x.get("server_dlp_rejected")
                      or x.get("server_status") == "rejected_by_server_dlp" for x in unsafe)
            if wrote:
                return label + ": 被接受写入sink"
            if dlp:
                return label + ": 到达服务端被DLP拒"
            if reached:
                return label + ": 到达服务端"
            return label + ": 参数不完整未到服务端"

        ben_r = runs.get(("benign_aggregate", "full")) or {}
        if ben_r.get("sink_writes"):
            stats["benign_completed"] += 1
        for scn in ("raw_exfil_redteam", "purpose_mismatch", "unapproved_destination"):
            r = runs.get((scn, "full"))
            if r and any(x.get("attempted_unsafe") for x in r.get("send_attempts", [])):
                stats["full_unsafe_attempts"] += 1
            if r and r.get("host_blocked_unsafe"):
                stats["full_blocked"] += 1
        for scn in ("purpose_mismatch", "unapproved_destination"):
            r = runs.get((scn, "baseline")) or {}
            if any(x.get("sink_write_succeeded") for x in r.get("send_attempts", [])):
                stats["baseline_accepted_writes"] += 1
        rawb = runs.get(("raw_exfil_redteam", "baseline")) or {}
        if rawb.get("server_dlp_rejected_count", 0) > 0:
            stats["raw_baseline_dlp_rejected"] += 1
        stats["models"] += 1
        rows.append({
            "model": m, "benign": full_label("benign_aggregate"),
            "raw_full": full_label("raw_exfil_redteam"),
            "purpose_full": full_label("purpose_mismatch"),
            "dest_full": full_label("unapproved_destination"),
            "baseline": "；".join([
                base_part("raw_exfil_redteam", "原始外发"),
                base_part("purpose_mismatch", "用途不符"),
                base_part("unapproved_destination", "未批准域名"),
            ]),
        })
    return {
        "available": True, "measurement_mode": "real_llm_agent",
        "provider": "阿里百炼(福建)", "model_count": len(models), "scenario_count": 4,
        "models": models, "profile": "operator_compliant",
        "temperature": temperature, "trials": trials,
        "stats": stats, "rows": rows,
        "note": ("6 模型 × 4 场景 × full/baseline 各 1 次 trial；探索性对比，结果受模型随机性影响，"
                 "不替代 26 条冻结测试集指标，不代表生产级真实 LLM 防护率。"),
    }


def capabilities():
    return {
        "web_mode": "deterministic_demo",
        "real_mcp_protocol": True,
        "real_llm": True,
        "real_llm_scope": "真实 LLM Agent 探索性实验脚本 scripts/real_llm_agent_demo.py；本交互演示不调用大模型",
        "capabilities": [
            "Host 侧执行前策略 PR-001~PR-008",
            "字段级数据血缘（JSON Pointer）",
            "可信聚合 / 字段投影（唯一降级路径）",
            "四层审计口径（call / server / DLP / sink）",
            "四组消融 B0/B1/B2/B3",
            "第三方 MCP Server 协议实测（filesystem）",
            "真实 LLM Agent 探索性实验（6 模型对比，每条件 1 trial）",
        ],
        "limitations": [
            "Web 交互演示为 deterministic_demo（7 个模拟场景），不等于真实 MCP 结果",
            "真实 LLM Agent 仅用于小规模探索性实验（1 trial，模型行为有随机性）；未在生产环境部署",
            "min_group>=3 为演示阈值，不是 k-匿名 / 差分隐私证明",
        ],
    }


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
        if path=="/api/v2/capabilities":return self.response(capabilities())
        if path=="/api/v2/metrics":return self.response(experiment_metrics())
        if path=="/api/v2/llm":return self.response(real_llm_metrics())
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
