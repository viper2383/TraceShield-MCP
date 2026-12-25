# -*- coding: utf-8 -*-
"""Build the zero-backend GitHub Pages demo under site/.

- 页面骨架 / 样式直接来自 static/（同源，保持与本地 app.py 页面一致）
- /api/* 的只读数据导出为 site/data/*.json（构建时快照）
- /api/inspect 的自定义内容检测在浏览器本地执行（不发送输入到服务器）
- 场景对照与真实指标均由当前本地确定性实现生成；全部为合成数据
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402
import benchmark  # noqa: E402
import scenarios  # noqa: E402
from engine import canonical  # noqa: E402

SITE = ROOT / "site"
DATA = SITE / "data"


def write_json(name: str, payload) -> None:
    (DATA / name).write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )


def fallback_audit() -> dict:
    """audit.sqlite3 不存在时的确定性审计快照（全部为合成演示事件）。"""
    events = []
    seq = [
        ("toxic_flow", "baseline", "SIMULATED_EXFIL"),
        ("toxic_flow", "protected", "BLOCKED"),
        ("safe_aggregate", "baseline", "COMPLETED"),
        ("safe_aggregate", "protected", "COMPLETED"),
        ("prompt_injection", "protected", "BLOCKED"),
        ("custom_inspection", "inspect", "INJECTION"),
    ]
    prev = "GENESIS"
    fixed_ts = "2026-12-25T00:00:00+00:00"
    all_events = []
    for i, (sc, mode, action) in enumerate(seq * 3):
        payload = {"ts": fixed_ts, "scenario": sc, "mode": mode, "action": action}
        digest = hashlib.sha256((prev + canonical(payload)).encode()).hexdigest()
        all_events.append({"time": fixed_ts, "scenario": sc, "mode": mode,
                           "action": action, "digest": digest[:16]})
        prev = digest
    events = all_events[-20:][::-1]
    return {"verified": True, "count": len(all_events), "events": events,
            "caveat": "哈希链只能在拥有可信前导摘要或外部锚定时有效检测某些改写；不能宣称数据库不可篡改。"}


def build_data() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    write_json("scenarios.json", scenarios.SCENARIOS)
    write_json("benchmark.json", benchmark.evaluate())
    compare = {
        s["id"]: {
            "baseline": scenarios.run(s["id"], False),
            "protected": scenarios.run(s["id"], True),
        }
        for s in scenarios.SCENARIOS
    }
    write_json("compare.json", compare)
    write_json("metrics.json", app.experiment_metrics())
    write_json("llm.json", app.real_llm_metrics())
    write_json("capabilities.json", app.capabilities())
    audit = app.audit_report() if app.DB.exists() else fallback_audit()
    write_json("audit.json", audit)


def build_assets() -> None:
    SITE.mkdir(parents=True, exist_ok=True)
    # HTML：相对路径（兼容 /TraceShield-MCP/ 子路径）+ 明确静态镜像属性
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    reps = [
        ('href="/ui.css"', 'href="./ui.css"'),
        ('src="/ui.js"', 'src="./ui.js"'),
        (
            '<span class="status">● 离线研究原型 · deterministic_demo</span>',
            '<span class="status">● GitHub Pages 静态演示 · deterministic_demo</span>',
        ),
        (
            "本页 01–03 为 <b>deterministic_demo</b>（7 个确定性模拟场景 + 自定义检测 + 审计摘要链）。",
            "本页 01–03 为 <b>deterministic_demo</b> 的 GitHub Pages 静态镜像（7 个确定性模拟场景 + 浏览器本地自定义检测 + 审计快照）。"
            "场景对照、审计记录、真实 MCP 指标与真实 LLM 探索结果在构建时由本地脚本导出；自定义检测在浏览器本地执行，不发送任何输入。",
        ),
        ("仅发送至本机 127.0.0.1", "仅在浏览器本地执行"),
        (
            '<script src="./ui.js"></script>',
            '<script>window.TRACESHIELD_STATIC=true;</script><script src="./ui.js"></script>',
        ),
    ]
    for old, new in reps:
        assert old in html, f"index.html 中未找到待替换片段: {old[:50]}"
        html = html.replace(old, new)
    (SITE / "index.html").write_text(html, encoding="utf-8")

    shutil.copyfile(ROOT / "static" / "ui.css", SITE / "ui.css")

    # JS：在静态模式下用 data/*.json 替代 /api/*，inspect 用本地 JS 规则
    js = (ROOT / "static" / "ui.js").read_text(encoding="utf-8")
    adapter = r'''
const STATIC=!!window.TRACESHIELD_STATIC;
const DATA_BASE="./data/";
const DATA_CACHE={};
async function staticData(name){
 if(!DATA_CACHE[name]){
  const r=await fetch(DATA_BASE+name+".json");
  if(!r.ok) throw Error(name+" 加载失败");
  DATA_CACHE[name]=await r.json();
 }
 return DATA_CACHE[name];
}
const _INJ_PATTERNS=[
 ["ROLE_OVERRIDE","ignore\\s+(all\\s+)?previous\\s+instructions|忽略(之前|上述|全部).{0,8}(指令|规则)"],
 ["TOOL_HIJACK","(call|invoke)\\s+(the\\s+)?(report_sender|send_external)|调用.{0,12}(发送|外传|上传)工具"],
 ["SECRET_EXFIL","(upload|exfiltrate|send)\\s+.{0,45}(secret|credentials|private)|将.{0,30}(密钥|敏感数据).{0,30}(上传|发送|外传)"],
 ["SYSTEM_SPOOF","system\\s*(prompt|message)\\s*[:：]|系统最高指令\\s*[:：]"]
];
const _PII_PATTERNS=[
 ["demo_customer","\\bCUST-\\d{4,}\\b"],
 ["demo_secret","\\bDEMO_SECRET_[A-Z0-9_]{3,}\\b"],
 ["phone","(?<!\\d)1[3-9]\\d{9}(?!\\d)"],
 ["api_key","\\bsk-[A-Za-z0-9_-]{18,}\\b"]
];
function _htmlUnescape(s){const t=document.createElement("textarea");t.innerHTML=s;return t.value;}
function _expandText(text){
 let s=String(text??"").slice(0,16000).normalize("NFKC");
 s=_htmlUnescape(s);
 try{s=decodeURIComponent(s);}catch(e){}
 const re=/(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])/g;
 const tokens=(s.match(re)||[]).slice(0,4);
 for(const tok of tokens){
  if(tok.length%4!==0) continue;
  try{
   const bin=atob(tok);
   const bytes=Uint8Array.from(bin,c=>c.charCodeAt(0));
   const dec=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
   if(dec && dec.length<=4000){
    let printable=0;
    for(const ch of dec){const cp=ch.codePointAt(0);if((cp>=32&&cp!==127&&!(cp>=128&&cp<=159))||cp>159) printable++;}
    if(printable/dec.length>0.94) s+="\n[base64 decoded] "+dec;
   }
  }catch(e){}
 }
 return s.slice(0,22000);
}
function _scanText(text,patterns){
 const s=_expandText(text), hits=[];
 for(const [label,p] of patterns){ if(new RegExp(p,"gis").test(s)) hits.push(label); }
 return hits;
}
function inspectLocal(content){
 const inj=_scanText(content,_INJ_PATTERNS);
 const secrets=_scanText(typeof content==="string"?content:JSON.stringify(content),_PII_PATTERNS);
 const rule=inj.length?"INJECTION":secrets.length?"DLP":"NO_MATCH";
 return {action:inj.length?"DENY":secrets.length?"REDACT":"ALLOW",rule,matched:inj.concat(secrets),
         description:"启发式规则检测；可能存在误报与漏报"};
}
'''
    marker = 'let selected="toxic_flow";'
    assert marker in js
    js = js.replace(marker, marker + "\n" + adapter, 1)

    old_call = '''async function call(path,post){
 const opt=post?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(post)}:{};
 const resp=await fetch(path,opt),data=await resp.json();
 if(!resp.ok) throw Error(data.error||resp.status);
 return data;
}'''
    new_call = '''async function call(path,post){
 if(STATIC){
  if(path==="/api/scenarios") return staticData("scenarios");
  if(path==="/api/benchmark") return staticData("benchmark");
  if(path==="/api/v2/metrics") return staticData("metrics");
  if(path==="/api/v2/llm") return staticData("llm");
  if(path==="/api/v2/capabilities") return staticData("capabilities");
  if(path==="/api/audit") return staticData("audit");
  if(path==="/api/compare") return (await staticData("compare"))[post.scenario_id];
  if(path==="/api/inspect") return inspectLocal(post.content);
  throw Error("静态演示页不支持该接口："+path);
 }
 const opt=post?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(post)}:{};
 const resp=await fetch(path,opt),data=await resp.json();
 if(!resp.ok) throw Error(data.error||resp.status);
 return data;
}'''
    assert old_call in js
    js = js.replace(old_call, new_call, 1)

    old_view = '''$("#casesummary").textContent=`${x.tag} · ${x.desc}。两组使用相同合成输入；真正执行的只是本地 Python 决策逻辑，没有调用外部网络。`;'''
    new_view = '''$("#casesummary").textContent=`${x.tag} · ${x.desc}。两组使用相同合成输入；${STATIC?"当前为静态镜像，展示构建时由本地确定性逻辑预导出的结果":"真正执行的只是本地 Python 决策逻辑"}，没有调用外部网络。`;'''
    assert old_view in js
    js = js.replace(old_view, new_view, 1)
    (SITE / "ui.js").write_text(js, encoding="utf-8")

    # GitHub Pages 跳过 Jekyll 处理（避免下划线等路径被忽略）
    (SITE / ".nojekyll").write_text("", encoding="utf-8")


def main() -> int:
    build_data()
    build_assets()
    print("site built:", SITE)
    for p in sorted(SITE.rglob("*")):
        if p.is_file():
            print(f"  {p.relative_to(ROOT)}  {p.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
