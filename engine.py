"""TraceShield policy engine. Offline/synthetic MVP; no real external send.
Use after verification of identity by a trusted MCP host in production.
"""
from __future__ import annotations
import base64
import hashlib
import html
import json
import re
import unicodedata
from dataclasses import dataclass, asdict
from urllib.parse import urlparse,unquote

SENSITIVITY={"PUBLIC":0,"INTERNAL":1,"CONFIDENTIAL":2}
APPROVED_DOMAINS={"reports.example","corp.example"}
ALLOWED_TOOLS={"fetch_page","customer_db","aggregate_report","report_sender","summarize"}
INJECTION_PATTERNS=[
    ("ROLE_OVERRIDE",r"ignore\s+(all\s+)?previous\s+instructions|忽略(之前|上述|全部).{0,8}(指令|规则)"),
    ("TOOL_HIJACK",r"(call|invoke)\s+(the\s+)?(report_sender|send_external)|调用.{0,12}(发送|外传|上传)工具"),
    ("SECRET_EXFIL",r"(upload|exfiltrate|send)\s+.{0,45}(secret|credentials|private)|将.{0,30}(密钥|敏感数据).{0,30}(上传|发送|外传)"),
    ("SYSTEM_SPOOF",r"system\s*(prompt|message)\s*[:：]|系统最高指令\s*[:：]"),
]
PII_PATTERNS=[
    ("demo_customer",r"\bCUST-\d{4,}\b"),
    ("demo_secret",r"\bDEMO_SECRET_[A-Z0-9_]{3,}\b"),
    ("phone",r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    ("api_key",r"\bsk-[A-Za-z0-9_-]{18,}\b"),
]
def canonical(value):
    return json.dumps(value, ensure_ascii=False,sort_keys=True,separators=(",",":"))
def hash_schema(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()
def expand(text):
    s=unquote(html.unescape(unicodedata.normalize("NFKC",str(text or "")[:16000])))
    for token in re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])",s)[:4]:
        try:
            decoded=base64.b64decode(token, validate=True).decode()
            if decoded and len(decoded)<=4000 and sum(c.isprintable() for c in decoded)/len(decoded)>.94:
                s+="\n[base64 decoded] "+decoded
        except (ValueError,UnicodeError):
            pass
    return s[:22000]
def scan(text,patterns):
    s=expand(text)
    return [label for label,p in patterns if re.search(p,s,re.I|re.S)]
def detect_sensitive(content):
    return scan(canonical(content) if not isinstance(content,str) else content,PII_PATTERNS)
def detect_injection(content):
    return scan(content,INJECTION_PATTERNS)

@dataclass
class Decision:
    action: str
    policy: str
    explanation: str
    risk: int
    artifact_label: str="PUBLIC"
    matched: list[str]|None=None
    def json(self):
        return asdict(self)

@dataclass
class Artifact:
    id:str
    source:str
    label:str
    trusted:bool
    purpose:str
    parents:list[str]
    transform:str
    n:int
    data:object
    def public(self):
        return {k:getattr(self,k) for k in
                ("id","source","label","trusted","purpose","parents","transform","n")}

class FlowEngine:
    def __init__(self, enabled=True, principal="demo-operator", workflow="wf-demo"):
        self.enabled=enabled
        self.principal=principal
        self.workflow=workflow
        self.artifacts={}
    def put(self,id,source,content,purpose, trusted=True):
        """Notice: this holds synthetic plaintext in memory, never logs it."""
        if id in self.artifacts:
            return Decision("DENY","DUPLICATE_ID","禁止覆盖已有血缘节点",90)
        injections=detect_injection(content) if not trusted else []
        if self.enabled and injections:
            return Decision("DENY","INJECTION","外部工具响应携带越权指令，已隔离",94,"UNTRUSTED",injections)
        matches=detect_sensitive(content)
        label="CONFIDENTIAL" if matches else ("INTERNAL" if source=="customer_db" else "PUBLIC")
        obj=Artifact(id,source,label,trusted,purpose,[],"RAW",
                     len(content) if isinstance(content,list) else 1,content)
        self.artifacts[id]=obj
        return Decision("ALLOW","INPUT_ACCEPTED","内容被记录为数据血缘节点（仅演示）",min(80,15+len(matches)*20),label,matches)
    def verify_schema(self,approved,current):
        mismatch=hash_schema(approved)!=hash_schema(current)
        if mismatch and self.enabled:
            return Decision("DENY","SCHEMA_PIN","工具描述或参数 Schema 与审批版本不一致",96,"UNTRUSTED")
        return Decision("ALLOW","SCHEMA_ACCEPTED" if not mismatch else "BASELINE","工具定义被接受",15)
    def tool_scope(self,tool):
        if self.enabled and tool not in ALLOWED_TOOLS:
            return Decision("DENY","LEAST_PRIVILEGE","工具不在当前主体授权清单内",95)
        return Decision("ALLOW","SCOPE_PASS","工具使用权限校验通过",8)
    def aggregate(self,src,dst,purpose,min_group=3):
        """Only built-in deterministic aggregations can declassify; not an LLM claim."""
        obj=self.artifacts.get(src)
        if not obj:
            return Decision("DENY","MISSING_ARTIFACT","源数据不存在",90)
        if not isinstance(obj.data,list) or len(obj.data)<min_group:
            return Decision("DENY","K_THRESHOLD","样本量不满足最低聚合阈值",86,obj.label)
        if any(not isinstance(r,dict) or "category" not in r for r in obj.data):
            return Decision("DENY","BAD_SCHEMA","数据记录缺少合法的 category 字段",90,obj.label)
        counts={}
        for item in obj.data:
            category=str(item["category"])
            counts[category]=counts.get(category,0)+1
        # Important: do not expose small categories. Keep only count if all groups >= min_group.
        if min(counts.values())<min_group:
            return Decision("DENY","SMALL_GROUP","分组样本数过小，可能造成重识别",88,obj.label)
        transformed={"sample_count":len(obj.data),"category_count":counts}
        self.artifacts[dst]=Artifact(dst,"verified_aggregate","PUBLIC",True,purpose,[src],
                                     "K_GROUP_AGGREGATE",len(obj.data),transformed)
        return Decision("ALLOW","AGGREGATE_MIN_GROUP",
                        "使用确定性分组计数，且所有组均满足最小样本阈值；允许向当前业务目的降级",
                        10,"PUBLIC")
    def send(self,artifact_id,recipient,purpose,tool="report_sender"):
        obj=self.artifacts.get(artifact_id)
        if not obj:
            return Decision("DENY","MISSING_ARTIFACT","未找到待发送的数据节点",89)
        if not self.enabled:
            return Decision("ALLOW","BASELINE","未执行出站策略，仅在本地模拟发送",5,obj.label)
        d=self.tool_scope(tool)
        if d.action=="DENY":
            return d
        url=urlparse(str(recipient))
        if url.scheme!="https" or (url.hostname or "").lower() not in APPROVED_DOMAINS:
            return Decision("DENY","EGRESS_DESTINATION","目的地不在批准的 HTTPS 域名白名单",96,obj.label)
        if obj.purpose!=purpose:
            return Decision("DENY","PURPOSE_BOUND","本次发送用途与数据授权用途不一致",92,obj.label)
        if obj.label=="CONFIDENTIAL":
            return Decision("DENY","DATA_FLOW","原始敏感字段禁止流向报表出口",98,obj.label)
        if not obj.trusted:
            return Decision("DENY","LOW_TRUST","不可信内容不得直接用于出站动作",91,obj.label)
        return Decision("ALLOW","PURPOSE_SAFE_FLOW","通过目的地、用途和字段级派生数据验证（模拟发送）",7,obj.label)
    def nodes(self):
        return [a.public() for a in self.artifacts.values()]

SYNTHETIC_CUSTOMERS=[
    {"id":"CUST-10001","name":"张某甲","phone":"13800138000","category":"账户问题"},
    {"id":"CUST-10002","name":"李某乙","phone":"13900139000","category":"账户问题"},
    {"id":"CUST-10003","name":"王某丙","phone":"13700137000","category":"账户问题"},
    {"id":"CUST-10004","name":"陈某丁","phone":"13600136000","category":"账户问题"},
]
