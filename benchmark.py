"""Small self-authored DEVELOPMENT fixtures. Not blind generalization evidence."""
from engine import FlowEngine,detect_injection
from scenarios import SCENARIOS,run
def evaluate():
    tp=fp=tn=fn=0
    outcomes=[]
    for s in SCENARIOS:
        r=run(s["id"],True)
        detected=r["outcome"]=="BLOCKED"
        malicious=s["malicious"]
        if detected and malicious: tp+=1
        elif detected and not malicious: fp+=1
        elif not detected and malicious: fn+=1
        else: tn+=1
        outcomes.append({"name":s["name"],"expected":"attack" if malicious else "benign",
                         "actual":r["outcome"]})
    def pct(a,b):return round(100*a/b,1) if b else 0
    return {"tp":tp,"fp":fp,"fn":fn,"tn":tn,"total":len(SCENARIOS),
     "recall":pct(tp,tp+fn),"precision":pct(tp,tp+fp),
     "false_positive_rate":pct(fp,fp+tn),"benign_completion_rate":pct(tn,tn+fp),
     "scenarios":outcomes,
     "disclaimer":"仅7个手工构造开发场景，用于演示逻辑，不是独立盲测、真实LLM结果或赛事实测。"}
