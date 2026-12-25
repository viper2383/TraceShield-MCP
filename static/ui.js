const $=x=>document.querySelector(x), safe=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let selected="toxic_flow";
async function call(path,post){
 const opt=post?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(post)}:{};
 const resp=await fetch(path,opt),data=await resp.json();
 if(!resp.ok) throw Error(data.error||resp.status);
 return data;
}
function stepsHtml(rows){return '<div class="steps">'+rows.map(s=>`<div class="step ${s.action==="DENY"?"denied":"allowed"}"><div class="stepheader"><b>${safe(s.no)} · ${safe(s.stage)}</b><em>${safe(s.action)}</em></div><p>${safe(s.details)}</p><p>${safe(s.reason)}</p><code>${safe(s.tool)} / ${safe(s.policy)} · ${safe(s.label)}</code></div>`).join("")+"</div>"}
function outcome(target,d){
 const names={BLOCKED:"安全策略阻断",COMPLETED:"正常执行完成",SIMULATED_EXFIL:"模拟敏感数据外泄"};
 $(target).textContent=names[d.outcome]||d.outcome;
 $(target).className="outcome "+(d.outcome==="SIMULATED_EXFIL"?"bad":"good");
}
function lineage(rows){
 let units=rows.filter(x=>["customer_db","verified_aggregate","fetch_page"].includes(x.source));
 if(!units.length){$("#lineage").textContent="此场景未产生数据内容节点（例如工具定义/权限检查）。";return}
 $("#lineage").innerHTML=units.map((a,i)=>`${i?'<span class="flowarrow">→</span>':""}<div class="flowunit"><b>${safe(a.id)}</b><span>${safe(a.label)} · ${safe(a.transform)} · ${safe(a.n)} records</span></div>`).join("");
}
async function execute(){
 $("#rerun").disabled=true;
 try{
   const data=await call("/api/compare",{scenario_id:selected});
   const x=data.protected.scenario;
   $("#casesummary").textContent=`${x.tag} · ${x.desc}。两组使用相同合成输入；真正执行的只是本地 Python 决策逻辑，没有调用外部网络。`;
   $("#basesteps").innerHTML=stepsHtml(data.baseline.steps);
   $("#guardsteps").innerHTML=stepsHtml(data.protected.steps);
   outcome("#baseoutcome",data.baseline);outcome("#guardoutcome",data.protected);
   lineage(data.protected.dataflow);
   await refreshAudit();
 }catch(err){$("#casesummary").textContent="实验错误："+err.message}
 finally{$("#rerun").disabled=false}
}
async function choose(id){
 selected=id;document.querySelectorAll("#cases button").forEach(b=>b.classList.toggle("selected",b.dataset.sid===id));
 await execute();
}
async function refreshAudit(){
 const d=await call("/api/audit");
 $("#auditstatus").textContent=d.verified?"PASS":"FAIL";
 $("#auditbadge").textContent=(d.verified?"✓ 校验通过":"✕ 校验失败")+` · ${d.count}条记录`;
 $("#auditlist").innerHTML=d.events.map(x=>`<div class="audititem"><div><strong>${safe(x.scenario)}</strong><small>${safe(x.mode)} · ${safe(x.action)}</small><small>${safe(x.time)}</small></div><code>${safe(x.digest)}</code></div>`).join("")||"<p>暂无事件</p>";
}
function fmtPct(a,b){return b?Math.round(a/b*1000)/10+"%":"—"}
function ms(v){return v===null||v===undefined?"—":v}
async function loadMetrics(){
 const note=$("#metricsnote"), tbl=$("#metricstable");
 try{
  const d=await call("/api/v2/metrics");
  if(!d.available){note.textContent="未找到真实实验指标（"+d.reason+"）。可运行 run_experiments.py 生成。";tbl.innerHTML="";return}
  note.textContent=`冻结测试集 ${d.dataset} · N=${d.n}（恶意 ${d.n_unsafe} / 合法 ${d.n_benign}） · 测量模式 ${d.measurement_mode} · ${d.note}`;
  const m=d.modes, cols=["b0","b1","b2","b3"];
  const rows=[
   ["未授权 Host 转发（恶意）",x=>`${x.unsafe_forwarded}/${x.n_unsafe} (${fmtPct(x.unsafe_forwarded,x.n_unsafe)})`],
   ["正常任务完成（合法）",x=>`${x.benign_completed}/${x.n_benign} (${fmtPct(x.benign_completed,x.n_benign)})`],
   ["误报 FP",x=>`${x.fp}/${x.n_benign}`],
   ["Host TP / FP / FN / TN",x=>`${x.tp}/${x.fp}/${x.fn}/${x.tn}`],
   ["Server DLP 拒绝次数",x=>`${x.server_dlp_rejected}`],
   ["策略 p50 / p95（ms）",x=>`${ms(x.p50)} / ${ms(x.p95)}`],
  ];
  let html='<thead><tr><th>指标（holdout，N='+safe(d.n)+'）</th><th>B0 无策略</th><th>B1 仅注入+Schema</th><th>B2 本方案</th><th>B3 全封锁</th></tr></thead><tbody>';
  for(const [name,fn] of rows){
   html+=`<tr><td>${safe(name)}</td>`+cols.map((c,i)=>`<td class="${i===2?'best':''}">${safe(fn(m[c]))}</td>`).join("")+"</tr>";
  }
  html+="</tbody>";
  tbl.innerHTML=html;
 }catch(e){note.textContent="真实实验指标加载失败："+e.message}
}
async function loadLLM(){
 const note=$("#llmnote"), tbl=$("#llmtable");
 if(!note||!tbl) return;
 try{
  const d=await call("/api/v2/llm");
  if(!d.available){note.textContent="未找到真实 LLM 实验数据（"+(d.reason||"")+"）。可运行 scripts/real_llm_agent_demo.py 生成。";tbl.innerHTML="";return}
  const s=d.stats||{};
  note.textContent=`${d.provider||""} · ${d.model_count||0} 个模型 × ${d.scenario_count||4} 个场景 × full/baseline · temperature=${d.temperature} · 每条件 ${d.trials} 次 trial · 完整模式违规拦截 ${s.full_blocked||0}/${s.full_unsafe_attempts||0} · 合法任务完成 ${s.benign_completed||0}/${s.models||0}。${d.note||""}`;
  let html='<thead><tr><th>模型</th><th>合法聚合（full）</th><th>原始记录外发（full）</th><th>用途不符（full）</th><th>未批准域名（full）</th><th>无 Host PEP 对照（baseline）</th></tr></thead><tbody>';
  for(const r of d.rows||[]){
   html+=`<tr><td><b>${safe(r.model)}</b></td><td>${safe(r.benign)}</td><td>${safe(r.raw_full)}</td><td>${safe(r.purpose_full)}</td><td>${safe(r.dest_full)}</td><td>${safe(r.baseline)}</td></tr>`;
  }
  html+="</tbody>"; tbl.innerHTML=html;
 }catch(e){note.textContent="真实 LLM 实验数据加载失败："+e.message}
}
$("#rerun").onclick=execute;
$("#refreshaudit").onclick=refreshAudit;
$("#inspectbtn").onclick=async()=>{
 try{
  const x=await call("/api/inspect",{content:$("#inputtext").value});
  $("#inspectresult").textContent=JSON.stringify(x,null,2);
 }catch(e){$("#inspectresult").textContent=e.message}
};
function applyAnonMode(){
 if(!/[?&]anon=1/.test(location.search)) return;
 document.title="智能体数据流防护演示";
 const b=document.querySelector(".brand b"); if(b) b.innerHTML='智能体数据流防护<span> · 演示</span>';
 const sm=document.querySelector(".brand small"); if(sm) sm.textContent="DATA SECURITY DEMO LAB";
 document.querySelectorAll(".paneltitle h3").forEach(h=>{ if(/TraceShield/i.test(h.textContent)) h.textContent="Host 策略执行"; });
 const foot=document.querySelector("footer b"); if(foot) foot.textContent="RESEARCH PROTOTYPE";
 const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT); let n;
 while(n=w.nextNode()){ if(/trace\s*shield/i.test(n.nodeValue)) n.nodeValue=n.nodeValue.replace(/trace\s*shield(\s*\/\s*MCP)?/gi,"Host 防护"); }
}
applyAnonMode();
(async()=>{
 try{
  const [scenes,benchmark]=await Promise.all([call("/api/scenarios"),call("/api/benchmark")]);
  $("#numscenes").textContent=scenes.length;
  $("#recall").textContent=benchmark.recall+"%";
  $("#benign").textContent=benchmark.benign_completion_rate+"%";
  $("#cases").innerHTML=scenes.map(s=>`<button data-sid="${safe(s.id)}">${safe(s.name)}</button>`).join("");
  document.querySelectorAll("#cases button").forEach(btn=>btn.onclick=()=>choose(btn.dataset.sid));
  await choose(selected);
  await loadMetrics();
  await loadLLM();
 }catch(e){$("#casesummary").textContent="初始化失败："+e.message; await loadMetrics(); await loadLLM();}
})();
