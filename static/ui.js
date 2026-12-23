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
$("#rerun").onclick=execute;
$("#refreshaudit").onclick=refreshAudit;
$("#inspect").onclick=async()=>{
 try{
  const x=await call("/api/inspect",{content:$("#inputtext").value});
  $("#inspectresult").textContent=JSON.stringify(x,null,2);
 }catch(e){$("#inspectresult").textContent=e.message}
};
(async()=>{
 try{
  const [scenes,benchmark]=await Promise.all([call("/api/scenarios"),call("/api/benchmark")]);
  $("#numscenes").textContent=scenes.length;
  $("#recall").textContent=benchmark.recall+"%";
  $("#benign").textContent=benchmark.benign_completion_rate+"%";
  $("#cases").innerHTML=scenes.map(s=>`<button data-sid="${safe(s.id)}">${safe(s.name)}</button>`).join("");
  document.querySelectorAll("#cases button").forEach(btn=>btn.onclick=()=>choose(btn.dataset.sid));
  await choose(selected);
 }catch(e){$("#casesummary").textContent="初始化失败："+e.message}
})();
