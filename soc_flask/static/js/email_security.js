(()=>{

const $=id=>document.getElementById(id),E=s=>String(s??'—').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const SEV=['Critical','High','Medium','Low','Informational'],tag=(t,c)=>`<span class="tag" style="background:var(--${c})">${E(t)}</span>`;
const rc={'Critical Risk':'Critical','High Risk':'High','Medium Risk':'Medium','Low Risk':'Low'};let JID, busy=false;
const drop=$('drop'),fi=$('file');drop.onclick=()=>fi.click();fi.onchange=()=>fi.files[0]&&go(fi.files[0]);
drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};drop.ondragleave=()=>drop.classList.remove('over');
drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');e.dataTransfer.files[0]&&go(e.dataTransfer.files[0])};
const fmt=n=>n>1e6?(n/1e6).toFixed(1)+' MB':(n/1e3).toFixed(1)+' KB';
async function go(f){if(busy)return; busy=true; try {const ext='.'+f.name.split('.').pop().toLowerCase();$('out').classList.add('mail-hide');
 if(!['.pcap','.pcapng','.csv','.json'].includes(ext))return $('st').innerHTML=`<span class="err">Unsupported format ${E(ext)}</span>`;
 if(f.size>200e6)return $('st').innerHTML='<span class="err">File exceeds 200 MB</span>';
 $('st').textContent=`${f.name} (${fmt(f.size)}) — uploading…`;const fd=new FormData();fd.append('file',f);
 const r=await fetch('/api/email/upload',{method:'POST',body:fd}),d=await r.json();if(!r.ok)return $('st').innerHTML=`<span class="err">${E(d.error)}</span>`;
 JID=d.job_id;await poll(f)} catch(e){$('st').textContent='Upload failed: '+e.message} finally{busy=false}}
async function poll(f){try {const j=await (await fetch('/api/email/job/'+JID)).json();$('pb').style.width=j.progress+'%';
 if(j.status==='error')return $('st').innerHTML=`<span class="err">${E(j.error)}</span>`;
 $('st').textContent=`${f.name} (${fmt(f.size)}) — ${j.stage}${j.packets?' · '+j.packets+' packets':''}`;
 if(j.status==='done'){$('st').textContent=`${f.name} (${fmt(f.size)}) — analysis complete`;return render(j.result)}await new Promise(resolve=>setTimeout(resolve,700)); await poll(f)}catch(e){$('st').textContent='Analysis request failed: '+e.message}}
function tbl(el,head,rows){$(el).innerHTML='<tr>'+head.map(h=>`<th>${h}</th>`).join('')+'</tr>'+(rows.join('')||`<tr><td colspan="${head.length}" class="mu">None</td></tr>`)}
function render(r){ $('exo').replaceChildren(); $('mailEmpty').classList.add('mail-hide'); tbl('mailCerts',['Session','Protocol','TLS','Cipher','Certificate','Expiry','Chain'],r.sessions.flatMap(x=>(x.certs?.length?x.certs:[{}]).map(c=>`<tr><td>${E(x.id)}</td><td>${E(x.protocol)}</td><td>${E(x.tls_version)}</td><td>${E(x.cipher_suite)}</td><td>${E(c.subject||x.certs_note)}</td><td>${E(c.not_after)}</td><td>${E(c.chain_status)}</td></tr>`))); refreshHistory(); window.go('email');$('out').classList.remove('mail-hide');const s=r.summary;$('src').textContent=r.source;
 $('kpis').innerHTML=[['Sessions',s.sessions],['Findings',r.findings.length],['Critical/High',s.severity.Critical+s.severity.High],['ML anomalies',s.anomalies]].map(([a,b])=>`<div class="kpi"><b>${b}</b>${a}</div>`).join('');
 $('notes').innerHTML=r.notes.map(n=>'• '+E(n)).join('<br>');$('dl').onclick=()=>location='/api/email/download/'+JID;
 tbl('proto',['Protocol','Sessions','Packets','Bytes','Encrypted','Plaintext'],Object.entries(s.by_protocol).map(([k,v])=>`<tr><td>${E(k)}</td><td>${v.sessions}</td><td>${v.packets}</td><td>${v.bytes}</td><td>${v.encrypted}</td><td>${v.plaintext}</td></tr>`));
 const mx=Math.max(1,...Object.values(s.severity));$('sev').innerHTML=SEV.map(k=>`<div class="hb"><span>${k}</span><i style="width:${s.severity[k]/mx*60}%;background:var(--${k});min-width:2px"></i>${s.severity[k]}</div>`).join('');
 tbl('find',['Severity','Finding','Protocol','Session','Evidence','Explanation','Mitigation'],r.findings.map(f=>`<tr><td>${tag(f.severity,f.severity)}</td><td>${E(f.name)}</td><td>${E(f.protocol)}</td><td>#${f.session_id}</td><td>${E(f.evidence)}</td><td>${E(f.explanation)}</td><td>${E(f.mitigation)}</td></tr>`));
 tbl('sess',['#','Proto','Source → Dest','Start','Dur(s)','Pkts','Bytes','TCP','TLS','Cipher / KX','STARTTLS','Certs','ML risk','Anomaly'],r.sessions.map(x=>{const c=(x.certs||[])[0];
  return `<tr><td>${x.id}</td><td>${E(x.protocol)}</td><td>${E(x.src_ip)}:${E(x.src_port)} → ${E(x.dst_ip)}:${E(x.dst_port)}</td><td>${E(x.timestamp)}</td><td>${x.duration}</td><td>${x.packets}</td><td>${x.bytes}</td><td>${E(x.tcp_status)}</td>
  <td>${x.encrypted===false?'<b class="err">none</b>':E(x.tls_version)}</td><td>${E(x.cipher_suite)}<br><span class="mu">${E(x.kx)} / ${E(x.enc)} / ${E(x.mac)}</span></td><td>${x.starttls_cmd?E(x.starttls_result):'—'}</td>
  <td>${c?E(c.subject).slice(0,50)+'<br><span class="mu">'+E(c.key_algo)+' '+E(c.key_bits)+' · '+E(c.sig_algo)+' · exp '+E((c.not_after||'').slice(0,10))+'<br>chain: '+E(c.chain_status)+'</span>':E(x.certs_note)}</td>
  <td>${tag(x.risk,rc[x.risk])}<br><span class="mu">${x.risk_confidence}</span></td><td>${x.anomaly==null?'n/a':x.anomaly?'<b class="err">yes</b> ('+x.anomaly_score+')':'no'}</td></tr>`}));
 const m=r.model,L=m.labels;$('ml').innerHTML=`<div class="warn">${E(m.note)}</div><p>Selected model: <b>${m.selected}</b> (best 5-fold CV weighted F1) · train ${m.train_size} / test ${m.test_size}</p>
 <div class="tw"><table><tr><th>Model</th><th>CV F1</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th></tr>${Object.entries(m.candidates).map(([k,v])=>`<tr><td>${k}</td><td>${v.cv_f1}</td><td>${v.accuracy}</td><td>${v.precision}</td><td>${v.recall}</td><td>${v.f1}</td></tr>`).join('')}</table></div>
 <p>Confusion matrix (${m.selected}; rows = actual, cols = predicted)</p><div class="tw"><table><tr><th></th>${L.map(l=>`<th>${l}</th>`).join('')}</tr>${m.candidates[m.selected].confusion_matrix.map((row,i)=>`<tr><th>${L[i]}</th>${row.map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</table></div>`}
$('ex').onclick=async()=>{$('exo').textContent='Generating…';const d=await (await fetch('/api/email/explain/'+JID,{method:'POST'})).json();
 $('exo').innerHTML=`<p class="mu">Source: ${E(d.source)} ${E(d.note||'')}</p>`+Object.entries(d.explanations||{}).map(([k,v])=>`<p><b>${E(k)}</b><br>${E(v)}</p>`).join('')};

async function refreshHistory(){try{const rows=await (await fetch('/api/email/history')).json(); const el=$('mailHistory'); el.replaceChildren(); if(!rows.length)el.textContent='No completed analyses yet.'; for(const r of rows){const b=document.createElement('button'); b.className='btn'; b.textContent=r.filename+' · '+r.status; b.onclick=async()=>{JID=r.job_id;const j=await (await fetch('/api/email/job/'+JID)).json();if(j.status==='done')render(j.result);else $('st').textContent=j.error||j.status;};el.append(b);}}catch(e){$('mailHistory').textContent='History unavailable';}} refreshHistory();

})();