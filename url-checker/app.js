const form=document.querySelector('#check-form');
const input=document.querySelector('#url');
const result=document.querySelector('#result');
const submit=document.querySelector('#submit');
const liveCheck=document.querySelector('#check-live');

function showResult(data){
  result.hidden=false;
  result.className='result '+(!data.ok?'invalid':data.risk>=3?'risk':'');
  if(!data.ok){result.innerHTML=`<h3>Could not check that URL</h3><p>${escapeHtml(data.error)}</p>`;return;}
  const items=data.reasons.map(x=>`<li>${escapeHtml(x)}</li>`).join('');
  const availability=data.availability?`<p class="availability"><b>Availability:</b> ${escapeHtml(data.availability.status)}</p>`:'';
  const model=data.model?`<p class="availability"><b>Trained model signal:</b> ${escapeHtml(data.model.assessment)}<br><small>${escapeHtml(data.model.score_note)}</small></p>`:'<p class="availability"><b>Trained model:</b> not installed yet</p>';
  const m=data.model_benchmark;
  const benchmark=m?`<p class="hint">Held-out benchmark: accuracy ${(m.accuracy*100).toFixed(2)}%, phishing precision ${(m.precision_phishing*100).toFixed(2)}%, recall ${(m.recall_phishing*100).toFixed(2)}% (${Number(m.test_rows).toLocaleString()} URLs, domain-group split). Dataset benchmark only; new URL patterns can behave differently.</p>`:'';
  result.innerHTML=`<h3>${escapeHtml(data.verdict)}</h3><div><b>Hostname:</b> ${escapeHtml(data.host)}</div>${model}${availability}<ul>${items}</ul>${benchmark}<p class="disclaimer">${escapeHtml(data.disclaimer)}</p>`;
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
form.addEventListener('submit',async event=>{
  event.preventDefault();submit.disabled=true;submit.textContent='Checking…';
  try{const response=await fetch('/api/check',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:input.value,check_live:liveCheck.checked})});showResult(await response.json());}
  catch{showResult({ok:false,error:'The local checker is not running. Start it with run.bat, then refresh this page.'});}
  finally{submit.disabled=false;submit.textContent='Check URL';}
});
document.querySelectorAll('.sample').forEach(button=>button.addEventListener('click',()=>{input.value=button.dataset.url;form.requestSubmit();}));
