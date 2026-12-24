const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns').promises;
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const root = __dirname;
const port = 8765;
let trainedModel = null;
let trainingMetrics = null;
try { trainedModel = JSON.parse(fs.readFileSync(path.join(root,'data','url_model.json'),'utf8')); }
catch { console.log('No trained model file found; running URL heuristics only.'); }
try { trainingMetrics = JSON.parse(fs.readFileSync(path.join(root,'data','training_metrics.json'),'utf8')); } catch {}
const suspiciousWords = new Set(['login','verify','secure','account','password','wallet','signin','update','confirm']);
const shorteners = new Set(['bit.ly','tinyurl.com','t.co','goo.gl','is.gd','cutt.ly','ow.ly']);

function blockedAddress(address) {
  if (net.isIPv4(address)) {
    const p = address.split('.').map(Number), [a,b] = p;
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) ||
      (a === 192 && b === 0) || (a === 192 && b === 2) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0 && p[2] === 113);
  }
  const x = address.toLowerCase();
  return x === '::' || x === '::1' || x.startsWith('fc') || x.startsWith('fd') ||
    /^fe[89ab]/.test(x) || x.startsWith('2001:db8') || x.startsWith('::ffff:');
}

function inspect(raw) {
  raw = String(raw || '').trim();
  if (!raw || raw.length > 4096) return {ok:false,error:'Enter a URL under 4,096 characters.'};
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`); }
  catch { return {ok:false,error:'Enter a valid web URL.'}; }
  if (!['http:','https:'].includes(u.protocol) || !u.hostname) return {ok:false,error:'Enter a valid web URL beginning with http:// or https://.'};
  const host = u.hostname.toLowerCase().replace(/\.$/, ''), reasons=[];
  let risk=0;
  if (u.username || u.password) { reasons.push('The URL contains user-info before the hostname, which can disguise the real destination.'); risk+=3; }
  if (net.isIP(host)) { reasons.push('The destination uses a direct IP address instead of a regular domain name.'); risk+=2; }
  if (host.startsWith('xn--') || host.includes('.xn--')) { reasons.push('The hostname contains punycode, which can be used for lookalike characters.'); risk+=2; }
  if (host.length>55 || host.split('.').some(x=>x.length>24)) { reasons.push('The hostname is unusually long or has an unusually long component.'); risk++; }
  if (shorteners.has(host)) { reasons.push('This is a link-shortening domain, so the final destination is hidden.'); risk++; }
  const hits=[...new Set(host.split(/[^a-z0-9]+/).filter(x=>suspiciousWords.has(x)))];
  if (hits.length) { reasons.push(`The hostname includes terms often used in account lures: ${hits.join(', ')}.`); risk++; }
  if (host.endsWith('.invalid')) { reasons.push('This uses the reserved .invalid domain and is a non-working training example.'); risk+=2; }
  if (u.protocol==='http:') { reasons.push('The URL uses HTTP rather than encrypted HTTPS. This alone does not prove phishing.'); risk++; }
  if (!reasons.length) reasons.push('The basic URL structure looks ordinary. This check has no live threat-feed data.');
  return {ok:true,verdict:risk>=3?'Suspicious indicators found':'No obvious warning signs found',risk:Math.min(risk,5),host,scheme:u.protocol.slice(0,-1),reasons,disclaimer:'This is a heuristic review, not proof of safety. The URL was not matched against live threat feeds.'};
}

function predictModel(raw) {
  if (!trainedModel) return null;
  const normalized=String(raw||'').trim().toLowerCase().slice(0,4096);
  const text='^'+normalized+'$', weights=trainedModel.weights;
  let score=trainedModel.log_prior_odds;
  for(let size=2;size<=5;size++)for(let i=0;i+size<=text.length;i++)score+=weights[text.slice(i,i+size)]||0;
  const probability=score>=0?1/(1+Math.exp(-Math.min(score,40))):Math.exp(Math.max(score,-40))/(1+Math.exp(Math.max(score,-40)));
  return {assessment:score>=trainedModel.threshold?'Phishing-like URL pattern':'No phishing-like pattern recognized',score:Math.round(probability*1000)/10,score_note:'Uncalibrated model signal; not a probability or a safety verdict.'};
}

function requestHead(url, address) {
  return new Promise((resolve,reject)=>{
    const secure=url.protocol==='https:';
    const options={protocol:url.protocol,hostname:url.hostname,port:url.port||(secure?443:80),path:url.pathname+url.search,method:'HEAD',headers:{Host:url.host,'User-Agent':'ClearLinkLocalChecker/1.0','Connection':'close'},timeout:4000,lookup:(_host,_opts,cb)=>cb(null,address,net.isIP(address))};
    const req=(secure?https:http).request(options,res=>{res.resume();resolve({code:res.statusCode,location:res.headers.location});});
    req.on('timeout',()=>req.destroy(new Error('timeout')));req.on('error',reject);req.end();
  });
}

async function availability(raw) {
  let current; try { current=new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)?raw:`https://${raw}`); } catch { return {status:'Could not check: invalid URL.'}; }
  for(let hops=0;hops<4;hops++) {
    try {
      if(!['http:','https:'].includes(current.protocol)||!current.hostname||current.username||current.password) return {status:'Could not check: unsupported or unsafe URL.'};
      const port=Number(current.port)||(current.protocol==='https:'?443:80);
      if(![80,443,8080,8443].includes(port)) return {status:'Could not check: unusual port blocked.'};
      const records=await dns.lookup(current.hostname,{all:true,verbatim:true});
      if(!records.length) return {status:'Host not found: the domain did not resolve in DNS.'};
      if(records.some(x=>blockedAddress(x.address))) return {status:'Could not check: destination resolves to a private or reserved network.'};
      const response=await requestHead(current,records[0].address), code=response.code;
      if([301,302,303,307,308].includes(code)&&response.location){if(hops===3)return {status:'Could not confirm: too many redirects.'};current=new URL(response.location,current);continue;}
      if(code===404)return {status:'Page not found (HTTP 404): the site responded, but this path was not found.'};
      if(code===410)return {status:'Page gone (HTTP 410): the site says this page has been removed.'};
      if(code>=200&&code<400)return {status:`Site responded (HTTP ${code}): this confirms a response, not that the page is safe.`};
      if(code===401||code===403)return {status:`Site responded (HTTP ${code}) but access is restricted; page existence is inconclusive.`};
      return {status:`Site responded with HTTP ${code}; availability is inconclusive.`};
    } catch(err) {
      if(err.code==='ENOTFOUND'||err.code==='EAI_AGAIN')return {status:'Host not found: the domain did not resolve in DNS. Check for a typo or try again later.'};
      if(err.code==='ETIMEDOUT'||err.message==='timeout')return {status:'Could not confirm: the site did not respond before the timeout.'};
      return {status:'Could not confirm: connection or certificate check failed.'};
    }
  }
  return {status:'Could not confirm: redirect limit reached.'};
}

function send(res,status,type,body){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(body);}
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8'};
const server=http.createServer(async(req,res)=>{
  const pathname=new URL(req.url,'http://127.0.0.1').pathname;
  if(req.method==='POST'&&pathname==='/api/check'){
    let body='';req.on('data',chunk=>{body+=chunk;if(body.length>8192)req.destroy();});
    req.on('end',async()=>{try{const data=JSON.parse(body||'{}'),result=inspect(data.url);if(result.ok){result.model=predictModel(data.url);result.model_benchmark=trainingMetrics;if(data.check_live!==false)result.availability=await availability(String(data.url||''));}send(res,200,'application/json; charset=utf-8',JSON.stringify(result));}catch{send(res,400,'application/json; charset=utf-8',JSON.stringify({ok:false,error:'Could not read that URL. Please try again.'}));}});return;
  }
  if(req.method!=='GET'){send(res,405,'text/plain; charset=utf-8','Method not allowed');return;}
  const relative=pathname==='/'?'index.html':decodeURIComponent(pathname.slice(1)),file=path.resolve(root,relative);
  if(!file.startsWith(root+path.sep)){send(res,403,'text/plain; charset=utf-8','Forbidden');return;}
  fs.readFile(file,(err,data)=>{if(err){send(res,404,'text/plain; charset=utf-8','Not found');return;}send(res,200,mime[path.extname(file)]||'application/octet-stream',data);});
});
server.listen(port,'127.0.0.1',()=>console.log(`ClearLink running at http://127.0.0.1:${port} (Ctrl+C to stop)`));
