'use strict';
const {qualifyCanceledWindowsSVG}=(()=>{
  const module={exports:{}};
'use strict';
const assert = require('node:assert/strict');
const route='/assets/os-windows.svg';
const message='Fetch.continueRequest: Invalid InterceptionId.';
const kinds=['errors','sent','loadingFailed','continued','responses','finished'];
const id=x=>typeof x==='string'&&/^[A-Za-z0-9._:-]{1,96}$/.test(x);
const tick=x=>Number.isSafeInteger(x)&&x>0;
const canonicalOrigin=x=>{
  if(typeof x!=='string'||!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(x))return false;
  try{const u=new URL(x);return u.origin===x&&u.port!=='';}catch{return false;}
};
const identity=(e,n)=>e.nav===n.nav&&e.loader===n.loader&&e.frame===n.frame&&e.origin===n.origin;
const exact=(e,n)=>identity(e,n)&&e.arm==='candidate'&&e.route===route&&e.allowed===true&&e.method==='GET'&&e.type==='Image';
function qualifyCanceledWindowsSVG(x){
  const bad=reason=>({ok:false,reason});
  if(x?.denied!==0||x?.unknown!==0||x?.ambiguity!==false||x?.overflow!==false)return bad('request ledger not clean and complete');
  const n=x.navigation;
  if(!n||![n.nav,n.loader,n.frame].every(id)||!canonicalOrigin(n.origin)||n.arm!=='candidate'||
     n.observed!==true||!tick(n.seq))return bad('navigation not independently tied to observed loader/frame/origin');
  const seenTicks=new Set([n.seq]), by={};
  for(const k of kinds){
    const rows=x[k];
    if(!Array.isArray(rows)||rows.length>48)return bad('invalid '+k);
    by[k]=new Map();
    for(const r of rows){
      if(!r||!id(r.networkId)||!exact(r,n)||!tick(r.seq)||r.seq<=n.seq||
         seenTicks.has(r.seq)||by[k].has(r.networkId))return bad('duplicate/invalid/ambiguous '+k);
      seenTicks.add(r.seq);by[k].set(r.networkId,r);
    }
  }
  for(const k of kinds.filter(k=>k!=='sent'))for(const [i,row] of by[k]){
    const req=by.sent.get(i);
    if(!req||row.seq<=req.seq)return bad('orphan or time-reversed '+k);
  }
  if(x.errors.length===0){
    if(x.loadingFailed.length!==0)return bad('unaccounted image failure');
    return {ok:true,accounted:0};
  }
  if(x.errors.length!==1||x.loadingFailed.length!==1||x.sent.length!==2||
     x.continued.length!==1||x.responses.length!==1||x.finished.length!==1)
    return bad('unaccounted, missing, or duplicate lifecycle');
  const err=x.errors[0], canceled=by.loadingFailed.get(err.networkId);
  if(err.error!==message||!canceled||canceled.canceled!==true||by.continued.has(err.networkId)||
     by.responses.has(err.networkId)||by.finished.has(err.networkId))
    return bad('not the exact correlated canceled request');
  const cont=x.continued[0], res=x.responses[0], fin=x.finished[0], replacement=cont.networkId;
  if(replacement===err.networkId||replacement!==res.networkId||replacement!==fin.networkId||
     by.loadingFailed.has(replacement)||by.errors.has(replacement)||
     cont.ok!==true||res.status!==200||res.redirected!==false||fin.ok!==true||fin.seq<=res.seq)
    return bad('no unique continued, nonredirected HTTP 200 and completed replacement');
  const d=x.dom;
  const latest=Math.max(err.seq,canceled.seq,cont.seq,res.seq,fin.seq);
  if(!d||!identity(d,n)||!tick(d.seq)||d.seq<=latest||d.count!==1||d.exactSrc!==true||
     d.currentSrcExactOriginPath!==true||d.complete!==true||
     !(Number.isSafeInteger(d.naturalWidth)&&d.naturalWidth>0)||d.rendered!==true)
    return bad('post-settlement exact rendered icon not proved');
  return {ok:true,accounted:1};
}
module.exports={qualifyCanceledWindowsSVG};

if(require.main===module || process.argv[1]==='-' && process.argv[2]==='--self-test'){
  assert.deepEqual(process.argv.slice(2),['--self-test']);
  const n={nav:'n1',loader:'l1',frame:'f1',origin:'http://127.0.0.1:49152',arm:'candidate',observed:true,seq:1};
  const s=(i,seq)=>({...n,seq,route,networkId:i,allowed:true,method:'GET',type:'Image'});
  const scenario=()=>({navigation:{...n},denied:0,unknown:0,ambiguity:false,overflow:false,
    sent:[s('1.2',2),s('1.3',3)],
    continued:[{...s('1.3',4),ok:true}],responses:[{...s('1.3',5),status:200,redirected:false}],
    finished:[{...s('1.3',6),ok:true}],errors:[{...s('1.2',8),error:message}],
    loadingFailed:[{...s('1.2',7),canceled:true}],
    dom:{...n,seq:9,count:1,exactSrc:true,currentSrcExactOriginPath:true,complete:true,naturalWidth:28,rendered:true}});
  assert.deepEqual(qualifyCanceledWindowsSVG(scenario()),{ok:true,accounted:1});
  const later=scenario();later.finished[0].seq=10;later.dom.seq=11;
  assert.deepEqual(qualifyCanceledWindowsSVG(later),{ok:true,accounted:1});
  const reversedReports=scenario();reversedReports.errors[0].seq=7;reversedReports.loadingFailed[0].seq=8;
  assert.deepEqual(qualifyCanceledWindowsSVG(reversedReports),{ok:true,accounted:1});
  const clean=scenario();clean.errors=[];clean.loadingFailed=[];clean.sent.shift();
  assert.deepEqual(qualifyCanceledWindowsSVG(clean),{ok:true,accounted:0});
  for(const [label,mutate] of Object.entries({
    denied:x=>{x.denied=1},unknown:x=>{x.unknown=1},ambiguity:x=>{x.ambiguity=true},overflow:x=>{x.overflow=true},
    unobservedNav:x=>{x.navigation.observed=false},
    external:x=>{x.responses[0].origin='https://example.invalid'},wrongPort:x=>{x.finished[0].origin='http://127.0.0.1:49153'},
    wrongLoader:x=>{x.loadingFailed[0].loader='l2'},wrongFrame:x=>{x.sent[1].frame='f2'},wrongDOMFrame:x=>{x.dom.frame='f2'},
    noncanonicalOrigin:x=>{x.navigation.origin='http://127.0.0.1:49152/'},
    wrongError:x=>{x.errors[0].error='Fetch.failRequest: Invalid InterceptionId.'},
    wrongPath:x=>{x.errors[0].route='/assets/result-dns.svg'},wrongMethod:x=>{x.errors[0].method='POST'},
    wrongType:x=>{x.errors[0].type='Document'},unallowed:x=>{x.errors[0].allowed=false},
    duplicateSent:x=>{x.sent.push({...x.sent[1],seq:15})},
    duplicateResponse:x=>{x.responses.push({...x.responses[0],seq:16})},
    contradictoryResponse:x=>{x.responses.push({...x.responses[0],seq:16,status:404})},
    duplicateFinish:x=>{x.finished.push({...x.finished[0],seq:18})},
    duplicateContinue:x=>{x.continued.push({...x.continued[0],seq:20,ok:false})},
    secondError:x=>{x.errors.push({...x.errors[0],networkId:'1.3',seq:12})},
    wrongCancelID:x=>{x.loadingFailed[0].networkId='1.4'},wrongCancelNav:x=>{x.loadingFailed[0].nav='n2'},
    notCanceled:x=>{x.loadingFailed[0].canceled=false},
    replacementCanceled:x=>{x.loadingFailed.push({...x.loadingFailed[0],seq:12,networkId:'1.3'})},
    noFinish:x=>{x.finished=[]},staleFinish:x=>{x.finished[0].seq=2},
    finishBeforeResponse:x=>{x.finished[0].seq=4;x.continued[0].seq=6},
    staleDOMAfterFinishOnly:x=>{x.dom.seq=7},
    staleDOMAfterErrorOnly:x=>{x.finished[0].seq=10}, staleDOMTiesFinish:x=>{x.finished[0].seq=x.dom.seq},
    duplicateEventSeq:x=>{x.continued[0].seq=x.responses[0].seq},
    wrongReplacementId:x=>{x.finished[0].networkId='1.2'},redirected:x=>{x.responses[0].redirected=true},
    wrongCode:x=>{x.responses[0].status=304},failedContinue:x=>{x.continued[0].ok=false},
    wrongCurrentSrc:x=>{x.dom.currentSrcExactOriginPath=false},noDecode:x=>{x.dom.naturalWidth=0},
    notComplete:x=>{x.dom.complete=false},notRendered:x=>{x.dom.rendered=false},
    duplicateIcon:x=>{x.dom.count=2},staleDOMNav:x=>{x.dom.nav='n2'},
  })){
    const x=scenario();mutate(x);
    assert.equal(qualifyCanceledWindowsSVG(x).ok,false,label);
  }
  console.log('4 positive / 43 negative synthetic controls passed');
}

  return module.exports;
})();
const a = require('node:assert/strict');
const {spawn, execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const {createHash} = require('node:crypto');
const {once} = require('node:events');
const pause = require('node:timers/promises').setTimeout;

const chrome = '/usr/bin/google-chrome';
const sha = b => createHash('sha256').update(b).digest('hex');
const read = (p, cap) => {
  const st = fs.lstatSync(p);
  a(st.isFile() && st.size > 0 && st.size <= cap, 'bounded regular input required');
  const b = fs.readFileSync(p); a.equal(b.length, st.size); return b;
};
async function serve(raw, assets, noJS=false) {
  const finished = new Map();
  const server = http.createServer((req, res) => {
    const asset = assets.get(req.url);
    if (req.method !== 'GET' || (req.url !== page && !asset)) {
      res.writeHead(404).end(); return;
    }
    const [type, data] = asset || ['text/html; charset=utf-8', raw];
    // Defense in depth; trusted inline page code unchanged. No external navigation is exercised.
    res.writeHead(200, {'Content-Type':type, 'Content-Security-Policy':
      "default-src 'self'; script-src "+(noJS?"'none'":"'self' 'unsafe-inline'")+"; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"});
    res.once('finish',()=>finished.set(req.url,(finished.get(req.url)||0)+1));
    res.end(data);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return [server, 'http://127.0.0.1:' + server.address().port, finished];
}

async function cdp(url) {
  const ws = new WebSocket(url);
  await Promise.race([once(ws, 'open'), pause(3000).then(() => {throw Error('CDP connect timeout');})]);
  let id = 0;
  const pending = new Map(), listeners = new Map();
  ws.addEventListener('message', ev => {
    const m = JSON.parse(ev.data);
    if (m.id) {
      const done = pending.get(m.id);
      if (done) done(m);
    } else listeners.get(m.method)?.(m.params);
  });
  function send(method, params = {}) {
    const n = ++id;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {pending.delete(n); reject(Error(method + ' timeout'));}, 4000);
      pending.set(n, m => {
        clearTimeout(t); pending.delete(n);
        if (m.error) reject(Error(method + ': ' + m.error.message)); else resolve(m.result);
      });
      ws.send(JSON.stringify({id:n, method, params}));
    });
  }
  return {send, listeners, close:()=>ws.close()};
}

const page='/docs/installation/';
const common={
  "style.css": "99ebecb26b807a102ee06b8e8af6a35422a1f8f0089c7a685907447f8d7f9c8a",
  "network-doctor-logo-128.png": "1fde55ab7e065eb8ed1c49bf3c75db6e854bd1820cdaa8dfd80b848c534a667f",
  "network-doctor-header.webp": "8c08d08fa26a6838c09e6a64dc1904840341e190052ff26dc64a140457964f4c",
  "signal-serif.woff2": "ce4b8463dd05870cc9bb082dc26200da6666377d3923f6d5c36965a3ad63fe51",
  "network-doctor-logo-32.png": "a11cac057b62ed312e5e7c9c3556401cb6797065d04b070712537ca5b515181d",
  "favicon.ico": "8fbea40c41992e896efb086ffec88911665562754fba930a6dcc02e730972636"
};
const pin={
  "stock": {
    "docs.css": "da9f42832e6566190bade2f90f2eb62953d3f4a043fbe2a9aefc8cd9e184d7dc",
    "windows-zip-powershell-location.svg": "749a0269749f531d61c22c03034921a34862cff64c5e16b90cdfd142cd2fa8eb"
  },
  "candidate": {
    "docs.css": "3a74a25a374a6461fc6adf44db93f3f970d2252deb128bf040cebfc0838b31a9",
    "copy.js": "95f54b6134396babe96965a1b3a2fbe67f07b000c8a4d62f9d0da0534e9dc6a0",
    "disclose.js": "8d8519efae9b53f7381bcb1f337ac2cf81a02c83b028b3b2b09d17e081c6f219",
    "table-scroll.js": "1ee12b6eb503039b5346132b8565b8f04d3c39a9b3b478d2ef5beda45a27d91f",
    "os-windows.svg": "71172efc2f4d6557d32ffda91ef1b3542459c297fda22fc3acc324db6f348901",
    "os-macos.svg": "dcc3e6078ad00073cf26486a589c33a8f1d6dd66c925c870cf68df5faef7b901",
    "os-linux.svg": "412b4368cad0d93077bc7c961f8d2514822163a42e2a4aa45dc06441c1e837aa",
    "install-extract.svg": "be1f25d268458734f7098dc7926a1b837954000465fd43ec87ba08a5d94030ad",
    "install-address-bar.svg": "c15fdd4ffaecc3a69f95427a878f87642f2526fa5c4aaed8ddf14fc7db9c0611",
    "install-mac-terminal.svg": "52565b8fb0de6b2a783bde28c38dc5f6ffd086e48731c6d998b354226dbb980e",
    "install-linux-terminal.svg": "88df866cfd875d6303ef0a11cc8a016f619c105d4d7e5526beb63151dadb0989",
    "result-dns.svg": "228b4ed4c7731944d59e7c1edd448f3d2a32b06b0bdb39d79c49da84fbc870b1"
  }
};

const htmlPins={
 stock:[52297,'44242202d5f4acab198c84e76c2ced2a3206b9ec1d4c2795213864c3dd8c75c2'],
 candidate:[51931,'ff6704f00be0766c320e1e7e26e2bf0dbf7cad9ccf9e9d61bc35febef71692d7'],
};
const formats={css:'text/css',js:'text/javascript',svg:'image/svg+xml',ico:'image/x-icon',
  png:'image/png',webp:'image/webp',woff2:'font/woff2'};
function inputs(arm,stockDir){
  const data=read(arm==='stock'?path.join(stockDir,'INSTALL.bin'):'_site/docs/installation/index.html',2<<20);
  a.deepEqual([data.length,sha(data)],htmlPins[arm]);
  const assets=new Map();
  for(const [name,digest] of Object.entries({...common,...pin[arm]})){
    const dir=arm==='stock'&&Object.hasOwn(pin.stock,name)?stockDir:'_site/assets';
    const asset=read(path.join(dir,name),1<<20);
    a.equal(sha(asset),digest,name+' exact asset');
    assets.set('/assets/'+name,[formats[name.split('.').at(-1)],asset]);
  }
  return [data,assets];
}
function inspect(withCensus=false){
  const art=document.querySelector('main#content article.prose');
  if(!art)return null;
  const r=e=>e?.getBoundingClientRect();
  const view=e=>{
    const b=r(e);
    if(!b || !e.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true}) ||
       b.top<0 || b.left<0 || b.bottom>innerHeight || b.right>innerWidth || b.width<1 || b.height<1)return false;
    return e.contains(document.elementFromPoint((b.left+b.right)/2,(b.top+b.bottom)/2));
  };
  const active=document.activeElement, cs=getComputedStyle(active);
  const visible=e=>e?.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true}) && r(e).height>0;
  const os=[...art.querySelectorAll('details.install-os')].map(d=>{
    const e=d.querySelector(':scope > summary');return {id:e.querySelector('h2').id,open:d.open,view:view(e),focused:e===active};
  });
  const b=art.querySelector('a[href="#restricted-networks"]');
  const restricted=document.getElementById('restricted-networks')?.closest('summary');
  const logo=document.querySelector('.brand img');
  const snapshot={w:innerWidth,h:innerHeight,dpr:devicePixelRatio,root:document.scrollingElement.scrollWidth,
    articleOverflow:art.scrollWidth>art.clientWidth+1, os, permission:view(b), active:view(active),
    restrictedFocused:restricted===active,
    focusVisible:active.matches(':focus-visible') &&
     ((cs.outlineStyle!=='none'&&parseFloat(cs.outlineWidth)>0&&cs.outlineColor!=='rgba(0, 0, 0, 0)') || cs.boxShadow!=='none'),
    scheme:matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light',
    forced:matchMedia('(forced-colors: active)').matches,reduced:matchMedia('(prefers-reduced-motion: reduce)').matches,
    font:[...document.fonts].some(f=>f.family.replace(/['"]/g,'')==='Signal Serif'&&f.status==='loaded'),
    logo:logo?.complete && logo.naturalWidth>0 ? new URL(logo.currentSrc).pathname : '',
    sheets:[...document.styleSheets].filter(s=>s.href).length,
    copy:[...art.querySelectorAll('button.copy')].filter(visible).length};
  if(withCensus){
    const clone=art.cloneNode(true), c=[clone,...clone.querySelectorAll('*')];
    [art,...art.querySelectorAll('*')].forEach((e,i)=>{
      const st=getComputedStyle(e);
      if(st.display==='none'||['collapse','hidden'].includes(st.visibility))c[i].setAttribute('hidden','');
    });
    snapshot.census='<!doctype html><main id="content">'+clone.outerHTML+'</main>';
  }
  return snapshot;
}

function commands(){
  const text=e=>e?.textContent.replace(/\s+/g,' ').trim()||'';
  const scope=document.getElementById('restricted-networks').closest('details');
  const os=[...document.querySelectorAll('details.install-os')], local=' --no-reference-egress --public-dns=';
  const win='.'+String.fromCharCode(92)+'netdoc.exe';
  const online='This goes online: to public test services, a public DNS server, and GitHub to look for a newer version. Not allowed? Check only this computer.';
  const onlyLocal='Only local checks allowed: do not add a site name. That can contact the site and use your configured DNS server. Without one, this contacts none of them. It checks the interface and link of this computer, and cannot tell whether the internet is reachable.';
  function lane(box,cmd,warning){
    const pre=[...box.querySelectorAll('pre')].find(e=>text(e)===cmd);
    const p=[...box.querySelectorAll('p')].find(e=>text(e)===warning);
    const button=pre?.nextElementSibling;
    return {exists:!!pre,warning:!!p&&!!pre&&!!(p.compareDocumentPosition(pre)&4),
      available:!!pre&&pre.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true}),
      copy:button?.matches('button.copy')||false,
      copyAfter:!!p&&!!button&&!!(p.compareDocumentPosition(button)&4)};
  }
  const linux=os[2], tables=[...linux.querySelectorAll('table')].slice(0,2)
    .map(t=>[...t.querySelectorAll('tbody tr')].map(row=>[...row.cells].map(text)));
  const artImages=os.map(d=>[...d.querySelectorAll('img')].map(e=>{
    const p=e.getAttribute('src'), b=e.getBoundingClientRect();
    return {p,ok:e.complete&&e.naturalWidth>0&&e.currentSrc===location.origin+p&&
      e.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true})&&b.width>0&&b.height>0};
  }));
  return {normal:os.map((d,i)=>lane(d,i===0?win:'netdoc',online)),
    local:[lane(scope,'netdoc'+local,onlyLocal),lane(scope,win+local,onlyLocal)],artImages,
    linux:tables, linuxStop:text(linux).includes('Anything else: stop, not supported.'),
    linuxPrefix:text(linux).includes('The name starts with network-doctor_'),
    placeholders:[...linux.querySelectorAll('pre')].filter(x=>text(x).includes('X.Y.Z')).map(x=>[text(x),x.nextElementSibling?.matches('button.copy')||false])};
}
async function main(){
  a.equal(process.argv.length,3,'usage: qa-823.cjs STOCK_FIXTURE_DIR');
  const stockDir=process.argv[2], stock=inputs('stock',stockDir), candidate=inputs('candidate',stockDir);
  a.equal(typeof WebSocket,'function'); a(Number(process.versions.node.split('.')[0])>=22);
  fs.accessSync(chrome,fs.constants.X_OK);
  const chromeVersion=execFileSync(chrome,['--version'],{encoding:'utf8',timeout:3000}).trim();
  a.match(chromeVersion,/^Google Chrome \d+\./);
  const profile=fs.mkdtempSync(path.join(os.tmpdir(),'nd823-profile-'));
  const out=fs.mkdtempSync(path.join(os.tmpdir(),'nd823-proof-'));
  const seeds={stock,candidate,noJS:candidate}, servers=[], origins={}, routes={};
  const lanes=[], photos=[], files=[];
  let browser,client,bytes=0;
  try{
    for(const [arm,[raw,map]] of Object.entries(seeds)){
      const [srv,origin]=await serve(raw,map,arm==='noJS');servers.push(srv);origins[arm]=origin;routes[arm]=map;
    }
    browser = spawn(chrome, ['--headless','--no-first-run','--no-default-browser-check',
      '--disable-background-networking','--disable-extensions','--disable-sync','--disable-component-update',
      '--no-proxy-server','--remote-debugging-address=127.0.0.1','--remote-debugging-port=0',
      '--user-data-dir='+profile,'about:blank'],{stdio:'ignore'});
    let spawnError; browser.on('error',e=>{spawnError=e;});
    const marker = path.join(profile,'DevToolsActivePort');
    for(let i=0;i<60 && !fs.existsSync(marker);i++){
      if(spawnError)throw spawnError;
      a.equal(browser.exitCode,null,'Chrome exited');
      await pause(100);
    }
    const port = Number(fs.readFileSync(marker,'utf8').split('\n')[0]);
    a(Number.isInteger(port) && port>0 && port<65536);
    const dev = 'http://127.0.0.1:'+port;
    const tabs = await (await fetch(dev+'/json/list',{signal:AbortSignal.timeout(2000)})).json();
    const ws = new URL(tabs.find(t=>t.type==='page'&&t.url==='about:blank').webSocketDebuggerUrl);
    a.equal(ws.host,'127.0.0.1:'+port); a.equal(ws.protocol,'ws:');
    client = await cdp(ws.href);

    const {send,listeners}=client;
    const version=await send('Browser.getVersion');
    a.equal(version.product.split('/').at(-1),chromeVersion.split(' ').at(-1));
    for(const component of ['Page','Runtime','Network'])await send(component+'.enable');
    await send('Network.setBypassServiceWorker',{bypass:true});
    await send('Network.setCacheDisabled',{cacheDisabled:true});
    let arm, netError, denied=0, stage='startup', lane='startup', lastFetch=Date.now();
    const received=new Set(), pendingFetch=new Set(), failures=new Map(), diagnostics=[], cancellations=[];
    const watched='/assets/os-windows.svg', specialError='Fetch.continueRequest: Invalid InterceptionId.';
    let logical=0, tick=0, log;
    const bounded=(l,key,entry)=>{
      if(l[key].length>=48){l.overflow=true;return;}
      l[key].push(entry);
    };
    const observe=(l,key,req,detail)=>bounded(l,key,{...req,...detail,seq:++tick});
    function watchedURL(raw){
      if(!log)return false;
      try{
        const u=new URL(raw);
        return u.origin===log.origin&&u.pathname===watched;
      }catch{return false;}
    }
    listeners.set('Page.frameNavigated',({frame})=>{
      if(!log || frame.parentId)return;
      let u;try{u=new URL(frame.url);}catch{return;}
      if(u.origin!==log.origin || u.pathname!==page || u.search)return;
      if(log.navigation){log.ambiguity=true;return;}
      log.navigation={nav:log.nav,loader:frame.loaderId,frame:frame.id,origin:u.origin,
        arm:'candidate',observed:true,seq:++tick};
    });
    listeners.set('Network.requestWillBeSent',({requestId,request,loaderId,frameId,type,redirectResponse,documentURL})=>{
      if(!watchedURL(request.url)){
        if(log?.byID.has(requestId))log.ambiguity=true;
        return;
      }
      const l=log,n=l.navigation;
      // No backfilling identity if this starts before the actual frame commit.
      if(!n){l.unknown++;return;}
      let u,doc;try{u=new URL(request.url);doc=new URL(documentURL);}catch{l.unknown++;return;}
      if(redirectResponse || l.byID.has(requestId)){l.ambiguity=true;return;}
      if(!requestId||loaderId!==n.loader||frameId!==n.frame||u.origin!==n.origin||
         doc.origin!==n.origin||doc.pathname!==page||doc.search||u.search||u.username||u.password||
         type!=='Image'||request.method!=='GET'||!routes.candidate.has(u.pathname)){
        l.unknown++;return;
      }
      const req={nav:n.nav,loader:loaderId,frame:frameId,origin:u.origin,arm:'candidate',
        route:u.pathname,method:request.method,type,allowed:true,networkId:requestId};
      if(l.byID.size>=48){l.overflow=true;return;}
      l.byID.set(requestId,req);observe(l,'sent',req,{});
    });
    listeners.set('Network.loadingFinished',({requestId})=>{
      const req=log?.byID.get(requestId);
      if(req)observe(log,'finished',req,{ok:true});
    });
    listeners.set('Network.loadingFailed',({requestId,canceled,type})=>{
      if(failures.size>=64)failures.delete(failures.keys().next().value);
      failures.set(requestId,{canceled:!!canceled,type});
      const req=log?.byID.get(requestId);
      if(req)observe(log,'loadingFailed',req,{type,canceled:canceled===true});
    });
    listeners.set('Fetch.requestPaused',({request,requestId,networkId,resourceType,frameId})=>{
      lastFetch=Date.now();
      let u; try{u=new URL(request.url);}catch{}
      const target=u?.origin===origins[arm]&&typeof arm==='string';
      const ok=!!u&&target&&!u.username&&!u.password&&!u.search&&request.method==='GET'&&
        (u.pathname===page||routes[arm].has(u.pathname));
      const label={arm:arm||'none',stage,lane,type:/^[A-Za-z]{1,30}$/.test(resourceType||'')?resourceType:'other',
        method:/^[A-Z]{1,12}$/.test(request.method)?request.method:'other',
        route:target&&(u.pathname===page||routes[arm].has(u.pathname))?u.pathname:'[other]',allowed:ok};
      if(!ok){denied++;if(diagnostics.length<6)diagnostics.push(label);}
      const operation=ok?'Fetch.continueRequest':'Fetch.failRequest';
      const watchIt=arm==='candidate'&&watchedURL(request.url), l=watchIt?log:null, req=l?.byID.get(networkId);
      const eligible=!!req&&ok&&resourceType==='Image'&&req.frame===frameId&&request.method===req.method&&req.origin===u.origin&&req.route===u.pathname;
      if(l&&!eligible)l.unknown++;
      const p=send(operation,ok?{requestId}:{requestId,errorReason:'BlockedByClient'})
        .then(()=>{if(eligible)observe(l,'continued',req,{ok:true});})
        .catch(e=>{
          if(eligible&&l===log&&stage!=='navigate-blank'&&e.message===specialError){
            observe(l,'errors',req,{error:e.message});
          }else if(!netError)netError={error:e.message,label,networkId};
        })
        .finally(()=>{pendingFetch.delete(p);lastFetch=Date.now();});
      pendingFetch.add(p);
    });
    listeners.set('Network.responseReceived',({requestId,response,loaderId,frameId,type})=>{
      const u=new URL(response.url);
      if(u.origin===origins[arm]&&response.status===200)received.add(u.pathname);
      const req=log?.byID.get(requestId);
      if(req){
        if(u.origin!==req.origin||u.pathname!==req.route||u.search||u.username||u.password||
           loaderId!==req.loader||frameId!==req.frame||type!==req.type)log.ambiguity=true;
        else observe(log,'responses',req,{status:response.status,redirected:false});
      }else if(watchedURL(response.url)&&log.errors.length)log.unknown++;
    });
    await send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    // Stub clipboard only, never touch the real clipboard or execute any command.
    await send('Page.addScriptToEvaluateOnNewDocument',{source:"Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async s=>window.__ndCopies.push(s)}});window.__ndCopies=[];"});
    const ev=async expression=>{
      const {result,exceptionDetails}=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
      a(!exceptionDetails,'page evaluation');return result.value;
    };
    const inspectNow=(census=false)=>ev('('+inspect.toString()+')('+census+')');
    const call=f=>ev('('+f.toString()+')()');
    async function key(key,code,n,text){
      const d={key,code,windowsVirtualKeyCode:n,nativeVirtualKeyCode:n};
      await send('Input.dispatchKeyEvent',{type:text?'keyDown':'rawKeyDown',...d,...(text?{text,unmodifiedText:text}:{})});
      await send('Input.dispatchKeyEvent',{type:'keyUp',...d});
    }
    const tab=()=>key('Tab','Tab',9), enter=()=>key('Enter','Enter',13,'\r'), space=()=>key(' ','Space',32,' ');
    const fence=()=>{
      if(netError)throw Error(JSON.stringify({at:stage,error:netError.error,request:netError.label,
        loadingFailed:failures.get(netError.networkId)||null,denied,samples:diagnostics}));
      if(denied)throw Error(JSON.stringify({at:stage,error:'unexpected request blocked',denied,samples:diagnostics}));
    };
    async function drain(){
      for(let i=0;i<50;i++){
        if(netError){
          // Give independent Network.loadingFailed a bounded chance to arrive
          // for diagnosis only. Even an explicitly canceled request still fails.
          await pause(120);fence();
        }
        fence();
        if(pendingFetch.size===0&&Date.now()-lastFetch>=160)return;
        await pause(35);
      }
      throw Error(JSON.stringify({at:stage,error:'Fetch did not drain',pending:pendingFetch.size}));
    }
    async function checkCancellation(){
      const l=log;
      if(!l?.errors.length){
        if(l?.loadingFailed.length)throw Error('unaccounted Windows icon failure '+lane);
        return;
      }
      let last;
      for(let tries=0;tries<30;tries++){
        await drain();
        if(!l.navigation||!l.navigateResult)throw Error('canceled Image without observed commit '+lane);
        const n=l.navigation, before=(await send('Page.getFrameTree')).frameTree.frame;
        if(before.id!==n.frame||before.loaderId!==n.loader||before.securityOrigin!==n.origin||
           l.navigateResult.frameId!==n.frame||l.navigateResult.loaderId!==n.loader){
          throw Error('canceled Image navigation/frame not attributable '+lane);
        }
        // This lower bound precedes the actual Runtime.evaluate; an event
        // delivered during the evaluation cannot backdate DOM acceptance.
        const sampleSeq=++tick;
        const dom=await ev(`(() => {
          const e=document.getElementById('windows')?.closest('summary');
          const imgs=[...(e?.querySelectorAll('img')||[])], im=imgs[0], r=im?.getBoundingClientRect();
          return {sameDocument:location.href===${JSON.stringify(l.href)}&&location.origin===${JSON.stringify(n.origin)},
            count:imgs.length,exactSrc:im?.getAttribute('src')===${JSON.stringify(watched)},
            currentSrcExactOriginPath:im?.currentSrc===${JSON.stringify(n.origin+watched)},
            complete:im?.complete===true,naturalWidth:im?.naturalWidth||0,
            rendered:!!im?.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true})&&r.width>0&&r.height>0};
        })()`);
        const after=(await send('Page.getFrameTree')).frameTree.frame;
        if(!dom.sameDocument||after.id!==before.id||after.loaderId!==before.loaderId||
           after.securityOrigin!==before.securityOrigin||l!==log)throw Error('stale canceled Image DOM receipt '+lane);
        last=qualifyCanceledWindowsSVG({...l,denied,dom:{...dom,seq:sampleSeq,nav:n.nav,
          origin:after.securityOrigin,frame:after.id,loader:after.loaderId}});
        if(last.ok){
          if(!l.reported){
            if(cancellations.length>=18)throw Error('too many navigation cancellation receipts');
            cancellations.push({lane,phase:stage,nav:n.nav,accounted:last.accounted,
              canceled:l.errors[0].networkId,replacement:l.finished[0].networkId});l.reported=true;
          }
          return;
        }
        if(l.ambiguity||l.unknown||l.overflow||l.errors.length>1)break;
        await pause(40);
      }
      throw Error(JSON.stringify({lane,stage,reason:last?.reason||'unqualified image cancellation',
        nav:l.nav,unknown:l.unknown,ambiguity:l.ambiguity,overflow:l.overflow,
        events:Object.fromEntries(['sent','errors','loadingFailed','continued','responses','finished'].map(k=>[k,{count:l[k].length,first:l[k].slice(0,4).map(e=>[e.networkId,e.seq])}]))}));
    }
    async function park(){
      stage='drain-before-blank';await drain();await checkCancellation();
      const previous=log?.errors.length||0;
      stage='navigate-blank';const blank=await send('Page.navigate',{url:'about:blank'});a(!blank.errorText);
      let ready=false;
      for(let i=0;i<20;i++){
        try{ready=await ev('location.href==="about:blank" && document.readyState==="complete"');}
        catch(e){if(!/Execution context was destroyed|Cannot find context/.test(e.message))throw e;}
        if(ready)break;await pause(35);
      }
      a(ready,'blank document not ready');
      await drain();
      if((log?.errors.length||0)!==previous)throw Error('late image cancellation while parking '+lane);
      arm=undefined;log=undefined;received.clear();
    }
    async function media(w,h,s,force){
      // Avoid media/viewport changes while the previous page may load assets.
      await park();lane=[w,h,s,force?'forced':'normal'].join('-');stage='set-media';
      await send('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:1,mobile:false});
      await send('Emulation.setEmulatedMedia',{media:'screen',features:[
        {name:'prefers-color-scheme',value:s},{name:'forced-colors',value:force?'active':'none'},
        {name:'prefers-reduced-motion',value:force?'reduce':'no-preference'}]});
    }
    async function load(next,hash=''){
      if(arm)await park();
      arm=next;received.clear();stage='navigate-'+next+(hash?'#'+hash:'');
      const url=origins[arm]+page+(hash?'#'+hash:'');
      if(next==='candidate')log={nav:'n'+(++logical),origin:origins.candidate,href:url,byID:new Map(),
        unknown:0,ambiguity:false,overflow:false,sent:[],errors:[],loadingFailed:[],continued:[],responses:[],finished:[]};
      const nav=await send('Page.navigate',{url});a(!nav.errorText);
      if(log)log.navigateResult=nav;
      let p;
      const req=[page,'/assets/style.css','/assets/docs.css','/assets/signal-serif.woff2'];
      if(arm==='candidate')req.push('/assets/copy.js','/assets/disclose.js','/assets/table-scroll.js');
      for(let i=0;i<40;i++){
        fence();
        try{
          if(await ev('location.href==='+JSON.stringify(url)+'&&document.readyState==="complete"')){
            p=await inspectNow();
            if(p?.font && p?.logo && p.sheets===2 && [...req,p.logo].every(x=>received.has(x))){
              stage='document-ready-'+next+(hash?'#'+hash:'');await drain();await checkCancellation();return p;
            }
          }
        }catch(e){if(!/Execution context was destroyed|Cannot find context/.test(e.message))throw e;}
        await pause(75);
      }
      throw Error('document/required assets not ready: '+arm+' missing '+req.filter(x=>!received.has(x)).join(','));
    }
    function fit(p,w,h,s,f){
      a.deepEqual([p.w,p.h,p.dpr,p.scheme,p.forced,p.reduced],[w,h,1,s,f,f]);
      a(p.root<=w+1&&!p.articleOverflow,'horizontal overflow');
    }
    function save(name,b){
      bytes+=b.length;a(bytes<16<<20);fs.writeFileSync(path.join(out,name),b,{flag:'wx'});
      files.push({name,bytes:b.length,sha256:sha(b)});
    }
    async function shot(id,w,h){
      const x=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false,fromSurface:true});
      const b=Buffer.from(x.data,'base64');a.equal(b.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
      a.deepEqual([b.readUInt32BE(16),b.readUInt32BE(20)],[w,h]);save(id+'.png',b);photos.push(id);
    }
    async function census(name){
      const p=await inspectNow(true);
      a(p.census.length<90000);save(name+'.census.html',Buffer.from(p.census));
    }
    async function findFocus(test){
      for(let i=0;i<120;i++){await tab();const p=await inspectNow();if(test(p)){
        a(p.active&&p.focusVisible,'keyboard focus not visibly drawn');return i+1;
      }}
      throw Error('keyboard target unreachable');
    }
    const options=['windows','macos','linux'];
    const images=[
      ['os-windows.svg','install-extract.svg','install-address-bar.svg','result-dns.svg'],
      ['os-macos.svg','install-mac-terminal.svg','result-dns.svg'],
      ['os-linux.svg','install-linux-terminal.svg','result-dns.svg'],
    ].map(items=>items.map(x=>'/assets/'+x));
    const matrix=[[320,568],[390,844],[1280,900]].flatMap(([w,h])=>['light','dark'].map(s=>[w,h,s,false]));
    matrix.push([320,568,'light',true]);
    for(const [w,h,s,f] of matrix){
      await media(w,h,s,f);
      for(const side of ['stock','candidate']){
        const p=await load(side);fit(p,w,h,s,f);
        if(side==='candidate'){
          a.deepEqual(p.os.map(o=>o.id),options);a(p.os.every(o=>!o.open));
          if(w===320)a(p.os.every(o=>o.view)&&p.permission,'first screen must show all choices and ask-first route');
        }
        const id=[side,w,h,s,f?'forced':'normal'].join('-');await shot(id,w,h);lanes.push({id,p});
      }
    }
    await media(320,568,'dark',false);
    await load('stock');await census('stock-closed');
    await load('candidate');await census('candidate-closed');
    const interaction=[];
    for(const [i,id] of options.entries()){
      const n=await findFocus(p=>p.os.some(o=>o.id===id&&o.focused));
      if(i===0)await shot('windows-keyboard-focus-320',320,568);
      await enter();let p=await inspectNow();fit(p,320,568,'dark',false);
      a.deepEqual(p.os.filter(o=>o.open).map(o=>o.id),[id]);
      a(p.os[i].focused&&p.active&&p.focusVisible);
      let cs;
      for(let tries=0;tries<15;tries++){
        fence();cs=await call(commands);
        if(cs.artImages[i].every(x=>x.ok))break;
        await pause(80);
      }
      const cmd=cs.normal[i];a(cmd.exists&&cmd.warning&&cmd.available&&cmd.copy&&cmd.copyAfter);
      a.deepEqual(cs.artImages[i],images[i].map(p=>({p,ok:true})),id+' exact loaded rendered SVGs');
      if(i===2){
        a.deepEqual(cs.linux,[[['x86_64 (Intel, AMD)','…_amd64.deb'],['aarch64 (ARM)','…_arm64.deb']],
         [['x86_64 (Intel, AMD)','…_amd64.rpm'],['aarch64 (ARM)','…_arm64.rpm']]]);
        a(cs.linuxStop&&cs.linuxPrefix);
        a.deepEqual(cs.placeholders,[['sudo apt install ./network-doctor_X.Y.Z_linux_ARCH.deb',false],
          ['sudo dnf install ./network-doctor_X.Y.Z_linux_ARCH.rpm',false]]);
      }
      await census('candidate-'+id);await space();p=await inspectNow();
      a(p.os.every(o=>!o.open)&&p.os[i].focused&&p.active&&p.focusVisible);
      interaction.push({id,tabs:n,command:cmd,images:cs.artImages[i]});
    }
    const anchors=['restricted-networks','arch-linux-community-aur','verify-a-windows-zip-in-powershell'];
    for(const id of anchors){
      await load('candidate',id);
      const evidence=await ev(`(() => {
        const e=document.getElementById(${JSON.stringify(id)}); let depth=0;
        for(let d=e?.closest('details');d;d=d.parentElement.closest('details')){if(!d.open)return false;depth++}
        const active=document.activeElement,r=e?.getBoundingClientRect(), ar=active.getBoundingClientRect();
        const contained=b=>b&&b.width>0&&b.height>0&&b.top>=0&&b.bottom<=innerHeight&&b.left>=0&&b.right<=innerWidth;
        return depth>0 && document.querySelectorAll('[id="'+e.id+'"]').length===1 &&
          e.closest('summary')===active && contained(r) && contained(ar) &&
          active.contains(document.elementFromPoint((ar.left+ar.right)/2,(ar.top+ar.bottom)/2));
      })()`);
      a(evidence,'hash did not reveal and focus expected disclosure '+id);
      if(id==='restricted-networks'){
        const c=await call(commands);a(c.local.every(x=>x.exists&&x.warning&&x.available&&x.copy&&x.copyAfter));
        a.deepEqual(await ev('window.__ndCopies'),[]);
        let found=false;
        for(let i=0;i<30;i++){
          await tab();
          if(await ev("document.activeElement.matches('button.copy')&&document.activeElement.getAttribute('aria-label')==='Copy netdoc --no-reference-egress --public-dns='")){found=true;break;}
        }
        a(found);const copyFocus=await inspectNow();a(copyFocus.active&&copyFocus.focusVisible,'copy focus not in viewport/visible');await enter();
        for(let i=0;i<20 && !await ev("document.activeElement.nextElementSibling?.textContent==='✓ Copied'");i++)await pause(40);
        a.deepEqual(await ev('window.__ndCopies'),['netdoc --no-reference-egress --public-dns=']);
        a(await ev(`(() => {
          const e=document.activeElement.nextElementSibling,r=e?.getBoundingClientRect();
          return e?.getAttribute('role')==='status'&&e.textContent==='✓ Copied'&&
            e.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true})&&
            r.width>0&&r.height>0&&r.left>=0&&r.right<=innerWidth&&r.top>=0&&r.bottom<=innerHeight;
        })()`),'copy confirmation status not visible in viewport');
        await shot('local-only-copy-320',320,568);
      }
    }
    await load('noJS','restricted-networks');
    a(await ev("(()=>{const e=document.getElementById('restricted-networks');return e.getBoundingClientRect().height>0&&!e.closest('details').open&&document.querySelectorAll('button.copy').length===0})()"));
    const noJSRestrictedTabs=await findFocus(p=>p.restrictedFocused);
    await enter();
    const noJSLocal=(await call(commands)).local;
    a(noJSLocal.every(x=>x.exists&&x.warning&&x.available&&!x.copy),'no-JS two-step restricted route does not reveal warnings and commands');
    await load('noJS');await findFocus(p=>p.os[0]?.focused);await enter();
    a((await inspectNow()).os[0].open);
    const fallback=(await call(commands)).normal[0];a(fallback.exists&&fallback.warning&&fallback.available&&!fallback.copy);
    stage='before-proof';await drain();await checkCancellation();a.equal(lanes.length,14);a.equal(photos.length,16);
    save('proof.json',Buffer.from(JSON.stringify({version:version.product,node:process.version,htmlPins,lanes,photos,interaction,anchors,
      cancellations,noJS:{mechanism:'CSP script-src none',restricted:'visible collapsed summary then natural Tab/Enter opens useful warning and commands',tabs:noJSRestrictedTabs,local:noJSLocal},files},null,2)+'\n'));
    console.log(JSON.stringify({out,lanes:lanes.length,photos:photos.length,proofSHA256:sha(fs.readFileSync(path.join(out,'proof.json')))}));
  } finally {
    client?.close();
    if(browser?.pid && browser.exitCode===null){
      const exited=once(browser,'exit'); browser.kill('SIGTERM');
      await Promise.race([exited,pause(1000)]);
      if(browser.exitCode===null && browser.signalCode===null){browser.kill('SIGKILL');await Promise.race([exited,pause(1000)]);}
    }
    for(const server of servers){server.closeAllConnections();server.close();}
    fs.rmSync(profile,{force:true,recursive:true});
  }
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
