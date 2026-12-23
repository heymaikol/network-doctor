'use strict';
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
    const received=new Set(), pendingFetch=new Set(), failures=new Map(), diagnostics=[];
    listeners.set('Network.loadingFailed',({requestId,canceled,type})=>{
      if(failures.size>=64)failures.delete(failures.keys().next().value);
      failures.set(requestId,{canceled:!!canceled,type});
    });
    listeners.set('Fetch.requestPaused',({request,requestId,networkId,resourceType})=>{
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
      const p=send(operation,ok?{requestId}:{requestId,errorReason:'BlockedByClient'})
        .catch(e=>{if(!netError)netError={error:e.message,label,networkId};})
        .finally(()=>{pendingFetch.delete(p);lastFetch=Date.now();});
      pendingFetch.add(p);
    });
    listeners.set('Network.responseReceived',({response})=>{
      const u=new URL(response.url);
      if(u.origin===origins[arm]&&response.status===200)received.add(u.pathname);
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
    async function park(){
      stage='drain-before-blank';await drain();
      stage='navigate-blank';const blank=await send('Page.navigate',{url:'about:blank'});a(!blank.errorText);
      let ready=false;
      for(let i=0;i<20;i++){
        try{ready=await ev('location.href==="about:blank" && document.readyState==="complete"');}
        catch(e){if(!/Execution context was destroyed|Cannot find context/.test(e.message))throw e;}
        if(ready)break;await pause(35);
      }
      a(ready,'blank document not ready');
      await drain();
      arm=undefined;received.clear();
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
      const nav=await send('Page.navigate',{url});a(!nav.errorText);
      let p;
      const req=[page,'/assets/style.css','/assets/docs.css','/assets/signal-serif.woff2'];
      if(arm==='candidate')req.push('/assets/copy.js','/assets/disclose.js','/assets/table-scroll.js');
      for(let i=0;i<40;i++){
        fence();
        try{
          if(await ev('location.href==='+JSON.stringify(url)+'&&document.readyState==="complete"')){
            p=await inspectNow();
            if(p?.font && p?.logo && p.sheets===2 && [...req,p.logo].every(x=>received.has(x))){
              stage='document-ready-'+next+(hash?'#'+hash:'');await drain();return p;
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
    stage='before-proof';await drain();a.equal(lanes.length,14);a.equal(photos.length,16);
    save('proof.json',Buffer.from(JSON.stringify({version:version.product,node:process.version,htmlPins,lanes,photos,interaction,anchors,
      noJS:{mechanism:'CSP script-src none',restricted:'visible collapsed summary then natural Tab/Enter opens useful warning and commands',tabs:noJSRestrictedTabs,local:noJSLocal},files},null,2)+'\n'));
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
