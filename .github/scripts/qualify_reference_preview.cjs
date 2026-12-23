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

const page = '/docs/reference/';
const start = Buffer.from('<h3 id="local-devices">Local devices</h3>');
const stop = Buffer.from('<h3 id="ssh-credential-verification">SSH credential verification</h3>');
const title = 'Ports, source binding, and keyboard alternatives';
const chrome = '/usr/bin/google-chrome';
const sha = b => createHash('sha256').update(b).digest('hex');
const mime = {
  'style.css': 'text/css', 'docs.css': 'text/css', 'table-scroll.js': 'text/javascript',
  'network-doctor-logo-128.png': 'image/png', 'network-doctor-logo-32.png': 'image/png',
  'favicon.ico': 'image/x-icon', 'network-doctor-header.webp': 'image/webp', 'signal-serif.woff2': 'font/woff2',
};
const pinned = {
  'style.css': '99ebecb26b807a102ee06b8e8af6a35422a1f8f0089c7a685907447f8d7f9c8a',
  'docs.css': 'da9f42832e6566190bade2f90f2eb62953d3f4a043fbe2a9aefc8cd9e184d7dc',
  'table-scroll.js': '1ee12b6eb503039b5346132b8565b8f04d3c39a9b3b478d2ef5beda45a27d91f',
  'network-doctor-logo-128.png': '1fde55ab7e065eb8ed1c49bf3c75db6e854bd1820cdaa8dfd80b848c534a667f',
  'network-doctor-header.webp': '8c08d08fa26a6838c09e6a64dc1904840341e190052ff26dc64a140457964f4c',
  'signal-serif.woff2': 'ce4b8463dd05870cc9bb082dc26200da6666377d3923f6d5c36965a3ad63fe51',
  'network-doctor-logo-32.png': 'a11cac057b62ed312e5e7c9c3556401cb6797065d04b070712537ca5b515181d',
  'favicon.ico': '8fbea40c41992e896efb086ffec88911665562754fba930a6dcc02e730972636',
};
const read = (p, cap) => {
  const st = fs.lstatSync(p);
  a(st.isFile() && st.size > 0 && st.size <= cap, 'bounded regular input required');
  const b = fs.readFileSync(p); a.equal(b.length, st.size); return b;
};
function split(raw) {
  const lo = raw.indexOf(start), hi = raw.indexOf(stop);
  a(lo >= 0 && hi > lo && raw.lastIndexOf(start) === lo && raw.lastIndexOf(stop) === hi);
  return [raw.subarray(0, lo), raw.subarray(lo, hi), raw.subarray(hi)];
}

async function serve(raw, assets) {
  const finished = new Map();
  const server = http.createServer((req, res) => {
    const asset = assets.get(req.url);
    if (req.method !== 'GET' || (req.url !== page && !asset)) {
      res.writeHead(404).end(); return;
    }
    const [type, data] = asset || ['text/html; charset=utf-8', raw];
    // Defense in depth; trusted inline page code unchanged. No external navigation is exercised.
    res.writeHead(200, {'Content-Type':type, 'Content-Security-Policy':
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"});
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

function inspect(label) {
  const h = document.getElementById('local-devices');
  const end = document.getElementById('ssh-credential-verification');
  if (!h || !end || h.parentElement !== end.parentElement) return null;
  const section = [];
  for (let n = h; n && n !== end; n = n.nextElementSibling) section.push(n);
  const summaries = section.flatMap(e=>[...e.querySelectorAll('details > summary')]);
  const matches = summaries.filter(e=>e.textContent.trim() === label);
  const s = matches[0], flow = section.find(e=>e.matches('.map-service-path'));
  const other = summaries.find(e=>e.textContent.trim() === 'What counts as evidence?');
  const content = s?.nextElementSibling;
  const v = e=>!!e?.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true,opacityProperty:true});
  const styled = e=>e && getComputedStyle(e);
  const r = s?.getBoundingClientRect(), st = styled(s);
  const txt = e=>e?.textContent.replace(/\s+/g,' ').trim() || '';
  const scroll = document.scrollingElement;
  return {
    w:innerWidth, h:innerHeight, dpr:devicePixelRatio,
    root:Math.max(scroll.scrollWidth, document.documentElement.scrollWidth),
    y:h.getBoundingClientRect().top, scrollY,
    scheme:['light','dark'].find(x=>matchMedia('(prefers-color-scheme: '+x+')').matches),
    forced:matchMedia('(forced-colors: active)').matches, reduced:matchMedia('(prefers-reduced-motion: reduce)').matches,
    styles:[...document.styleSheets].filter(x=>x.href).length,
    matches:matches.length, other:!!other, active:s === document.activeElement,
    focusedStyle:!!s && s.matches(':focus-visible') && st.outlineStyle !== 'none' &&
      parseFloat(st.outlineWidth)>0 && st.outlineColor !== 'rgba(0, 0, 0, 0)',
    summaryVisible:!!r && v(s) && r.width>0 && r.height>0 && r.left>=-1 && r.right<=innerWidth+1 && r.top>=-1 && r.bottom<=innerHeight+1,
    open:!!s?.parentElement.open, renderedContent:v(content) && (content?.getBoundingClientRect().height||0)>0,
    flow:!!flow, flowAfterAddress:!!flow?.previousElementSibling?.textContent.includes('The map records addresses'),
    flowBeforeDetails:!!flow && !!s && !!(flow.compareDocumentPosition(s) & Node.DOCUMENT_POSITION_FOLLOWING),
    flowFits:!!flow && flow.scrollWidth <= flow.clientWidth+1,
    steps:[...(flow?.querySelectorAll('ol > li')||[])].map(txt),
    permission:txt(flow).includes('devices you have permission to check'),
    otherFocused:other === document.activeElement,
  };
}

async function main() {
  const args = process.argv.slice(2);
  a.equal(args.length, 2, 'usage: driver STOCK_FRAGMENT CANDIDATE_SHA');
  const site = '_site';
  const [fragPath,candidatePin] = args;
  const stockPin = 'd5efb9e8467f2451c56b779aac216ab3bd282c695cb666a222297ba79667c203';
  const fragPin = '69ba86c51f6a57e2be947306cbfac26fd0eee03051b72ceb688a2a9de8e3dc38';
  a.match(candidatePin, /^[0-9a-f]{64}$/);
  a.equal(typeof WebSocket, 'function');
  a(Number(process.versions.node.split('.')[0]) >= 22);
  fs.accessSync(chrome, fs.constants.X_OK);
  const chromeVersion = execFileSync(chrome, ['--version'], {encoding:'utf8',timeout:3000}).trim();
  a.match(chromeVersion, /^Google Chrome \d+\./);
  const launcherRealpath=fs.realpathSync(chrome);
  const launcherSHA256=sha(read(launcherRealpath,1<<20)); // wrapper, not browser ELF
  const cand = read(path.join(site, 'docs/reference/index.html'), 2<<20);
  const frag = read(fragPath, 32768), parts = split(cand);
  a.equal(sha(cand), candidatePin); a.equal(frag.length,10914); a.equal(sha(frag),fragPin);
  a(frag.subarray(0,start.length).equals(start) && !frag.includes(stop));
  const stock = Buffer.concat([parts[0],frag,parts[2]]);
  a.equal(sha(stock),stockPin); a.equal(sha(split(stock)[1]),fragPin);
  const assets = new Map(), assetHashes = {};
  for (const [name,type] of Object.entries(mime)) {
    const data = read(path.join(site,'assets',name),1<<20);
    assetHashes[name] = sha(data);
    if (pinned[name]) a.equal(sha(data),pinned[name]);
    assets.set('/assets/'+name,[type,data]);
  }
  const profile = fs.mkdtempSync(path.join(os.tmpdir(),'nd801-profile-'));
  const out = fs.mkdtempSync(path.join(os.tmpdir(),'nd801-proof-'));
  const servers = [], photos = [], lanes = [];
  let browser, client, bytes=0;
  try {
    const origins = {}, finishedByArm = {};
    for (const [arm,raw] of Object.entries({stock,candidate:cand})) {
      const [server,origin,finished] = await serve(raw,assets);
      servers.push(server); origins[arm]=origin; finishedByArm[arm]=finished;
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
    a.equal(version.product.split('/').at(-1),chromeVersion.split(' ').at(-1),'actual DevTools browser version mismatch');
    for (const cmd of ['Page.enable','Runtime.enable','Network.enable']) await send(cmd);
    await send('Network.setBypassServiceWorker',{bypass:true});
    await send('Network.setCacheDisabled',{cacheDisabled:true});
    let allowed, interceptError;
    const unexpected = [], seen = new Set(), status200 = new Set();
    let denied=0;
    function rejectIfDenied(id){
      if(denied)throw Error('blocked page requests '+id+' '+JSON.stringify({denied,samples:unexpected}));
    }
    listeners.set('Network.responseReceived',({response})=>{
      const u=new URL(response.url);
      if (u.origin===allowed && response.status===200) status200.add(u.pathname);
    });
    listeners.set('Fetch.requestPaused',({request,requestId,resourceType})=>{
      let u; try {u=new URL(request.url);} catch {}
      const ok = !!u && u.origin===allowed && !u.username && !u.password && request.method==='GET' && !u.search &&
        (u.pathname===page || assets.has(u.pathname));
      if(ok)seen.add(u.pathname);
      else {
        denied++;
        if(unexpected.length<8){
          const httpURL=u && ['http:','https:'].includes(u.protocol);
          const origin=httpURL && u.origin.length<=120 ? u.origin : httpURL ? '[redacted-origin]' : '[non-http-or-invalid]';
          // Only source-like ASCII paths; omit opaque/credential-bearing URLs,
          // queries, fragments, headers, body data and other arbitrary tokens.
          const p=httpURL && !u.username && !u.password && (
            u.pathname==='/' || u.pathname===page ||
            /^\/(?:assets\/)?[A-Za-z0-9][A-Za-z0-9._-]{0,70}\.(?:ico|png|webp|svg|woff2|css|js|html|txt)$/.test(u.pathname)
          ) ? u.pathname : '[redacted-path]';
          unexpected.push({origin,path:p,query:!!u?.search,
            method:/^[A-Z]{1,12}$/.test(request.method)?request.method:'[other]',
            type:/^[A-Za-z]{1,30}$/.test(resourceType||'')?resourceType:'[other]'});
        }
      }
      void send(ok?'Fetch.continueRequest':'Fetch.failRequest',ok?{requestId}:{requestId,errorReason:'BlockedByClient'})
        .catch(e=>{interceptError=e;});
    });
    await send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    const ev = async expression => {
      const {result,exceptionDetails} = await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
      a(!exceptionDetails,'page evaluation failed'); return result.value;
    };
    const probe = ()=>ev('('+inspect.toString()+')('+JSON.stringify(title)+')');
    async function key(key,code,which,text) {
      const p={key,code,windowsVirtualKeyCode:which,nativeVirtualKeyCode:which};
      await send('Input.dispatchKeyEvent',{type:text?'keyDown':'rawKeyDown',...p,...(text?{text,unmodifiedText:text}:{})});
      await send('Input.dispatchKeyEvent',{type:'keyUp',...p});
    }
    async function shot(name,w,h) {
      const {data}=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false,fromSurface:true});
      const b=Buffer.from(data,'base64');
      a.equal(b.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
      a.equal(b.readUInt32BE(16),w);a.equal(b.readUInt32BE(20),h);
      bytes+=b.length;a(bytes<=12<<20,'PNG size limit exceeded');
      fs.writeFileSync(path.join(out,name+'.png'),b,{flag:'wx'});
      photos.push({name:name+'.png',w,h,bytes:b.length,sha256:sha(b)});
    }
    const matrix=[[320,568],[320,844],[390,844],[1280,900]].flatMap(([w,h])=>['light','dark'].map(s=>[w,h,s,false]));
    matrix.push([320,844,'light',true]);
    for(const [w,h,scheme,forced] of matrix) for(const arm of ['stock','candidate']){
      const id=[arm,w,h,scheme,forced?'forced':'normal'].join('-');
      await send('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:1,mobile:false});
      await send('Emulation.setEmulatedMedia',{media:'screen',features:[
        {name:'prefers-color-scheme',value:scheme},{name:'forced-colors',value:forced?'active':'none'},
        {name:'prefers-reduced-motion',value:forced?'reduce':'no-preference'}]});
      allowed=origins[arm]; seen.clear(); status200.clear();
      const tallies=finishedByArm[arm], prior=new Map(tallies);
      const url=allowed+page+'#local-devices', nav=await send('Page.navigate',{url});
      a(!nav.errorText,'navigation failed');
      let state;
      for(let i=0;i<40;i++){
        try {
          const ready=await ev('location.href==='+JSON.stringify(url)+' && document.readyState==="complete"');
          if(ready){state=await probe();if(state&&state.styles===2)break;}
        } catch(e) {
          if(!/Execution context was destroyed|Cannot find context with specified id/.test(e.message))throw e;
        }
        await pause(50);
      }
      rejectIfDenied(id);
      a(state && state.styles===2,'missing styled frame '+id);
      // The img's src is the fallback; picture selects one actual currentSrc.
      const fallbackLogo='/assets/network-doctor-logo-128.png';
      const webpLogo='/assets/network-doctor-header.webp';
      const font='/assets/signal-serif.woff2';
      const required=[page,'/assets/style.css','/assets/docs.css','/assets/table-scroll.js',font];
      const evidence=paths=>paths.map(p=>[p,seen.has(p),status200.has(p),(tallies.get(p)||0)-(prior.get(p)||0)]);
      const readVisualAssets=()=>ev(`(() => {
        const imgs=[...document.images].filter(e=>e.getAttribute('src')===${JSON.stringify(fallbackLogo)});
        const im=imgs[0], pic=im?.closest('picture');
        const source=pic?.querySelector('source[type="image/webp"]');
        return {count:imgs.length,complete:!!im?.complete,naturalWidth:im?.naturalWidth||0,
          currentSrc:im?.currentSrc||'',loading:im?.getAttribute('loading')||'',display:im?getComputedStyle(im).display:'',
          decorative:im?.getAttribute('alt')==='',webpDecl:source?.getAttribute('srcset')===${JSON.stringify(webpLogo)},
          fontLoaded:[...document.fonts].some(f=>f.family.replace(/['"]/g,'')==='Signal Serif' && f.status==='loaded')};
      })()`);
      let logo, net, validLogo=false, selected;
      for(let i=0;i<35;i++){
        if(interceptError)throw interceptError;
        rejectIfDenied(id);
        logo=await readVisualAssets();
        selected=[webpLogo,fallbackLogo].find(p=>logo.currentSrc===allowed+p);
        net=evidence(selected?[...required,selected]:[...required,webpLogo,fallbackLogo]);
        validLogo=logo.count===1 && logo.complete && logo.naturalWidth>0 && !!selected && logo.decorative && logo.webpDecl;
        if(validLogo && logo.fontLoaded && net.every(([,fetch,cdp200,server200])=>fetch&&cdp200&&server200>0))break;
        await pause(80);
      }
      rejectIfDenied(id);
      const {currentSrc,fontLoaded,...logoSafe}=logo;
      const assetsProof={net,fontLoaded,logo:{...logoSafe,source:selected || (currentSrc?'[other]':'[empty]')}};
      if(!validLogo || !fontLoaded || !net.every(([,fetch,cdp200,server200])=>fetch&&cdp200&&server200>0)){
        throw Error('required asset evidence '+id+' '+JSON.stringify(assetsProof));
      }
      state=await probe();
      a(state && state.styles===2 && state.y>=-2 && state.y<=100,'missing anchored styled frame '+id);
      if(arm==='candidate')a.equal(assetsProof.logo.source,lanes.at(-1).assetsProof.logo.source,'matched logo selection');
      const dimensions = x=>{
        a.deepEqual([x.w,x.h,x.dpr,x.scheme,x.forced,x.reduced],[w,h,1,scheme,forced,forced]);
        a(x.root<=w+1,'document horizontal overflow');
      };
      dimensions(state); a(state.other,'stock evidence disclosure missing');
      const candidate=arm==='candidate'; a.equal(state.matches,Number(candidate)); a.equal(state.flow,candidate);
      if(candidate){
        a(state.flowFits && state.flowAfterAddress && state.flowBeforeDetails && state.permission && !state.open && !state.renderedContent);
        a.equal(state.steps.length,2); a.match(state.steps[0],/15 fixed ports.*interface and source address/);
        a.match(state.steps[1],/port 80.*outside your local network.*Enter diagnoses/);
      }
      await shot(id+'-entry',w,h);
      let tabs=0, focused, opened, closed;
      if(candidate && w===320 && (forced || (h===568 && scheme==='dark'))){
        for(;tabs<220;){
          await key('Tab','Tab',9);tabs++;focused=await probe();
          if(focused?.active)break;
        }
        a(focused?.active && focused.summaryVisible && focused.focusedStyle && !focused.open && !focused.renderedContent,
          'natural Tab did not produce visible disclosure focus');
        await shot(id+'-focus',w,h);
        await key('Enter','Enter',13,'\r'); opened=await probe(); dimensions(opened);
        a(opened.active && opened.open && opened.renderedContent,'Enter did not open while preserving focus');
        await shot(id+'-open',w,h);
        await key(' ','Space',32,' '); closed=await probe(); dimensions(closed);
        a(closed.active && !closed.open && !closed.renderedContent,'Space did not close while preserving focus');
      }
      if(interceptError)throw interceptError;
      rejectIfDenied(id);
      lanes.push({id,entry:state,assetsProof,tabs,focused,opened,closed});
    }
    a.equal(lanes.length,18);a.equal(photos.length,22);
    const receipt={chromeVersion,cdpBrowserProduct:version.product,launcherRealpath,launcherSHA256,node:process.version,imageOS:process.env.ImageOS||null,imageVersion:process.env.ImageVersion||null,
      stockPin,fragPin,candidatePin,assetHashes,lanes,photos};
    fs.writeFileSync(path.join(out,'proof.json'),JSON.stringify(receipt,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({proofDir:out,lanes:lanes.length,photos:photos.length,bytes,
      proofSHA256:sha(fs.readFileSync(path.join(out,'proof.json')))}));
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
