'use strict';
const a = require('node:assert/strict');
const {spawn, execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const {createHash} = require('node:crypto');
const {gzipSync}=require('node:zlib');
const {once} = require('node:events');
const pause = require('node:timers/promises').setTimeout;

const page = '/docs/installation/';
const chrome = '/usr/bin/google-chrome';
const sha = b => createHash('sha256').update(b).digest('hex');
const mime = {
  'style.css': 'text/css', 'docs.css': 'text/css', 'windows-zip-powershell-location.svg': 'image/svg+xml',
  'network-doctor-logo-128.png': 'image/png', 'network-doctor-logo-32.png': 'image/png',
  'favicon.ico': 'image/x-icon', 'network-doctor-header.webp': 'image/webp', 'signal-serif.woff2': 'font/woff2',
};
const pinned = {
  'style.css': '99ebecb26b807a102ee06b8e8af6a35422a1f8f0089c7a685907447f8d7f9c8a',
  'docs.css': 'da9f42832e6566190bade2f90f2eb62953d3f4a043fbe2a9aefc8cd9e184d7dc',
  'windows-zip-powershell-location.svg': '749a0269749f531d61c22c03034921a34862cff64c5e16b90cdfd142cd2fa8eb',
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


async function main() {
  a(process.argv.length===4,'usage: driver exact-installation.bin ASSET_DIR');
  a.equal(process.getuid() !== 0,true,'Chrome sandbox requires nonroot runner');
  a.equal(process.env.ND_QA_PRIVATE_XVFB,'1'); a.match(process.env.DISPLAY||'',/^:[0-9]+(?:\.0)?$/);
  const xauthority=fs.lstatSync(process.env.XAUTHORITY);
  a(xauthority.isFile() && xauthority.uid===process.getuid() && !(xauthority.mode&0o077),'private Xauthority required');
  let backend='xdotool';
  try {execFileSync('sh',['-c','command -v xdotool'],{timeout:2000});}
  catch(e) {
    if(e.status!==127 && e.status!==1)throw e;
    execFileSync('python3',['-c','import ctypes; ctypes.CDLL("libX11.so.6"); ctypes.CDLL("libXtst.so.6")'],{timeout:2000});
    backend='ctypes';
  }
  a(Number(process.versions.node.split('.')[0])>=22 && typeof WebSocket==='function');
  const [input,assetDir]=process.argv.slice(2);
  const raw=read(input,2<<20), installationSHA=sha(raw);
  a.equal(installationSHA,'44242202d5f4acab198c84e76c2ced2a3206b9ec1d4c2795213864c3dd8c75c2');
  const chromeVersion=execFileSync(chrome,['--version'],{encoding:'utf8',timeout:3000}).trim();
  a.match(chromeVersion,/^Google Chrome \d+\./);
  const launcherRealpath=fs.realpathSync(chrome), launcherSHA256=sha(read(launcherRealpath,512<<20));
  const assets = new Map(), assetHashes = {};
  for (const [name,type] of Object.entries(mime)) {
    const data = read(path.join(assetDir,name),1<<20);
    assetHashes[name] = sha(data);
    a.equal(sha(data),pinned[name]);
    assets.set('/assets/'+name,[type,data]);
  }

  const profile=fs.mkdtempSync(path.join(os.tmpdir(),'nd-zoom-profile-'));
  const servers=[], photos=[], screenshotRows=[];
  let browser,client,bytes=0,output;
  try {
    const [server,origin,finished]=await serve(raw,assets);servers.push(server);
    browser = spawn(chrome, ['--ozone-platform=x11','--window-position=32,32','--window-size=1280,900','--no-first-run','--no-default-browser-check',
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
    async function shot(name,w,h) {
      const {data}=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false,fromSurface:true});
      const b=Buffer.from(data,'base64');
      a.equal(b.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
      a.equal(b.readUInt32BE(16),w);a.equal(b.readUInt32BE(20),h);
      bytes+=b.length;a(bytes<=12<<20,'PNG size limit exceeded');
      const gz=gzipSync(b,{level:9});
      screenshotRows.push(gz.length<=6000?gz.toString('base64'):null);
      photos.push({name:name+'.png',w,h,bytes:b.length,sha256:sha(b)});
    }

    allowed=origin;
    const url=allowed+page+'#windows-zip-no-package-manager-needed';
    const nav=await send('Page.navigate',{url});a(!nav.errorText,'navigation failed');
    let selected, ready, font, gate;
    for(let i=0;i<40;i++){
      rejectIfDenied('install-zoom'); if(interceptError)throw interceptError;
      try {
        const result=await ev(`(() => {
          const im=document.querySelector('picture img[src="/assets/network-doctor-logo-128.png"]');
          return {address:location.href,ready:document.readyState==='complete' && document.styleSheets.length>=2,
            source:im?.complete && im.naturalWidth>0 ? im.currentSrc : '',
            font:[...document.fonts].some(f=>f.family.replace(/['"]/g,'')==='Signal Serif' && f.status==='loaded')};
        })()`);
        ready=result.ready && result.address===url; font=result.font;
        selected=['/assets/network-doctor-header.webp','/assets/network-doctor-logo-128.png'].find(p=>origin+p===result.source);
      } catch(e) {
        if(!/Execution context was destroyed|Cannot find context with specified id/.test(e.message))throw e;
      }
      gate=[page,'/assets/style.css','/assets/docs.css','/assets/signal-serif.woff2',selected||''].map(p=>[p,seen.has(p),status200.has(p),finished.get(p)||0]);
      if(ready && selected && font && gate.every(([,f,c,n])=>f&&c&&n>0))break;
      await pause(75);
    }
    a(ready && selected && font && gate.every(([,f,c,n])=>f&&c&&n>0),'exact assets not loaded');
    const zoom=await require('./qa-native-zoom-steps.cjs')({send,ev,shot,chromePID:browser.pid,backend});
    rejectIfDenied('install-zoom'); if(interceptError)throw interceptError;
    a.deepEqual(photos.map(p=>p.name),['native-zoom-100.png','native-zoom-200.png','native-zoom-reset.png']);
    const receipt={installationSHA,assetHashes,assetGate:gate,chromeVersion,cdpBrowserProduct:version.product,
      launcherRealpath,launcherSHA256,node:process.version,imageOS:process.env.ImageOS||null,imageVersion:process.env.ImageVersion||null,
      backend,zoom,photos};
    const maxImages=20000;
    const transport=screenshotRows.every(s=>s!==null) &&
      screenshotRows.reduce((sum,s)=>sum+s.length,0)<=maxImages;
    const payload=JSON.stringify({...receipt,screenshotTransport:transport?'three-gzip-base64':'omitted-size-cap'});
    a(payload.length<=12000,'receipt size cap');
    output=['ND_NATIVE_ZOOM_RECEIPT '+sha(Buffer.from(payload))+' '+payload];
    if(transport)for(const [i,s] of screenshotRows.entries())
      output.push('ND_NATIVE_ZOOM_PNG '+photos[i].name+' '+photos[i].sha256+' '+s);
    a(Buffer.byteLength(output.join('\n')+'\n')<=32768,'total log cap');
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
  process.stdout.write(output.join('\n')+'\n');
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});

