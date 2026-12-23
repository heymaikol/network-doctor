// zoom.cjs PERCENT WIDTHxHEIGHT PAGE.html [SHOT.png] : opens a saved page in Chromium at the browser's own page zoom.
// The zoom is the profile's setting "Page zoom" (Settings, Appearance), written before the start:
// no key is pressed, no CSS zoom, no device emulation. The page itself confirms it.
const {chromium}=require(process.env.PLAYWRIGHT||'playwright-core'),fs=require('fs'),path=require('path'),os=require('os');
const [pct,size,page,shot]=process.argv.slice(2),[w,h]=size.split('x').map(Number);
(async()=>{
  const dir=fs.mkdtempSync(path.join(process.env.PROFILES||os.tmpdir(),'zoom-')); fs.mkdirSync(path.join(dir,'Default'));
  fs.writeFileSync(path.join(dir,'Default/Preferences'),JSON.stringify({partition:{default_zoom_level:{x:Math.log(pct/100)/Math.log(1.2)}}}));
  const c=await chromium.launchPersistentContext(dir,{executablePath:process.env.CHROMIUM||'/usr/bin/chromium-browser',viewport:null,offline:true,args:[`--window-size=${w},${h}`]});
  const p=c.pages()[0]||await c.newPage(); await p.goto('file://'+path.resolve(page));
  const r=await p.evaluate(async()=>{
    const seen=e=>{const b=e.getBoundingClientRect(),s=getComputedStyle(e); return b.width>0&&b.height>0&&s.visibility!=='hidden'};
    const cut=()=>[...document.querySelectorAll('body *')].filter(e=>{ if(!seen(e))return false; const b=e.getBoundingClientRect(); if(b.right<=innerWidth+1&&(b.left>=-1||b.right<=0))return false; // a skip link waits outside on purpose
     
      for(let q=e.parentElement;q;q=q.parentElement){const s=getComputedStyle(q); if(/auto|scroll|hidden|clip/.test(s.overflowX))return false} return true}).map(e=>e.tagName+'.'+e.className).slice(0,5);
    const one=()=>({pageWiderThanWindow:document.documentElement.scrollWidth>innerWidth+1,outside:cut()});
    const first=one(); document.querySelectorAll('details').forEach(d=>d.open=true); const open=one();
    return {browserZoom:devicePixelRatio,window:[outerWidth,outerHeight],cssWidth:innerWidth,first,allOpen:open,visualViewportScale:visualViewport.scale};
  });
  // every old address, one by one, on a fresh page
  const ids=(process.env.IDS||'').split(',').filter(Boolean); let bad=[];
  for(const id of ids){ await p.goto('about:blank'); await p.goto('file://'+path.resolve(page)+'#'+id); await p.waitForTimeout(60);
    const ok=await p.evaluate(id=>{const e=document.getElementById(id); if(!e)return 'missing'; const b=(e.getClientRects()[0]||e.parentElement.getBoundingClientRect()); for(let d=e.closest('details');d;d=d.parentElement.closest('details'))if(!d.open&&!e.closest('summary'))return 'closed'; return b.top<innerHeight&&b.bottom>-1&&b.left<innerWidth?'':'off screen '+Math.round(b.top)},id); if(ok)bad.push(id+': '+ok)}
  if(ids.length)r.addresses=`${ids.length-bad.length} of ${ids.length} visible`; if(bad.length)r.bad=bad;
  if(shot){await p.goto('about:blank'); await p.goto('file://'+path.resolve(page)); const d=await c.newCDPSession(p); fs.writeFileSync(shot,Buffer.from((await d.send('Page.captureScreenshot',{format:'png'})).data,'base64'))}
  console.log(JSON.stringify(r)); await c.close(); fs.rmSync(dir,{recursive:true});
  const zoomed=Math.abs(r.browserZoom-pct/100)<.01; if(!zoomed)console.log('the zoom was not applied'); process.exit(!zoomed||r.first.pageWiderThanWindow||r.allOpen.pageWiderThanWindow||r.allOpen.outside.length||bad.length?1:0);
})();
