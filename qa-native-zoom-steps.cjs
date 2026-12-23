'use strict';
const assert = require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const wait=require('node:timers/promises').setTimeout;

// Reuse existing exact asset/CDP bindings. Its navigation and load checks run first.
module.exports=async function zoomSmoke({send,ev,shot,chromePID,backend}) {
  const x=(...args)=>execFileSync('xdotool',args,{encoding:'utf8',timeout:2000}).trim();
  const py=op=>execFileSync('python3',['./qa-native-zoom-xtest.py',String(chromePID),op],{encoding:'utf8',timeout:2000}).trim();
  const xt=backend==='ctypes';
  assert(xt || backend==='xdotool');
  const ids=xt?[py('window')]:x('search','--all','--onlyvisible','--pid',String(chromePID),'--class','google-chrome').split(/\s+/).filter(Boolean);
  assert.equal(ids.length,1,'require exactly one owned mapped Chrome window');
  const win=ids[0];
  assert.match(win,/^[1-9][0-9]{0,11}$/);
  const owned=()=>assert.equal(xt?py('window'):x('getwindowpid',win),xt?win:String(chromePID),'wrong Chrome owner');
  const focused=()=>assert.equal(xt?py('focused'):x('getwindowfocus'),win,'Chrome lost native X focus');
  owned(); if(xt)py('focus'); else x('windowfocus','--sync',win); focused();
  const read=async()=>{
    owned(); focused();
    const geom=xt?py('geometry'):x('getwindowgeometry','--shell',win);
    const browser=await send('Browser.getWindowForTarget');
    const page=await ev(`(() => ({dpr:devicePixelRatio,w:innerWidth,h:innerHeight,
      scale:visualViewport.scale, focused:document.hasFocus(), doc:location.href,
      outer: [outerWidth,outerHeight], probe:document.getElementById('windows-zip-no-package-manager-needed')!==null}))()`);
    assert(page.focused && page.probe && page.scale === 1 && page.dpr>0 && page.w>0 && page.h>0);
    return {geom,browser,page};
  };
  const key=k=>{
    assert(k==='ctrl+0'||k==='ctrl+plus','unsupported zoom key');
    owned(); focused();
    return xt?py(k==='ctrl+0'?'reset':'plus'):x('key','--clearmodifiers',k);
  }; // XTEST to native focus; no --window / XSendEvent
  const beforeKeys=await read();
  key('ctrl+0');
  await wait(250);
  const baseline=await read();
  const stable=r=>{
    assert.equal(r.geom,baseline.geom);
    assert.deepEqual(r.browser,baseline.browser);
    assert.deepEqual(r.page.outer,baseline.page.outer);
    assert.equal(r.page.doc,baseline.page.doc);
  };
  stable(beforeKeys);
  assert.equal(beforeKeys.page.dpr,baseline.page.dpr,'fresh profile not initially at reset zoom');
  const width=Math.round(baseline.page.w*baseline.page.dpr), height=Math.round(baseline.page.h*baseline.page.dpr);
  const image=(name,r)=>{
    assert(Math.abs(r.page.w*r.page.dpr-width)<=2 && Math.abs(r.page.h*r.page.dpr-height)<=2);
    return shot(name,width,height);
  };
  await image('native-zoom-100',baseline);
  let last=baseline, doubled;
  for(let i=0;i<9 && !doubled;i++) {
    key('ctrl+plus');
    const prior=last;
    for(let j=0;j<20;j++) {
      await wait(75);
      last=await read();stable(last);
      if(last.page.dpr>prior.page.dpr+0.0001)break;
    }
    assert(last.page.dpr>prior.page.dpr+0.0001,'accelerator did not advance browser zoom');
    const ratio=last.page.dpr/baseline.page.dpr;
    assert(ratio<=2.001,'zoom overshot 200%');
    if(Math.abs(ratio-2)<0.001)doubled=last;
  }
  assert(doubled,'did not reach exact double DPR');
  assert(Math.abs(doubled.page.w*2-baseline.page.w)<=3,'layout viewport did not reflow by half');
  assert(Math.abs(doubled.page.h*2-baseline.page.h)<=3,'layout viewport height did not halve');
  await image('native-zoom-200',doubled);
  key('ctrl+0');
  let restored;
  for(let i=0;i<20;i++) {
    await wait(75);restored=await read();stable(restored);
    if(restored.page.dpr===baseline.page.dpr)break;
  }
  assert.deepEqual(restored,baseline);
  await image('native-zoom-reset',restored);
  return {nativeInput:'XTEST focused Chrome',baseline,doubled,restored};
};
