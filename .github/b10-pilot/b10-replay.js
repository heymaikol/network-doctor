const {Terminal}=require(process.argv[2]); // Exact verified @xterm/headless 6.0.0.
const fs=require("node:fs"), path=require("node:path"), crypto=require("node:crypto"), a=require("node:assert/strict");
const root=process.argv[3], report=process.argv[4], pinPath=process.argv[5];
const sha=s=>crypto.createHash("sha256").update(s).digest("hex"), read=p=>JSON.parse(fs.readFileSync(p));
const labels=["initial","down","up","details","details-exit","actions","actions-exit"];
function validate(bytes){
 const raw=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
 for(let i=0;i<raw.length;i++){
   const c=raw.charCodeAt(i);
   if(c===27){
     let m=/^\x1b\[([?]?[0-9;]*)([@-~])/.exec(raw.slice(i));
     a(m,"unsupported ESC at "+i);
     const [,p,k]=m;
     if(k==="h"||k==="l") a(["?25","?1049","?2004"].includes(p),"unsupported private CSI "+p+k);
     else if(k==="m"){
       const v=p.split(";").map(Number);
       for(let n=0;n<v.length;n++){
         const x=v[n];
         if(x===38||x===48){
           const mode=v[++n], fields=mode===2?3:mode===5?1:0;
           a(fields && n+fields<v.length && v.slice(n+1,n+1+fields).every(z=>Number.isInteger(z)&&z>=0&&z<=255),"invalid palette SGR");
           n+=fields;
         }else a([0,1,2,3,4,7,9,22,23,24,27,29,39,49].includes(x)||x>=30&&x<=37||x>=40&&x<=47||x>=90&&x<=97||x>=100&&x<=107,"unsupported SGR "+x);
       }
     }else if(k==="H") a(p===""||/^\d{0,3};\d{0,3}$/.test(p),"cursor address");
     else if(k==="J"||k==="K") a(["","0","1","2"].includes(p),"erase");
     else if("ABCD".includes(k)) a(/^\d{0,3}$/.test(p),"cursor step");
     else a.fail("unsupported CSI "+p+k);
     i+=m[0].length-1;
   }else a(c>=32 && !(c>=127&&c<=159) || [8,9,10,13].includes(c),"unsupported control "+c);
 }
}
const norm=s=>s.trim().replace(/\s+/g," ");
const same=(x,y)=>{a.equal(x.cell,y.cell);a.equal(x.model,y.model);};
const pairId=x=>[x.cols,x.rows,x.keymap,x.color,x.plan].join("/");
function selectedRow(f){
 const i=f.rows.findIndex(r=>r.startsWith("Selected check:")); a(i>=0);
 return i;
}
function body(f){
 return {rows:f.rows.slice(0,selectedRow(f)+1), cells:f.grid.slice(0,selectedRow(f)+1)};
}
function footer(f){
 return f.rows.slice(selectedRow(f)+1).flatMap(r=>r.split(" · ")).map(norm).filter(Boolean);
}
const expectedCue=keys=>({default:"↑/↓ select",vim:"↑/↓ select",custom:"x/z select"})[keys];
function advance(from,to,why){
 a(to.raw_length>from.raw_length && to.cell!==from.cell && to.model!==from.model,why+" lacks changed raw terminal cells and model");
}
function checkBoard(f,selected,cue,shouldOffer){
 const rows=f.rows, text=rows.join("\n");
 a(text.includes("What Watch knows") && text.includes("Recorded: Failing at 09:47:00") &&
    text.includes("No Watch result between 09:41:00 and 09:47:00") &&
    rows.includes("Selected check: "+selected));
 a.deepEqual(footer(f),[...(shouldOffer?[cue]:[]),"D selected details","p pause","space actions"]);
 return footer(f);
}
(async()=>{
 const manifest=read(path.join(root,"manifest.json")), pin=read(pinPath);
 a.equal(pin.baseline_commit,"fbc1bb284c3db5374a27463adc95292633592c5e");
 a.equal(pin.candidate_watch_blob,"f16faa5bd88fc26659876a5287b125e197496c10");
 a.match(pin.stock_sha256,/^[a-f0-9]{64}$/);a.match(pin.candidate_sha256,/^[a-f0-9]{64}$/);
 a.notEqual(pin.stock_sha256,pin.candidate_sha256);
 a.equal(manifest.external_pin_sha256,sha(fs.readFileSync(pinPath)));
 a.deepEqual(manifest.binary_sha256,{stock:pin.stock_sha256,candidate:pin.candidate_sha256});
 a.equal(manifest.lanes.length,32);
 const expectedLanes=[
   [80,8,"default","rgb"],[80,8,"default","mono"],[80,8,"vim","mono"],[80,8,"custom","rgb"],
   [60,8,"default","rgb"],[60,8,"vim","mono"],[60,7,"default","mono"],[60,7,"custom","rgb"]
 ].flatMap(([cols,rows,keys,color])=>["single","double"].flatMap(plan=>["stock","candidate"].map(arm=>[cols+"x"+rows,keys,color,plan,arm].join("-"))));
 a.deepEqual(manifest.lanes.map(x=>x.lane).sort(),expectedLanes.sort());
 const p=new Map(), edges=[];
 for(const lane of manifest.lanes){
  const d=path.join(root,lane.lane), acks=read(path.join(d,"acks.json")), original=fs.readFileSync(path.join(d,"raw.ansi"));
  a(lane.restored && sha(original)===lane.raw_sha256);
  a.deepEqual(acks.map(x=>x.Event),labels);
  const mv=lane.keymap==="custom"?["7a","78"]:["1b5b42","1b5b41"];
  a.deepEqual(acks.map(x=>x.pressed_hex),[null,...mv,"44","1b","20","1b"]);
  const t=new Terminal({cols:lane.cols,rows:lane.rows,convertEol:false,allowProposedApi:true});
  let prev=Buffer.alloc(0); const frames={}; let anyRGB=false,anyColor=false;
  for(const ack of acks){
   const buffer=fs.readFileSync(path.join(d,ack.Event+".ansi"));
   a(buffer.length===ack.raw_length && sha(buffer)===ack.raw_sha256);
   a(buffer.subarray(0,prev.length).equals(prev) && original.subarray(0,buffer.length).equals(buffer));
   a.deepEqual([ack.Width,ack.Height],[lane.cols,lane.rows]);
   validate(buffer);
   await new Promise(resolve=>t.write(buffer.subarray(prev.length),resolve));
   a.equal(t.buffer.active.type,"alternate");
   const rows=[],cells=[];
   for(let y=0;y<t.rows;y++){
    const ln=t.buffer.active.getLine(t.buffer.active.viewportY+y);
    a(ln);
    rows.push(ln.translateToString(true,0,t.cols));
    const rr=[];
    for(let x=0;x<t.cols;x++){
     const c=ln.getCell(x);a(c);
     const mode=[c.getFgColorMode(),c.getBgColorMode()];
     anyRGB ||= !!(c.isFgRGB()||c.isBgRGB());
     anyColor ||= !!(mode[0]||mode[1]);
     rr.push([c.getChars(),c.getWidth(),...mode,c.getFgColor(),c.getBgColor(),c.isBold(),c.isDim(),c.isItalic(),
       c.isUnderline(),c.isBlink(),c.isInverse(),c.isInvisible(),c.isStrikethrough()]);
    }
    cells.push(rr);
   }
   a.equal(ack.Cue,expectedCue(lane.keymap),"per-ACK effective label differs from independently derived map");
   const expectedSelected=ack.Event==="down" && lane.plan==="double"?2:0;
   a.equal(ack.Selected,expectedSelected,"per-ACK selected index mismatch");
   a.equal(ack.Details,ack.Event==="details","per-ACK Details ownership mismatch");
   a.equal(ack.Actions,ack.Event==="actions","per-ACK Actions ownership mismatch");
   const physicalBoard=rows.includes("What Watch knows");
   a.equal(ack.Board,physicalBoard,"board ACK differs from actual physical heading");
   frames[ack.Event]={...ack,rows,grid:cells,cell:sha(JSON.stringify(cells)),model:sha(ack.View)};
   prev=buffer;
  }
  t.dispose();
  if(lane.color==="rgb") a(anyRGB,lane.lane+" lacks actual RGB cells");
  else a(!anyColor,lane.lane+" unexpectedly emitted visible color cells");
  const f=frames;
  a.equal(f.initial.Selected,0);
  a.equal(f.down.Selected,lane.plan==="single"?0:2);
  a.equal(f.up.Selected,0);
  a(f.details.Details && f.actions.Actions && !f["details-exit"].Details && !f["actions-exit"].Actions);
  a(f.actions.rows.some(r=>r.startsWith("Actions")) && f.actions.rows.join(" ").includes("esc close"));
  a(f.details.rows.some(r=>r.includes("esc/q back")),lane.lane+" Details lacks visible Back");
  if(lane.cols===80) a(f.details.rows.join(" ").includes("Synthetic interface failure"),lane.lane+" lacks actual saved selected evidence");
  same(f.initial,f.up);same(f.initial,f["details-exit"]);same(f.initial,f["actions-exit"]);
  if(lane.plan==="single") same(f.initial,f.down);
  else {advance(f.initial,f.down,"Down");advance(f.down,f.up,"Up");}
  advance(f.up,f.details,"Details open");advance(f.details,f["details-exit"],"Details Esc");
  advance(f["details-exit"],f.actions,"Actions open");advance(f.actions,f["actions-exit"],"Actions Esc");
  const row=lane.plan==="single"?"Interface":"Internet";
  for(const name of ["initial","down","up"]) {
   if(lane.rows===8) a(f[name].Board,lane.lane+" unexpectedly fell back");
   if(f[name].Board){
    checkBoard(f[name],name==="down"?row:"Interface",expectedCue(lane.keymap),lane.plan==="double"||lane.arm==="stock");
   }
  }
  const id=pairId(lane);if(!p.has(id))p.set(id,{});
  p.get(id)[lane.arm]={lane,frames};
 }
 for(const [id,{stock,candidate}] of p){
  a(stock && candidate);
  const s=stock.frames,c=candidate.frames;
  for(const label of ["actions","details"]) same(s[label],c[label]);
  for(const label of ["initial","down","up","details-exit","actions-exit"]){
   if(stock.lane.plan==="double" || !s[label].Board && !c[label].Board) same(s[label],c[label]);
   else if(s[label].Board&&c[label].Board){
    a.deepEqual(body(s[label]),body(c[label]));
    const x=footer(s[label]), y=footer(c[label]), cue=expectedCue(stock.lane.keymap);
    a.equal(x.filter(x=>x===cue).length,1,"stock must have exactly one complete Select chip");
    a.deepEqual(x.filter(x=>x!==cue),y,"remaining ordered Watch controls differ");
   }
   else{
    a.equal(stock.lane.rows,7);
    a(!s[label].Board && c[label].Board,"unexpected new or lost admission");
    edges.push({id,label,stock:"ordinary fallback",candidate:"switchboard fits without misleading chip"});
   }
  }
 }
 a.equal(p.size,16);
 const concise=arm=>{
  const frames={};
  for(const [label,f] of Object.entries(arm.frames)){
   const {grid,View,...out}=f;
   if(f.Board){out.bodyCellSHA256=sha(JSON.stringify(body(f)));out.orderedFooter=footer(f);}
   frames[label]=out;
  }
  return {lane:arm.lane,frames};
 };
 const pairs=[...p].map(([id,{stock,candidate}])=>({id,stock:concise(stock),candidate:concise(candidate)}));
 fs.writeFileSync(report,JSON.stringify({pairs,edges},null,2)+"\n",{flag:"wx"});
})().catch(e=>{console.error(e);process.exitCode=1});
