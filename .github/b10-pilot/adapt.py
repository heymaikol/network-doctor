import hashlib, pathlib, re, sys
def h(b): return hashlib.sha256(b).hexdigest()
def replace(s,a,b):
    assert s.count(a)==1, a
    return s.replace(a,b)
src,dst=(pathlib.Path(x) for x in sys.argv[1:])
stock='fda91f29267f5e3cf0ad7091efd5d5d2a35be444'
watch='a7e0b1dc8b5c45709ef5721860111075389f3db1'
for name,pin in {
 'b10-wrapper.go':'d0f4aad1e24c5e4ead412681ce7d0b58e3bd50df3b0b9d28531fb899101879a5',
 'b10-capture.py':'0404ecfb0aed51eac89a0c28a866cf9d0a8da1156e1d7535102bbc5259be589f',
 'b10-replay.js':'749888bafd1793d6bca57d6b757f3f30603c7ccbfa7d4dbf76a61146dc082d45',
}.items():
    b=(src/name).read_bytes()
    assert h(b)==pin, name
    s=b.decode()
    if name == 'b10-wrapper.go':
        s=replace(s, '\ttea "github.com/charmbracelet/bubbletea"\n', '\ttea "github.com/charmbracelet/bubbletea"\n\t"github.com/charmbracelet/lipgloss"\n\t"github.com/charmbracelet/x/term"\n')
        s=replace(s, '\tCue                     string\n', '\tCue                     string\n\tTTY                     bool\n\tColorProfile            int\n')
        s=replace(s, '\t\tCue: w.m.keys.pairLabel(ctxList, actUp, actDown) + " select", View: w.m.View(),\n', '\t\tCue: w.m.keys.pairLabel(ctxList, actUp, actDown) + " select", View: w.m.View(),\n\t\tTTY: term.IsTerminal(os.Stdout.Fd()), ColorProfile: int(lipgloss.ColorProfile()),\n')
        s=replace(s, '\tm.setTheme(resolveTheme("Harbor"))\n', '\tm.setTheme(resolveTheme("harbor"))\n\tif m.theme.Name != "harbor" {\n\t\tt.Fatal("B10 harness did not resolve Harbor palette")\n\t}\n')
    if name != 'b10-wrapper.go':
        s=replace(s,'fbc1bb284c3db5374a27463adc95292633592c5e',stock)
        s=replace(s,'f16faa5bd88fc26659876a5287b125e197496c10',watch)
    if name=='b10-capture.py':
        s=replace(s,'stock, candidate, root, external_pin =','if not __debug__: raise SystemExit("assertions required")\nstock, candidate, root, external_pin =')
        s,n=re.subn(r'(?ms)^lanes = \[.*?\](?=\nlabels =)', 'lanes = [(80,8,"default","rgb")]',s)
        assert n==1
        s=replace(s,'assert len(records)==32','assert len(records)==4')
    if name=='b10-replay.js':
        s=replace(s,'a.equal(manifest.lanes.length,32);','a.equal(manifest.lanes.length,4);')
        s,n=re.subn(r'(?ms)^ const expectedLanes=\[.*?\](?=\.flatMap)', ' const expectedLanes=[[80,8,"default","rgb"]]',s)
        assert n==1
        s=replace(s,'a.equal(p.size,16);','a.equal(p.size,2);')
        color='  if(lane.color==="rgb") a(anyRGB,lane.lane+" lacks actual RGB cells");'
        s=replace(s,color,"  if(lane.color===\"rgb\" && !anyRGB) {\n   const ack=acks[0];\n   const counts={rgb:0,indexed:0,ansi:0};\n   const sgr=original.subarray(0,prev.length).toString(\"utf8\").matchAll(/\\x1b\\[([0-9;]*)m/g);\n   for(const m of sgr) {\n    const values=m[1].split(\";\").map(Number);\n    for(let i=0;i<values.length;i++) {\n     const n=values[i];\n     if(n===38||n===48) {\n      const mode=values[++i];\n      if(mode===2){counts.rgb++;i+=3;} else if(mode===5){counts.indexed++;i++;}\n     } else if(n>=30&&n<=37||n>=40&&n<=47||n>=90&&n<=97||n>=100&&n<=107) counts.ansi++;\n    }\n   }\n   const observed=Number.isInteger(ack.ColorProfile)&&ack.ColorProfile>=0&&ack.ColorProfile<=3 ? ack.ColorProfile : null;\n   console.error(\"ND_B10_RGB_DIAGNOSTIC \"+JSON.stringify({lane:lane.lane,tty:ack.TTY===true,profile:observed,counts}));\n  }\n"+color)
    b=s.encode()
    print(name,h(b))
    if str(dst)!='-':
        with (dst/name).open('xb') as f: f.write(b)
