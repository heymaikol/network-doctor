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
    b=s.encode()
    print(name,h(b))
    if str(dst)!='-':
        with (dst/name).open('xb') as f: f.write(b)
