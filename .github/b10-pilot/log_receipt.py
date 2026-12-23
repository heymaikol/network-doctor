import base64, gzip, hashlib, io, json, pathlib, re, stat, sys, tarfile
root=pathlib.Path(sys.argv[1]); qa=sys.argv[2]
assert re.fullmatch('[0-9a-f]{40}',qa)
lanes=[f'80x8-default-rgb-{kind}-{arm}' for kind in ('single','double') for arm in ('stock','candidate')]
events=('initial','down','up','details','details-exit','actions','actions-exit')
def read(rel,cap):
    p=root/rel
    for d in (p,*p.parents):
        if d==root: break
        assert not d.is_symlink(), rel
    s=p.stat()
    assert stat.S_ISREG(s.st_mode) and 0<s.st_size<=cap, rel
    b=p.read_bytes()
    assert len(b)==s.st_size
    return b
def sha(b): return hashlib.sha256(b).hexdigest()
def binsha(arm):
    p=root/f'{arm}.test'
    assert p.is_file() and not p.is_symlink()
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
pin=read('pin.json',4096)
p=json.loads(pin)
assert p=={'baseline_commit':'fda91f29267f5e3cf0ad7091efd5d5d2a35be444',
           'candidate_watch_blob':'a7e0b1dc8b5c45709ef5721860111075389f3db1',
           'stock_sha256':binsha('A'),'candidate_sha256':binsha('B')}
m1=read('capture/manifest.json',16384)
m=json.loads(m1)
assert m['external_pin_sha256']==sha(pin)
assert m['binary_sha256']=={k:p[k+'_sha256'] for k in ('stock','candidate')}
assert [x['lane'] for x in m['lanes']]==lanes and all(x['restored'] for x in m['lanes'])
proof=read('proof.json',524288)
assert len(json.loads(proof)['pairs'])==2
doc={'pin.json':pin,'capture/manifest.json':m1,'proof.json':proof,'os.txt':read('os.txt',1024),
     'node.txt':read('node.txt',128)}
for row in m['lanes']:
    lane=row['lane']; d=f'capture/{lane}/'
    pth=root/d
    assert not pth.is_symlink()
    expected={'acks.json','raw.ansi',*(x+'.ansi' for x in events)}
    assert {x.name for x in pth.iterdir()}==expected
    ack=read(d+'acks.json',196608)
    raw=read(d+'raw.ansi',196608)
    assert sha(raw)==row['raw_sha256']
    a=json.loads(ack); assert [x['Event'] for x in a]==list(events)
    doc[d+'acks.json']=ack; doc[d+'raw.ansi']=raw
    for item in a:
        k=item['Event']+'.ansi'; prefix=read(d+k,196608)
        assert raw.startswith(prefix) and len(prefix)==item['raw_length'] and sha(prefix)==item['raw_sha256']
        doc[d+k]=prefix
assert {x.name for x in (root/'capture').iterdir()}=={*lanes,'manifest.json'}
assert sum(map(len,doc.values()))<=8*1024*1024
meta={'qa_checkout':qa,'public_stock':'fda91f29267f5e3cf0ad7091efd5d5d2a35be444',
 'public_candidate_donor':'5ceb60080af8b1ec5a18f1c551430728cf005c24','go':'go1.27.5',
 'watch_blobs':['ac37cad31f1ad1953237116ec19c0ebc07f238c2','a7e0b1dc8b5c45709ef5721860111075389f3db1'],
 'view_blobs':['479367b561834ba4f2a56478be6728b4ba1b3997','7609efe31f15dd8846ab77723e6fea6aa3f9f26b'],
 'test_blobs':['9b12931e7c7ed6686633680dca9487147c75b265','f6af405fdd8ff81fba741f670edcd735c90c3425'],
 'fixtures_sha256':['155c88386e300e2dbe089e6a71260d67abd660aaef14d314c37bce091ffc26b3',
 '6ad0fde82c1959061d56283bf47755a7bb40cd92b510c8e6339772b0faffc115',
 '6ddbb0eb7dd60ce332d0a446f35249bc61cdb3ec699191afd1ea0b657549d317'],
 'xterm_js_sha256':'17a90b650cf6b77cce2b98c4063884d43545e4ce177a54b76ccfc906f1aacaed',
 'lanes':4,'prefixes':28,'files_sha256':{k:sha(b) for k,b in doc.items()}}
doc['source.json']=json.dumps(meta,sort_keys=True).encode()
tarbuf=io.BytesIO()
with tarfile.open(fileobj=tarbuf,mode='w',format=tarfile.USTAR_FORMAT) as ar:
    for name,b in sorted(doc.items()):
        t=tarfile.TarInfo(name); t.size=len(b);t.mode=0o600
        ar.addfile(t,io.BytesIO(b))
body=gzip.compress(tarbuf.getvalue(),mtime=0)
assert len(body)<=196608, 'receipt exceeds fixed 192KiB gzip log limit; no upload fallback'
payload=base64.b64encode(body).decode('ascii')
parts=[payload[i:i+2048] for i in range(0,len(payload),2048)]
assert 1<=len(parts)<=128
head={'sha256':sha(body),'bytes':len(body),'chunks':len(parts),'encoding':'tar+gzip+base64',
      'qa_checkout':qa,'lanes':4,'prefixes':28}
print('ND_B10_S00_RECEIPT '+json.dumps(head,sort_keys=True))
for i,s in enumerate(parts): print(f'ND_B10_S00_CHUNK {i:03d} {s}')
print('ND_B10_S00_END '+sha(body))
