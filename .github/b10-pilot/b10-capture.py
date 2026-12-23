import errno, fcntl, hashlib, json, os, pathlib, pty, select, struct, subprocess, sys, termios, time

stock, candidate, root, external_pin = map(lambda p: pathlib.Path(p).resolve(), sys.argv[1:5])
pins_raw = external_pin.read_bytes()
pins = json.loads(pins_raw)
assert pins["baseline_commit"]=="fbc1bb284c3db5374a27463adc95292633592c5e"
assert pins["candidate_watch_blob"]=="f16faa5bd88fc26659876a5287b125e197496c10"
assert pins["stock_sha256"] != pins["candidate_sha256"]
root.mkdir()  # Requires a fresh, owned artifact directory.
digest = lambda b: hashlib.sha256(b).hexdigest()
assert digest(stock.read_bytes())==pins["stock_sha256"]
assert digest(candidate.read_bytes())==pins["candidate_sha256"]
lanes = [(80,8,"default","rgb"), (80,8,"default","mono"), (80,8,"vim","mono"),
         (80,8,"custom","rgb"), (60,8,"default","rgb"), (60,8,"vim","mono"),
         (60,7,"default","mono"), (60,7,"custom","rgb")]
labels = ["initial","down","up","details","details-exit","actions","actions-exit"]

def capture(binary, arm, plan, cols, rows, keys, color):
    lane = f"{cols}x{rows}-{keys}-{color}-{plan}-{arm}"
    d = root / lane
    d.mkdir()
    mx, sl = pty.openpty()
    ar, aw = os.pipe()
    fcntl.ioctl(sl,termios.TIOCSWINSZ,struct.pack("HHHH",rows,cols,0,0))
    saved=termios.tcgetattr(sl)
    env={"HOME":str(d),"XDG_CONFIG_HOME":str(d),"TMPDIR":str(d),
         "TERM":"xterm-256color","GOMAXPROCS":"1","ND_B10_ACK":str(aw),
         "ND_B10_KEYS":keys,"ND_B10_PLAN":plan}
    if color=="mono":
        env["NO_COLOR"]="1"
    else:
        env.update(COLORTERM="truecolor",FORCE_COLOR="3")
    p=subprocess.Popen([str(binary),"-test.run=^TestPrivate826WatchCuePhysicalPTY$",
         "-test.count=1","-test.timeout=12s"],stdin=sl,stdout=sl,stderr=sl,
         pass_fds=(aw,),env=env,close_fds=True)
    os.close(aw)
    raw, pending, ack, checkpoints = bytearray(), bytearray(), [], []
    closed=False
    def pump(seconds):
        nonlocal closed
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            read,_,_=select.select([mx]+([] if closed else [ar]),[],[],.025)
            if ar in read:
                chunk=os.read(ar,65536)
                if not chunk: closed=True
                pending.extend(chunk)
                assert len(pending)<=196608,(lane,"ACK buffer cap")
                while b"\n" in pending:
                    one,_,tail=pending.partition(b"\n"); pending[:]=tail
                    assert len(one)<=32768 and len(ack)<7,(lane,"ACK count/size cap")
                    ack.append(json.loads(one))
            if mx in read:
                try: chunk=os.read(mx,65536)
                except OSError as ex:
                    if ex.errno==errno.EIO:return
                    raise
                raw.extend(chunk)
                assert len(raw)<=196608,(lane,"raw capture cap")
    try:
        motion = [b"z",b"x"] if keys=="custom" else [b"\x1b[B",b"\x1b[A"]
        physical=[None,*motion,b"D",b"\x1b",b" ",b"\x1b"]
        for i,(label,key) in enumerate(zip(labels,physical)):
            assert len(ack)==i
            if key is not None: os.write(mx,key)
            until=time.monotonic()+4
            while len(ack)==i and time.monotonic()<until and p.poll() is None: pump(.05)
            pump(.25)  # Drains real terminal output after the pre-render model ACK.
            assert len(ack)==i+1 and ack[i]["Event"]==label,(lane,label,ack)
            assert [ack[i]["Width"],ack[i]["Height"]]==[cols,rows],(lane,label,ack[i])
            frozen=bytes(raw)
            (d/(label+".ansi")).write_bytes(frozen)
            checkpoints.append(dict(ack[i], raw_length=len(frozen), raw_sha256=digest(frozen),
                pressed_hex=None if key is None else key.hex()))
        os.write(mx,b"Q")
        until=time.monotonic()+5
        while p.poll() is None and time.monotonic()<until:pump(.05)
        pump(.15)
        assert p.poll()==0 and b"PRIVATE_B10_PTY_COMPLETE" in raw,(lane,p.poll())
        assert termios.tcgetattr(sl)==saved,(lane,"termios")
        assert all(x in raw for x in (b"\x1b[?1049h",b"\x1b[?1049l",b"\x1b[?25h",b"\x1b[?25l")),(lane,"terminal teardown")
        return {"lane":lane,"arm":arm,"plan":plan,"cols":cols,"rows":rows,"keymap":keys,
                "color":color,"restored":True,"raw_sha256":digest(raw)}
    finally:
        if p.poll() is None:p.kill();p.wait()
        (d/"raw.ansi").write_bytes(raw)
        (d/"acks.json").write_text(json.dumps(checkpoints,indent=2)+"\n")
        for fd in (mx,sl,ar):os.close(fd)

records=[]
try:
    for cols,rows,keys,color in lanes:
        for plan in ("single","double"):
            for binary,arm in [(stock,"stock"),(candidate,"candidate")]:
                records.append(capture(binary,arm,plan,cols,rows,keys,color))
finally:
    (root/"manifest.json").write_text(json.dumps({"lanes":records,
        "external_pin_sha256":digest(pins_raw),
        "binary_sha256":{"stock":digest(stock.read_bytes()),"candidate":digest(candidate.read_bytes())}},indent=2)+"\n")
assert len(records)==32
