"""term.py PROGRAM [cut]: after keys and window changes the screen has to be the same as after a complete redraw.
"cut" drops the erase commands from the output: a control that has to fail."""
import re, sys, threading, time, os, pyte
WIN = os.name == "nt"
if WIN: from winpty import PtyProcess as P
else: from ptyprocess import PtyProcessUnicode as P
exe, cut = sys.argv[1], "cut" in sys.argv
env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="en_US.UTF-8")
W, H = 100, 30
p = P.spawn([exe, "--no-history", "--no-update-check", "example.com"], dimensions=(H, W), env=env)
log, lock = [("size", H, W)], threading.Lock()
last = [time.time()]
def reader():
    while True:
        try: t = p.read(65536)
        except (EOFError, OSError): return
        if t:
            with lock: log.append(("text", t)); last[0] = time.time()
threading.Thread(target=reader, daemon=True).start()
def screen():
    s = pyte.Screen(W, H); st = pyte.Stream(s); run = ""
    def feed(t):
        t = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", t); t = re.sub(r"\x1b\[[<>=?][0-9;$]*[ -/]*[@-~]", "", t)
        if cut: t = re.sub(r"\x1b\[[012]?[JK]", "", t)
        st.feed(t)
    with lock: L = list(log)
    for e in L:
        if e[0] == "size": feed(run); run = ""; s.resize(e[1], e[2])
        else: run += e[1]
    feed(run); return [r.rstrip() for r in s.display]
def settle(quiet=1.0, most=15):
    t = time.time()
    while time.time() - t < most and time.time() - last[0] < quiet: time.sleep(.05)
    return screen()
def key(k, quiet=.6): last[0] = time.time(); p.write(k); return settle(quiet)
def size(h, w):
    with lock: log.append(("size", h, w))
    last[0] = time.time(); p.setwinsize(h, w); return settle(1.0)
bad = 0
def say(name, ok, a=None, b=None):
    global bad; bad += not ok; print("RESULT", "ok " if ok else "BAD", name, flush=True)
    if not ok and a is not None:
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y: print(f"RESULT     row {i}: {x!r}\nRESULT      want: {y!r}")
def show(name, s): print(f"RESULT --- {name}"); [print("RESULT |" + r) for r in s]
t0 = time.time()
while time.time() - t0 < 45:
    s = settle(3.0, 45)
    if any("example.com" in r for r in s): break
base = size(H, W - 1) and size(H, W)   # a complete redraw
show("finished check", base)
say("the picture before the redraw was the same", s == base, s, base)
for name, k, back in [("help", "?", "\x1b"), ("details", "D", "\x1b"), ("actions", " ", "\x1b")]:
    a = key(k); say(f"{name} opens", a != base); b = key(back); say(f"{name} closes without traces", b == base, b, base)
for _ in range(20): p.write("j"); time.sleep(.004)
for _ in range(20): p.write("k"); time.sleep(.004)
moved = key("k"); again = size(H, W - 1) and size(H, W); say("40 fast keys leave no traces", moved == again, moved, again)
small = size(15, 60); show("small window", small); say("small window shows something", sum(bool(r) for r in small) >= 5)
say("small window names the way out", any("quit" in r for r in small))
for h, w in ((40, 120), (24, 80), (12, 45)): size(h, w)
b = size(H, W); say("the first size looks as before", b == again, b, again)
p.write("q"); t = time.time()
while p.isalive() and time.time() - t < 5: time.sleep(.05)
if p.isalive(): say("q ends the program", False); p.terminate(force=True)
else:
    if not WIN: p.wait()
    raw = "".join(e[1] for e in log if e[0] == "text")
    say(f"q ends the program, exit code {p.exitstatus}", p.exitstatus in (0, 1)); say("cursor shown again", raw.rfind("\x1b[?25h") > raw.rfind("\x1b[?25l"))
    if not WIN: say("old screen comes back", "\x1b[?1049l" in raw)
print("RESULT", "FAILED" if bad else "all good", bad); sys.exit(bool(bad))
