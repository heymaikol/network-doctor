# zoom.py OUT PERCENT IDS : in the closed session. Presses Ctrl and + in Firefox until the page is zoomed to PERCENT, then goes through the whole page with Tab,
# opens every part with Enter on the way, and stops with an error when something is too wide, out of sight, covered or without a visible focus
import base64, json, socket, sys, time
import gi
gi.require_version("Gdk", "4.0")
from gi.repository import Gio, GLib, Gdk
out, want, ids = sys.argv[1], int(sys.argv[2]), sys.argv[3].split(",")
bus = Gio.bus_get_sync(Gio.BusType.SESSION); RD = "org.gnome.Mutter.RemoteDesktop"
def call(path, iface, method, args=None): return bus.call_sync(RD, path, iface, method, args, None, 0, 20000, None)
sess = call("/org/gnome/Mutter/RemoteDesktop", RD, "CreateSession").unpack()[0]; call(sess, RD + ".Session", "Start")
def key(name):
    syms = [Gdk.keyval_from_name(n) for n in name.split("+")]
    for s, down in [(s, True) for s in syms] + [(s, False) for s in reversed(syms)]:
        call(sess, RD + ".Session", "NotifyKeyboardKeysym", GLib.Variant("(ub)", (s, down))); time.sleep(.02)
for _ in range(60):
    try: sock = socket.create_connection(("127.0.0.1", 2828)); break
    except OSError: time.sleep(.5)
f = sock.makefile("rb"); n = 0
def read():
    size = b""
    while not size.endswith(b":"): size += f.read(1)
    return json.loads(f.read(int(size[:-1])))
def mar(cmd, **a):
    global n; n += 1; b = json.dumps([0, n, cmd, a]).encode(); sock.sendall(b"%d:" % len(b) + b); r = read()
    if r[2]: sys.exit("browser: %s" % r[2])
    return r[3]
def js(code, *args): return mar("WebDriver:ExecuteScript", script=code, args=list(args))["value"]
def shot(name): open(f"{out}/{name}.png", "wb").write(base64.b64decode(mar("WebDriver:TakeScreenshot", full=False)["value"]))
read(); mar("WebDriver:NewSession"); time.sleep(1); key("Shift_L"); bad = []
before = js("return [devicePixelRatio, innerWidth, innerHeight]")
after = before
SIZE = "return [devicePixelRatio, innerWidth, innerHeight]"
for _ in range(20):
    if after[0] / before[0] * 100 >= want - 1: break
    key("Control_L+plus"); old = after
    for _ in range(40):
        time.sleep(.05); after = js(SIZE)
        if after != old: break
time.sleep(.6); after = js(SIZE)
print(f"zoom {after[0]/before[0]*100:.0f} percent, page is {after[1]}x{after[2]} wide, was {before[1]}x{before[2]}")
if abs(after[0] / before[0] * 100 - want) > 3: sys.exit("the zoom was not applied")
WIDE = "const w=document.documentElement; return w.scrollWidth>innerWidth ? w.scrollWidth+' in '+innerWidth : ''"
if js(WIDE): bad.append("closed: too wide " + js(WIDE))
shot("closed"); js("document.activeElement.blur(); scrollTo(0,0)")
FOCUS = """const e=document.activeElement; if(!e||e===document.body||e===document.documentElement) return null;
const r=e.getClientRects()[0]||e.getBoundingClientRect(), s=[getComputedStyle(e), e.tagName==='VIDEO'?getComputedStyle(e.parentElement):{outlineStyle:'none',boxShadow:'none'}], x=Math.min(Math.max(r.left+Math.min(r.width/2,20),1),innerWidth-2),
a=Math.max(r.top,0), b=Math.min(r.bottom,innerHeight), y=a+Math.min((b-a)/2,10), h=document.elementFromPoint(x,y);
if(!e.dataset.stop) e.dataset.stop=document.querySelectorAll('[data-stop]').length+1;
return {t:e.tagName, n:(e.getAttribute('aria-label')||e.innerText||e.alt||'').trim().slice(0,46), seen:r.width>0&&r.left>=-1&&r.right<=innerWidth+1&&b-a>=Math.min(r.height,20)-1,
ring:s.some(s=>(s.outlineStyle!=='none'&&parseFloat(s.outlineWidth)>0)||s.boxShadow!=='none'), top:!!h&&(e.contains(h)||h.contains(e)), open:e.tagName==='SUMMARY'?e.parentElement.open:null, id:+e.dataset.stop}"""
seen, stops, opened = set(), 0, 0
last, nowhere, where, video = None, 0, [], False
for _ in range(700):
    for _ in range(16 if video else 4):   # a video has controls of its own, and the focus stays on it
        key("Tab")
        for _ in range(40):   # until the focus has moved
            e = js(FOCUS)
            if (e and e["id"]) != last: break
            time.sleep(.02)
        else: continue        # the key was lost, press it again
        break
    else: bad.append(f"Tab does not leave stop {stops}"); break
    if e is None:   # the focus is in no part of the page: at its end, or for a moment while the page changes
        nowhere += 1; where.append(f"after stop {stops}: " + js("return document.activeElement.tagName+' focus='+document.hasFocus()")); last = 0
        if nowhere == 3: break
        js("return 1"); time.sleep(.3); continue
    last = e["id"]; video = e["t"] == "VIDEO"
    if e["id"] in seen: where.append(f"after stop {stops}: back at stop {e['id']} {e['n']!r}"); break
    seen.add(e["id"]); stops += 1
    if not (e["seen"] and e["ring"] and e["top"]): time.sleep(.3); e = js(FOCUS)   # smooth scrolling may still run
    for k, t in (("seen", "out of sight"), ("ring", "no visible focus"), ("top", "covered")):
        if not e[k]: bad.append(f"{t}: {e['t']} {e['n']!r}")
    if e["open"] is False:
        key("Return"); opened += 1
        for _ in range(50):
            if js(FOCUS)["open"]: break
            time.sleep(.02)
        if not js(FOCUS)["open"]: bad.append(f"Enter did not open {e['n']!r}")
        elif opened == 1: shot("opened")
print(f"{stops} stops with Tab, {opened} parts opened with Enter; " + "; ".join(where))
left = js("""return [...document.querySelectorAll('a[href],button,summary')].map((e,i)=>e.getClientRects().length&&getComputedStyle(e).visibility!=='hidden'&&!e.closest('[inert]')&&e.tabIndex>=0&&!e.dataset.stop?(e.innerText||e.getAttribute('aria-label')||'').trim().slice(0,40):null).filter(x=>x!==null)""")
if left: bad.append(f"never reached with Tab: {len(left)}, first {left[0]!r}")
if js(WIDE): bad.append("open: too wide " + js(WIDE))
gone = [i for i in ids if not js("const e=document.getElementById(arguments[0]); if(!e) return false; e.scrollIntoView(); const r=(e.getClientRects()[0]||(e.nextElementSibling||e).getClientRects()[0]); return !!r && r.left>=-1 && r.left<innerWidth", i)]
print(f"{len(ids)-len(gone)} of {len(ids)} old addresses are on the screen"); bad += ["old address missing: " + i for i in gone]
print("\n".join(bad) or "nothing wrong"); sys.exit(1 if bad else 0)
