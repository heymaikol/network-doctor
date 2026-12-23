# order.py OUT PERCENT IDS : a recorder in the page writes down every move of the focus while Tab is pressed at a steady pace, forward and back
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
js("""window.moves=[]; addEventListener('focusin', e => window.moves.push(e.target)); scrollTo(0,0)""")
N = "return window.moves.length"
FIRST_LAST = "const m=[...document.querySelectorAll('a[href],button,summary,[tabindex],video')].filter(e=>e.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true})&&e.tabIndex>=0);"
def walk(k, label, want, times):
    js("window.moves.length=0")
    for _ in range(times): key(k); time.sleep(.05)
    time.sleep(.8)
    jumps, reached, total = js(FIRST_LAST + """const v=window.moves, j=[], name=e=>(e.innerText||e.getAttribute('aria-label')||'').trim().slice(0,30), ends=[m[0],m.at(-1)];
for(let n=1;n<v.length;n++) if(v[n-1]!==v[n] && !(v[n-1].compareDocumentPosition(v[n]) & arguments[0]) && !(ends.includes(v[n-1])&&ends.includes(v[n]))) j.push(name(v[n-1])+' -> '+name(v[n]));
return [j, m.filter(e=>v.includes(e)).length, m.length]""", want)
    print(f"{label}: {reached} of {total} reached, jumps out of order: {len(jumps)} {jumps[:3]}")
    if jumps or reached < total: bad.append(f"{label}: wrong")
for state in ("closed", "open"):
    if state == "open": js("document.querySelectorAll('details').forEach(d => d.open = true)")
    total = js(FIRST_LAST + "return m.length"); walk("Tab", state + ", Tab", 4, total + 12); walk("Shift_L+Tab", state + ", Shift+Tab", 2, total + 12)
print("\n".join(bad) or "nothing wrong"); sys.exit(1 if bad else 0)
