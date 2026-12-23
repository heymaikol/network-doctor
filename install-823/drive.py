# drive.py STEPS ORCALOG OUT : does the steps in the closed session and writes after each what the screen reader said
# "until 'TEXT' N x STEP" repeats a step until TEXT is spoken, at most N times
# a step is "key NAME[+NAME...]", "orca MODULE COMMAND" or "wait SECONDS"; "N x STEP" repeats it
import re, sys, time
import gi
gi.require_version("Gdk", "4.0")
from gi.repository import Gio, GLib, Gdk
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
def call(dest, path, iface, method, args=None, timeout=20000):
    return bus.call_sync(dest, path, iface, method, args, None, 0, timeout, None)
RD = "org.gnome.Mutter.RemoteDesktop"
sess = call(RD, "/org/gnome/Mutter/RemoteDesktop", RD, "CreateSession").unpack()[0]
S = RD + ".Session"
call(RD, sess, S, "Start")
def key(name):
    syms = [Gdk.keyval_from_name(n) for n in name.split("+")]
    for s in syms: call(RD, sess, S, "NotifyKeyboardKeysym", GLib.Variant("(ub)", (s, True))); time.sleep(.03)
    for s in reversed(syms): call(RD, sess, S, "NotifyKeyboardKeysym", GLib.Variant("(ub)", (s, False))); time.sleep(.03)
log = open(sys.argv[2], errors="replace"); out = open(sys.argv[3], "w")
def spoken(quiet=.35, most=4):
    said, end, last = [], time.time() + most, time.time()
    while time.time() < end and time.time() - last < quiet:
        l = log.readline()
        if not l: time.sleep(.03); continue
        m = re.search(r"SPEECH OUTPUT: '(.*)'\{", l)
        if m: said.append(m.group(1)); last = time.time()
    return said
# ready only when the screen reader can name the page; silence must never count as a result
for i in range(25):
    key("Shift_L"); log.read()
    try: call("org.gnome.Orca1.Service", "/org/gnome/Orca1/Service/WhereAmIPresenter", "org.gnome.Orca1.WhereAmIPresenter", "PresentTitle", GLib.Variant("(b)", (True,)))
    except GLib.Error: time.sleep(1); continue
    if any("Firefox" in t for t in spoken(1, 1.5)): break
else: sys.exit("NOT READY: the screen reader never named the page")
time.sleep(1); spoken()
for line in open(sys.argv[1]):
    line = line.strip()
    if not line or line[0] == "#": continue
    m = re.match(r"(\d+) x (.*)", line); n, step = (int(m.group(1)), m.group(2)) if m else (1, line)
    m = re.match(r"until '(.*)' (\d+) x (.*)", line); stop = m.group(1) if m else None
    if m: n, step = int(m.group(2)), m.group(3)
    for _ in range(n):
        w = step.split()
        if w[0] == "key": key(w[1])
        elif w[0] == "wait": time.sleep(float(w[1]))
        elif w[0] == "orca": call("org.gnome.Orca1.Service", "/org/gnome/Orca1/Service/" + w[1], "org.gnome.Orca1." + w[1], w[2], GLib.Variant("(b)", (True,)))
        said = " · ".join(spoken()) or "(nothing)"
        out.write("%-34s | %s\n" % (step, said)); out.flush()
        if stop and stop in said: break
    else:
        if stop: out.write("NEVER REACHED: %s\n" % stop)
