"""Private Xvfb-only zoom input fallback; fixed operations, never target a user display."""
import ctypes as c
import os
import re
import sys

P, U, I, L = c.c_void_p, c.c_ulong, c.c_int, c.c_long
X = c.CDLL("libX11.so.6")
T = c.CDLL("libXtst.so.6")
def api(lib, name, out, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = out, args
    return fn
def require(ok):
    if not ok:
        raise SystemExit("XTEST fallback precondition failed")

require(len(sys.argv) == 3 and re.fullmatch(r"[1-9][0-9]{0,8}", sys.argv[1]) is not None)
require(re.fullmatch(r":[0-9]{1,5}(?:\.0)?", os.environ.get("DISPLAY", "")) is not None)
authority = os.environ.get("XAUTHORITY", "")
require(bool(authority) and os.path.isfile(authority) and os.stat(authority).st_uid == os.getuid()
        and (os.stat(authority).st_mode & 0o077) == 0)
# Set only inside the fresh, authenticated Xvfb runner wrapper, never inherited from users.
require(os.environ.get("ND_QA_PRIVATE_XVFB") == "1")
pid, act = int(sys.argv[1]), sys.argv[2]
require(act in ("window", "focus", "focused", "geometry", "reset", "plus"))
d = api(X, "XOpenDisplay", P, c.c_char_p)(None)
require(bool(d))
free = api(X, "XFree", I, P)
sync = api(X, "XSync", I, P, I)
close = api(X, "XCloseDisplay", I, P)
ptr = c.POINTER
try:
    root = api(X, "XDefaultRootWindow", U, P)(d)
    atom = api(X, "XInternAtom", U, P, c.c_char_p, I)(d, b"_NET_WM_PID", 1)
    require(atom != 0)
    parent, real_root, n = U(), U(), c.c_uint()
    children = ptr(U)()
    query = api(X, "XQueryTree", I, P, U, ptr(U), ptr(U), ptr(ptr(U)), ptr(c.c_uint))
    require(query(d, root, c.byref(real_root), c.byref(parent), c.byref(children), c.byref(n)))
    require(n.value <= 256)
    try:
        ids = list(children[:n.value])
    finally:
        if children:
            free(children)
    getprop = api(X, "XGetWindowProperty", I, P, U, U, L, L, I, U,
                  ptr(U), ptr(I), ptr(U), ptr(U), ptr(P))
    owned = []
    for wid in ids:
        typ, fmt, count, unused, data = U(), I(), U(), U(), P()
        require(getprop(d, wid, atom, 0, 1, 0, 6, c.byref(typ), c.byref(fmt),
                        c.byref(count), c.byref(unused), c.byref(data)) == 0)
        try:
            if typ.value == 6 and fmt.value == 32 and count.value == 1 and unused.value == 0 and data:
                if c.cast(data, ptr(U))[0] == pid:
                    owned.append(wid)
        finally:
            if data:
                free(data)
    require(len(owned) == 1)
    wid = owned[0]
    def focused():
        win, revert = U(), I()
        api(X, "XGetInputFocus", I, P, ptr(U), ptr(I))(d, c.byref(win), c.byref(revert))
        return win.value == wid
    if act == "window":
        print(wid)
    elif act == "focus":
        api(X, "XSetInputFocus", I, P, U, I, U)(d, wid, 2, 0)
        sync(d, 0)
        require(focused())
    elif act == "focused":
        require(focused())
        print(wid)
    elif act == "geometry":
        require(focused())
        x, y = I(), I()
        w, h, border, depth = (c.c_uint() for _ in range(4))
        getgeo = api(X, "XGetGeometry", I, P, U, ptr(U), ptr(I), ptr(I),
                     ptr(c.c_uint), ptr(c.c_uint), ptr(c.c_uint), ptr(c.c_uint))
        require(getgeo(d, wid, c.byref(real_root), c.byref(x), c.byref(y), c.byref(w),
                       c.byref(h), c.byref(border), c.byref(depth)) and real_root.value == root)
        print(wid, x.value, y.value, w.value, h.value, border.value, depth.value)
    else:
        require(focused())
        ev, err, major, minor = I(), I(), I(), I()
        qt = api(T, "XTestQueryExtension", I, P, ptr(I), ptr(I), ptr(I), ptr(I))
        require(qt(d, c.byref(ev), c.byref(err), c.byref(major), c.byref(minor)))
        keycode = api(X, "XKeysymToKeycode", c.c_ubyte, P, U)
        symbol = api(X, "XKeycodeToKeysym", U, P, c.c_ubyte, I)
        ctrl, shift, digit, equals = [keycode(d, k) for k in (0xffe3, 0xffe1, 0x30, 0x3d)]
        require(all((ctrl, shift, digit, equals)) and symbol(d, digit, 0) == 0x30
                and symbol(d, equals, 1) == 0x2b)
        # Abort rather than synthesize over an externally held key/modifier.
        mask = c.create_string_buffer(32)
        api(X, "XQueryKeymap", I, P, P)(d, mask)
        require(not any(mask.raw))
        fake = api(T, "XTestFakeKeyEvent", I, P, c.c_uint, I, U)
        held = []
        try:
            for code in ([ctrl, digit] if act == "reset" else [ctrl, shift, equals]):
                require(fake(d, code, 1, 0))
                held.append(code)
        finally:
            release_results = [fake(d, code, 0, 0) for code in reversed(held)]
            sync(d, 0)
            api(X, "XQueryKeymap", I, P, P)(d, mask)
            require(all(release_results) and not any(mask.raw))
finally:
    close(d)
