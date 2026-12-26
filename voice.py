"""What Safari and VoiceOver say about the symptom cards on the front page."""
import json, os, signal, subprocess, sys, time, urllib.request

BASE = "http://127.0.0.1:8000"


def osa(text, wait=8):
    try:
        r = subprocess.run(["osascript", "-e", text], capture_output=True, text=True, timeout=wait)
    except subprocess.TimeoutExpired:
        return "(no answer)"
    return (r.stdout or "ERROR " + r.stderr).strip()


def driver(method, path, body=None):
    r = urllib.request.Request("http://127.0.0.1:4444" + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=40))["value"]


def safari():
    p = subprocess.Popen(["safaridriver", "-p", "4444"])
    time.sleep(3)
    bad = 0
    try:
        v = driver("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}})
        s = "/session/" + v["sessionId"]
        print("Safari", v["capabilities"].get("browserVersion"))
        driver("POST", s + "/url", {"url": BASE + "/"})
        links = [list(e.values())[0] for e in driver("POST", s + "/elements", {"using": "css selector", "value": ".home-symptoms a"})]
        hits = driver("POST", s + "/execute/sync", {"script": """return [...document.querySelectorAll('.home-symptoms li')].map(li => { li.scrollIntoView({block:'center'}); const r = li.getBoundingClientRect(); let n = 0, all = 0;
          for (let x = .02; x < .99; x += .08) for (let y = .02; y < .99; y += .08) { all++; const e = document.elementFromPoint(r.x + r.width * x, r.y + r.height * y); if (e && e.closest('a') && li.contains(e)) n++; } return n + ' of ' + all; })""", "args": []})
        for e, h in zip(links, hits):
            role, label = (driver("GET", f"{s}/element/{e}/{what}") for what in ("computedrole", "computedlabel"))
            print(f"SAFARI {role!r} {label!r}, {h} points of the card open it")
            bad += role != "link" or not label or len(set(h.split(" of "))) != 1
        print("SAFARI cards", len(links))
        bad += len(links) != 6
        driver("DELETE", s)
    finally:
        p.terminate()
    return bad


def voiceover():
    signal.signal(signal.SIGALRM, lambda *_: (print("VOICEOVER stopped after four minutes", flush=True), os._exit(3)))
    signal.alarm(240)
    print("macOS", subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True).stdout.strip())
    subprocess.run(["open", "-a", "Safari", BASE + "/"], timeout=30)
    print("Safari opened", flush=True)
    time.sleep(8)
    subprocess.run(["/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter"], timeout=30)
    print("VoiceOver started:", subprocess.run(["pgrep", "-lx", "VoiceOver"], capture_output=True, text=True, timeout=10).stdout.strip() or "no process", flush=True)
    time.sleep(10)
    osa('tell application "Safari" to activate')
    time.sleep(4)
    vo = lambda what: osa(f'tell application "VoiceOver" to {what}')
    heard = []
    for i in range(70):
        phrase, under = vo("get content of last phrase"), vo("tell vo cursor to get text under cursor")
        print(f"VOICEOVER {i:2} says {phrase!r} cursor on {under!r}", flush=True)
        heard.append(phrase)
        if i == 2 and all(h.startswith(("ERROR", "(no answer)")) for h in heard):
            print("VoiceOver cannot be driven here")
            return 2
        if "Something else" in phrase:
            break
        vo("tell vo cursor to move into item" if any(w in phrase for w in ("web content", "HTML content", "navigation", "list ")) and "link" not in phrase else "tell vo cursor to move right")
        time.sleep(1.2)
    print("VOICEOVER performs the action on the last card:", vo("tell vo cursor to perform action"))
    time.sleep(6)
    print("VOICEOVER page now:", osa('tell application "Safari" to get URL of front document'))
    names = ["Wi-Fi connected, no internet", "It keeps dropping", "DNS server not responding", "Some sites don", "It fails with the VPN", "Something else"]
    missing = [n for n in names if not any(n in h and "link" in h for h in heard)]
    print("VOICEOVER cards not announced as a link:", missing or "none")
    return len(missing)


sys.exit(1 if {"safari": safari, "voiceover": voiceover}[sys.argv[1]]() else 0)
