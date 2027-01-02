# VHS tape for the README hero GIF (https://github.com/charmbracelet/vhs).
# One ordinary Network Doctor run: the machine can reach the internet, but a
# printer name does not exist, so the chain stops at DNS and explains the fix.
#
# Record on a clean Linux machine whose interface name and optional Wi-Fi name
# are safe to publish. The machine needs ordinary internet access, Go, VHS
# v2.0.0, plus ffmpeg, fonts, and the tools needed by the live probes.
# VHS v2 does not need ttyd or a browser.
#
# Regenerate with:
#
#   CGO_ENABLED=0 go build -o netdoc .
#   hero_config=$(mktemp -d)
#   XDG_CONFIG_HOME="$hero_config" vhs hero.tape
#   rm -rf "$hero_config"
#
# The temporary config directory keeps netdoc's target history out of the
# recording account without replacing HOME, which VHS and its renderer may use.
# The tape writes the tracked result to assets/hero.gif.
#
# The interface, egress, QUIC, public-DNS, and encrypted-DNS rows are live
# probes. printer.invalid uses the reserved .invalid namespace, so the target
# itself cannot unexpectedly acquire a DNS record.

Output assets/hero.gif

# The website shows this up to 1650 pixels wide, so record more pixels than that
# and keep the 55:32 shape the page reserves. Both sides stay within 1920x1088,
# which phones decode in hardware.
Set Width 1870
Set Height 1088
# As large as it can be while the next step stays on one line. That takes 91
# columns, and the path drawn as boxes takes 82.
Set FontSize 33
Set Padding 20
Set TypingSpeed 70ms

# VHS runs a real xterm-256color pseudo-terminal. Clear policy flags inherited
# from local automation or GitHub Actions so Lip Gloss detects that terminal as
# ANSI256. This advertises the recorder's actual capability rather than forcing
# color from Network Doctor.
Env NO_COLOR ""
Env CI ""

# Put the freshly built binary on PATH and start from a clean screen. This is
# the only hidden setup; netdoc remains the binary that the visible command runs.
Hide
Type "export PATH=$PWD:$PATH"
Enter
Type "clear"
Enter
Show

# Let the empty terminal breathe so the loop starts cleanly, then type exactly
# what someone with Network Doctor installed would type. Hold the whole command
# long enough to read: nothing else on the screen says how the run was started.
Sleep 800ms
Type "netdoc printer.invalid"
Sleep 1500ms
Enter

# The live probes settle at their real speed. The keys under the answer appear
# only with a completed result, so a run that never finishes fails the recording.
# Then hold the result so the diagnosis and the next step can be read before the
# tape loops.
Wait+Screen@30s /save a report/
Sleep 6s
