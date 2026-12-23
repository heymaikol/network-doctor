#!/bin/bash
# room.sh PAGE OUT SCRIPT [WxH] : PAGE in Firefox with Orca, in a closed session: no network, no sound device, nothing of the desktop
PAGE=$(realpath $1); OUT=$(realpath -m $2); SC=$(realpath $3); Z=${4:-1280x900}; R=$(mktemp -d ${TMPDIR:-/var/tmp}/room.XXXX); mkdir -p $R/{run,cfg,data,cache,prof} $OUT; chmod 700 $R/run
cat > $R/prof/user.js <<'P'
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("accessibility.force_disabled", -1);
user_pref("termsofuse.bypassNotification", true);
P
cat > $R/in.sh <<'P'
mutter --headless --wayland --no-x11 --virtual-monitor $Z > $OUT/mutter.log 2>&1 &
for i in $(seq 40); do ls $XDG_RUNTIME_DIR/wayland-* >/dev/null 2>&1 && break; sleep .25; done
export WAYLAND_DISPLAY=$(ls $XDG_RUNTIME_DIR | grep -m1 -E '^wayland-[0-9]+$')
if [ -z "$NOORCA" ]; then # a screen reader that is behind a fast robot moves the focus back, so the zoom and order runs go without it
gsettings set org.gnome.desktop.a11y.applications screen-reader-enabled true
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled '<true>' > $OUT/a11y.log 2>&1
orca --debug-file $OUT/orca.log > $OUT/orca.out 2>&1 &
sleep 3; fi
firefox $FFARGS --no-remote --profile $R/prof --kiosk file://$PAGE > $OUT/firefox.log 2>&1 &
sleep 2; . $SC; sleep 1; gdbus call --session --dest org.gnome.Orca1.Service --object-path /org/gnome/Orca1/Service --method org.gnome.Orca1.Service.Quit >/dev/null 2>&1; kill $(jobs -p) 2>/dev/null
P
export Z OUT PAGE SC R FFARGS
timeout ${ROOMTIME:-100} bwrap --dev-bind / / --tmpfs /dev/snd --unshare-net --unshare-pid --proc /proc --die-with-parent --setenv XDG_RUNTIME_DIR $R/run --setenv XDG_CONFIG_HOME $R/cfg --setenv XDG_DATA_HOME $R/data --setenv XDG_CACHE_HOME $R/cache --setenv GSETTINGS_BACKEND keyfile --setenv MOZ_ENABLE_WAYLAND 1 --setenv GNOME_ACCESSIBILITY 1 --setenv GTK_USE_PORTAL 0 --setenv ATSPI_DBUS_IMPLEMENTATION dbus-daemon --setenv GDK_BACKEND wayland --setenv LIBGL_ALWAYS_SOFTWARE 1 --unsetenv DISPLAY --unsetenv WAYLAND_DISPLAY --unsetenv DBUS_SESSION_BUS_ADDRESS --unsetenv PULSE_SERVER --unsetenv AT_SPI_BUS_ADDRESS dbus-run-session -- bash $R/in.sh > $OUT/room.log 2>&1
rm -rf "$R"
