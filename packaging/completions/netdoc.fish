# fish completion for netdoc(1)
#
# Hand-maintained: netdoc uses the stdlib flag package, which has no completion
# generator. Keep this in sync with the flags in internal/app/app.go.

# Targets are hostnames, URLs, and IP literals, none of them enumerable, so
# suppress the file completion fish would otherwise offer.
complete -c netdoc -f

# The stdlib flag package accepts both spellings of every flag, so each one is
# declared as a short option (-json) and a long option (--json).
complete -c netdoc -o toolbox -l toolbox -d 'Start in toolbox mode'
complete -c netdoc -o bluetooth -l bluetooth -d 'Inspect Bluetooth adapters on Linux'
complete -c netdoc -n '__fish_prev_arg_in -bluetooth --bluetooth' -a device -d 'Prompt for a known device address'
complete -c netdoc -o json -l json -d 'Run the checks headless and print a JSON report'
complete -c netdoc -o watch -l watch -d 'Continuously re-run checks'
complete -c netdoc -o watch-interval -l watch-interval -r -f -d 'Pause between watch passes (default 5s)'
complete -c netdoc -o profile -l profile -r -f -d 'Run a built-in service profile' \
    -a 'github ssh smtp web list'
# -F re-enables the file completion the -f above suppressed: this one value is
# paths to write, not targets.
complete -c netdoc -o save -l save -r -F -d 'Write a diagnostic snapshot (.ndoc) to a file'
complete -c netdoc -o support -l support -r -F -d 'Write a sanitized support snapshot (.ndoc) to a file'
complete -c netdoc -o compare -l compare -d 'Compare two saved snapshots (.ndoc); runs no probes'
complete -c netdoc -o two-sided -l two-sided -d 'Localize two saved snapshots, or local and --via live runs'
complete -c netdoc -o explain -l explain -d 'Explain how traffic to a destination should leave a topology file; runs no probes'
complete -c netdoc -o fail -l fail -r -f -d 'With --explain, simulate a router or node:interface failing; runs no probes'
complete -c netdoc -o fail-ospf -l fail-ospf -r -f -d 'With --explain, simulate losing the OSPF adjacency node:interface:neighbor; runs no probes'
complete -c netdoc -o fail-next-hop -l fail-next-hop -r -f -d 'With --explain, simulate one node losing next hop node[@vrf]:address[%interface]; runs no probes'
complete -c netdoc -o change-route-policy -l change-route-policy -r -f -d 'With --explain, apply recorded FRR policy node:vrf:import|export:peer:policy; unproven forwarding stays unknown'
complete -c netdoc -o sources -l sources -r -f -d 'With --explain and a failure flag, simulate that failure from each listed node[@vrf], or from all modeled nodes; runs no probes'
# The two route files are topology JSON for side A and side B of offline
# --two-sided, so they take file completion and are refused with --via.
complete -c netdoc -o route-a -l route-a -r -F -d 'Add the routing context of a topology file to side A of offline --two-sided'
complete -c netdoc -o route-b -l route-b -r -F -d 'Add the routing context of a topology file to side B of offline --two-sided'
# The two arguments of --compare and offline --two-sided are local files, so
# file completion comes back only while --via is absent.
complete -c netdoc -n '__fish_seen_argument -o compare -l compare' -F
complete -c netdoc -n '__fish_seen_argument -o two-sided -l two-sided; and not __fish_seen_argument -o via -l via' -F
# --explain takes a topology file first and a destination after it, so file
# completion comes back only while no positional word has been typed. The
# helper counts the command name as well, hence the 1.
complete -c netdoc -n '__fish_seen_argument -o explain -l explain; and test (__fish_number_of_cmd_args_wo_opts) -le 1' -F
# --import-frr-ospf takes a manifest and --write-topology the file to write,
# so both are paths, and neither takes a target.
complete -c netdoc -o import-frr-ospf -l import-frr-ospf -r -F -d 'Import the FRR OSPF captures a manifest names; runs no probes'
complete -c netdoc -o write-topology -l write-topology -r -F -d 'With --import-frr-ospf or --import-tunnels, write the topology of a complete import to a file'
# --import-tunnels takes a manifest, so it is a path, and it takes no target.
complete -c netdoc -o import-tunnels -l import-tunnels -r -F -d 'Import the tunnel captures a manifest names onto its base topology; runs no probes'
# --import-frr-bgp takes a manifest, so it is a path, and it takes no target.
complete -c netdoc -o import-frr-bgp -l import-frr-bgp -r -F -d 'Import the FRR BGP summary and route captures a manifest names; runs no probes'
complete -c netdoc -o withdraw-bgp -l withdraw-bgp -r -f -d 'With --import-frr-bgp, simulate a peer withdrawing a prefix from the recorded BGP table of one node'
complete -c netdoc -o fail-bgp-session -l fail-bgp-session -r -f -d 'With --import-frr-bgp, simulate losing the BGP session node:peer in the recorded BGP table of one node'
complete -c netdoc -o peer-listen -l peer-listen -r -f -d 'Listen for an authenticated peer on an exact IP:port (repeatable)'
complete -c netdoc -o peer-connect -l peer-connect -d 'Read a temporary pairing string and run a two-ended diagnosis'
complete -c netdoc -o via -l via -r -f \
    -a '(__fish_print_hostnames)' \
    -d 'Run remotely, or provide side B for live two-sided diagnosis'
complete -c netdoc -o list-checks -l list-checks -d 'List stable probe IDs and names, then exit'
complete -c netdoc -o update-check -l update-check -d 'Check GitHub for a newer stable netdoc release, then exit'
complete -c netdoc -o no-update-check -l no-update-check -d "Don't check GitHub for a newer release when the interactive view opens"
# Stable probe IDs. Both flags take a comma-separated list, which a plain
# `complete -a` cannot complete: it replaces the whole token, so the elements
# already typed are lost. __fish_complete_list splits the token on the comma
# and keeps that prefix. -f suppresses the file completion these two flags
# would otherwise inherit. Kept in sync with StableProbes() by the packaging
# test.
set -l netdoc_probes iface internet_tcp quic_udp_443 proxy_connect dns dns_public dns_encrypted target_tcp path_mtu ssid tls http https ssh_banner smtp_banner
complete -c netdoc -o check -l check -r -f -d 'Run stable probe IDs (comma-separated; repeatable)' \
    -a "(__fish_complete_list , \"printf '%s\n' $netdoc_probes\")"
complete -c netdoc -o skip -l skip -r -f -d 'Skip stable probe IDs (comma-separated; repeatable)' \
    -a "(__fish_complete_list , \"printf '%s\n' $netdoc_probes\")"
complete -c netdoc -o no-reference-egress -l no-reference-egress -d "Don't contact netdoc's own built-in reference services"
complete -c netdoc -o no-history -l no-history -d "Don't read or write the saved target history"
complete -c netdoc -o case-preview -l case-preview -d "Offer the experimental interactive Case view"
complete -c netdoc -o version -l version -d 'Print version and exit'
complete -c netdoc -s h -o help -l help -d 'Print usage and exit'

complete -c netdoc -o iface -l iface -r -f -d 'Bind probes to an interface name or exact local IP' \
    -a '(command ls /sys/class/net 2>/dev/null)'
complete -c netdoc -o public-dns -l public-dns -r -f -d 'Second-opinion DNS resolver IP, empty to skip (default 8.8.8.8)'
complete -c netdoc -o keys -l keys -r -f -d 'Keybinding preset for the TUI (default: default)' \
    -a 'default vim'
complete -c netdoc -o timeout -l timeout -r -f -d 'Per-check probe timeout (default 4s)'
complete -c netdoc -o verify-ssh -l verify-ssh -d 'Check SSH authentication for the target: list the methods it offers, or verify one credential with --verify-auth; runs no probes'
complete -c netdoc -o verify-auth -l verify-auth -r -f -a 'password key agent' -d 'With --verify-ssh, the credential to verify'
complete -c netdoc -o verify-key -l verify-key -r -d 'With --verify-auth key, the private key file to verify'
complete -c netdoc -o verify-agent-key -l verify-agent-key -r -f -d 'With --verify-auth agent, the SHA256 fingerprint of the agent key'
complete -c netdoc -o verify-user -l verify-user -r -f -d 'With --verify-ssh, the login name'
complete -c netdoc -o password-stdin -l password-stdin -d 'With --verify-auth, read the secret from one line of standard input'
