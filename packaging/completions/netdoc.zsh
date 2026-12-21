#compdef netdoc

# zsh completion for netdoc(1). Installed as _netdoc on zsh's fpath.
#
# Hand-maintained: netdoc uses the stdlib flag package, which has no completion
# generator. Keep this in sync with the flags in internal/app/app.go.

# Interface names only. -iface also takes a local IP address, which is not
# offered here: the useful ones are already on these links.
_netdoc_ifaces() {
  local -a ifaces
  ifaces=(/sys/class/net/*(N:t))
  (( $#ifaces )) && _describe -t interfaces 'interface' ifaces
}

# Stable probe IDs for -check and -skip. Both take a comma-separated list, so
# _values with a ',' separator completes each element and keeps the ones
# already typed. Kept in sync with StableProbes() by the packaging test.
_netdoc_probes() {
  _values -s , 'probe ID' iface internet_tcp quic_udp_443 proxy_connect dns dns_public dns_encrypted target_tcp path_mtu ssid tls http https ssh_banner smtp_banner
}

# Local snapshot files, for the flags whose positionals are .ndoc files rather
# than targets. `.ndoc` is offered as its own tag first because that is what
# these flags read, with every file behind it: netdoc does not require the
# extension, so a snapshot saved under another name must stay completable.
# Bash and Fish offer all files here, and this keeps the three in step.
_netdoc_snapshots() {
  _alternative \
    'snapshots:snapshot file:_files -g "*.ndoc"' \
    'files:file:_files'
}

# Positional arguments are normally targets -- hostnames, URLs and IP literals,
# none of them enumerable -- so completion offers nothing rather than local
# filenames. The exceptions are the two arguments of --compare, of --two-sided
# when it is offline (those are local snapshots), and the first argument of
# --explain, which is a local topology file. Its destination is a target.
#
# `--two-sided --via` is the case worth stating, because it inverts: side B is
# then a live target, not a file, so file completion has to stay off. That is
# the same condition the Bash and Fish completions already carry. The value can
# be a separate word or joined with `=`, and both spellings mean the same run,
# so the pattern has to match `--via=host` as well as `--via host`.
_netdoc_wants_snapshots() {
  (( ${words[(I)(--compare|-compare)]} )) && return 0
  (( ${words[(I)(--two-sided|-two-sided)]} )) &&
    (( ! ${words[(I)(--via|-via)(|=*)]} )) && return 0
  return 1
}

# Which positional spec applies is decided here rather than inside a
# `*:target:` action, and that placement is the whole point. A rest-argument
# spec keeps consuming positionals, so when its action declines to add matches
# _arguments has nothing left to fall back to: `netdoc example.com <TAB>` then
# offers nothing at all, where it used to offer the flag list. Choosing the
# spec up front keeps the ordinary case exactly the single `:target:` it has
# always been, and the flags keep coming back.
local -a _netdoc_rest
if (( ${words[(I)(--import-frr-ospf|-import-frr-ospf|--import-tunnels|-import-tunnels|--import-frr-bgp|-import-frr-bgp)]} )); then
  _netdoc_rest=()
elif (( ${words[(I)(--bluetooth|-bluetooth)]} )); then
  _netdoc_rest=( ':known device:(device)' )
elif (( ${words[(I)(--explain|-explain)]} )); then
  _netdoc_rest=( ':topology file:_files' ':destination:' )
elif _netdoc_wants_snapshots; then
  _netdoc_rest=( '*:snapshot:_netdoc_snapshots' )
else
  _netdoc_rest=( ':target:' )
fi

# No -s: it would let single-letter options stack, and the single-dash long
# spellings below (-json) would be read as stacked letters.
# '=' after a value-taking option lets _arguments complete --flag=value as
# well as --flag value. Without it, only the separated form is offered.
_arguments \
  '(-)'{--bluetooth,-bluetooth}'[inspect Bluetooth adapters on Linux]' \
  '(--toolbox -toolbox --json -json)'{--toolbox,-toolbox}'[start in toolbox mode]' \
  '(--json -json --toolbox -toolbox)'{--json,-json}'[run the checks headless and print a JSON report]' \
  '(--watch -watch)'{--watch,-watch}'[continuously re-run checks]' \
  '(--watch-interval -watch-interval)'{--watch-interval,-watch-interval}='[pause between watch passes (default 5s)]:duration:' \
  '(--profile -profile)'{--profile,-profile}='[run a built-in service profile]:profile:(github ssh smtp web list)' \
  '(--save -save --support -support)'{--save,-save}='[write a diagnostic snapshot (.ndoc) to a file]:file:_files' \
  '(--support -support --save -save)'{--support,-support}='[write a sanitized support snapshot (.ndoc) to a file]:file:_files' \
  '(--compare -compare --two-sided -two-sided --explain -explain --import-frr-ospf -import-frr-ospf --import-frr-bgp -import-frr-bgp)'{--compare,-compare}'[compare two saved snapshots (.ndoc); runs no probes]' \
  '(--two-sided -two-sided --compare -compare --explain -explain --import-frr-ospf -import-frr-ospf --import-frr-bgp -import-frr-bgp)'{--two-sided,-two-sided}'[localize two saved snapshots, or local and --via live runs]' \
  '(--explain -explain --compare -compare --two-sided -two-sided --import-frr-ospf -import-frr-ospf --import-frr-bgp -import-frr-bgp)'{--explain,-explain}'[explain how traffic to a destination should leave a topology file; runs no probes]' \
  '(--fail -fail)'{--fail,-fail}='[with --explain, simulate a router or node\:interface failing; runs no probes]:node or node\:interface:' \
  '(--fail-ospf -fail-ospf)'{--fail-ospf,-fail-ospf}='[with --explain, simulate losing the OSPF adjacency node\:interface\:neighbor; runs no probes]:node\:interface\:neighbor:' \
  '(--fail-next-hop -fail-next-hop)'{--fail-next-hop,-fail-next-hop}='[with --explain, simulate one node losing one recorded next hop; runs no probes]:node[@vrf]\:address[%%interface]:' \
  '(--change-route-policy -change-route-policy)'{--change-route-policy,-change-route-policy}='[with --explain, apply a recorded FRR route policy; unproven forwarding stays unknown]:node\:vrf\:import or export\:peer\:policy:' \
  '(--sources -sources)'{--sources,-sources}='[with --explain and a failure flag, simulate that failure from each listed node or from all modeled nodes; runs no probes]:node[@vrf] list or all:' \
  '(--import-frr-ospf -import-frr-ospf --import-frr-bgp -import-frr-bgp --import-tunnels -import-tunnels --compare -compare --two-sided -two-sided --explain -explain --via -via)'{--import-frr-ospf,-import-frr-ospf}'=[import the FRR OSPF captures a manifest names; runs no probes]:manifest:_files' \
  '(--import-tunnels -import-tunnels --import-frr-ospf -import-frr-ospf --import-frr-bgp -import-frr-bgp --compare -compare --two-sided -two-sided --explain -explain --via -via)'{--import-tunnels,-import-tunnels}'=[import the tunnel captures a manifest names onto its base topology; runs no probes]:manifest:_files' \
  '(--import-frr-bgp -import-frr-bgp --import-frr-ospf -import-frr-ospf --import-tunnels -import-tunnels --write-topology -write-topology --compare -compare --two-sided -two-sided --explain -explain --via -via)'{--import-frr-bgp,-import-frr-bgp}'=[import the FRR BGP summary and route captures a manifest names; runs no probes]:manifest:_files' \
  '(--withdraw-bgp -withdraw-bgp --fail-bgp-session -fail-bgp-session)'{--withdraw-bgp,-withdraw-bgp}='[with --import-frr-bgp, simulate a peer withdrawing a prefix from the recorded BGP table of one node]:node\:peer\:prefix:' \
  '(--fail-bgp-session -fail-bgp-session --withdraw-bgp -withdraw-bgp)'{--fail-bgp-session,-fail-bgp-session}='[with --import-frr-bgp, simulate losing the BGP session node\:peer in the recorded BGP table of one node]:node\:peer:' \
  '(--write-topology -write-topology)'{--write-topology,-write-topology}'=[with --import-frr-ospf or --import-tunnels, write the topology of a complete import to a file]:file:_files' \
  '(--route-a -route-a)'{--route-a,-route-a}'=[add the routing context of a topology file to side A of offline --two-sided]:topology file:_files' \
  '(--route-b -route-b)'{--route-b,-route-b}'=[add the routing context of a topology file to side B of offline --two-sided]:topology file:_files' \
  '*'{--peer-listen,-peer-listen}='[listen for an authenticated peer on an exact IP\:port]:address:' \
  '(--peer-connect -peer-connect)'{--peer-connect,-peer-connect}'[read a temporary pairing string and run a two-ended diagnosis]' \
  '(--via -via)'{--via,-via}='[run remotely, or provide side B for live two-sided diagnosis]:destination:_hosts' \
  '(- *)'{--list-checks,-list-checks}'[list stable probe IDs and names, then exit]' \
  '(* --case-preview -case-preview --change-route-policy -change-route-policy --check -check --compare -compare --explain -explain --fail -fail --fail-bgp-session -fail-bgp-session --fail-next-hop -fail-next-hop --fail-ospf -fail-ospf --iface -iface --import-frr-bgp -import-frr-bgp --import-frr-ospf -import-frr-ospf --import-tunnels -import-tunnels --keys -keys --list-checks -list-checks --no-history -no-history --peer-connect -peer-connect --peer-listen -peer-listen --profile -profile --public-dns -public-dns --route-a -route-a --route-b -route-b --save -save --skip -skip --sources -sources --support -support --timeout -timeout --toolbox -toolbox --two-sided -two-sided --version -version --via -via --watch -watch --watch-interval -watch-interval --withdraw-bgp -withdraw-bgp --write-topology -write-topology)'{--update-check,-update-check}'[check GitHub for a newer stable netdoc release, then exit]' \
  '(--no-update-check -no-update-check)'{--no-update-check,-no-update-check}"[don't check GitHub for a newer release when the interactive view opens]" \
  '*'{--check,-check}='[run stable probe IDs (comma-separated; repeatable)]:probe IDs:_netdoc_probes' \
  '*'{--skip,-skip}='[skip stable probe IDs (comma-separated; repeatable)]:probe IDs:_netdoc_probes' \
  '(--no-reference-egress -no-reference-egress)'{--no-reference-egress,-no-reference-egress}"[don't contact netdoc's own built-in reference services]" \
  '(--iface -iface)'{--iface,-iface}='[bind probes to an interface name or exact local IP]:interface:_netdoc_ifaces' \
  '(--public-dns -public-dns)'{--public-dns,-public-dns}='[second-opinion DNS resolver IP, empty to skip (default 8.8.8.8)]:ip address:' \
  '(--no-history -no-history)'{--no-history,-no-history}"[don't read or write the saved target history]" \
  '(--case-preview -case-preview)'{--case-preview,-case-preview}'[offer the experimental interactive Case view]' \
  '(--keys -keys)'{--keys,-keys}='[keybinding preset for the TUI (default: default)]:preset:(default vim)' \
  '(-verify-ssh --verify-ssh)'{--verify-ssh,-verify-ssh}'[check SSH authentication for the target: list the methods it offers, or verify one credential with --verify-auth; runs no probes]' \
  '(--verify-auth -verify-auth)'{--verify-auth,-verify-auth}='[with --verify-ssh, the credential to verify]:method:(password key agent)' \
  '(--verify-key -verify-key)'{--verify-key,-verify-key}='[with --verify-auth key, the private key file to verify]:key file:_files' \
  '(--verify-agent-key -verify-agent-key)'{--verify-agent-key,-verify-agent-key}='[with --verify-auth agent, the SHA256 fingerprint of the agent key]:fingerprint:' \
  '(--verify-user -verify-user)'{--verify-user,-verify-user}='[with --verify-ssh, the login name]:user:' \
  '(--password-stdin -password-stdin)'{--password-stdin,-password-stdin}'[with --verify-auth, read the secret from one line of standard input]' \
  '(--timeout -timeout)'{--timeout,-timeout}='[per-check probe timeout (default 4s)]:duration:' \
  '(- *)'{--version,-version}'[print version and exit]' \
  '(- *)'{--help,-help,-h}'[print usage and exit]' \
  "${_netdoc_rest[@]}"
