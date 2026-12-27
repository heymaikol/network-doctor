# bash completion for netdoc(1)
#
# Hand-maintained: netdoc uses the stdlib flag package, which has no completion
# generator. Keep this in sync with the flags in internal/app/app.go.

_netdoc() {
    local cur prev
    cur=${COMP_WORDS[COMP_CWORD]}
    prev=${COMP_WORDS[COMP_CWORD-1]}

    # The CLI accepts --flag=value as well as --flag value. Readline treats '='
    # as a word break, so COMPREPLY must be the value only; the cases below
    # then match both forms. Reconstruct when bash split the token on '='.
    if [[ $cur == =* ]]; then
        cur="${cur#=}"
    elif [[ $prev == '=' && COMP_CWORD -ge 2 ]]; then
        prev="${COMP_WORDS[COMP_CWORD-2]}"
    fi

    case $prev in
        -bluetooth | --bluetooth)
            if [[ $COMP_CWORD == 2 && ${COMP_WORDS[2]} != =* ]]; then
                COMPREPLY=($(compgen -W "device" -- "$cur"))
            fi
            return
            ;;
        -iface | --iface)
            # Interface names only. -iface also takes a local IP address, which
            # is not offered here: the useful ones are already on these links.
            COMPREPLY=($(compgen -W "$(command ls /sys/class/net 2>/dev/null)" -- "$cur"))
            return
            ;;
        -check | --check | -skip | --skip)
            # Stable probe IDs, comma-separated. Only the segment after the
            # last comma is completed, and the prefix is put back on the
            # candidates, so `dns,tl<TAB>` completes to `dns,tls` rather than
            # replacing the whole word. Keep in sync with StableProbes(); the
            # packaging test fails if this list drifts.
            local prefix="" segment="$cur"
            if [[ $cur == *,* ]]; then
                prefix="${cur%,*},"
                segment="${cur##*,}"
            fi
            COMPREPLY=($(compgen -P "$prefix" -W "iface internet_tcp quic_udp_443 proxy_connect dns dns_public dns_encrypted target_tcp path_mtu ssid tls http https ssh_banner smtp_banner" -- "$segment"))
            # No trailing space: a comma-separated list is usually not finished.
            compopt -o nospace 2>/dev/null
            return
            ;;
        -verify-auth | --verify-auth | -verify-key | --verify-key | -verify-agent-key | --verify-agent-key | -verify-user | --verify-user | -timeout | --timeout | -watch-interval | --watch-interval | -peer-listen | --peer-listen | -fail | --fail | -fail-ospf | --fail-ospf | -fail-next-hop | --fail-next-hop | -change-route-policy | --change-route-policy | -withdraw-bgp | --withdraw-bgp | -fail-bgp-session | --fail-bgp-session | -sources | --sources)
            # These values have nothing useful to enumerate.
            return
            ;;
        -keys | --keys)
            COMPREPLY=($(compgen -W "default vim" -- "$cur"))
            return
            ;;
        -profile | --profile)
            COMPREPLY=($(compgen -W "github ssh smtp web list" -- "$cur"))
            return
            ;;
        -save | --save | -support | --support)
            # A path to write the snapshot to, so these values really are
            # local filenames.
            COMPREPLY=($(compgen -f -- "$cur"))
            return
            ;;
        -via | --via)
            # An SSH destination, so the same names ssh itself would take:
            # ~/.ssh/config aliases and known hosts, which bash enumerates.
            COMPREPLY=($(compgen -A hostname -- "$cur"))
            return
            ;;
        -import-frr-ospf | --import-frr-ospf | -import-tunnels | --import-tunnels | -write-topology | --write-topology | -import-frr-bgp | --import-frr-bgp)
            # A manifest, or the topology file to write, so local filenames.
            COMPREPLY=($(compgen -f -- "$cur"))
            return
            ;;
        -route-a | --route-a | -route-b | --route-b)
            # A topology file, so local filenames.
            COMPREPLY=($(compgen -f -- "$cur"))
            return
            ;;
        -public-dns | --public-dns)
            # An IP address, or the empty string to skip the check. Neither is
            # enumerable, so offer nothing rather than local filenames.
            return
            ;;
    esac

    # Targets are hostnames, URLs, and IP literals, none of them enumerable, so
    # a non-flag word completes to nothing rather than to local filenames. The
    # exceptions are --compare and offline --two-sided, whose two arguments
    # are local snapshot files, and the topology file of --explain, which
    # comes first. Its destination is a target, so files stop after one word.
    # With --via, two-sided takes a target instead.
    if [[ $cur != -* ]]; then
        # Words before the cursor that are not flags. It is an approximation:
        # a value after a flag such as --timeout counts too.
        local word args=0 i
        for ((i = 1; i < COMP_CWORD; i++)); do
            word=${COMP_WORDS[i]}
            [[ $word == -* ]] || args=$((args + 1))
        done
        if [[ " ${COMP_WORDS[*]} " == *" -compare "* || " ${COMP_WORDS[*]} " == *" --compare "* ]]; then
            COMPREPLY=($(compgen -f -- "$cur"))
        elif [[ " ${COMP_WORDS[*]} " == *" -explain "* || " ${COMP_WORDS[*]} " == *" --explain "* ]] && (( args == 0 )); then
            COMPREPLY=($(compgen -f -- "$cur"))
        elif [[ ( " ${COMP_WORDS[*]} " == *" -two-sided "* || " ${COMP_WORDS[*]} " == *" --two-sided "* ) &&
                " ${COMP_WORDS[*]} " != *" -via "* && " ${COMP_WORDS[*]} " != *" --via "* ]]; then
            COMPREPLY=($(compgen -f -- "$cur"))
        fi
        return
    fi

    COMPREPLY=($(compgen -W "
        -toolbox --toolbox
        -bluetooth --bluetooth
        -json --json
        -watch --watch
        -watch-interval --watch-interval
        -profile --profile
        -save --save
        -support --support
        -compare --compare
        -two-sided --two-sided
        -explain --explain
        -fail --fail
        -fail-ospf --fail-ospf
        -fail-next-hop --fail-next-hop
        -change-route-policy --change-route-policy
        -sources --sources
        -import-frr-ospf --import-frr-ospf
        -import-frr-bgp --import-frr-bgp
        -withdraw-bgp --withdraw-bgp
        -fail-bgp-session --fail-bgp-session
        -import-tunnels --import-tunnels
        -write-topology --write-topology
        -route-a --route-a
        -route-b --route-b
        -peer-listen --peer-listen
        -peer-connect --peer-connect
        -via --via
        -list-checks --list-checks
        -update-check --update-check
        -no-update-check --no-update-check
        -check --check
        -skip --skip
        -no-reference-egress --no-reference-egress
        -verify-ssh --verify-ssh
        -verify-auth --verify-auth
        -verify-key --verify-key
        -verify-agent-key --verify-agent-key
        -verify-user --verify-user
        -password-stdin --password-stdin
        -iface --iface
        -public-dns --public-dns
        -no-history --no-history
        -keys --keys
        -case-preview --case-preview
        -timeout --timeout
        -version --version
        -h -help --help
    " -- "$cur"))
}

complete -F _netdoc netdoc
