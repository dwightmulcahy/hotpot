#!/bin/sh
# Read-only QNAP firewall compatibility evidence. Never invoke a restore operation.
set -eu
LC_ALL=C
PATH=/sbin:/usr/sbin:/bin:/usr/bin
export LC_ALL PATH

usage() {
    printf '%s\n' 'Usage: qnap-firewall-preflight.sh --live-read-only [BRIDGE [LAN_INTERFACE [ABSOLUTE_TIMEOUT_HELPER]]] | --offline' >&2
    exit 2
}

value() {
    if [ -r "$1" ]; then
        v=$(cat "$1" 2>/dev/null || true)
        case "$v" in 0|1) printf '%s' "$v"; return;; esac
    fi
    printf unknown
}

# Numeric owner and group/world write bits; no assumptions about QNAP names.
trusted_mode() {
    case "$1" in
        0:[0-7][0-7][0-7]|0:[0-7][0-7][0-7][0-7])
            mode=${1#*:}
            last=${mode#"${mode%??}"}
            case "$last" in *[2367]*) return 1;; esac
            return 0;;
    esac
    return 1
}

# Check the complete canonical path and each ancestor. The sole writable
# exception is a root-owned sticky /tmp containing a root-owned private dir.
# Never search the QPKG tree or accept a PATH-supplied timeout.
trusted_executable() (
    candidate=$1
    case "$candidate" in /*) :;; *) exit 1;; esac
    case "$candidate" in *[!A-Za-z0-9_./-]*|*/../*|*/./*|*//*|*/..) exit 1;; esac
    canonical=$(readlink -f "$candidate" 2>/dev/null) || exit 1
    [ "$canonical" = "$candidate" ] || exit 1
    [ -f "$candidate" ] && [ -x "$candidate" ] || exit 1
    metadata=$(stat -Lc '%u:%a' "$candidate" 2>/dev/null) || exit 1
    case "$metadata" in 0:[0-7][0-7][0-7]|0:0[0-7][0-7][0-7]) :;; *) exit 1;; esac
    trusted_mode "$metadata" || exit 1
    parent=${candidate%/*}
    while [ -n "$parent" ]; do
        [ -d "$parent" ] || exit 1
        metadata=$(stat -Lc '%u:%a' "$parent" 2>/dev/null) || exit 1
        case "$parent:$metadata" in
            /tmp:0:1777)
                [ "${candidate%/*}" != /tmp ] || exit 1;;
            *) trusted_mode "$metadata" || exit 1;;
        esac
        parent=${parent%/*}
    done
    trusted_mode "$(stat -Lc '%u:%a' / 2>/dev/null)"
)

system_busybox_applets() {
    /bin/busybox --list 2>/dev/null
}

system_timeout_probe() {
    "$1" -k 1 1 /bin/sh -c 'exit 0' >/dev/null 2>&1
}

system_busybox_probe() {
    /bin/busybox timeout -k 1 1 /bin/sh -c 'exit 0' >/dev/null 2>&1
}

helper_probe() {
    "$1" --probe 2>/dev/null
}

select_timeout() {
    timeout_backend=
    for candidate in /usr/bin/timeout /bin/timeout; do
        if trusted_executable "$candidate" && system_timeout_probe "$candidate"; then
            timeout_path=$candidate
            timeout_backend=system-timeout
            return
        fi
    done
    if trusted_executable /bin/busybox; then
        applets=$(system_busybox_applets || true)
        case "
$applets
" in *'
timeout
'*) if system_busybox_probe; then timeout_backend=system-busybox; return; fi;; esac
    fi
    if [ -n "$1" ] && [ "${1##*/}" = hotpot-qnap-read-timeout ] &&
        trusted_executable "$1" &&
        [ "$(helper_probe "$1")" = hotpot-qnap-read-timeout-v1 ]; then
        timeout_path=$1
        timeout_backend=hotpot-native-watchdog
        return
    fi
    return 1
}

bounded_read() {
    case "$timeout_backend" in
        system-timeout) "$timeout_path" -k 1 5 "$@";;
        system-busybox) /bin/busybox timeout -k 1 5 "$@";;
        hotpot-native-watchdog) "$timeout_path" "$@";;
        *) return 125;;
    esac
}

require_tools() {
    missing=no
    for required in "$@"; do
        if ! command -v "$required" >/dev/null 2>&1; then
            printf 'missing_read_only_tool=%s\n' "$required"
            missing=yes
        fi
    done
    if [ "$missing" = yes ]; then
        printf 'status=required-read-only-tool-unavailable\n'
        return 1
    fi
}

tool_state() {
    name=$1
    path=/sbin/$name
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        printf absent
        return
    fi
    target=$(readlink -f "$path" 2>/dev/null || true)
    owner=$(stat -c '%u' "$path" 2>/dev/null || true)
    metadata=$(stat -Lc '%u:%a' "$path" 2>/dev/null || true)
    if [ "$target" = /sbin/xtables-multi ] && [ "$owner" = 0 ] &&
        [ -f "$target" ] && [ -x "$target" ] && trusted_mode "$metadata" &&
        trusted_mode "$(stat -Lc '%u:%a' /sbin 2>/dev/null || true)" &&
        trusted_mode "$(stat -Lc '%u:%a' / 2>/dev/null || true)"; then
        printf vendor-root-owned
    else
        printf unverified
    fi
}

capture() {
    # Add a sentinel AFTER head so command substitution cannot hide truncation
    # by stripping trailing newlines. Never return a clipped exit marker.
    raw=$(
        { if [ "$1" = /sbin/iptables-restore ] && [ "$2" = --help ]; then
                if bounded_read "$@" 2>&1; then rc=0; else rc=$?; fi
            elif bounded_read "$@" 2>/dev/null; then rc=0; else rc=$?; fi
            printf '\n__HOTPOT_EXIT_%s__\n' "$rc"; } | head -c 2000001
        printf x
    )
    raw=${raw%x}
    if [ "${#raw}" -ge 2000001 ]; then
        printf '__HOTPOT_EXIT_125__'
    else
        printf '%s' "$raw"
    fi
}

version() {
    name=$1
    if [ "$(tool_state "$name")" != vendor-root-owned ]; then
        printf 'version\t%s\tunverified\n' "$name"; return
    fi
    raw=$(capture "/sbin/$name" --version)
    case "$raw" in
        "$name v1.4.21
__HOTPOT_EXIT_0__"|"$name v1.4.21

__HOTPOT_EXIT_0__")
            printf 'version\t%s\tlegacy-unmarked-1.4.21\n' "$name";;
        *) printf 'version\t%s\tunverified\n' "$name";;
    esac
}

snapshot() {
    family=$1
    command=$2
    if [ "$(tool_state "${command##*/}")" != vendor-root-owned ]; then
        printf 'snapshot%s-unavailable\n' "$family"; return
    fi
    raw=$(capture "$command" -c -t filter)
    case "$raw" in
        *'
__HOTPOT_EXIT_0__')
            body=${raw%
__HOTPOT_EXIT_0__}
            printf 'snapshot%s-begin\n%s\nsnapshot%s-end\n' "$family" "$body" "$family";;
        *) printf 'snapshot%s-unavailable\n' "$family";;
    esac
}

ipv6_lan() {
    lan=$1
    if [ -z "$lan" ]; then
        printf 'ipv6-lan-disable\tnot-requested\nipv6-lan-global\tnot-requested\nipv6-lan-linklocal\tnot-requested\n'
        return
    fi
    printf 'ipv6-lan-disable\t%s\n' "$(value "/proc/sys/net/ipv6/conf/$lan/disable_ipv6")"
    if [ ! -r /proc/net/if_inet6 ]; then
        printf 'ipv6-lan-global\tunknown\nipv6-lan-linklocal\tunknown\n'
        return
    fi
    awk -v lan="$lan" '
        NF!=6 || length($1)!=32 || $1 !~ /^[0-9a-fA-F]+$/ {bad=1; next}
        $6==lan && $4=="00" {global=1}
        $6==lan && $4=="20" {linklocal=1}
        END {
            printf "ipv6-lan-global\t%s\n", bad ? "unknown" : (global ? "present" : "absent")
            printf "ipv6-lan-linklocal\t%s\n", bad ? "unknown" : (linklocal ? "present" : "absent")
        }' /proc/net/if_inet6 2>/dev/null || {
            printf 'ipv6-lan-global\tunknown\nipv6-lan-linklocal\tunknown\n'
        }
}

policy6() {
    raw=""
    if [ "$(tool_state ip6tables)" = vendor-root-owned ]; then raw=$(capture /sbin/ip6tables -S); fi
    case "$raw" in *'
__HOTPOT_EXIT_0__')
        printf '%s\n' "$raw" | awk '
            $1=="-P" && $2 ~ /^(INPUT|FORWARD|OUTPUT)$/ && $3 ~ /^(ACCEPT|DROP)$/ && NF==3 {if (seen[$2]++) bad[$2]=1; val[$2]=tolower($3)}
            END {split("INPUT FORWARD OUTPUT", names," "); for(i=1;i<=3;i++) printf "policy6-%s\t%s\n",tolower(names[i]),(seen[names[i]]==1 && !bad[names[i]]) ? val[names[i]] : "unknown"}';;
    *) for chain in input forward output; do printf 'policy6-%s\tunknown\n' "$chain"; done;;
    esac
}

collect() {
    bridge=$1
    lan=$2
    printf 'schema\t1\n'
    for name in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do
        printf 'tool\t%s\t%s\n' "$name" "$(tool_state "$name")"
    done
    version iptables
    version ip6tables
    # --help is explicitly read-only; never run --test or any restore here.
    raw=""
    if [ "$(tool_state iptables-restore)" = vendor-root-owned ]; then
        raw=$(capture /sbin/iptables-restore --help)
    fi
    # Older vendor binaries can return a nonzero help status; only parse a
    # complete bounded output, never interpret advertisement as capability proof.
    case "$raw" in *'
__HOTPOT_EXIT_0__'|*'
__HOTPOT_EXIT_1__')
        case "$raw" in *--test*) printf 'cap\ttest\tyes\n';; *) printf 'cap\ttest\tno\n';; esac
        case "$raw" in *--noflush*) printf 'cap\tnoflush\tyes\n';; *) printf 'cap\tnoflush\tno\n';; esac
        case "$raw" in *--counters*) printf 'cap\tcounters\tyes\n';; *) printf 'cap\tcounters\tno\n';; esac
        case "$raw" in *--wait*) printf 'cap\twait\tyes\n';; *) printf 'cap\twait\tno\n';; esac;;
    *) for cap in test noflush counters wait; do printf 'cap\t%s\tunknown\n' "$cap"; done;;
    esac
    printf 'forward4\t%s\n' "$(value /proc/sys/net/ipv4/ip_forward)"
    printf 'bridge-filter4\t%s\n' "$(value /proc/sys/net/bridge/bridge-nf-call-iptables)"
    printf 'ipv6-all\t%s\n' "$(value /proc/sys/net/ipv6/conf/all/disable_ipv6)"
    printf 'ipv6-default\t%s\n' "$(value /proc/sys/net/ipv6/conf/default/disable_ipv6)"
    printf 'ipv6-forward\t%s\n' "$(value /proc/sys/net/ipv6/conf/all/forwarding)"
    ipv6_lan "$lan"
    policy6
    for path in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
        case "$path" in */all/*|*/default/*) continue;; esac
        [ -e "$path" ] || continue
        printf 'ipv6-interface\t%s\n' "$(value "$path")"
    done
    if [ -z "$bridge" ]; then
        printf 'bridge\tnot-requested\n'
    elif [ -d "/sys/class/net/$bridge/bridge" ]; then
        state=$(cat "/sys/class/net/$bridge/operstate" 2>/dev/null || true)
        case "$state" in up) printf 'bridge\tup\n';; *) printf 'bridge\tunverified\n';; esac
    else
        printf 'bridge\tmissing\n'
    fi
    snapshot 4 /sbin/iptables-save
    snapshot 6 /sbin/ip6tables-save
}

assess() {
    # Deliberately parse only a single filter-table snapshot with explicit
    # counters. Preserve exact rule text in the hash, never print rule text.
    awk '
    BEGIN { FS="\t"; bad=0; family=0; total=0 }
    function refuse() { bad=1 }
    function start(f) {
        if (family || seen["snapshot" f]++) { refuse(); return }
        family=f; phase=0; count=0; chain_count=0
        for (k in chains) delete chains[k]
    }
    function finish(f) {
        if (family != f || phase != 2 || !chains["INPUT"] ||
            !chains["FORWARD"] || !chains["OUTPUT"]) { refuse(); return }
        snapshot[f]="captured"; order[f]=chains["DOCKER-USER"] && first[f]=="-A FORWARD -j DOCKER-USER" ? "ready" : "unverified"
        rules[f]=count; family=0
    }
    function retain(s) {
        if (++lines[family] > 8192) { refuse(); return }
        normalized[family SUBSEP lines[family]]=s
    }
    function one(key, val, allowed) {
        if (seen[key]++ || val !~ allowed) { refuse(); return }
        fields[key]=val
    }
    {
        total += length($0)+1
        if (total > 4000000 || length($0)>16384) { refuse(); next }
        if ($0=="snapshot4-begin") { start(4); next }
        if ($0=="snapshot6-begin") { start(6); next }
        if ($0=="snapshot4-end") { finish(4); next }
        if ($0=="snapshot6-end") { finish(6); next }
        if (family) {
            if ($0=="" || $0 ~ /^#/) next
            if ($0=="*filter" && phase==0) { phase=1; retain($0); next }
            if ($0=="COMMIT" && phase==1) { phase=2; retain($0); next }
            if (phase!=1) { refuse(); next }
            if ($0 ~ /^:[A-Za-z0-9_.-]+ (-|ACCEPT|DROP) \[[0-9]+:[0-9]+\]$/) {
                split($0, parts, " "); name=substr(parts[1],2)
                if (chains[name]++ || ++chain_count>512) { refuse(); next }
                line=$0; sub(/ \[[0-9]+:[0-9]+\]$/, " [0:0]", line); retain(line); next
            }
            if ($0 ~ /^\[[0-9]+:[0-9]+\] -A [A-Za-z0-9_.-]+( |$)/) {
                line=$0; sub(/^\[[0-9]+:[0-9]+\] /,"",line); split(line,parts," ")
                name=parts[2]
                if (!chains[name]) { refuse(); next }
                if (name=="FORWARD" && !(family in first)) first[family]=line
                ++count; retain(line); next
            }
            refuse(); next
        }
        if ($0=="snapshot4-unavailable" || $0=="snapshot6-unavailable") {
            f=substr($0,9,1)+0
            if (seen["snapshot" f]++) refuse(); else snapshot[f]="unavailable"
            next
        }
        if ($1=="schema" && NF==2) { one("schema",$2,"^1$"); next }
        if ($1=="tool" && NF==3 && $2 ~ /^(iptables|iptables-save|iptables-restore|ip6tables|ip6tables-save|ip6tables-restore)$/) {
            one("tool-" $2,$3,"^(absent|vendor-root-owned|unverified)$"); next
        }
        if ($1=="version" && NF==3 && $2 ~ /^(iptables|ip6tables)$/) {
            one("version-" $2,$3,"^(legacy-unmarked-1.4.21|unverified)$"); next
        }
        if ($1=="cap" && NF==3 && $2 ~ /^(test|noflush|counters|wait)$/) {
            one("cap-" $2,$3,"^(yes|no|unknown)$"); next
        }
        if (NF==2 && $1 ~ /^(forward4|bridge-filter4|ipv6-all|ipv6-default|ipv6-forward)$/) {
            one($1,$2,"^(0|1|unknown)$"); next
        }
        if ($1=="ipv6-lan-disable" && NF==2) { one($1,$2,"^(0|1|unknown|not-requested)$"); next }
        if ($1 ~ /^ipv6-lan-(global|linklocal)$/ && NF==2) { one($1,$2,"^(present|absent|unknown|not-requested)$"); next }
        if ($1 ~ /^policy6-(input|forward|output)$/ && NF==2) { one($1,$2,"^(accept|drop|unknown)$"); next }
        if ($1=="ipv6-interface" && NF==2 && $2 ~ /^(0|1|unknown)$/) {
            ++interfaces[$2]; if (++interface_count>1024) refuse(); next
        }
        if ($1=="bridge" && NF==2) { one("bridge",$2,"^(up|missing|unverified|not-requested)$"); next }
        refuse()
    }
    END {
        if (family || fields["schema"]!="1") bad=1
        split("iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore", tools, " ")
        split("test noflush counters wait", caps, " ")
        for (i=1;i<=6;i++) if (!seen["tool-" tools[i]]) bad=1
        for (i=1;i<=4;i++) if (!seen["cap-" caps[i]]) bad=1
        split("version-iptables version-ip6tables forward4 bridge-filter4 ipv6-all ipv6-default ipv6-forward ipv6-lan-disable ipv6-lan-global ipv6-lan-linklocal policy6-input policy6-forward policy6-output bridge", required," ")
        for (i=1;i<=14;i++) if (!seen[required[i]]) bad=1
        if (!seen["snapshot4"] || !seen["snapshot6"]) bad=1
        if (bad) { print "status=invalid-evidence"; exit 2 }
        print "status=read-only-evidence"
        for (i=1;i<=6;i++) print "tool_" tools[i] "=" fields["tool-" tools[i]]
        for (i=1;i<=4;i++) print "restore_advertises_" caps[i] "=" fields["cap-" caps[i]]
        for (i=1;i<=14;i++) print required[i] "=" fields[required[i]]
        print "ipv6_interfaces_enabled=" interfaces["0"]+0
        print "ipv6_interfaces_disabled=" interfaces["1"]+0
        print "ipv6_interfaces_unknown=" interfaces["unknown"]+0
        for (f=4;f<=6;f+=2) {
            print "snapshot" f "=" snapshot[f]
            if (snapshot[f]=="captured") {
                print "snapshot" f "_forward_order=" order[f]
                print "snapshot" f "_rule_count=" rules[f]+0
                command="sha256sum | awk '\''NR==1 && length($1)==64 && $1 ~ /^[0-9a-f]+$/ {ok=1; print \"snapshot" f "_sha256=\" $1} END {if (!ok) exit 2}'\''"
                for (i=1;i<=lines[f];i++) print normalized[f SUBSEP i] | command
                if (close(command)!=0) { print "status=hash-unavailable"; exit 2 }
            }
        }
        candidate=(fields["tool-iptables"]=="vendor-root-owned" && fields["tool-iptables-save"]=="vendor-root-owned" && fields["version-iptables"]=="legacy-unmarked-1.4.21" && snapshot[4]=="captured" && order[4]=="ready")
        print "ipv4_read_candidate=" (candidate ? "yes" : "no")
        lan_active=(fields["ipv6-lan-disable"]=="0" || fields["ipv6-lan-global"]=="present" || fields["ipv6-lan-linklocal"]=="present")
        ipv6_tools=(fields["tool-ip6tables-save"]=="vendor-root-owned" && fields["tool-ip6tables-restore"]=="vendor-root-owned")
        print "ipv6_risk=" (lan_active && !ipv6_tools ? "lan-active-save-restore-unavailable" : "policy-unverified")
        print "mutation_supported=no"
        if (fields["cap-wait"]!="yes") print "mutation_blocker=restore-wait-not-advertised"
        else print "mutation_blocker=vendor-parser-and-exclusive-maintenance-unverified"
        print "ipv6_blanket_disable_verified=no"
        print "physical_restore_restart_verified=no"
    }'
}

[ "$#" -ge 1 ] || usage
case "$1" in
    --offline)
        [ "$#" -eq 1 ] || usage
        require_tools awk sha256sum head || exit 2
        head -c 4000001 | assess;;
    --live-read-only)
        [ "$#" -le 4 ] || usage
        bridge=${2:-}
        lan=${3:-}
        for interface in "$bridge" "$lan"; do
            case "$interface" in '' ) :;; *[!A-Za-z0-9_.-]*|.|..|-*) usage;; esac
            [ "${#interface}" -le 15 ] || usage
        done
        require_tools awk sha256sum head stat readlink cat || exit 2
        if ! select_timeout "${4:-}"; then
            printf 'missing_read_only_tool=trusted-timeout-provider\n'
            printf 'status=required-read-only-tool-unavailable\n'
            exit 2
        fi
        printf 'timeout_backend=%s\n' "$timeout_backend"
        collect "$bridge" "$lan" | assess;;
    *) usage;;
esac

