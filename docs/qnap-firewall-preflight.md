# QNAP read-only vendor firewall preflight

This portable POSIX shell tool gathers redacted **read-only** compatibility evidence on a candidate QNAP host without requiring Python, Git, Docker changes or a firewall mutation. Hosts without a trusted system timeout implementation need the optional, statically linked Linux x86-64 watchdog described below. It intentionally does **not** run a restore parser/test/apply, reboot, restart, install a startup script/scheduler or modify system configuration. No physical execution was performed during development; synthetic shell fixtures do not establish vendor behavior.

From an explicitly authorized local operator session, review the script and run:

```sh
sh scripts/qnap-firewall-preflight.sh --live-read-only APPROVED_BRIDGE APPROVED_LAN_INTERFACE
```

The two optional interface arguments are local names (do not publish them); the tool does not calculate addresses or select interfaces automatically. Use an empty bridge argument if only the LAN interface is needed. A nonprivileged session may return unavailable filter snapshots and policies; do not report those as validated. If the operator independently chooses an authorized root session for a read-only snapshot, preserve the same scope. The tool never escalates privileges itself.

Only fixed vendor `/sbin/{iptables,iptables-save,iptables-restore,ip6tables,ip6tables-save,ip6tables-restore}` paths resolving to `/sbin/xtables-multi` with numeric root ownership, executable regular target and protected write bits are candidates for read commands. Unknown, untrusted or absent binaries are not executed. Root-owned mode evidence is not proof of effective QNAP ACL/package authenticity. Version recognition is deliberately restricted to the observed unmarked legacy 1.4.21 candidate; other versions require independent review. The IPv4 restore binary is only invoked with `--help`; advertised test/noflush/counters/wait options are not parser or atomicity proof. No restore invocation with input or `--test` occurs. Missing wait support is a mutation blocker. Even if wait is advertised, physical vendor parser/transaction and exclusive maintenance coordination must be independently verified before mutation. The tool always reports mutation_supported=no.

Bounded read-only captures use fixed system PATH, a five-second timeout with kill fallback, bounded stdout, explicit exit marker and strict complete filter-table framing. The script prints `timeout_backend` before live evidence. Missing prerequisites are named; a missing or untrusted timeout provider fails closed. A missing utility or unsupported vendor command syntax fails closed or remains unavailable. No raw rules, destination addresses, interface names, MAC addresses, logs or credentials are printed. For each available IPv4/IPv6 snapshot, the redactor reports rule count, whether the Docker forwarding hook is first and a SHA-256 of the exact ordered filter rules and chain policies with packet/byte counters zeroed/removed and generated comments ignored. Compare this redacted hash before and after an independently planned service-only restart and, separately, host reboot. A matching hash is configuration evidence only, not packet flow, rule ownership, bridge membership or persistence proof. Existing administrator-managed rules remain unmanaged; the read-only candidate designation does not adopt them.

The tool reports global/default/per-interface IPv6 disable state, interface enabled/disabled/unknown counts, IPv6 forwarding, selected LAN interface disable flag and **presence only** of global-scope (including ULA) and link-local IPv6 addresses from the kernel table. Built-in IPv6 policy observations from an authorized `ip6tables -S` are redacted accept/drop/unknown even if save/restore binaries are absent. A global disable flag of 1, no IPv6 default route, or no application-specific listener in a single observation **does not establish blanket LAN IPv6 disable**. An active LAN IPv6 interface with missing IPv6 save/restore is reported as an explicit risk. Do not change sysctl, disable filtering or assume IPv4-only protection to work around it. Verify IPv6 listeners and LAN reachability separately with controlled, operator-approved sources.

The script can assess a synthetic tab-separated evidence stream on stdin using `--offline`. See `tests/test_qnap_firewall_preflight.py` for fictional fixture data and grammar; never commit real filter snapshots. Tests invoke only the offline redactor or mock shell helpers; they do not run live preflight or privileged commands. Run `python -m unittest discover -s tests -p test_qnap_firewall_preflight.py -v` on a separate development machine. The script requires only standard shell, awk, sha256sum and head for offline assessment; live mode also uses stat/readlink/cat and a trusted timeout provider. BusyBox command forms and physical QNAP behavior still need operator verification.

## Native watchdog fallback for QNAP

Observed on legacy QNAP firmware: the fixed system PATH has no standalone
`timeout`, and native BusyBox 1.24.1 lacks the applet. A newer Container Station
BusyBox supports it, but writable ancestors in its package installation path
make it unsuitable for privileged execution. Do not add that directory to
PATH, create a system symlink, install Entware or change NAS permissions.

The script prefers a canonical root-owned standalone system timeout at
`/usr/bin/timeout` or `/bin/timeout`, then a trusted `/bin/busybox timeout`
applet with a successful harmless argument probe. If neither works, it
accepts an **explicit** absolute path to `hotpot-qnap-read-timeout`. The
executable and every canonical ancestor must be root-owned and not writable by
group/other (root-owned sticky `/tmp` is permitted above a protected work
directory). It never discovers or runs a timeout from QPKG directories.
These checks are not package authentication; review and verify the artifact
before copying it into a privileged directory.

The Linux-only C helper (`scripts/qnap-read-timeout.c`) is built statically on
the development/CI machine, not on QNAP. It has no runtime Python or compiler
dependency. It allowlists only the exact vendor version/save/list/help
commands used by this script, gives the child empty stdin, bounds output with
an anonymous memory-backed file and file-size limit, uses a monotonic deadline,
then TERM/KILL for the child's process group. It reserves the child PID
until all signals are complete; it never signals a reaped/recycled PID.
It does not support arbitrary shell commands, restoration, or privileged
deployment. A task blocked in uninterruptible kernel sleep cannot be forced
to exit immediately; the helper bounds its own reap wait and discards suspect
evidence. The target kernel must support `memfd_create` and normal Linux
process-group/wait semantics. `--probe` checks the memory-backed file
capability without firewall commands; physical execution remains unverified.

Use the **successful integrated main CI run** artifact named
`qnap-read-only-preflight-linux-x86_64` (not a PR build or an unrelated
download). It contains the script, the statically linked helper, and
`SHA256SUMS`. Review the run's source, verify the checksums on your Mac or
Linux workstation and copy the three files to a temporary operator-controlled
directory on the NAS. The checksum file shipped with the artifact checks
integrity, not independent publisher authenticity. Obtain it directly from
the reviewed repository run. For a development build on x86-64 Linux:

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 -static \
  scripts/qnap-read-timeout.c -o hotpot-qnap-read-timeout
./hotpot-qnap-read-timeout --probe
```

For privileged collection, stage the reviewed files in a new root-owned
private directory. Example, **on the NAS**, from the directory containing the
downloaded files (do not use an existing shared writable directory for
privileged execution):

```sh
sudo sh -c 'umask 077; mktemp -d /tmp/hotpot-preflight.XXXXXX'
```

Set `reviewed` to the *actual* absolute path printed by that command, then
copy the reviewed files into that directory and verify the **destination**
checksums against the previously verified artifact before executing anything.
For example:

```sh
reviewed=/tmp/hotpot-preflight.ACTUAL
sudo cp qnap-firewall-preflight.sh hotpot-qnap-read-timeout SHA256SUMS "$reviewed/"
sudo chmod 700 "$reviewed/hotpot-qnap-read-timeout"
sudo sh -c 'cd "$1" && sha256sum -c SHA256SUMS && sha256sum hotpot-qnap-read-timeout qnap-firewall-preflight.sh' sh "$reviewed"
# Compare both printed hashes to the independently recorded workstation hashes.
# Proceed only if they match exactly.
sudo sh "$reviewed/qnap-firewall-preflight.sh" --live-read-only \
  APPROVED_BRIDGE APPROVED_LAN_INTERFACE "$reviewed/hotpot-qnap-read-timeout"
```

If the host's `/tmp` is not root-owned and sticky (or resolves through an
untrusted path), select an existing root-protected filesystem location instead;
never relax the script's path checks. Expected backend on the observed
QNAP is `hotpot-native-watchdog`. Share only the redacted output. No
system package, service, persistent configuration, firewall rule or
Cloudflare change is required. Remove the temporary staging files after
evidence is captured if desired.

Test from a Linux development machine with
`python -m unittest discover -s tests -p 'test_qnap*.py' -v`.
GCC-based tests use synthetic commands/syscall failures and enforce 95%
native watchdog line coverage; they never invoke actual firewall binaries.
The standalone script still supports the system timeout path on standard Linux.

Keep #92 open: authorized root capture, vendor capabilities, safe isolated parser/rollback semantics, complete per-interface IPv6/actual listener and controlled reachability testing, effective ACLs and persistence across Container Station-only restart/host reboot remain separate evidence. Do not schedule or automatically apply anything.

