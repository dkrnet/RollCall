#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Temporary, interactive source deployment. Not an RPM installer.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
unset PYTHONPATH PYTHONHOME
STATE=/var/lib/rollcall-test-install
OPT=/opt/rollcall-test
ETC=/etc/rollcall-test
RUN=/run/rollcall-test
DATA=/var/lib/rollcall-test
UNITS=/etc/systemd/system
CA=$ETC/ca.pem
CRT=/etc/pki/tls/certs/rollcall-test.crt
TLSKEY=/etc/pki/tls/private/rollcall-test.key
APACHE=/etc/httpd/conf/rollcall-test.conf
GUARDED_APACHE=/etc/httpd/conf.d/rollcall-test.conf
HTTPD_RUNTIME=/run/rollcall-test-httpd
HTTPD_TMPFILES=/etc/tmpfiles.d/rollcall-test-httpd.conf
FAPOLICYD_TRUST=/etc/fapolicyd/trust.d/rollcall-test-installer
PAM_DIR=/etc/pam.d
PROFILE_DIR=/etc/profile.d
AUTOSTART_DIR=/etc/xdg/autostart
PAM_TEST=0
ASSUME_YES=0
ACTIVATE_PAM=0
declare -A INSTALL_OPTIONS=()
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
GROUPS_TEST=(rollcall-test-svc rollcall-test-proxy rollcall-test-local rollcall-test-auditors rollcall-test-admins rollcall-test-enrollment)
USERS_TEST=(rollcall-test-svc rollcall-test-proxy)
UNIT_NAMES=(rollcall-test-client.service rollcall-test-httpd.service rollcall-test-proxy.socket rollcall-test-admin.socket rollcall-test-server.service)
FCONTEXTS=('/opt/rollcall-test(/.*)?' '/var/run/rollcall-test-httpd(/.*)?' '/var/run/rollcall-test/https-proxy\.sock')
FTYPES=(httpd_sys_content_t httpd_var_run_t httpd_var_run_t)
# Keep indices 0–2 reserved for the server. These two socket paths are client PAM-only.
FCONTEXTS+=('/var/run/rollcall-test/pam-hint[.]sock' '/var/run/rollcall-test/pam-login[.]sock')
FTYPES+=(rollcall_test_pam_socket_t rollcall_test_pam_socket_t)
LOGS=(/var/log/httpd/rollcall-test-error.log /var/log/httpd/rollcall-test-access.log)
PATHS=("$OPT" "$ETC" "$RUN" "$DATA" "$HTTPD_RUNTIME" /etc/tmpfiles.d/rollcall-test.conf "$HTTPD_TMPFILES" "$APACHE" "$CRT" "$TLSKEY" "${LOGS[@]}")
for unit in "${UNIT_NAMES[@]}"; do PATHS+=("$UNITS/$unit"); done
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: sudo bash scripts/install-test.sh [installation options]
       sudo bash scripts/install-test.sh --uninstall [--yes]
  --role ROLE              server, client, or both.
  --repository FQDN        Repository DNS name (single IPv4 resolution).
  --repository-ip IP       Repository IPv4 address (must match DNS).
  --yes                    Approve routine test install, RPM and enrollment
                           confirmations, or uninstall; never approve a retry
                           with an unknown enrollment outcome.
  --activate-pam           Explicitly approve PAM activation after readiness
                           checks; requires --pam-test.
  --tls-mode test|site      Generate a test CA or use site TLS files.
  --tls-cert PATH          Site public certificate and chain.
  --tls-key PATH           Site root-owned private key (path only).
  --tls-ca PATH            Site CA bundle.
  --ssh-user ACCOUNT       Repository SSH account for CA and enrollment.
  --enrollment-method sudo|direct
                           Authorization on the repository for remote enrollment.
  --key-choice ssh|dedicated
                           Choose existing SSH or dedicated RollCall host key.
  --ssh-key PATH           Existing standard SSH host private-key path.
  --ca-retrieval ssh|manual
                           Public CA acquisition; default SSH.
  --ca-file PATH --ca-sha256 HEX
                           Independently transferred CA and trusted SHA-256.
  --host-id UUID           Existing manually assigned enrollment UUID.
  --baseos-repo ID --appstream-repo ID
                           Approved local RPM repository IDs.
  --port PORT              Repository HTTPS port (server prefers free 8443).
  --allow-existing-apache  Permit an active httpd.service without modifying,
                           stopping, restarting or upgrading it. All required
                           RPMs must already be present for this case.
  --batch-enrollment       Use noninteractive SSH for CA retrieval and enrollment,
                           and noninteractive sudo for enrollment.
  --client-repository FQDN  Streamlined client setup: default port 8443,
                           CA retrieval and enrollment over SSH.
  --sudo-enrollment        Use sudo rather than direct enrollment in streamlined mode.
  --pam-test               Opt in to temporary PAM integration on a client/both
                           test host; review and confirm service stack edits.
                           Requires gcc, make, pam-devel; gtk3 for graphical tests.
  By default SSH enrollment allows interactive authentication.
  Options apply to installation/resume; the port is saved for later runs.
  Install/resume a temporary RollCall test deployment on RHEL 8.10 or 9.
  Choose repository server, client, or both. Offer local or administrator SSH
  enrollment; a client may instead pause for manual enrollment and later resume.
  --uninstall removes the test deployment and known RollCall-only legacy
  fapolicyd/SELinux customizations, preserving
  its database/configuration/keys/logs in a private archive. NEVER removes RPMs.
  Register installed test code with active fapolicyd; no policy-rule changes.
  No PAM changes unless --pam-test is explicitly selected; that option applies
  temporary SELinux permissions for selected SSH/GDM PAM services. No SSH, firewall or SELinux
  enforcement changes.
HELP
}
ask() {
    local label=$1 default=${2-}
    printf '%s%s: ' "$label" "${default:+ [$default]}" >&2
    IFS= read -r REPLY || die "Input ended; rerun to resume."
    REPLY=${REPLY:-$default}
}
confirm() { ask "$1 (type yes)" no; [[ $REPLY == yes ]]; }
approve() {
    if (( ASSUME_YES )); then printf 'Approved by --yes: %s\n' "$1"; return 0; fi
    confirm "$1"
}
ask_option() {
    local key=$1 prompt=$2 default=${3-}
    if [[ -n ${INSTALL_OPTIONS[$key]:-} ]]; then REPLY=${INSTALL_OPTIONS[$key]}; else ask "$prompt" "$default"; fi
}
exists() { [[ -e $1 || -L $1 ]]; }
absent() { ! exists "$1" || die "Existing path not owned by this installer: $1"; }
root_dir() {
    [[ -d $1 && ! -L $1 && $(stat -c '%u' "$1") == 0 ]] || die "Unsafe root directory: $1"
    local mode
    mode=$(stat -c '%a' "$1")
    (( (8#$mode & 0022) == 0 )) || die "Writable root directory: $1"
}
private_file() {
    [[ -f $1 && ! -L $1 && $(stat -c '%u' "$1") == 0 ]] || die "Expected root-owned regular file: $1"
    local mode
    mode=$(stat -c '%a' "$1")
    (( (8#$mode & 0077) == 0 )) || die "File must be private: $1"
}
# Write a single file atomically, or accept an identical file from a prior run.
# Do not overwrite edits, symlinks, or unknown configuration.
write_file() {
    local target=$1 mode=$2 owner=${3:-root:root} temp
    temp=$(mktemp "$(dirname "$target")/.rollcall-test.XXXXXX")
    cat > "$temp"
    chmod "$mode" "$temp"
    chown "$owner" "$temp"
    if exists "$target"; then
        if [[ -f $target && ! -L $target ]] && cmp -s "$temp" "$target"; then
            rm -f "$temp"
            [[ $(stat -c '%U:%G %a' "$target") == "$owner ${mode#0}" ]] || die "Unexpected ownership/mode: $target"
        else
            rm -f "$temp"
            die "Existing file differs; not overwriting: $target"
        fi
    else
        mv -T "$temp" "$target"
    fi
}
saved() { private_file "$STATE/$1"; cat "$STATE/$1"; }
save() { printf '%s\n' "$2" | write_file "$STATE/$1" 0600; }
server_role() { [[ $ROLE == server || $ROLE == both ]]; }
client_role() { [[ $ROLE == client || $ROLE == both ]]; }
role_valid() { [[ $1 == server || $1 == client || $1 == both ]]; }
dns_valid() {
    [[ ${#1} -le 253 && $1 =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ && ! $1 =~ ^[0-9.]+$ ]]
}
ip_valid() {
    local a b c d
    [[ $1 =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$1"
    (( a > 0 && a < 224 && b < 256 && c < 256 && d < 256 ))
}
port_valid() {
    [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 ))
}
parse_options() {
    ALLOW_EXISTING_APACHE=0
    BATCH_ENROLLMENT=0
    QUICK_REPOSITORY=
    QUICK_SUDO=0
    REQUESTED_PORT=
    ACTION=install
    PAM_TEST=0
    ASSUME_YES=0
    ACTIVATE_PAM=0
    INSTALL_OPTIONS=()
    local install_flag=0 key value
    while (( $# )); do
        case "$1" in --uninstall|--yes|-h|--help) ;; *) install_flag=1;; esac
        case "$1" in
            --yes) ASSUME_YES=1 ;;
            --activate-pam) ACTIVATE_PAM=1 ;;
            --role|--repository|--repository-ip|--tls-mode|--tls-cert|--tls-key|--tls-ca|--ssh-user|--enrollment-method|--key-choice|--ssh-key|--ca-retrieval|--ca-file|--ca-sha256|--host-id|--baseos-repo|--appstream-repo)
                [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "Missing value for $1."
                key=${1#--}; value=$2
                case "$key" in
                    repository) key=dns; dns_valid "$value" || die "Invalid repository DNS name." ;;
                    repository-ip) key=ip; ip_valid "$value" || die "Invalid repository IPv4 address." ;;
                    role) role_valid "$value" || die "Invalid role." ;;
                    tls-mode) key=pki-mode; [[ $value == test || $value == site ]] || die "Invalid TLS mode." ;;
                    ssh-user) ssh_login_valid "$value" || die "Invalid SSH account." ;;
                    enrollment-method) [[ $value == direct || $value == sudo ]] || die "Invalid enrollment method." ;;
                    key-choice) [[ $value == ssh || $value == dedicated ]] || die "Invalid key choice." ;;
                    ssh-key) key=key-path; [[ $value =~ ^/etc/ssh/ssh_host_[A-Za-z0-9_-]+_key$ ]] || die "Invalid SSH host key path." ;;
                    ca-retrieval) [[ $value == ssh || $value == manual ]] || die "Invalid CA retrieval method." ;;
                    ca-sha256) [[ $value =~ ^[0-9a-fA-F]{64}$ ]] || die "Invalid CA SHA-256."; value=${value,,} ;;
                    host-id) uuid_valid "$value" || die "Invalid host UUID." ;;
                    baseos-repo|appstream-repo) [[ $value =~ ^[A-Za-z0-9_.:-]+$ ]] || die "Invalid RPM repository ID." ;;
                esac
                [[ -z ${INSTALL_OPTIONS[$key]:-} ]] || die "Specify $1 once."
                INSTALL_OPTIONS[$key]=$value; shift ;;
            --allow-existing-apache) ALLOW_EXISTING_APACHE=1 ;;
            --batch-enrollment) BATCH_ENROLLMENT=1 ;;
            --client-repository)
                [[ $# -ge 2 && -z $QUICK_REPOSITORY ]] || die "Specify --client-repository FQDN once."
                dns_valid "$2" || die "Invalid repository DNS name."
                QUICK_REPOSITORY=$2; shift ;;
            --sudo-enrollment) QUICK_SUDO=1 ;;
            --pam-test) PAM_TEST=1 ;;
            --port)
                [[ $# -ge 2 && -z $REQUESTED_PORT ]] || die "Specify --port PORT once."
                port_valid "$2" || die "Invalid port; choose an integer 1–65535."
                REQUESTED_PORT=$2; shift ;;
            --port=*)
                [[ -z $REQUESTED_PORT ]] || die "Specify --port once."
                REQUESTED_PORT=${1#*=}
                port_valid "$REQUESTED_PORT" || die "Invalid port; choose an integer 1–65535." ;;
            --uninstall) [[ $ACTION == install ]] || die "Specify --uninstall once."; ACTION=uninstall ;;
            -h|--help) ACTION=help; return ;;
            *) usage >&2; die "Unknown argument: $1" ;;
        esac
        shift
    done
    if [[ $ACTION == uninstall ]]; then
        (( ! install_flag )) || die "Use --uninstall only with optional --yes."
        return 0
    fi
    (( ! ACTIVATE_PAM || PAM_TEST )) || die "--activate-pam requires --pam-test."
    [[ $QUICK_SUDO == 0 || -n $QUICK_REPOSITORY ]] || die "--sudo-enrollment requires --client-repository."
    [[ $QUICK_SUDO == 0 || -z ${INSTALL_OPTIONS[enrollment-method]:-} ]] || die "Specify only one enrollment method."
    if [[ -n $QUICK_REPOSITORY ]]; then
        [[ -z ${INSTALL_OPTIONS[role]:-} && -z ${INSTALL_OPTIONS[dns]:-} && -z ${INSTALL_OPTIONS[ip]:-} ]] ||
            die "--client-repository already selects client role and repository endpoint."
    fi
    if [[ -n ${INSTALL_OPTIONS[ca-file]:-} || -n ${INSTALL_OPTIONS[ca-sha256]:-} ]]; then
        [[ -n ${INSTALL_OPTIONS[ca-file]:-} && -n ${INSTALL_OPTIONS[ca-sha256]:-} ]] || die "Supply both --ca-file and --ca-sha256."
        [[ ${INSTALL_OPTIONS[ca-retrieval]:-manual} == manual ]] || die "Manual CA files require manual retrieval."
        INSTALL_OPTIONS[ca-retrieval]=manual
    fi
    if [[ -n ${INSTALL_OPTIONS[tls-cert]:-} || -n ${INSTALL_OPTIONS[tls-key]:-} || -n ${INSTALL_OPTIONS[tls-ca]:-} ]]; then
        [[ -n ${INSTALL_OPTIONS[tls-cert]:-} && -n ${INSTALL_OPTIONS[tls-key]:-} && -n ${INSTALL_OPTIONS[tls-ca]:-} ]] ||
            die "Supply all three site TLS paths."
        [[ ${INSTALL_OPTIONS[pki-mode]:-site} == site ]] || die "Site TLS files require site mode."
        INSTALL_OPTIONS[pki-mode]=site
    fi
    if [[ -n ${INSTALL_OPTIONS[key-path]:-} ]]; then
        [[ ${INSTALL_OPTIONS[key-choice]:-ssh} == ssh ]] || die "--ssh-key requires SSH key choice."
        INSTALL_OPTIONS[key-choice]=ssh
    fi
    [[ -z $QUICK_REPOSITORY || $ALLOW_EXISTING_APACHE == 0 ]] || die "--client-repository is client-only."
}
choose_port() {
    local selected
    if exists "$STATE/port"; then
        selected=$(saved port)
    elif exists "$STATE/source-hash"; then
        # Legacy installer state used 443 and an origin without an explicit port.
        # Never silently retarget an already prepared/enrolled client.
        selected=443
        printf 'Existing legacy test installation: retaining HTTPS port 443.\n'
    elif [[ -n $REQUESTED_PORT ]]; then
        selected=$REQUESTED_PORT
    elif [[ -n ${QUICK_REPOSITORY:-} ]]; then
        selected=8443
    elif server_role; then
        prompt_server_port
        selected=$REPLY
    else
        ask "Repository HTTPS port" 8443
        selected=$REPLY
    fi
    port_valid "$selected" || die "Invalid repository port."
    [[ -z $REQUESTED_PORT || $REQUESTED_PORT == "$selected" ]] ||
        die "Requested port differs from the saved deployment. Uninstall before changing it."
    REPO_PORT=$selected
    ORIGIN="https://$REPO_DNS"
    if [[ $REPO_PORT != 443 ]]; then ORIGIN+=":$REPO_PORT"; fi
}
# ss includes IPv4 and IPv6. Refuse wildcard, same-address and potentially
# dual-stack/mapped IPv6 listeners. A different explicit IPv4 address is OK.
check_listener() {
    local listeners conflict
    listeners=$(ss -H -ltn "sport = :$REPO_PORT") || die "Unable to inspect TCP listeners."
    conflict=$(printf '%s\n' "$listeners" | awk -v ip="$REPO_IP" '
        NF {
            addr=$4; sub(/:[0-9]+$/, "", addr)
            if (addr == "*" || addr == "0.0.0.0" || addr == ip ||
                addr ~ /:/ || addr !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print
        }')
    [[ -z $conflict ]] || die "Selected TCP endpoint $REPO_IP:$REPO_PORT conflicts with an existing listener."
}
check_existing_apache() {
    if systemctl is-active --quiet httpd.service; then
        (( ALLOW_EXISTING_APACHE )) ||
            die "Existing Apache is active. Use --allow-existing-apache to permit coexistence."
        printf 'Existing Apache is active; leaving its service and configuration untouched.\n'
    fi
}
check_apache() {
    check_existing_apache
    if ! systemctl is-active --quiet rollcall-test-httpd.service; then check_listener; fi
}
# Parse the actual installed policy, including comma-separated ranges. Both
# the menu and final authorization check use this one read-only parser.
http_allowed_ports() {
    local policy
    policy=$(semanage port -l) || die "Unable to read SELinux port policy."
    printf '%s\n' "$policy" | awk '
        $1 == "http_port_t" && $2 == "tcp" {
            sub(/^[^[:space:]]+[[:space:]]+tcp[[:space:]]+/, "")
            gsub(/,/, " ")
            for (i=1; i<=NF; i++) {
                n=split($i, r, "-")
                if (r[1] !~ /^[0-9]+$/ || n>2 ||
                    (n==2 && r[2] !~ /^[0-9]+$/)) exit 1
                lo=r[1]+0; hi=(n==1 ? lo : r[2]+0)
                if (lo<1 || hi>65535 || lo>hi) exit 1
                for (p=lo; p<=hi; p++) print p
            }
        }' | sort -nu || die "Unable to parse SELinux HTTP port policy."
}
# Suggestions exclude every TCP listener on the host, even on another IP.
# Explicit --port remains subject to address-specific collision validation.
unused_http_ports() {
    local allowed listeners occupied
    allowed=$(http_allowed_ports) || die "Unable to determine authorized ports."
    listeners=$(ss -H -ltn) || die "Unable to inspect TCP listeners."
    occupied=$(printf '%s\n' "$listeners" | awk '
        NF {
            if (NF<5 || $4 !~ /:[0-9]+$/) exit 1
            port=$4; sub(/^.*:/, "", port)
            print port+0
        }') || die "Unable to parse TCP listeners."
    printf '%s\n--\n%s\n' "$occupied" "$allowed" |
        awk '$0=="--" {allowed=1; next}
             NF && !allowed {busy[$1]=1}
             NF && allowed && !($1 in busy) {print $1}'
}
# Compress contiguous allowed ranges for readable menus, preserving every
# possible selection rather than truncating a custom SELinux policy.
format_ports() {
    awk 'function emit() {if (start) printf "%s%d%s", (shown++?", ":""), start, (end>start?"-" end:"")}
         NF {p=$1+0; if (start && p!=end+1) {emit(); start=0}
             if (!start) start=p; end=p}
         END {emit(); print ""}'
}
prompt_server_port() {
    local available default
    available=$(unused_http_ports) || die "Unable to determine available HTTPS ports."
    [[ -n $available ]] || die "No unused SELinux-authorized TCP ports. Choose an approved free port through site maintenance."
    if grep -Fxq 8443 <<< "$available"; then
        default=8443
    else
        # Avoid suggesting standard 80/443 when any higher port is free.
        default=$(awk '$1>=1024 {print; exit}' <<< "$available")
        if [[ -z $default ]]; then default=${available%%$'\n'*}; fi
    fi
    printf 'Available SELinux-authorized TCP ports (no local TCP listeners): %s\n' "$(format_ports <<< "$available")"
    ask "Repository HTTPS port" "$default"
    port_valid "$REPLY" && grep -Fxq "$REPLY" <<< "$available" ||
        die "Select a port from the available list and rerun."
}
# Never add, modify or remove a port label; custom ports require site approval.
check_http_port() {
    local ports
    ports=$(http_allowed_ports) || die "Unable to determine authorized ports."
    if ! grep -Fxq "$REPO_PORT" <<< "$ports"; then
        die "TCP port $REPO_PORT is not labeled http_port_t. Choose an authorized port or have the site SELinux administrator review it. No port labels changed."
    fi
}
uuid_valid() { [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }
read_choice() {
    local key=$1 prompt=$2 default=${3-}
    if exists "$STATE/$key"; then
        REPLY=$(saved "$key")
        [[ -z ${INSTALL_OPTIONS[$key]:-} || ${INSTALL_OPTIONS[$key]} == "$REPLY" ]] ||
            die "Requested $key differs from saved value; uninstall before changing it."
    else
        ask_option "$key" "$prompt" "$default"
    fi
}
check_marker() {
    root_dir "$STATE"
    [[ $(stat -c '%a' "$STATE") == 700 && $(saved format) == rollcall-test-installer-v1 ]] ||
        die "Unrecognized installer state. No changes made."
}
# The standalone Apache config is deliberately outside the standard
# conf.d include glob. Older test deployments can be removed by this script.
check_apache_layout() {
    if exists "$STATE/apache-layout"; then
        case "$(saved apache-layout)" in
            conf-standalone-v2) ;;
            conf.d-guarded-v1) die "Earlier conf.d deployment detected. Run this installer with --uninstall before redeploying." ;;
            *) die "Unknown Apache config layout." ;;
        esac
    else
        if exists "$APACHE" || exists "$GUARDED_APACHE"; then
            die "Earlier or existing Apache test config detected. Run --uninstall before redeploying."
        fi
        absent "$HTTPD_TMPFILES"
    fi
}
prepare_apache_layout() {
    check_apache_layout
    save apache-layout conf-standalone-v2
}
# Three installer layouts exist: original conf/ (no marker or HTTP tmpfiles),
# guarded conf.d/ (with marker and tmpfiles), and current standalone conf/.
# Only archive the config and tmpfiles location reserved by that deployment.
select_uninstall_apache_layout() {
    local path layout=original-conf
    local selected=()
    if exists "$STATE/apache-layout"; then layout=$(saved apache-layout); fi
    case "$layout" in
        conf-standalone-v2) return ;;
        conf.d-guarded-v1|original-conf) ;;
        *) die "Unknown Apache config layout." ;;
    esac
    printf 'Cleaning up the earlier Apache configuration layout.\n'
    for path in "${PATHS[@]}"; do
        case "$path" in
            "$APACHE")
                if [[ $layout == conf.d-guarded-v1 ]]; then
                    selected+=("$GUARDED_APACHE")
                elif exists "$STATE/source-hash"; then
                    # The original installer wrote this file after source install.
                    selected+=("$APACHE")
                fi
                ;;
            "$HTTPD_TMPFILES")
                if [[ $layout == conf.d-guarded-v1 ]]; then selected+=("$path"); fi
                ;;
            *) selected+=("$path") ;;
        esac
    done
    PATHS=("${selected[@]}")
}
# Context rules are created only after checking exact local customizations.
# A recorded rule is never replaced; uninstall removes matching test-only rules.
context_line() {
    semanage fcontext -l -C | RC_FCONTEXT="$1" RC_ALL_FILES="${2-}" awk '
        $1 == ENVIRON["RC_FCONTEXT"] &&
        (ENVIRON["RC_ALL_FILES"] == "" || ($2 == "all" && $3 == "files")) {print $NF}'
}
ensure_context() {
    local i=$1 p=${FCONTEXTS[$1]} t=${FTYPES[$1]} current
    current=$(context_line "$p")
    if exists "$STATE/context-$i"; then
        [[ $(saved "context-$i") == "$p" && $current == *":$t:"* ]] ||
            die "Recorded SELinux context changed: $p"
    else
        [[ -z $current ]] || die "Pre-existing SELinux custom context: $p"
        semanage fcontext -a -t "$t" "$p"
        save "context-$i" "$p"
    fi
}
# Live SSH/GDM tests confirmed socket-file write and Unix datagram sendto;
# an SSH client-only test additionally observed and resolved Unix stream connectto
# denial. GDM uses the same login socket; the owner also added its rule for testing.
# RHEL 8 console notice succeeded with equivalent local_login_t permissions.
# The file permission is scoped to the two private PAM socket files. The
# peer-domain permissions target shared unconfined_service_t and are
# explicitly temporary, isolated-host-only policy, not the RPM policy.
ensure_pam_selinux() {
    local modules record="$STATE/rollcall_test_pam.cil"
    modules=$(semodule --list-modules=full) || die "Cannot list SELinux policy modules."
    if awk '$2 == "rollcall_test_pam" && ($1 != 400 || $3 != "cil") {found=1} END {exit !found}' <<< "$modules"; then
        die "Conflicting RollCall PAM SELinux module priority or language."
    fi
    if ! exists "$record" && awk '$1 == 400 && $2 == "rollcall_test_pam" {found=1} END {exit !found}' <<< "$modules"; then
        die "Existing manual RollCall PAM SELinux module; uninstall the earlier test deployment first."
    fi
    local services
    services=$(saved pam-services)
    {
        cat <<'CIL'
(type rollcall_test_pam_socket_t)
(typeattributeset file_type (rollcall_test_pam_socket_t))
(roletype object_r rollcall_test_pam_socket_t)
CIL
        if grep -Fxq login <<< "$services"; then
            cat <<'CIL'
(allow local_login_t rollcall_test_pam_socket_t (sock_file (write)))
(allow local_login_t unconfined_service_t (unix_dgram_socket (sendto)))
(allow local_login_t unconfined_service_t (unix_stream_socket (connectto)))
CIL
        fi
        if grep -Fxq sshd <<< "$services"; then
            cat <<'CIL'
(allow sshd_t rollcall_test_pam_socket_t (sock_file (write)))
(allow sshd_t unconfined_service_t (unix_dgram_socket (sendto)))
(allow sshd_t unconfined_service_t (unix_stream_socket (connectto)))
CIL
        fi
        if grep -Fxq gdm-password <<< "$services"; then
            cat <<'CIL'
(allow xdm_t rollcall_test_pam_socket_t (sock_file (write)))
(allow xdm_t unconfined_service_t (unix_dgram_socket (sendto)))
(allow xdm_t unconfined_service_t (unix_stream_socket (connectto)))
CIL
        fi
    } | write_file "$record" 0600
    semodule -X 400 -i "$record"
    ensure_context 3
    ensure_context 4
}
# fapolicyd.trust(5): full path, byte count, SHA-256. Generate a dedicated
# manifest rather than adopting site trust entries or trusting arbitrary
# extra files in /opt. The reviewed Python tree is pinned by common_files.
trusted_app_file() {
    local file=$1 mode parent
    [[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 ]] ||
        die "Unexpected application file for fapolicyd: $file"
    mode=$(stat -c %a "$file")
    (( (8#$mode & 0022) == 0 )) || die "Writable application file: $file"
    parent=$(dirname "$file")
    while [[ $parent == "$OPT" || $parent == "$OPT/"* ]]; do
        root_dir "$parent"
        parent=$(dirname "$parent")
    done
}
fapolicyd_manifest() {
    local paths file bytes hash
    paths=$(find "$OPT/src" -type f -name '*.py' -print | sort) || return 1
    [[ -n $paths ]] || die "No installed Python source for fapolicyd."
    paths+=$'\n'"$OPT/bin/rollcall"
    if (( PAM_TEST )); then
        paths+=$'\n'"$(saved pam-module-path)"$'\n'"$OPT/bin/login-notice"
        paths+=$'\n'"$PROFILE_DIR/rollcall-test.sh"
        if [[ $(saved pam-graphical) == yes ]]; then
            paths+=$'\n'"$OPT/bin/graphical-notice"$'\n'"$AUTOSTART_DIR/rollcall-test.desktop"
        fi
    fi
    if server_role; then paths+=$'\n'"$OPT/bin/rollcall-admin"$'\n'"$OPT/wsgi/rollcall.wsgi"; fi
    while IFS= read -r file; do
        [[ $file =~ ^/[A-Za-z0-9_./-]+$ ]] || die "Unexpected application path for fapolicyd."
        trusted_app_file "$file"
        bytes=$(stat -c %s "$file") || return 1
        hash=$(sha256sum -- "$file") || return 1
        printf '%s %s %s\n' "$file" "$bytes" "${hash%% *}"
    done <<< "$paths"
}
ensure_fapolicyd_trust() {
    systemctl is-active --quiet fapolicyd.service || return 0
    command -v fapolicyd-cli >/dev/null || die "Active fapolicyd but fapolicyd-cli is unavailable."
    root_dir "$(dirname "$FAPOLICYD_TRUST")"
    local manifest
    manifest=$(fapolicyd_manifest) || die "Cannot generate RollCall fapolicyd trust manifest."
    if ! exists "$STATE/fapolicyd-manifest"; then
        absent "$FAPOLICYD_TRUST"
    fi
    # Record the exact expected contents first: safe resume even if interrupted
    # before creating its trust file. write_file refuses differing files.
    save fapolicyd-manifest "$manifest"
    write_file "$FAPOLICYD_TRUST" 0600 <<< "$manifest"
    restorecon -v "$FAPOLICYD_TRUST"
    fapolicyd-cli --update
    printf 'Registered RollCall application files with active fapolicyd.\n'
}
remove_fapolicyd_trust() {
    # Never remove a manually configured trust file or one with site edits.
    exists "$STATE/fapolicyd-manifest" || return 0
    private_file "$STATE/fapolicyd-manifest"
    if exists "$FAPOLICYD_TRUST"; then
        if [[ ! -f $FAPOLICYD_TRUST || -L $FAPOLICYD_TRUST ||
              $(stat -c %u "$FAPOLICYD_TRUST") != 0 ]] ||
            ! cmp -s "$STATE/fapolicyd-manifest" "$FAPOLICYD_TRUST"; then
            printf 'WARNING: fapolicyd trust file changed; preserving %s for manual review.\n' "$FAPOLICYD_TRUST" >&2
            return 0
        fi
        rm -- "$FAPOLICYD_TRUST"
    fi
    # Also refresh on resume if an earlier removal was interrupted.
    if systemctl is-active --quiet fapolicyd.service; then
        fapolicyd-cli --update
    fi
}
# Compatibility cleanup for the two explicit, RollCall-only manual
# troubleshooting artifacts used before automated test installer support.
# Never remove generic trust files or modules with different names/priorities.
remove_legacy_fapolicyd_trust() {
    local archive=$1
    local file="${FAPOLICYD_TRUST%/*}/rollcall-test" dest
    dest="$archive$file"
    if exists "$file"; then
        if [[ ! -f $file || -L $file || $(stat -c %u "$file") != 0 ]] ||
            ! RC_OPT="$OPT" awk '
                /^[[:space:]]*($|#)/ {next}
                NF != 3 || index($1, ENVIRON["RC_OPT"] "/") != 1 ||
                    $2 !~ /^[0-9]+$/ || length($3) != 64 ||
                    $3 !~ /^[[:xdigit:]]+$/ {bad=1}
                END {exit bad}
            ' "$file"; then
            printf 'WARNING: legacy fapolicyd trust file contains non-test entries or has unexpected ownership; preserving %s.\n' "$file" >&2
            return 0
        fi
        absent "$dest"
        mkdir -p "$(dirname "$dest")"
        mv -T "$file" "$dest"
        printf 'Archived legacy RollCall fapolicyd trust file: %s\n' "$file"
    fi
    # If interrupted after the archive move, refresh again on resume.
    if exists "$dest" && systemctl is-active --quiet fapolicyd.service; then
        fapolicyd-cli --update
    fi
}
remove_legacy_selinux_module() {
    # semodule's default local module priority is 400; keep any other
    # priority or module name untouched, including distro policy.
    command -v semodule >/dev/null || return 0
    local modules module
    modules=$(semodule --list-modules=full) || die "Cannot list SELinux policy modules."
    # Both names are reserved for this source test, including the manually
    # installed PAM diagnostic module from the first live SSH test.
    for module in local_rollcall_test rollcall_test_pam; do
        if RC_MODULE="$module" awk '$1 == 400 && $2 == ENVIRON["RC_MODULE"] {found=1} END {exit !found}' <<< "$modules"; then
            semodule -X 400 -r "$module"
            printf 'Removed RollCall SELinux test module: %s\n' "$module"
        fi
    done
}
remove_test_contexts() {
    local i record
    for i in "${!FCONTEXTS[@]}"; do
        if exists "$STATE/context-$i"; then
            [[ $(saved "context-$i") == "${FCONTEXTS[$i]}" ]] || die "Invalid SELinux record"
        fi
        if ! command -v semanage >/dev/null; then
            if exists "$STATE/context-$i"; then die "Missing semanage for recorded RollCall SELinux context."; fi
            continue
        fi
        record=$(context_line "${FCONTEXTS[$i]}" all)
        if [[ -n $record ]]; then
            if [[ $record != *$'\n'* && $record == *":${FTYPES[$i]}:"* ]]; then
                # These exact path expressions/types are reserved for the
                # source-test deployment, including older manual setup.
                semanage fcontext -d "${FCONTEXTS[$i]}"
            else
                printf 'WARNING: SELinux context differs from RollCall test policy; preserving %s.\n' "${FCONTEXTS[$i]}" >&2
            fi
        fi
    done
}
uninstall() {
    exists "$STATE" || die "No installer-owned deployment found; nothing removed."
    check_marker
    approve "Stop and archive this RollCall test deployment? All RPMs remain installed" || exit 0
    local archive unit name value path dest
    if exists "$STATE/role"; then ROLE=$(saved role); role_valid "$ROLE" || die "Invalid saved role."; else ROLE=client; fi
    if ! server_role; then
        UNIT_NAMES=(rollcall-test-client.service)
        PATHS=("$OPT" "$ETC" "$RUN" /etc/tmpfiles.d/rollcall-test.conf "$UNITS/rollcall-test-client.service")
    elif ! client_role; then
        UNIT_NAMES=(rollcall-test-httpd.service rollcall-test-proxy.socket rollcall-test-admin.socket rollcall-test-server.service)
        PATHS=("$OPT" "$ETC" "$RUN" "$DATA" "$HTTPD_RUNTIME" /etc/tmpfiles.d/rollcall-test.conf "$HTTPD_TMPFILES" "$APACHE" "$CRT" "$TLSKEY" "${LOGS[@]}")
        for unit in "${UNIT_NAMES[@]}"; do PATHS+=("$UNITS/$unit"); done
    fi
    if server_role; then select_uninstall_apache_layout; fi
    if exists "$STATE/archive"; then
        archive=$(saved archive)
        [[ $archive =~ ^/root/rollcall-test-uninstalled\.[a-zA-Z0-9]+$ ]] || die "Invalid archive state"
        root_dir "$archive"
    else
        archive=$(mktemp -d /root/rollcall-test-uninstalled.XXXXXXXX)
        save archive "$archive"
    fi
    # Restore the service stacks before removing module/helper or stopping
    # the reporter. If a managed entry was edited, keep the deployment intact.
    rollback_pam_test "$archive"
    # A failed stop must never lead to removal of live data. Only units with
    # installer-owned unit files are eligible; no default services are touched.
    systemctl daemon-reload
    for unit in "${UNIT_NAMES[@]}"; do
        if exists "$UNITS/$unit"; then
            [[ -f $UNITS/$unit && ! -L $UNITS/$unit && $(stat -c %u "$UNITS/$unit") == 0 ]] || die "Unexpected unit: $unit"
            systemctl stop "$unit"
            # Static central/HTTP units have no [Install] section.
            case "$unit" in *.socket|rollcall-test-client.service) systemctl disable "$unit";; esac
            if systemctl is-active --quiet "$unit"; then die "Unit still running: $unit"; fi
        fi
    done
    if client_role; then systemctl stop rollcall-test-zero-check.timer rollcall-test-zero-check.service 2>/dev/null || :; fi
    remove_test_contexts
    # Remove temporary chcon labels even if a prior crash left socket files.
    # Only the two reserved socket paths may be relabeled; never follow links.
    local sock
    for sock in "$RUN/pam-hint.sock" "$RUN/pam-login.sock"; do
        if [[ -S $sock && ! -L $sock ]]; then restorecon -v "$sock"; fi
    done
    remove_legacy_selinux_module
    remove_fapolicyd_trust
    remove_legacy_fapolicyd_trust "$archive"
    # Move, rather than delete, everything reserved at installation. The
    # outer archive is root-only, including service-owned DB and private keys.
    for path in "${PATHS[@]}"; do
        if exists "$path"; then
            [[ ! -L $path ]] || die "Unexpected symlink: $path"
            dest="$archive$path"
            absent "$dest"
            mkdir -p "$(dirname "$dest")"
            mv -T "$path" "$dest"
        fi
    done
    systemctl daemon-reload
    # Only identities created and recorded by this installer are removed.
    for name in "${USERS_TEST[@]}"; do
        if exists "$STATE/user-$name" && getent passwd "$name" >/dev/null; then
            value=$(saved "user-$name")
            [[ $(id -u "$name") == "$value" ]] || die "Service account UID changed: $name"
            userdel "$name"
        fi
    done
    for name in "${GROUPS_TEST[@]}"; do
        if exists "$STATE/group-$name" && getent group "$name" >/dev/null; then
            value=$(saved "group-$name")
            [[ $(getent group "$name" | cut -d: -f3) == "$value" ]] || die "Test group GID changed: $name"
            groupdel "$name"
        fi
    done
    mv -T "$STATE" "$archive/installer-state"
    printf 'Uninstalled RollCall test deployment. Retained private archive: %s\nAll RPMs and site settings retained. Undo any manually added firewall rules separately.\n' "$archive"
}
select_os() {
    # /etc/os-release is OS-owned, not user-supplied data.
    . /etc/os-release
    [[ $ID == rhel ]] || die "Only RHEL is supported by this test installer."
    case "$VERSION_ID" in
        8.10) PY=/usr/bin/python3.12; PY_RPM=python3.12; CRYPTO=python3.12-cryptography; WSGI=python3.12-mod_wsgi ;;
        9|9.*) PY=/usr/bin/python3.9; PY_RPM=python3; CRYPTO=python3-cryptography; WSGI=python3-mod_wsgi ;;
        *) die "Unsupported release; use RHEL 8.10 or 9." ;;
    esac
}
configure_endpoint() {
    if [[ -n ${QUICK_REPOSITORY:-} ]]; then
        ROLE=client; REPO_DNS=$QUICK_REPOSITORY
        REPO_IP=$(getent ahostsv4 "$REPO_DNS" | awk '{print $1}' | sort -u) ||
            die "Repository DNS lookup failed."
        ip_valid "$REPO_IP" || die "Repository DNS must resolve to one IPv4 address."
        save role "$ROLE"; save dns "$REPO_DNS"; save ip "$REPO_IP"
    else
        read_choice role 'Role (server/client/both)' client
        role_valid "$REPLY" || die "Choose server, client or both."
        ROLE=$REPLY; save role "$ROLE"
        read_choice dns 'Repository DNS name (lowercase FQDN)' ''
        dns_valid "$REPLY" || die "Invalid DNS name."
        REPO_DNS=$REPLY; save dns "$REPO_DNS"
        if [[ -n ${INSTALL_OPTIONS[dns]:-} && -z ${INSTALL_OPTIONS[ip]:-} ]] && ! exists "$STATE/ip"; then
            REPLY=$(getent ahostsv4 "$REPO_DNS" | awk '{print $1}' | sort -u) || die "Repository DNS lookup failed."
        else
            read_choice ip 'Repository IPv4 address' ''
        fi
        ip_valid "$REPLY" || die "Invalid IPv4 address."
        REPO_IP=$REPLY; save ip "$REPO_IP"
        [[ $(getent ahostsv4 "$REPO_DNS" | awk '{print $1}' | sort -u) == "$REPO_IP" ]] ||
            die "Repository DNS must resolve to the selected single IPv4 address."
    fi
}
preflight() {
    [[ $(getenforce) == Enforcing ]] || die "SELinux must be Enforcing."
    [[ -d $SOURCE/src/rollcall && ! -L $SOURCE/src ]] || die "Run from the reviewed RollCall source archive."
    [[ -z $(find "$SOURCE/src" ! -type d ! -type f -print -quit) ]] || die "Source contains a symlink or special file."
    if ! exists "$STATE"; then
        local unit path
        for path in "${PATHS[@]}"; do absent "$path"; done
        for unit in "${UNIT_NAMES[@]}"; do
            absent "/usr/lib/systemd/system/$unit"
            absent "/run/systemd/system/$unit"
            if systemctl is-active --quiet "$unit"; then die "Existing active unit: $unit"; fi
        done
        local name
        for name in "${GROUPS_TEST[@]}"; do
            if getent group "$name" >/dev/null; then die "Existing group: $name"; fi
        done
        for name in "${USERS_TEST[@]}"; do
            if getent passwd "$name" >/dev/null; then die "Existing user: $name"; fi
        done
        if [[ -z ${QUICK_REPOSITORY:-} ]]; then
            approve "Install on this disposable test host using reserved rollcall-test paths?" || exit 0
        fi
        install -d -m 0700 -o root -g root "$STATE"
        save format rollcall-test-installer-v1
    else
        check_marker
        ! exists "$STATE/archive" || die "Uninstall is in progress; resume --uninstall first."
    fi
    configure_endpoint
    local choice
    for choice in pki-mode key-choice key-path host-id; do
        if [[ -n ${INSTALL_OPTIONS[$choice]:-} ]] && exists "$STATE/$choice"; then
            [[ ${INSTALL_OPTIONS[$choice]} == "$(saved "$choice")" ]] ||
                die "Requested $choice differs from saved deployment."
        fi
    done
    configure_pam_test
    if server_role; then
        prepare_apache_layout
        ip -4 -o addr show | awk '{split($4,a,"/");print a[1]}' | grep -Fx "$REPO_IP" >/dev/null ||
            die "Repository IP is not assigned locally."
        check_existing_apache
        local existing
        while IFS= read -r existing; do
            [[ -z $existing || $existing == "$WSGI" ]] || die "Conflicting installed mod_wsgi: $existing"
        done < <(rpm -qa --qf '%{NAME}\n' | grep -E '(^|-)mod_wsgi$' || :)
    fi
}
# PAM source-test activation is strictly opt-in and never modifies authselect,
# system-auth, password-auth, greeter, authentication or account directives.
pam_service_valid() {
    case "$1" in login|sshd|gdm-password|xrdp-sesman|xrdp) return 0;; *) return 1;; esac
}
pam_services() {
    local service
    for service in login sshd gdm-password; do
        if exists "$PAM_DIR/$service"; then printf '%s\n' "$service"; fi
    done
    if exists "$PAM_DIR/xrdp-sesman"; then printf '%s\n' xrdp-sesman
    elif exists "$PAM_DIR/xrdp"; then printf '%s\n' xrdp; fi
}
configure_pam_test() {
    if exists "$STATE/pam-services"; then
        PAM_TEST=1
    elif (( PAM_TEST )); then
        client_role || die "--pam-test requires a client or combined host."
        ! exists "$STATE/source-hash" || die "For PAM testing, uninstall this earlier test deployment and reinstall with --pam-test."
        local services graphical=no
        services=$(pam_services)
        [[ -n $services ]] || die "No supported PAM service files found."
        if grep -Eq '^(gdm-password|xrdp-sesman|xrdp)$' <<< "$services"; then graphical=yes; fi
        printf 'PAM test services (existing files only):\n%s\n' "$services"
        printf 'Keep an independent root console/recovery session open. Review each service stack; the optional entry will be appended after existing session setup.\n'
        printf 'Isolated test SELinux policy grants selected console/SSH/GDM domains private PAM socket-file write, datagram sendto and stream connectto toward the shared unconfined_service_t domain; these broader peer-domain permissions are not production policy.\n'
        approve "Prepare PAM test integration for these services on this isolated test host" || die "PAM test preparation declined."
        save pam-graphical "$graphical"
        save pam-services "$services"
    fi
    if (( PAM_TEST )); then client_role || die "Invalid PAM test role."; fi
}
pam_module_path() {
    local path
    path=$(saved pam-module-path)
    [[ $path == /usr/lib64/security/pam_rollcall_test.so || $path == /usr/lib/security/pam_rollcall_test.so ]] ||
        die "Invalid recorded PAM module path."
    printf '%s\n' "$path"
}
pam_line() {
    local module
    module=$(pam_module_path) || return 1
    printf 'session optional %s socket=%s/pam-hint.sock notice_socket=%s/pam-login.sock timeout_ms=1500\n' "$module" "$RUN" "$RUN"
}
pam_regular() {
    local path=$1 mode
    [[ -f $path && ! -L $path && $(stat -c %u "$path") == 0 ]] || die "Unsafe PAM test file: $path"
    mode=$(stat -c %a "$path")
    (( (8#$mode & 0022) == 0 )) || die "Writable PAM test file: $path"
}
pam_hash_matches() {
    local file=$1 record=$2 hash
    pam_regular "$file"
    hash=$(sha256sum -- "$file")
    [[ ${hash%% *} == "$(saved "$record")" ]] || die "PAM test artifact changed: $file"
}
pam_record_artifact() {
    local target=$1 record=$2 mode=$3 input=$4 hash
    root_dir "$(dirname "$target")"
    hash=$(sha256sum -- "$input"); hash=${hash%% *}
    if ! exists "$STATE/$record"; then absent "$target"; fi
    save "$record" "$hash"
    if ! exists "$target"; then
        # Atomically install native binary and hooks, not a partly written file.
        local temp
        temp=$(mktemp "$(dirname "$target")/.rollcall-test.XXXXXXXX")
        install -m "$mode" -o root -g root "$input" "$temp"
        mv -T "$temp" "$target"
    fi
    pam_hash_matches "$target" "$record"
    [[ $(stat -c %a "$target") == "${mode#0}" ]] || die "Unexpected PAM artifact mode: $target"
    restorecon -v "$target"
}
prepare_pam_test() {
    local module dir stage
    if ! exists "$STATE/pam-module-path"; then
        dir=$(rpm --eval '%{_libdir}')
        [[ $dir == /usr/lib64 || $dir == /usr/lib ]] || die "Unexpected vendor library directory."
        root_dir "$dir/security"
        absent "$dir/security/pam_rollcall_test.so"
        save pam-module-path "$dir/security/pam_rollcall_test.so"
    fi
    module=$(pam_module_path)
    # Build only from the reviewed source files in a root-private directory.
    # Do not execute a Makefile from a writable source build directory.
    if ! exists "$STATE/pam-build"; then
        stage=$(mktemp -d "$STATE/.pam-build.XXXXXXXX")
        local file
        for file in Makefile pam_rollcall.c pam_notice.c; do
            [[ -f $SOURCE/pam/$file && ! -L $SOURCE/pam/$file ]] || die "Missing reviewed PAM source."
            cp -- "$SOURCE/pam/$file" "$stage/$file"
        done
        make -C "$stage" CC=/usr/bin/gcc
        mv -T "$stage" "$STATE/pam-build"
    fi
    root_dir "$STATE/pam-build"
    pam_record_artifact "$module" pam-module-hash 0755 "$STATE/pam-build/build/pam_rollcall.so"
    write_file "$OPT/bin/login-notice" 0755 root:root <<WRAPPER
#!/bin/sh
cd "$OPT" || exit 0
unset PYTHONHOME
export PYTHONPATH="$OPT/src" PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
exec "$PY" -m rollcall.client.login_notice --socket "$RUN/pam-notice.sock"
WRAPPER
    # The profile only consumes tokens in interactive login shells; terminal
    # helper has a 400ms TERM + 100ms KILL bound including Python startup.
    sed "s|/usr/libexec/rollcall/login-notice|$OPT/bin/login-notice|" "$SOURCE/config/pam/rollcall-terminal.sh.example" |
        write_file "$STATE/pam-profile-content" 0600
    pam_record_artifact "$PROFILE_DIR/rollcall-test.sh" pam-profile-hash 0644 "$STATE/pam-profile-content"
    if [[ $(saved pam-graphical) == yes ]]; then
        write_file "$OPT/bin/graphical-notice" 0755 root:root <<WRAPPER
#!/bin/sh
cd "$OPT" || exit 0
unset PYTHONHOME
export PYTHONPATH="$OPT/src" PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/timeout -k 1s 140s "$PY" -m rollcall.client.graphical_notice --socket "$RUN/pam-notice.sock" "\$@"
WRAPPER
        sed "s|/usr/libexec/rollcall/graphical-notice|$OPT/bin/graphical-notice|" "$SOURCE/config/pam/rollcall-graphical.desktop.example" |
            write_file "$STATE/pam-desktop-content" 0600
        pam_record_artifact "$AUTOSTART_DIR/rollcall-test.desktop" pam-desktop-hash 0644 "$STATE/pam-desktop-content"
    fi
    restorecon -R "$OPT/bin"
}
# Preserve the original service file's ownership, mode, ACL and SELinux
# context. A sibling temp + rename avoids exposing a truncated PAM stack.
pam_replace() {
    local target=$1 content=$2 temp
    temp=$(mktemp "$(dirname "$target")/.rollcall-test.XXXXXXXX")
    cp --preserve=all -- "$target" "$temp"
    cat "$content" > "$temp"
    mv -T "$temp" "$target"
}
pam_check_stack() {
    local service=$1 line=$2 target="$PAM_DIR/$1" count
    pam_service_valid "$service" || die "Invalid PAM service."
    pam_regular "$target"
    [[ $(stat -c %h "$target") == 1 ]] || die "Hardlinked PAM service: $target"
    count=$(grep -Fc -- 'pam_rollcall' "$target" || :)
    if (( count )); then
        [[ $count == 1 ]] && grep -Fxq -- "$line" "$target" && exists "$STATE/pam-original-$service" ||
            die "Existing or modified RollCall PAM entry: $target"
    else
        grep -Eq '^[[:space:]]*session[[:space:]]+' "$target" || die "No existing session stack: $target"
        # Do not append onto a continued last directive or incomplete line.
        [[ $(tail -c 1 "$target" | od -An -tu1 | tr -d ' ') == 10 ]] ||
            die "PAM stack lacks final newline: $target"
        [[ $(tail -n 1 "$target") != *\\ ]] || die "Continued final PAM directive: $target"
    fi
}
pam_socket_labels_ready() {
    [[ $(stat -c %C "$RUN/pam-hint.sock") == *:rollcall_test_pam_socket_t:* &&
       $(stat -c %C "$RUN/pam-login.sock") == *:rollcall_test_pam_socket_t:* ]]
}
pam_listeners_ready() {
    [[ -S $RUN/pam-hint.sock && -S $RUN/pam-login.sock && -S $RUN/pam-notice.sock ]] &&
        pam_socket_labels_ready
}
activate_pam_test() {
    local service line target stage
    local deadline=$((SECONDS+10))
    while ! pam_listeners_ready; do
        (( SECONDS < deadline )) || die "PAM listeners or SELinux socket labels not ready; no service-stack changes made."
        sleep 1
    done
    root_dir "$PAM_DIR"
    line=$(pam_line)
    while IFS= read -r service; do
        pam_check_stack "$service" "$line"
    done <<< "$(saved pam-services)"
    if ! exists "$STATE/pam-approved"; then
        printf 'Proposed append to each listed service stack:\n%s\n' "$line"
        printf 'Review %s before confirming; only confirm after session setup (including pam_systemd).\n' "$PAM_DIR"
        if (( ACTIVATE_PAM )); then printf 'PAM activation explicitly approved by --activate-pam.\n'; elif ! confirm "Activate optional RollCall PAM test entries (keep recovery access open)"; then
            printf 'PAM entries not activated; rerun to confirm later.\n'; return 0;
        fi
        save pam-approved yes
    fi
    while IFS= read -r service; do
        target="$PAM_DIR/$service"
        pam_check_stack "$service" "$line"
        if grep -Fxq -- "$line" "$target"; then continue; fi
        if ! exists "$STATE/pam-original-$service"; then
            # Private byte-for-byte copy of the original, before mutation.
            cat "$target" | write_file "$STATE/pam-original-$service" 0600
        fi
        stage=$(mktemp "$STATE/.pam-stack.XXXXXXXX")
        cat "$target" > "$stage"
        printf '%s\n' "$line" >> "$stage"
        pam_replace "$target" "$stage"
        rm -f "$stage"
    done <<< "$(saved pam-services)"
    printf 'PAM test entries active for new logins; no login services restarted. See the Phase 9 test checklist.\n'
}
rollback_pam_test() {
    local archive=$1 service target line stage file record dest count refs rc
    exists "$STATE/pam-services" || return 0
    if exists "$STATE/pam-module-path"; then
        root_dir "$PAM_DIR"
        line=$(pam_line)
        # First validate every managed stack and external artifact. Preserve
        # unrelated later edits; never remove a module still referenced by a
        # modified installer entry.
        while IFS= read -r service; do
            pam_service_valid "$service" || die "Invalid recorded PAM service."
            exists "$STATE/pam-original-$service" || continue
            target="$PAM_DIR/$service"
            pam_regular "$target"
            count=$(grep -Fc -- 'pam_rollcall' "$target" || :)
            if (( count )); then
                [[ $count == 1 ]] && grep -Fxq -- "$line" "$target" ||
                    die "Modified PAM entry: remove the RollCall test entry from $target, then rerun --uninstall."
            fi
        done <<< "$(saved pam-services)"
        while IFS= read -r service; do
            exists "$STATE/pam-original-$service" || continue
            target="$PAM_DIR/$service"
            if grep -Fxq -- "$line" "$target"; then
                stage=$(mktemp "$STATE/.pam-rollback.XXXXXXXX")
                RC_PAM_LINE="$line" awk '$0 != ENVIRON["RC_PAM_LINE"]' "$target" > "$stage"
                pam_replace "$target" "$stage"
                rm -f "$stage"
            fi
        done <<< "$(saved pam-services)"
        # Check all service files for this unique module name, including
        # manually added references outside the installer-managed stacks.
        rc=0
        refs=$(grep -RIl -- 'pam_rollcall_test.so' "$PAM_DIR") || rc=$?
        (( rc <= 1 )) || die "Unable to inspect PAM service files for remaining module references."
        [[ -z $refs ]] || die "A PAM configuration still references pam_rollcall_test.so; remove the reference before uninstall."
        for record in pam-module-hash pam-profile-hash pam-desktop-hash; do
            case "$record" in
                pam-module-hash) file=$(pam_module_path);;
                pam-profile-hash) file="$PROFILE_DIR/rollcall-test.sh";;
                pam-desktop-hash) file="$AUTOSTART_DIR/rollcall-test.desktop";;
            esac
            exists "$STATE/$record" || continue
            if exists "$file"; then
                pam_hash_matches "$file" "$record"
                dest="$archive$file"; absent "$dest"
                mkdir -p "$(dirname "$dest")"
                mv -T "$file" "$dest"
            fi
        done
    fi
    printf 'Removed installer PAM entries and archived the owned module/hooks; site edits retained.\n'
}
packages() {
    local pkgs=("$PY_RPM" "$CRYPTO" systemd-libs iproute openssl curl openssh-clients policycoreutils-python-utils)
    if server_role; then pkgs+=(httpd mod_ssl "$WSGI" audit mailcap); fi
    if (( PAM_TEST )); then
        pkgs+=(gcc make pam-devel)
        if [[ $(saved pam-graphical) == yes ]]; then pkgs+=(gtk3); fi
    fi
    local missing=() pkg
    for pkg in "${pkgs[@]}"; do rpm -q "$pkg" >/dev/null || missing+=("$pkg"); done
    if (( ${#missing[@]} )); then
        printf 'Required RPMs: %s\n' "${pkgs[*]}"
        printf 'Missing RPMs: %s\n' "${missing[*]}"
        if server_role && systemctl is-active --quiet httpd.service; then
            printf 'For site-approved maintenance (use approved local repositories):\n  sudo dnf install %s\n' "${missing[*]}"
            die "Install the missing RPMs through the site's normal maintenance procedure before coexistence; no RPM transaction attempted."
        fi
        dnf repolist --enabled
        ask_option baseos-repo "Approved local BaseOS repository ID"; local base=$REPLY
        ask_option appstream-repo "Approved local AppStream repository ID"; local app=$REPLY
        [[ $base =~ ^[A-Za-z0-9_.:-]+$ && $app =~ ^[A-Za-z0-9_.:-]+$ ]] || die "Invalid repository IDs."
        approve "Install missing vendor RPMs from these repositories (never removed by uninstall)?" || die "Install required RPMs and rerun."
        if server_role && systemctl is-active --quiet httpd.service; then
            die "Apache became active; no RPM transaction attempted."
        fi
        local dnf_options=()
        if (( ASSUME_YES )); then dnf_options+=(-y); fi
        dnf "${dnf_options[@]}" --disablerepo='*' --enablerepo="$base" --enablerepo="$app" install "${missing[@]}"
    fi
    if server_role; then
        [[ -r /etc/mime.types ]] || die "Missing /etc/mime.types; verify the mailcap RPM."
    fi
    "$PY" -c 'import cryptography, sqlite3, ssl, ctypes; ctypes.CDLL("libsystemd.so.0"); assert sqlite3.sqlite_version_info >= (3,24,0)'
}
admin_wrapper() {
    cat <<WRAPPER
#!/bin/sh
cd /opt/rollcall-test || exit 1
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONPATH=/opt/rollcall-test/src PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 $PY -m rollcall.server.admin_cli --socket /run/rollcall-test/admin.sock "\$@"
WRAPPER
}
replace_private_manifest() {
    # Only called after both files have been validated against the exact
    # old/new manifests. Atomically replace, preserving root-only mode.
    local path=$1 temp
    temp=$(mktemp "$(dirname "$path")/.rollcall-test.XXXXXXXX")
    printf '%s\n' "$2" > "$temp"
    mv -T "$temp" "$path"
}
role_admin_wrapper() {
    local wrapper="$OPT/bin/rollcall-admin" record="$STATE/fapolicyd-manifest"
    if server_role; then
        admin_wrapper | write_file "$wrapper" 0755 root:root
        return
    fi
    exists "$wrapper" || return 0
    # Earlier source-test installers installed the admin wrapper on all
    # roles. Remove only the exact previous installer-generated wrapper.
    trusted_app_file "$wrapper"
    [[ $(stat -c %a "$wrapper") == 755 ]] && cmp -s "$wrapper" <(admin_wrapper) ||
        die "Unexpected client admin wrapper; not removing: $wrapper"
    if exists "$record"; then
        local current legacy bytes hash path
        current=$(fapolicyd_manifest) || die "Cannot generate client fapolicyd manifest."
        bytes=$(stat -c %s "$wrapper")
        hash=$(sha256sum -- "$wrapper")
        legacy="$current"$'\n'"$wrapper $bytes ${hash%% *}"
        # Accept either exact old or new contents to resume a migration
        # interrupted between the two atomic replacements. The wrapper
        # remains until both files have been updated.
        for path in "$record" "$FAPOLICYD_TRUST"; do
            if exists "$path"; then
                private_file "$path"
                cmp -s "$path" <(printf '%s\n' "$legacy") ||
                    cmp -s "$path" <(printf '%s\n' "$current") ||
                    die "Changed fapolicyd manifest; not removing client admin wrapper: $path"
            fi
        done
        if exists "$FAPOLICYD_TRUST"; then
            replace_private_manifest "$FAPOLICYD_TRUST" "$current"
            restorecon -v "$FAPOLICYD_TRUST"
        fi
        replace_private_manifest "$record" "$current"
    elif exists "$FAPOLICYD_TRUST"; then
        die "Unowned fapolicyd trust file; not removing client admin wrapper."
    fi
    rm -- "$wrapper"
    printf 'Removed legacy client-only rollcall-admin wrapper.\n'
}
common_files() {
    local dir
    for dir in "$OPT" "$OPT/bin" "$ETC"; do
        if ! exists "$dir"; then install -d -m 0755 -o root -g root "$dir"; fi
        root_dir "$dir"
    done
    local hash stage
    # Hash the reviewed Python source (not generated caches); pin the source
    # on resume, and copy only .py files to the protected installation.
    hash=$(cd "$SOURCE" && find src -type f -name '*.py' -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
    save source-hash "$hash"
    if ! exists "$OPT/src"; then
        stage=$(mktemp -d "$OPT/.source.XXXXXXXX")
        ( cd "$SOURCE" && find src -type f -name '*.py' -print0 | xargs -0 -r cp --parents -t "$stage" )
        chown -R root:root "$stage/src"
        find "$stage/src" -type d -exec chmod 0755 {} +
        find "$stage/src" -type f -exec chmod 0644 {} +
        mv -T "$stage/src" "$OPT/src"
        rmdir "$stage"
    fi
    root_dir "$OPT/src"
    [[ $(cd "$OPT" && find src -type f -name '*.py' -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1) == "$hash" ]] ||
        die "Installed source differs; do not overwrite. Uninstall first."
    write_file /opt/rollcall-test/bin/rollcall 0755 root:root <<WRAPPER
#!/bin/sh
cd /opt/rollcall-test || exit 1
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONPATH=/opt/rollcall-test/src PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 $PY -m rollcall.client.cli --socket /run/rollcall-test/query.sock "\$@"
WRAPPER
    role_admin_wrapper
    write_file /etc/tmpfiles.d/rollcall-test.conf 0644 root:root <<'CONF'
d /run/rollcall-test 0755 root root -
CONF
    systemd-tmpfiles --create /etc/tmpfiles.d/rollcall-test.conf
    root_dir "$RUN"
}
server_identities() {
    local name gid
    for name in "${GROUPS_TEST[@]}"; do
        if exists "$STATE/group-$name"; then
            [[ $(getent group "$name" | cut -d: -f3) == "$(saved "group-$name")" ]] || die "Group changed: $name"
        else
            ! getent group "$name" >/dev/null || die "Unrecorded group: $name"
            groupadd -r "$name"
            save "group-$name" "$(getent group "$name" | cut -d: -f3)"
        fi
    done
    for name in "${USERS_TEST[@]}"; do
        if exists "$STATE/user-$name"; then
            [[ $(id -u "$name") == "$(saved "user-$name")" ]] || die "User changed: $name"
        else
            ! getent passwd "$name" >/dev/null || die "Unrecorded user: $name"
            useradd -r -g "$name" -M -s /sbin/nologin "$name"
            save "user-$name" "$(id -u "$name")"
        fi
    done
    [[ $(id -Gn rollcall-test-proxy) == rollcall-test-proxy ]] || die "Proxy has unexpected supplementary roles."
    PROXY_UID=$(id -u rollcall-test-proxy)
    if ! exists "$DATA"; then install -d -m 0700 -o rollcall-test-svc -g rollcall-test-svc "$DATA"; fi
    [[ -d $DATA && ! -L $DATA && $(stat -c '%U:%G %a' "$DATA") == 'rollcall-test-svc:rollcall-test-svc 700' ]] ||
        die "Unexpected repository directory permissions."
}
server_files() {
    write_file /etc/rollcall-test/server.conf 0640 root:rollcall-test-svc <<'CONF'
[server]
data_directory = /var/lib/rollcall-test
runtime_directory = /run/rollcall-test
[groups]
auditors = rollcall-test-auditors
admins = rollcall-test-admins
enrollment = rollcall-test-enrollment
[timing]
stale_host_seconds = 180
prolonged_closing_seconds = 900
[transport]
request_timeout_seconds = 5
nss_timeout_seconds = 1
remote_workers = 8
local_workers = 2
[logging]
level = INFO
CONF
    write_file /etc/systemd/system/rollcall-test-proxy.socket 0644 root:root <<'UNIT'
[Unit]
Description=RollCall test private HTTPS proxy socket
After=systemd-tmpfiles-setup.service
[Socket]
ListenStream=/run/rollcall-test/https-proxy.sock
FileDescriptorName=proxy
Service=rollcall-test-server.service
Accept=no
SocketUser=root
SocketGroup=rollcall-test-proxy
SocketMode=0660
Backlog=16
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
UNIT
    write_file /etc/systemd/system/rollcall-test-admin.socket 0644 root:root <<'UNIT'
[Unit]
Description=RollCall test protected repository-local administration socket
After=systemd-tmpfiles-setup.service
[Socket]
ListenStream=/run/rollcall-test/admin.sock
FileDescriptorName=local
Service=rollcall-test-server.service
Accept=no
SocketUser=root
SocketGroup=rollcall-test-local
SocketMode=0660
Backlog=4
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
UNIT
    write_file /etc/systemd/system/rollcall-test-server.service 0644 root:root <<UNIT
[Unit]
Description=RollCall test central authority
Requires=rollcall-test-proxy.socket rollcall-test-admin.socket
After=rollcall-test-proxy.socket rollcall-test-admin.socket
[Service]
Type=simple
User=rollcall-test-svc
Group=rollcall-test-svc
Sockets=rollcall-test-proxy.socket rollcall-test-admin.socket
WorkingDirectory=/opt/rollcall-test
Environment=PYTHONPATH=/opt/rollcall-test/src
Environment=PYTHONNOUSERSITE=1
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$PY -m rollcall.server.service --config /etc/rollcall-test/server.conf --audience $ORIGIN --proxy-uid $PROXY_UID
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
TasksMax=64
UNIT
    local dir
    for dir in "$OPT/wsgi" "$OPT/empty-www"; do
        if ! exists "$dir"; then install -d -m 0755 -o root -g root "$dir"; fi
        root_dir "$dir"
    done
    write_file /opt/rollcall-test/wsgi/rollcall.wsgi 0644 <<'PYTHON'
from rollcall.server.wsgi import create_application
application = create_application("/run/rollcall-test/https-proxy.sock", listener_uid=0)
PYTHON
    write_file "$APACHE" 0644 <<CONF
# Standalone configuration loaded only by the dedicated RollCall service.
ServerRoot "/etc/httpd"
IncludeOptional conf.modules.d/*.conf
TypesConfig /etc/mime.types
Listen $REPO_IP:$REPO_PORT https
ServerName $REPO_DNS
User apache
Group apache
PidFile /run/rollcall-test-httpd/httpd.pid
DefaultRuntimeDir /run/rollcall-test-httpd
ServerTokens Prod
ServerSignature Off
TraceEnable Off
TimeOut 10
KeepAlive Off
RequestReadTimeout header=5-10,MinRate=500 body=5-10,MinRate=500
LimitRequestBody 8388608
LimitRequestFields 32
LimitRequestFieldSize 8192
LimitRequestLine 2048

<IfModule mpm_event_module>
    ServerLimit 2
    StartServers 1
    ThreadsPerChild 8
    MinSpareThreads 4
    MaxSpareThreads 16
    MaxRequestWorkers 16
</IfModule>
<IfModule mpm_worker_module>
    ServerLimit 2
    StartServers 1
    ThreadsPerChild 8
    MinSpareThreads 4
    MaxSpareThreads 16
    MaxRequestWorkers 16
</IfModule>
<IfModule mpm_prefork_module>
    ServerLimit 16
    MaxRequestWorkers 16
</IfModule>

ErrorLog /var/log/httpd/rollcall-test-error.log
LogLevel warn
LogFormat "%m %>s" rollcall_test
CustomLog /var/log/httpd/rollcall-test-access.log rollcall_test
<Directory />
    AllowOverride None
    Require all denied
</Directory>
DocumentRoot "/opt/rollcall-test/empty-www"
WSGIRestrictEmbedded On
WSGISocketPrefix /run/rollcall-test-httpd/wsgi
<VirtualHost $REPO_IP:$REPO_PORT>
    ServerName $REPO_DNS
    SSLEngine on
    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
    SSLCipherSuite PROFILE=SYSTEM
    SSLHonorCipherOrder on
    SSLCertificateFile /etc/pki/tls/certs/rollcall-test.crt
    SSLCertificateKeyFile /etc/pki/tls/private/rollcall-test.key
    WSGIDaemonProcess rollcall-test user=rollcall-test-proxy group=rollcall-test-proxy home=/opt/rollcall-test processes=1 threads=8 python-path=/opt/rollcall-test/src listen-backlog=16 connect-timeout=2 socket-timeout=5 queue-timeout=5 request-timeout=10
    WSGIProcessGroup rollcall-test
    WSGIApplicationGroup %{GLOBAL}
    WSGIScriptAlias / /opt/rollcall-test/wsgi/rollcall.wsgi
    <Directory "/opt/rollcall-test/wsgi">
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
CONF
    write_file "$HTTPD_TMPFILES" 0644 <<'CONF'
d /run/rollcall-test-httpd 0755 root root -
CONF
    write_file /etc/systemd/system/rollcall-test-httpd.service 0644 <<'UNIT'
[Unit]
Description=RollCall isolated Apache HTTPS test endpoint
Requires=rollcall-test-server.service
After=network-online.target rollcall-test-server.service
Wants=network-online.target
[Service]
Type=simple
RuntimeDirectory=rollcall-test-httpd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/sbin/restorecon -R /run/rollcall-test-httpd
ExecStartPre=/usr/sbin/restorecon /run/rollcall-test/https-proxy.sock
ExecStartPre=/usr/sbin/httpd -t -f /etc/httpd/conf/rollcall-test.conf
ExecStart=/usr/sbin/httpd -DFOREGROUND -f /etc/httpd/conf/rollcall-test.conf
Restart=on-failure
RestartSec=5s
TimeoutStopSec=20s
TasksMax=128
UNIT
}
# Use a root-private staging directory, never regenerate a completed CA on
# resume. Site-provided material is copied, not moved or replaced.
server_pki() {
    local stage="$STATE/pki" choice
    if ! exists "$stage"; then
        read_choice pki-mode 'TLS: generate short-lived test CA or use site certificate? (test/site)' test
        [[ $REPLY == test || $REPLY == site ]] || die "Choose test or site."
        choice=$REPLY; save pki-mode "$choice"
        local temp
        temp=$(mktemp -d "$STATE/.pki.XXXXXXXX")
        if [[ $choice == test ]]; then
            (
                cd "$temp"
                openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 30 \
                    -subj '/CN=RollCall isolated test CA' \
                    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
                    -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout ca.key -out ca.pem
                openssl req -new -newkey rsa:3072 -nodes -sha256 -subj "/CN=$REPO_DNS" -keyout server.key -out server.csr
                printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$REPO_DNS" > server.ext
                openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 14 -sha256 -extfile server.ext -out server.crt
            )
        else
            ask_option tls-cert "Path to site server certificate and chain"; local cert=$REPLY
            ask_option tls-key "Path to site unencrypted server private key"; local key=$REPLY
            ask_option tls-ca "Path to trusted site CA bundle"; local ca=$REPLY
            private_file "$key"
            install -m 0600 -- "$cert" "$temp/server.crt"
            install -m 0600 -- "$key" "$temp/server.key"
            install -m 0600 -- "$ca" "$temp/ca.pem"
        fi
        openssl verify -CAfile "$temp/ca.pem" -untrusted "$temp/server.crt" -purpose sslserver -verify_hostname "$REPO_DNS" "$temp/server.crt"
        [[ $(openssl x509 -in "$temp/server.crt" -pubkey -noout) == "$(openssl pkey -in "$temp/server.key" -passin pass: -pubout)" ]] ||
            die "Certificate and private key do not match."
        mv -T "$temp" "$stage"
    fi
    root_dir "$stage"
    private_file "$stage/server.key"
    write_file "$CRT" 0644 < "$stage/server.crt"
    write_file "$TLSKEY" 0600 < "$stage/server.key"
    write_file "$CA" 0644 < "$stage/ca.pem"
    printf 'Clients can retrieve the public CA %s over verified SSH. For manual transfer, SHA-256:\n' "$CA"
    sha256sum "$CA"
}
smoke() {
    local budget=${1:-10} deadline remaining limit attempt=0 code response rc
    local failure="HTTPS readiness deadline expired."
    deadline=$((SECONDS + budget))
    response=$(mktemp "$STATE/.probe.XXXXXXXX")
    # BUGFIX: systemctl start may return before Apache/WSGI accepts requests
    # (observed on RHEL 8). Retry transient startup failures within the
    # server's 30-second budget, never bypass TLS or accept a different reply.
    while (( attempt < 30 )); do
        remaining=$((deadline - SECONDS))
        (( remaining > 0 )) || break
        limit=$((remaining < 10 ? remaining : 10))
        attempt=$((attempt + 1))
        if code=$(curl --noproxy '*' --silent --show-error --max-time "$limit" --cacert "$CA" --resolve "$REPO_DNS:$REPO_PORT:$REPO_IP" \
            -o "$response" -w '%{http_code}' -H 'Content-Type: application/json' --data '{}' "$ORIGIN/v1/challenges"); then
            if [[ $code == 400 ]]; then
                if ! "$PY" -c 'import json,sys; assert json.load(open(sys.argv[1])) == {"ok":False,"error":{"code":"invalid_request"}}' "$response"; then
                    rm -f "$response"
                    die "Unexpected challenge response; not a validated RollCall result."
                fi
                rm -f "$response"
                printf 'HTTPS/authority smoke test passed.\n'
                return 0
            fi
            failure="HTTPS challenge expected 400, got $code. Check journal and SELinux AVCs; do not relax enforcement."
            case "$code" in
                502|503|504) ;;  # Proxy/backend may still be starting.
                *) break ;;
            esac
        else
            rc=$?
            failure="TLS/connection check failed (curl exit $rc). Verify certificate, network and firewall."
            # Do not retry certificate/hostname validation failures or
            # other non-transient curl errors.
            case "$rc" in
                7|28|52|55|56) ;;
                *) break ;;
            esac
        fi
        # Remote client probes retain the existing single-attempt behavior.
        (( budget > 10 && SECONDS < deadline && attempt < 30 )) || break
        if (( attempt == 1 )); then
            printf 'Waiting up to %s seconds for RollCall HTTPS readiness...\n' "$budget" >&2
        fi
        sleep 1
    done
    rm -f "$response"
    die "$failure"
}
# Apache's DefaultRuntimeDir must exist before config checks. The tmpfiles
# entry makes it available before service start, and at subsequent boots.
prepare_httpd_runtime() {
    if exists "$HTTPD_RUNTIME"; then root_dir "$HTTPD_RUNTIME"; fi
    systemd-tmpfiles --create "$HTTPD_TMPFILES"
    root_dir "$HTTPD_RUNTIME"
    restorecon -R "$HTTPD_RUNTIME"
}
start_server() {
    server_identities
    server_pki
    server_files
    ensure_fapolicyd_trust
    local i
    for i in 0 1 2; do ensure_context "$i"; done
    prepare_httpd_runtime
    restorecon -R "$OPT"
    restorecon -v "$ETC/server.conf" "$CA" "$CRT" "$TLSKEY" "$APACHE" "$UNITS"/rollcall-test-{proxy.socket,admin.socket,server.service,httpd.service}
    systemd-analyze verify "$UNITS"/rollcall-test-{proxy.socket,admin.socket,server.service,httpd.service}
    systemctl daemon-reload
    systemctl start rollcall-test-proxy.socket rollcall-test-admin.socket rollcall-test-server.service
    restorecon -v "$RUN/https-proxy.sock"
    # Test access through the authority, not SQLite.
    if runuser -u rollcall-test-proxy -- test -w "$RUN/admin.sock"; then die "Proxy can access admin socket."; fi
    if runuser -u rollcall-test-proxy -- test -r "$DATA/rollcall.sqlite3"; then die "Proxy can read repository database."; fi
    "$OPT/bin/rollcall-admin" hosts --all
    check_apache
    systemctl start rollcall-test-httpd.service || die "RollCall Apache startup failed. Inspect journalctl -u rollcall-test-httpd.service -b and the test Apache error log."
    smoke 30
    printf 'Repository ready. No firewall rules added. Enroll clients locally using rollcall-admin.\n'
}
# SSH authenticates the repository before trusting its public CA bytes.
# -T/-n leave SSH authentication on the controlling terminal without
# feeding stdin to a remote shell or needing a repository sudo account.
ssh_login_valid() { [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ ]]; }
close_repository_ssh() {
    if [[ -n ${SSH_CA_ACCOUNT:-} ]]; then
        timeout 5 ssh -O exit -o "ControlPath=$STATE/.ssh-%C" -l "$SSH_CA_ACCOUNT" \
            -- "$REPO_DNS" >/dev/null 2>&1 || :
        SSH_CA_ACCOUNT=
    fi
}
fetch_repository_ca() {
    local login=$1 target=$2 deadline
    ssh_login_valid "$login" || { printf 'Invalid repository SSH account.\n' >&2; return 1; }
    SSH_CA_ACCOUNT=$login
    local -a options=(-T -n -o "ControlPath=$STATE/.ssh-%C" -o ControlMaster=auto -o ControlPersist=60
                      -o ConnectTimeout=10 -o ServerAliveInterval=5
                      -o ServerAliveCountMax=2 -o ForwardAgent=no -o ClearAllForwardings=yes)
    if (( ${BATCH_ENROLLMENT:-0} )); then
        options+=(-o BatchMode=yes -o StrictHostKeyChecking=yes)
        deadline=75
    else
        options+=(-o BatchMode=no -o StrictHostKeyChecking=ask)
        deadline=300
        printf 'If SSH asks to trust a new host key, verify its fingerprint independently before accepting.\n'
    fi
    # Bound the untrusted transfer independently of the connection deadline.
    # The file is public; no private key/configuration or elevated read is needed.
    ( ulimit -f 2048
      timeout --foreground "$deadline" ssh "${options[@]}" -l "$login" -- "$REPO_DNS" \
          'cat /etc/rollcall-test/ca.pem' 9>&- > "$target"
    )
}
validate_public_ca() {
    local file=$1 size
    [[ -f $file && -s $file ]] || return 1
    size=$(stat -c %s -- "$file") || return 1
    (( size <= 1048576 )) || return 1
    # Only public certificates may be accepted, never a private-key bundle.
    if grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$file"; then return 1; fi
    openssl x509 -in "$file" -noout
}
client_ca() {
    if server_role; then return; fi
    local source= fingerprint actual stage= login
    if ! exists "$CA"; then
        if [[ -n ${QUICK_REPOSITORY:-}${INSTALL_OPTIONS[ssh-user]:-} && -z ${INSTALL_OPTIONS[ca-retrieval]:-} ]]; then REPLY=ssh; else ask_option ca-retrieval "Repository public CA retrieval (ssh/manual)" ssh; fi
        case $REPLY in
            ssh)
                if [[ -n ${QUICK_REPOSITORY:-} ]]; then
                    ask_option ssh-user "Repository enrollment administrator SSH account"
                else
                    ask_option ssh-user "Repository SSH account (ordinary or administrator)"
                fi
                login=$REPLY
                stage=$(mktemp "$STATE/.ca-retrieval.XXXXXXXX")
                if fetch_repository_ca "$login" "$stage" && validate_public_ca "$stage"; then
                    source=$stage
                    fingerprint=$(sha256sum < "$source" | cut -d' ' -f1)
                    SSH_ENROLLMENT_ACCOUNT=$login
                    printf 'Retrieved public CA over verified SSH; SHA-256: %s\n' "$fingerprint"
                else
                    rm -f "$stage"; stage=
                    printf 'SSH CA retrieval failed; use manual transfer or rerun to try SSH again.\n' >&2
                fi
                ;;
            manual) ;;
            *) die "Choose ssh or manual CA retrieval." ;;
        esac
        if [[ -z $source ]]; then
            ask_option ca-file "Path to independently transferred public CA PEM"; source=$REPLY
            ask_option ca-sha256 "Trusted SHA-256 of the CA file (64 hex digits)"; fingerprint=${REPLY,,}
            [[ $fingerprint =~ ^[0-9a-f]{64}$ ]] || die "Invalid CA fingerprint."
            actual=$(sha256sum < "$source" | cut -d' ' -f1)
            [[ $actual == "$fingerprint" ]] || die "CA file hash mismatch."
            validate_public_ca "$source" || die "Invalid public CA certificate."
        fi
        save ca-hash "$fingerprint"
        write_file "$CA" 0644 < "$source"
        if [[ -n $stage ]]; then rm -f "$stage"; fi
    fi
    [[ $(sha256sum "$CA" | cut -d' ' -f1) == "$(saved ca-hash)" ]] || die "CA has changed."
    [[ -z ${INSTALL_OPTIONS[ca-sha256]:-} || ${INSTALL_OPTIONS[ca-sha256]} == "$(saved ca-hash)" ]] ||
        die "Requested CA fingerprint differs from saved deployment."
}
# The command is executed only on the repository. A remote client may use
# an already trusted SSH connection as an administrator, not the HTTPS API.
print_enrollment_command() {
    local derivative=$1 kind=$2 name=$3 destination
    if server_role; then
        destination="$STATE/enrollment.pub"
    else
        destination="/root/rollcall-enrollment-$derivative.pub"
        printf 'Independently verify the client identity and copy only %s/enrollment.pub to %s on the repository.\n' "$STATE" "$destination"
    fi
    printf 'Run on the repository:\n'
    printf 'sudo %q enroll --machine-derivative %q --public-key %q --kind %q --hostname=%q --reason %q --json\n' \
        "$OPT/bin/rollcall-admin" "$derivative" "$destination" "$kind" "$name" "Initial host enrollment"
}
# Relay terminal output immediately (including prompts without newlines),
# retaining only the structured enrollment result, not an SSH/sudo transcript.
relay_enrollment_result() {
    "$PY" -c '
import json, os, sys
prefix = b"ROLLCALL_ENROLLMENT_RESULT="
pending = b""
discard = False
results = 0
with open(sys.argv[1], "wb") as output:
    while True:
        data = os.read(0, 4096)
        if not data:
            break
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        for index, part in enumerate(data.split(b"\n")):
            if index:
                if not discard and pending.startswith(prefix):
                    value = pending[len(prefix):].rstrip(b"\r")
                    try:
                        result = json.loads(value)
                        if isinstance(result, dict):
                            results += 1
                            if results == 1:
                                output.write(value)
                    except (ValueError, UnicodeError):
                        pass
                pending, discard = b"", False
            if not discard:
                pending += part
                if len(pending) > 16384:
                    pending, discard = b"", True
sys.exit(0 if results == 1 else 1)
' "$1"
}
ssh_enrollment() {
    local derivative=$1 kind=$2 name=$3 login=$4 method=$5 result_file=$6 remote encoded privilege
    local -a ssh_options=(-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2
                          -o ForwardAgent=no -o ClearAllForwardings=yes)
    local deadline
    if [[ $login == "${SSH_CA_ACCOUNT:-}" ]]; then
        ssh_options+=(-o "ControlPath=$STATE/.ssh-%C" -o ControlMaster=auto -o ControlPersist=60)
    fi
    # Values interpolated into the remote POSIX shell are strictly allowlisted.
    [[ $derivative =~ ^[0-9a-f]{64}$ && $kind =~ ^(ssh_host|dedicated)$ && $name =~ ^[A-Za-z0-9._-]+$ ]] ||
        die "Invalid SSH enrollment metadata; use manual enrollment."
    ssh_login_valid "$login" || die "Invalid repository SSH account."
    [[ -s $STATE/enrollment.pub && $(stat -c %s "$STATE/enrollment.pub") -le 65536 ]] ||
        die "Missing or oversized enrollment public key."
    encoded=$(base64 -w0 "$STATE/enrollment.pub") || return 1
    [[ $encoded =~ ^[A-Za-z0-9+/=]+$ ]] || return 1
    case $method in
        sudo) privilege=sudo ;;
        direct) privilege= ;;
        *) die "Choose sudo or direct enrollment." ;;
    esac
    if (( ${BATCH_ENROLLMENT:-0} )); then
        ssh_options+=(-T -n -o BatchMode=yes -o StrictHostKeyChecking=yes)
        [[ -z $privilege ]] || privilege="sudo -n"
        deadline=75
    else
        # BUGFIX: a remote PTY is necessary for interactive sudo. Do not
        # consume the SSH stdin with key data, or hide its authentication prompts.
        ssh_options+=(-tt -o BatchMode=no -o StrictHostKeyChecking=ask)
        deadline=300
        printf 'If SSH asks to trust a new host key, verify its fingerprint independently before accepting.\n'
    fi
    remote='umask 077; key=$(mktemp /tmp/rollcall-enrollment.XXXXXXXX) || exit 1; trap '\''rm -f "$key"'\'' EXIT; '
    remote+="printf '%s' '$encoded' | base64 -d > \"\$key\" || exit 1; "
    remote+="result=\$($privilege /opt/rollcall-test/bin/rollcall-admin enroll --machine-derivative $derivative --public-key \"\$key\" --kind $kind --hostname=$name --reason 'Initial host enrollment' --json); "
    remote+='status=$?; printf "\nROLLCALL_ENROLLMENT_RESULT=%s\n" "$result"; exit "$status"'
    timeout --foreground "$deadline" ssh "${ssh_options[@]}" -l "$login" -- "$REPO_DNS" "$remote" 9>&- |
        relay_enrollment_result "$result_file"
}
automatic_enrollment() {
    local derivative=$1 kind=$2 name=$3 login=${4-} method=${5-sudo} result result_file
    # A lost acknowledgment may mean a committed enrollment. Never
    # automatically issue a second write on resume.
    save enrollment-attempted yes || return 1
    if [[ -z $login ]]; then
        result=$("$OPT/bin/rollcall-admin" enroll --machine-derivative "$derivative" \
            --public-key "$STATE/enrollment.pub" --kind "$kind" --hostname="$name" --reason "Initial host enrollment" --json) ||
            { printf '%s\n' "$result"; return 1; }
        printf '%s\n' "$result"
    else
        result_file=$(mktemp "$STATE/.enrollment-result.XXXXXXXX") || return 1
        if ssh_enrollment "$derivative" "$kind" "$name" "$login" "$method" "$result_file"; then
            result=$(cat "$result_file") || { rm -f "$result_file"; return 1; }
            rm -f "$result_file" || return 1
        else
            rm -f "$result_file"
            return 1
        fi
    fi
    HOST_ID=$(printf '%s\n' "$result" | "$PY" -c 'import json,sys; r=json.load(sys.stdin); sys.exit(1) if r["ok"] is not True else print(r["result"]["host_id"])') ||
        return 1
    uuid_valid "$HOST_ID" || return 1
    save host-id "$HOST_ID" || return 1
    printf 'Enrollment confirmed (new or existing host): %s\n' "$HOST_ID"
}
choose_enrollment() {
    local derivative=$1 kind=$2 name=$3 retry_allowed=1 attempted=0
    if ! exists "$STATE/host-id" && [[ -z ${INSTALL_OPTIONS[host-id]:-} ]]; then
        if exists "$STATE/enrollment-attempted"; then
            printf 'Previous automatic enrollment attempted. Check repository host list for an existing enrollment.\n'
            if ! confirm "Have you verified that the previous attempt did not create a host enrollment?"; then
                retry_allowed=0
            fi
        fi
        if (( retry_allowed )); then
            if server_role; then
                if approve "Confirm this host identity and enroll now using the local repository administrator interface?"; then
                    attempted=1
                    if automatic_enrollment "$derivative" "$kind" "$name"; then return; fi
                fi
            elif [[ -n ${QUICK_REPOSITORY:-} ]] || approve "Confirm this host identity and enroll now via administrator SSH?"; then
                local login method
                if [[ -n ${QUICK_REPOSITORY:-} ]]; then
                    login=${SSH_ENROLLMENT_ACCOUNT:-}
                    if [[ -z $login ]]; then ask_option ssh-user "Repository enrollment administrator SSH account"; login=$REPLY; fi
                    method=${INSTALL_OPTIONS[enrollment-method]:-direct}
                    if (( ${QUICK_SUDO:-0} )); then method=sudo; fi
                else
                    ask_option ssh-user "Repository administrator SSH account" "${SSH_ENROLLMENT_ACCOUNT:-}"
                    login=$REPLY
                    ask_option enrollment-method "Repository enrollment authorization (sudo/direct)" sudo
                    method=$REPLY
                fi
                [[ $method == sudo || $method == direct ]] || die "Choose sudo or direct enrollment."
                ssh_login_valid "$login" && [[ $name =~ ^[A-Za-z0-9._-]+$ ]] ||
                    die "Invalid SSH enrollment account or hostname; use manual enrollment."
                attempted=1
                if automatic_enrollment "$derivative" "$kind" "$name" "$login" "$method"; then return; fi
            fi
        fi
        if (( attempted )); then
            printf 'Enrollment failed or outcome unknown. Verify repository state before manual enrollment or retry.\n' >&2
        fi
        print_enrollment_command "$derivative" "$kind" "$name"
    fi
    read_choice host-id 'Assigned host UUID (leave empty to pause until enrollment)' ''
    if [[ -z $REPLY ]]; then
        printf 'Client prepared; no reporter started. Rerun this installer after enrollment.\n'
        CLIENT_PAUSED=1
        return 0
    fi
    uuid_valid "$REPLY" || die "Invalid host UUID."
    HOST_ID=$REPLY; save host-id "$HOST_ID"
}
client_prepare() {
    client_ca
    smoke
    local key kind
    if [[ -n ${QUICK_REPOSITORY:-} && -z ${INSTALL_OPTIONS[key-choice]:-} ]] && ! exists "$STATE/key-choice"; then
        if PYTHONPATH="$OPT/src" PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 "$PY" -c '
from pathlib import Path
from rollcall.common.host_keys import HostSigner, CryptoPolicy
HostSigner.from_private_file(Path("/etc/ssh/ssh_host_rsa_key"), CryptoPolicy.system())
' >/dev/null 2>&1; then
            REPLY=ssh
        else
            REPLY=dedicated
            printf 'Existing default SSH key unsuitable; using a dedicated RollCall test key.\n'
        fi
    else
        read_choice key-choice 'Use existing SSH host key or dedicated test key? (ssh/dedicated)' ssh
    fi
    [[ $REPLY == ssh || $REPLY == dedicated ]] || die "Choose ssh or dedicated."
    local choice=$REPLY
    if [[ $choice == ssh ]]; then
        if [[ -n ${QUICK_REPOSITORY:-} && -z ${INSTALL_OPTIONS[key-path]:-} ]] && ! exists "$STATE/key-path"; then
            REPLY=/etc/ssh/ssh_host_rsa_key
        else
            read_choice key-path 'SSH host private key path' /etc/ssh/ssh_host_rsa_key
        fi
        KEY=$REPLY
        [[ $KEY =~ ^/etc/ssh/ssh_host_[A-Za-z0-9_-]+_key$ ]] || die "Use a standard SSH host private key path, or choose dedicated."
        printf 'Existing key must be root-owned and not group/other accessible. If unsuitable, rerun and choose dedicated; no SSH permissions will be changed.\n'
        private_file "$KEY"
        kind=ssh_host
    else
        KEY=$ETC/host-key
        if ! exists "$KEY"; then
            absent "$KEY.pub"
            ssh-keygen -q -t rsa -b 3072 -N '' -f "$KEY"
        fi
        private_file "$KEY"
        kind=dedicated
    fi
    # Derive the public key from the actual private key, never export private material.
    ssh-keygen -y -P '' -f "$KEY" | write_file "$STATE/enrollment.pub" 0600
    save key-choice "$choice"
    save key-path "$KEY"
    # Refresh the diagnostic on resume (boot/network attributes may change);
    # bind the derived machine ID and key to the first preparation.
    local info derivative
    info=$(mktemp "$STATE/.enrollment.XXXXXXXX")
    "$OPT/bin/rollcall" enrollment-info > "$info"
    derivative=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["derived_machine_id"])' "$info")
    [[ $derivative =~ ^[0-9a-f]{64}$ ]] || die "Unexpected derived machine ID."
    save machine-derivative "$derivative"
    if exists "$STATE/enrollment.json"; then private_file "$STATE/enrollment.json"; fi
    mv -T "$info" "$STATE/enrollment.json"
    printf 'Derived machine ID for enrollment: %s\n' "$derivative"
    printf 'Enrollment information (private): %s/enrollment.json\nVerified public key: %s/enrollment.pub\nKey kind: %s\n' "$STATE" "$STATE" "$kind"
    ssh-keygen -lf "$STATE/enrollment.pub"
    choose_enrollment "$derivative" "$kind" "$(hostname)"
}
client_files() {
    write_file /etc/rollcall-test/client.conf 0600 <<CONF
[client]
runtime_directory = /run/rollcall-test
repository_origin = $ORIGIN
host_id = $HOST_ID
key_path = $KEY
ca_file = /etc/rollcall-test/ca.pem
[reporting]
discovery_timeout_seconds = 5
inventory_interval_seconds = 60
inventory_jitter_seconds = 10
connection_timeout_seconds = 2
report_timeout_seconds = 5
initial_retry_seconds = 5
maximum_retry_seconds = 60
[login]
display_deadline_seconds = 2
dialog_modal = false
[logging]
level = INFO
CONF
    local restore_pam=
    if (( PAM_TEST )); then restore_pam=' --restore-pam-contexts'; fi
    write_file /etc/systemd/system/rollcall-test-client.service 0644 <<UNIT
[Unit]
Description=RollCall test host reporter and read-only query helper
Wants=network-online.target
After=network-online.target systemd-tmpfiles-setup.service systemd-logind.service
[Service]
Type=simple
User=root
WorkingDirectory=/opt/rollcall-test
Environment=PYTHONPATH=/opt/rollcall-test/src
Environment=PYTHONNOUSERSITE=1
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$PY -m rollcall.client.reporter --config /etc/rollcall-test/client.conf$restore_pam
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=5s
TimeoutStopSec=20s
TasksMax=32
[Install]
WantedBy=multi-user.target
UNIT
}
start_client() {
    # An enrollment pause is an intentional, successful partial deployment.
    CLIENT_PAUSED=0
    client_prepare
    if (( CLIENT_PAUSED )); then return 0; fi
    if (( PAM_TEST )); then ensure_pam_selinux; fi
    client_files
    restorecon -v "$ETC/client.conf" "$CA" "$UNITS/rollcall-test-client.service"
    systemd-analyze verify "$UNITS/rollcall-test-client.service"
    systemctl daemon-reload
    systemctl start rollcall-test-client.service
    systemctl is-active --quiet rollcall-test-client.service || die "Reporter not active."
    printf 'Reporter started (not enabled). Confirm a complete inventory at repository with rollcall-admin hosts --all --verbose.\n'
}
main() {
    parse_options "$@"
    if [[ $ACTION == help ]]; then usage; return; fi
    [[ $EUID == 0 ]] || die "Run as root on an isolated test system."
    [[ -t 0 ]] || die "Interactive terminal required."
    # Serialize install, resume and uninstall using a root-controlled lock.
    if exists /run/rollcall-test-install.lock; then private_file /run/rollcall-test-install.lock; fi
    exec 9>>/run/rollcall-test-install.lock
    flock -n 9 || die "Another installer is running."
    if [[ $ACTION == uninstall ]]; then uninstall; return; fi
    select_os
    preflight
    packages
    # semanage/ss may have just been installed. Query only on the server,
    # never use a client's local policy to choose its remote endpoint.
    choose_port
    if server_role; then check_http_port; check_apache; fi
    save port "$REPO_PORT"
    common_files
    if (( PAM_TEST )); then prepare_pam_test; fi
    if server_role; then start_server; else ensure_fapolicyd_trust; fi
    if client_role; then start_client; fi
    if (( PAM_TEST && ! CLIENT_PAUSED )); then activate_pam_test; fi
    close_repository_ssh
    printf 'See docs/manual-test-deployment.md for enrollment, tests and troubleshooting.\n'
}
# Sourceable only for unprivileged tests of pure validation functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    trap 'printf "Installer stopped at line %s. Correct the failure and rerun, or use --uninstall. No security bypass is attempted.\n" "$LINENO" >&2' ERR
    trap close_repository_ssh EXIT
    main "$@"
fi
