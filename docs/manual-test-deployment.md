> Historical source-test workflow: new installations are retired. Use [RPM HTTPS enrollment](rpm-deployment.md#client-and-pam). The source installer remains available for uninstall only. Historical SSH examples below are not current enrollment instructions.

# Archived: RollCall source deployment and end-to-end tests (RHEL 8 and 9)

**Scope:** Phase 8/9 source checkout, before RPM packaging; optional PAM integration candidate. Use disposable, isolated test hosts and approved air-gap transfer
procedures. This guide is a proposed test configuration, not an installed
production configuration or a claim of successful live RHEL validation.
Keep SELinux enforcing and the site's cryptographic policy and SSH unchanged. PAM is unchanged unless explicitly testing the Phase 9 opt-in below.
Do not use an existing production Apache server, repository database, or host
credentials belonging to another machine. Phase 10 must still deliver and
validate the supported RPMs, units, Apache and SELinux policy.

## Historical quick start (not supported for new installations)

The temporary [install-test.sh](../scripts/install-test.sh) formerly automated the manual setup in §§2–5. Its current main entry point supports uninstall only. The older installation examples are archival and must not be used with the current source.
It is not the future RPM installer. On any role, when `fapolicyd.service`
is active, it registers the installed reviewed Python modules, CLI wrappers
and (on the server) WSGI entry point in the dedicated trust file
`/etc/fapolicyd/trust.d/rollcall-test-installer` and refreshes the database
before starting RollCall. This uses the documented trust file format
(path, size, SHA-256), not a blanket allow rule. It does nothing when
fapolicyd is inactive, does not install or disable it, and never adopts
pre-existing trust files.

1. On the connected checkout, archive the reviewed revision and record its
   checksum:

   ```bash
   git archive --format=tar.gz --prefix=rollcall-test/ -o rollcall-test.tar.gz HEAD
   sha256sum rollcall-test.tar.gz > rollcall-test.tar.gz.sha256
   ```

   Transfer both files through the approved air-gap procedure. Verify the
   checksum against an independently trusted value, then extract into an
   empty staging directory (not `/opt/rollcall-test`). Review the script
   before executing it as root.

   ```bash
   sha256sum -c rollcall-test.tar.gz.sha256
   tar -xzf rollcall-test.tar.gz
   cd rollcall-test
   sudo bash scripts/install-test.sh
   ```

For repeat installations, supply the settings and routine confirmation on
the command line rather than re-entering them. These examples assume the
required RPMs are already installed, a recovery console is open, the
repository name resolves to one IPv4 address, and the listed endpoint and
SSH host key are appropriate for the isolated test network. Replace the
example DNS name and account with your own.

Combined repository and client, with PAM testing and activation:

```bash
sudo bash scripts/install-test.sh --role both \
    --repository repository.example.test --port 8443 \
    --tls-mode test --ssh-key /etc/ssh/ssh_host_rsa_key \
    --pam-test --activate-pam --yes
```

Remote client, using repository-local sudo enrollment via SSH:

```bash
sudo bash scripts/install-test.sh --client-repository repository.example.test \
    --port 8443 --ssh-user admin --sudo-enrollment \
    --pam-test --activate-pam --yes
```

Use `--enrollment-method direct` (or omit `--sudo-enrollment` in streamlined
mode) for direct authorization. For a server without the client, use
`--role server` and omit the host-key and PAM flags. Supply
`--repository-ip IP` if you want to specify the address explicitly;
otherwise it is derived from the supplied DNS name. Supply
`--baseos-repo ID --appstream-repo ID` for missing prerequisites.
`--yes` acknowledges routine installer confirmations including RPM installation,
initial enrollment and isolated PAM preparation. `--activate-pam` separately
approves appending the optional PAM entries only after reporter readiness,
SELinux label and existing stack validation. These options do not accept SSH
host keys or passwords, skip unknown-outcome enrollment verification, override
saved deployment settings, or bypass any checks. Authentication still takes
place through SSH and sudo. Additional site TLS, CA and manual enrollment
options are listed by `--help`; if an option is omitted, the previous
interactive/default behavior remains.

To remove the temporary test deployment without re-entering its confirmation:

```bash
sudo bash scripts/install-test.sh --uninstall --yes
```

All RPMs remain installed. A new test CA and enrollment are created as before
when the repository is reinstalled; clients must use the current repository CA
and corresponding host IDs.

2. On the repository host, choose **server** (or **both** to report its
   own sessions). Enter the repository's DNS name and IPv4 address; the
   script requires the name to resolve consistently. After any required
   RPMs are installed, the server lists the TCP ports actually labeled
   `http_port_t` by local SELinux policy that have no TCP listener on
   any local interface. Its preferred default is **8443** if listed;
   otherwise it suggests the lowest listed port at or above 1024, or
   the lowest listed port if none are at or above 1024. Select a listed
   port. If no port is available, the installer stops. To supply the
   port without a prompt, use
   `sudo bash scripts/install-test.sh --port 9000` (example). Both client
   and repository must use the same port. Clients do not inspect their
   local listener or SELinux policy to choose the remote port. If required vendor
   RPMs are missing, it asks for approved local BaseOS and AppStream
   repository IDs and confirmation before installing them. It asks
   whether to create a disposable test CA or use an existing site
   certificate/key/CA. It then creates the isolated services, labels and
   configuration and validates the local HTTPS/authority connection.

   **Existing Apache:** explicitly permit a running standard Apache service
   on an isolated test system with:

   ```bash
   sudo bash scripts/install-test.sh --allow-existing-apache --port 8443
   ```

   The installer still checks the selected address and port for collisions
   (including wildcard and potentially dual-stack listeners), verifies
   compatible mod_wsgi, and checks the active SELinux port policy. The
   existing Apache configuration, process, and default service are not
   edited, stopped, restarted, or reloaded. All required RPMs must already
   be installed in this coexistence case. If any are missing, the installer
   prints the required RPMs, the missing RPMs and a copyable `dnf install`
   command. Use the site's approved maintenance and local repository
   process before retrying; the command is not executed automatically. Do not change an
   established listener or its SELinux port label to make room for RollCall.
   The test instance uses the shared vendor module-load files; review
   site-specific module directives for compatibility first. Repeat the
   coexistence flag on any server-side resume while Apache remains active.

   After starting Apache, the installer retries transient connection or gateway
   failures for up to 30 seconds to allow the HTTPS endpoint to initialize.
   It proceeds immediately when the validated challenge response arrives and
   fails immediately on certificate or unexpected response errors.

   In enforcing mode, an SELinux Unix stream permission denial may
   still block the HTTPS check (see §4.3). Stop and inspect that denial;
   the script never installs a broad policy, changes enforcement or
   modifies firewall rules. If necessary, arrange a site-approved
   network ACL as described in §4.4. Do not bypass TLS verification.

3. On each client, with the required vendor RPMs already installed, the
   streamlined invocation is:

   ```bash
   sudo bash scripts/install-test.sh --client-repository repository.example.test
   ```

   Substitute the repository DNS name; the installer resolves the IPv4
   address and uses port 8443 unless you supply `--port PORT`. The explicit
   client option authorizes setup and enrollment on this isolated test
   host. Enter a repository enrollment administrator SSH account when
   prompted (normal SSH password authentication is supported). The
   installer fetches the public CA over verified SSH, automatically chooses
   a compatible existing RSA host key or dedicated RollCall key, runs the
   repository-local enrollment CLI directly as that account, saves the
   host UUID and starts the reporter. Use `--sudo-enrollment` if the
   chosen account requires sudo rather than direct enrollment privileges.
   A short-lived root-controlled SSH connection is reused for CA retrieval
   and enrollment when the account matches. It is closed on exit and
   expires after 60 seconds idle if interrupted. If SSH requests acceptance
   of an unfamiliar host key, verify its fingerprint independently first.
   Passwords are handled by SSH/sudo, never saved by RollCall. Missing
   RPMs, unknown enrollment outcomes, or other exceptions may require
   additional operator input. Successful normal setup needs no manually
   copied CA, digest, public key, or host UUID.

   For custom key selection or manual enrollment, run the original
   interactive installer, choose **client**, and specify the matching
   DNS/IP/port. The default CA retrieval method is SSH: enter a repository
   SSH account (any account that can read its public CA file), verify the
   SSH host key if prompted, and the installer downloads
   `/etc/rollcall-test/ca.pem` and pins the retrieved file's digest locally.
   If SSH cannot be used, select manual transfer and give the independently
   verified CA file path and SHA-256 hash. Existing installed CA data is
   reused only if it matches the stored digest. Choose an existing SSH
   host key or a dedicated test key. The
   script displays the derived machine ID and the fingerprint of the
   verified public key, and stores enrollment information under
   `/var/lib/rollcall-test-install/`. If an existing SSH host key has
   group/other access or is not compatible with RollCall, choose a
   dedicated test key instead; never change the existing key permissions.

4. If using the full interactive installer rather than the streamlined
   client command, choose how to enroll the host:

   - **Combined server/client:** confirm the local enrollment prompt. The
     installer uses the protected local admin CLI, saves the assigned UUID
     and starts the reporter in the same run.
   - **Remote client:** confirm the SSH enrollment prompt if you have
     independently verified the client identity and the repository SSH
     host key. Enter the repository administrator SSH account and select
     `sudo` (default) or `direct`. SSH and sudo can prompt normally for
     passwords in the terminal; neither direct root SSH nor passwordless
     sudo is required. If SSH asks to trust an unfamiliar repository host
     key, compare its fingerprint with an independently verified copy
     before accepting. The installer runs SSH as local root and uses its
     existing SSH configuration/credentials (or available agent).
     For direct enrollment without sudo, the repository account must be
     root or a member of both `rollcall-test-enrollment` and
     `rollcall-test-local` (start a new SSH login after group changes).
     `rollcall-test-admins` is the separate session-administration role.
     An account authorized through ordinary sudo may use the default
     `sudo` selection instead. The installer does not change SSH
     configuration, sudo rules or group membership.

     To retain noninteractive SSH and sudo for an already configured
     administrator account, pass `--batch-enrollment` to the interactive
     installer. This requires a preverified SSH host key in known_hosts,
     existing noninteractive SSH authentication and, if selecting sudo,
     permission to run the repository CLI via `sudo -n`. The enrollment
     operation times out after five minutes in interactive mode or 75
     seconds in batch mode. `--batch-enrollment` also selects batch SSH for CA retrieval. The installer does not capture authentication
     passwords or save a terminal transcript. Only the client's public key
     is passed to the repository and decoded into a temporary private file,
     removed when the remote command exits. Enrollment happens through
     the same protected repository-local admin interface, not HTTPS.
     The UUID is saved and the reporter starts in the same run.
     On an updated repository, a fresh client reinstall using the same machine
     derivative and enabled trusted SSH host key automatically receives its
     existing UUID; no manual unenrollment or UUID entry is needed. The
     repository does not change its existing enrollment or approve a new boot.
     Disabled/revoked credentials, conflicting identities, a changed key, and
     an untrusted legacy binding still require local administrator resolution.
     A dedicated key that was removed and regenerated during reinstall is a
     changed key; recover the original securely or perform authorized rotation.
     To test reuse, leave the repository database intact between the client's
     first enrollment and uninstall/reinstall, and use an unchanged key and
     machine identity. Compare the UUIDs and verify the reporter works.
     The repository service must run the updated enrollment implementation.
   - **Manual:** decline automatic enrollment and press Enter at the UUID
     prompt to pause without starting the reporter. The installer prints
     a complete command with the actual derivative, hostname, key kind and
     a derivative-named destination file. Independently verify the client and
     transfer only its public `enrollment.pub` to that destination on the
     repository (no transfer is needed on a combined host). Run the
     displayed command on the repository. For example:

     ```bash
     sudo /opt/rollcall-test/bin/rollcall-admin enroll \
       --machine-derivative DERIVED_MACHINE_ID \
       --public-key /path/to/verified-client.pub --kind ssh_host \
       --hostname CLIENT_NAME --reason "Initial host enrollment" --json
     ```

   Routine enrollment defaults the audit reason to "Initial host enrollment";
   supply `--reason` to override it. Duplicate-machine enrollment and other
   privileged changes still require an explicit reason. If automatic enrollment
   fails or the result is uncertain, check repository state before retrying:
   the installer records the attempt and will not automatically repeat it.
   It displays manual enrollment instructions only after automatic enrollment
   is declined or fails. If no enrollment occurred, rerun the installer and
   confirm that you verified the previous attempt did not create a host, or
   use the manual command. If enrollment did occur, use the existing assigned
   UUID (see §5.2). The printed manual command supplies a routine reason for
   compatibility with older repository installations.

5. For manual enrollment (or recovery of a committed enrollment), rerun
   `sudo bash scripts/install-test.sh` on the client or combined host
   using the same reviewed archive. The saved choices are reused
   (including the port; repeat the coexistence flag on a combined host if
   applicable). Enter the assigned UUID to start the reporter. Successful
   automatic enrollment does not require a second installer run.
   On the repository check:

   ```bash
   sudo /opt/rollcall-test/bin/rollcall-admin hosts --all --verbose
   sudo /opt/rollcall-test/bin/rollcall-admin list --all --verbose
   ```

   Proceed to §6 after a successful complete inventory is acknowledged.
   The services are started but not enabled for automatic boot startup;
   follow the explicit reboot test instructions when needed.

### Phase 9 — optional PAM login-notification testing

On a disposable RHEL 8.10 or RHEL 9 client (or combined repository/client),
use the reviewed current source. Keep an independent root console or recovery
session available throughout the test. Normal installation still does **not**
modify PAM. To test login notifications, use:

```bash
sudo bash scripts/install-test.sh --pam-test
```

For a remote client, the streamlined enrollment workflow is unchanged:

```bash
sudo bash scripts/install-test.sh --client-repository repository.example.test --pam-test
```

Add `--port PORT` if needed. Uninstall an earlier source-test deployment before
installing this revision (source integrity is pinned; RPMs remain installed).
The opt-in adds vendor gcc, make and pam-devel, and gtk3 only when a supported
graphical service exists. Existing active Apache still prevents an automatic
RPM transaction. The installer detects existing login, sshd, gdm-password
and xrdp-sesman (or xrdp if xrdp-sesman is absent) service files; it never
creates missing PAM service files or changes shared authselect stacks.
Review the listed service stacks and confirm only if the proposed optional
session entry is after normal session initialization including pam_systemd.
The installer retains original copies under /var/lib/rollcall-test-install,
installs the distinctly named pam_rollcall_test.so in the vendor PAM library
directory, a terminal profile fragment in /etc/profile.d/rollcall-test.sh,
and (if applicable) /etc/xdg/autostart/rollcall-test.desktop. The module and
hooks are registered with active fapolicyd alongside the launchers. The
installer installs a priority-400 CIL module named `rollcall_test_pam`
and persistent file contexts for only
`/run/rollcall-test/pam-hint.sock` and
`/run/rollcall-test/pam-login.sock` (the SELinux context expressions use
the RHEL policy's equivalent `/var/run` paths). The module permits the selected SSH (`sshd_t`) and GDM (`xdm_t`) domains to write socket files of type `rollcall_test_pam_socket_t` and permits their observed Unix datagram `sendto` toward `unconfined_service_t`. For selected SSH and GDM stacks it additionally permits unix_stream_socket connectto to unconfined_service_t; SSH was denied on a client-only host even with the correct socket labels, and adding the rule restored SSH notices. The equivalent GDM rule covers the same PAM login socket. The console domain local_login_t receives the three equivalent socket permissions when login is selected, confirmed on a RHEL 8 combined host. No signull permission is granted. These peer-domain permissions are broader than a single RollCall socket; the installer explicitly discloses them during isolated-host preparation and production must use a dedicated reporter domain or equivalent socket confinement.
The opt-in reporter unit applies these labels to its freshly bound
sockets on every startup, including restart; no manual chcon is needed.
Other socket labels, enforcement, booleans and SSH configuration are
unchanged. No speculative permissions for XRDP domains are included.
After enrollment, reporter listener readiness and verification of both
private socket labels, a separate confirmation
enables the entries. There is no restart of SSH, GDM or XRDP. A declined
activation or paused enrollment leaves stacks untouched. Rerun the same
installer to resume.

Repeat the following on each RHEL version, with another test client or
repository reporting known sessions for the same user. Keep identifiers and
session contents on the air-gapped hosts.

| Test | Action | Expected |
|---|---|---|
| Terminal SSH | Log in interactively over SSH with a PTY | Own known sessions or explicit unavailable notice; normal prompt |
| Console | Log in at a text console | Same as SSH; no repeated notice in a subshell |
| Noninteractive | Run `ssh HOST true`, SCP and SFTP | No RollCall output or corrupted transfers |
| GDM | Fresh graphical login (Wayland and X11 if available) | Own-session dialog, nonmodal by default; desktop usable |
| XRDP | Fresh login; disconnect/reconnect to same desktop | Own-session dialog on new login, no repeated consumed notice on reconnect |
| Isolation | Log in as a second user; use same user on separate hosts | Only exact matching username/UID sessions, no other user's records |
| Failure | Stop test reporter, try each login/logout, then restart | Normal login/logout still works, unavailable or no notice; no false termination |
| Timing | Compare several fresh logins with/without reporter, including an unavailable repository | Default RollCall terminal active-wait budget 2 s; no wait for GUI dismissal |
| Modality | Set `dialog_modal = true` in the installed client INI; restart test reporter, fresh GUI login | Modal hint without blocking PAM or desktop startup |
| Cleanup | Restore modality false; run `--uninstall` | Original PAM behavior; module, hooks and installer trust removed; all RPMs retained |

Check service and listener readiness before logging in:

```bash
sudo systemctl status rollcall-test-client.service
sudo ls -lZ /run/rollcall-test/pam-{hint,login,notice}.sock
sudo semodule -lfull | grep rollcall_test_pam
sudo journalctl -u rollcall-test-client.service -b --no-pager
```

The hint and login sockets should be labeled
`rollcall_test_pam_socket_t`; the user-side notice socket is unchanged.
Repeat the label check and a fresh SSH login after
`sudo systemctl restart rollcall-test-client.service`. The earlier manual
CIL module and chcon fix were confirmed to permit the SSH login notice;
the automatic install and restart path still needs live validation on both
RHEL releases.

For a missing graphical dialog after a fresh login, inspect the fixed
launcher and reporter diagnostics:

```bash
sudo journalctl -t rollcall-graphical --since "3 minutes ago" -o cat
sudo journalctl -u rollcall-test-client.service --since "3 minutes ago" -o cat | grep -E 'PAM notice:|PAM graphical'
```

Within 60 seconds of a fresh desktop login, the graphical user may also
run `/opt/rollcall-test/bin/graphical-notice --diagnostics` to print fixed
stages (the token is one-use, so a previously successful claim will not
repeat). Report only these fixed messages.

For failure after a fresh login, inspect local SELinux denials with
`sudo ausearch -m AVC,USER_AVC -ts recent` and, if applicable, the local
fapolicyd audit log. Do not disable enforcement or install broad allow rules.
Record the OS release, login type, whether the notice appeared, whether
login succeeded, approximate additional delay, and whether there is a
RollCall-related denial (source/target **types** and denied permission only).
Do not export session lists, tokens, UID, username, IP, audit paths or
unredacted logs. A missing graphical dialog **is** a delivery test failure:
GNOME's shared user manager may not inherit the PAM token or belong to the
new session; XRDP may establish its session type after PAM. A no-session
graphical claimant can redeem only with verified user-manager ownership, a
stable uniquely matching graphical session for its UID and the original
one-use token. Multiple graphical sessions of the same UID or a changed
association refuse the fallback, while separate users with unique GUI
sessions should each receive their own notice. Do not weaken identity
checks or use a different session as a fallback. If confirmation
is needed, report these minimal outcomes rather than a wall of JSON.

### Resume and uninstall

Rerunning the installer with the **same source, role and port** resumes completed
steps, reuses the test CA and configuration, and refuses to overwrite
differing files. An older installation with no saved port retains its
legacy port 443; do not silently change the signed audience. To change a
saved port, uninstall and redeploy all affected test hosts coherently. If it finds pre-existing test paths, accounts or service
names before creating its ownership marker, it stops rather than adopting
an earlier installation. A failed or interrupted identity/SELinux creation
whose ownership cannot be confirmed also stops for manual review. Do not
delete the marker to bypass such a guard. If an earlier repository
installation used the earlier guarded `/etc/httpd/conf.d/rollcall-test.conf`
or original standalone config, run the **current** installer with
`--uninstall` before redeploying. It automatically selects the earlier
or current Apache layout from installer state, archives the corresponding
test configuration, and leaves unrelated Apache files untouched. No older
script or source archive is necessary.

When done, first stop/uninstall clients, then the repository (or a combined
host in one operation). Run from the current extracted source (either layout is supported):

```bash
sudo bash scripts/install-test.sh --uninstall
```

For an opt-in PAM deployment, uninstall first removes its exact optional service entries, preserving later unrelated site edits, and archives its recorded module and hooks. If a managed entry was modified or manually added elsewhere, remove that test entry and rerun uninstall before the module is removed. Original service files are retained in the private archive for recovery.

**No RPMs are uninstalled** — neither pre-existing packages nor packages
installed by this test utility. Uninstall stops the installer-owned test
services, archives test files, database, configuration, keys and logs in
a root-only `/root/rollcall-test-uninstalled.*` directory, and removes
the recorded test identities and the following test security customizations:

- The unchanged installer-managed `/etc/fapolicyd/trust.d/rollcall-test-installer`.
- The earlier manually created `/etc/fapolicyd/trust.d/rollcall-test` (archived
  if it contains only RollCall test application trust entries).
- The exact RollCall test SELinux file-context expressions with their
  expected types, including matching legacy manual rules.
- The earlier `local_rollcall_test` SELinux module and the source-test `rollcall_test_pam` module (including the manually installed SSH diagnostic version), at priority 400 only. The two exact PAM file contexts are removed before the PAM module.

The active fapolicyd trust database is refreshed after trust removal.
Mixed legacy trust files, externally modified installer-managed trust files,
differing SELinux contexts, and unrelated site policy are preserved.
Uninstall does not remove site SSH keys, site certificates at their original paths,
system Apache configuration, existing users/groups, or site packages.
Manually added firewall rules and any external site policy changes must
be reverted separately. Keep the private archive or dispose of it through
the site's approved procedure. A manually deployed installation without
the installer's marker must use §8 instead.

The remaining manual steps are retained for detailed troubleshooting or
for an administrator who wants to configure the test environment by hand.
**Do not run both installation methods on the same host.** The end-to-end
tests use the same service names and paths with either method.

## 1. Test layout and conventions

One repository server and two clients are ideal; two machines suffice by also
running the client on the repository host. Run the full client tests on each
target, and repeat the repository setup and smoke tests with the roles reversed
on fresh test instances/snapshots to verify both server runtime combinations.

| Run | Repository host | Participating hosts |
|---|---|---|
| A | RHEL 9 (Python 3.9) | RHEL 8.10 (Python 3.12) and RHEL 9 |
| B | RHEL 8.10 (Python 3.12) | RHEL 9 and RHEL 8.10 |

Record the actual RHEL minor version, architecture and package versions. Both
clients can report to either repository; use one repository at a time. If
only two VMs are available, the repository can report its own sessions: its
reporter runs as root, separately from the unprivileged central and proxy
processes. No additional server listener is needed for co-location.

Examples assume an IPv4 test network, the repository HTTPS DNS name
`repository.example.test` and TCP 8443 (the configurable default). **Replace these examples
with actual site-approved values**, not necessarily Internet-resolvable
names. All hosts must resolve the same repository name to the test IP and have
reasonably synchronized clocks. Set the name to lower case and use the
same port on every client and repository. The exact URL
without a trailing slash is the signed audience. Commands marked **root**
run in a trusted root shell (for example via `sudo -i` on the indicated
test host); user CLI tests run as the actual test user **without sudo**.

Test paths are deliberately separate from future RPM defaults:

| Purpose | Test path / name |
|---|---|
| Reviewed source | `/opt/rollcall-test/src` |
| Convenience commands | `/opt/rollcall-test/bin/rollcall` (all hosts), `/opt/rollcall-test/bin/rollcall-admin` (repository only) |
| Configuration and client CA | `/etc/rollcall-test/` |
| Repository DB | `/var/lib/rollcall-test/rollcall.sqlite3` |
| Local sockets | `/run/rollcall-test/{https-proxy,admin,query}.sock` |
| Services | `rollcall-test-server.service`, `rollcall-test-httpd.service`, `rollcall-test-client.service` |
| Socket units | `rollcall-test-proxy.socket`, `rollcall-test-admin.socket` |

**Stop** if these names already belong to another deployment, a required
package is absent from the approved mirror, an expected security check fails,
or the setup would affect a non-test workload. Do not blindly overwrite
existing files or remove another deployment's sockets. Take VM snapshots
before proceeding. For boot tests use the hypervisor/console as an independent
management channel so that losing a test SSH session is not a problem.

## 2. All hosts: prerequisites and reviewed source

### 2.1 Vendor software

On each host, inspect:

```bash
cat /etc/redhat-release
uname -m
getenforce
update-crypto-policies --show
timedatectl
dnf repolist --enabled
```

Use the approved, air-gapped BaseOS and AppStream mirror (with the site's
additional approved repository if required). For example, replace the two
repository IDs below with local mirror IDs. Keep package signature checks
enabled; review the transaction before accepting. No Internet downloads or
PyPI packages are required.

**All hosts, root:**

```bash
BASEOS_ID='replace-with-local-baseos-id'
APPSTREAM_ID='replace-with-local-appstream-id'
DNF=(dnf --disablerepo='*' --enablerepo="$BASEOS_ID" --enablerepo="$APPSTREAM_ID")

. /etc/os-release
case "$VERSION_ID" in
  8.10) PY=/usr/bin/python3.12
        PY_RPM=python3.12
        CRYPTO_RPM=python3.12-cryptography
        WSGI_RPM=python3.12-mod_wsgi ;;
  9|9.*) PY=/usr/bin/python3.9
        PY_RPM=python3
        CRYPTO_RPM=python3-cryptography
        WSGI_RPM=python3-mod_wsgi ;;
  *) echo 'Unsupported test baseline; stop'; exit 1 ;;
esac

"${DNF[@]}" install "$PY_RPM" "$CRYPTO_RPM" systemd-libs iproute \
  openssl curl openssh-clients policycoreutils-python-utils
rpm -q "$PY_RPM" "$CRYPTO_RPM" systemd-libs iproute selinux-policy-targeted
"$PY" --version
"$PY" -c 'import cryptography, sqlite3, ssl, ctypes; print("cryptography", cryptography.__version__); print("SQLite", sqlite3.sqlite_version); print(ssl.OPENSSL_VERSION); ctypes.CDLL("libsystemd.so.0"); assert sqlite3.sqlite_version_info >= (3,24,0)'
```

RHEL 9's `python3` RPM supplies the Python 3.9 baseline; do not substitute
the system `python` or `platform-python`. Red Hat's versioned RPMs provide
the approved crypto and mod_wsgi combinations. Keep the distribution's
backported updates and crypto policy. Do not use `pip install`, change
alternatives, disable FIPS or weaken minimum key sizes if an import or signing
operation fails. Record the failure and the installed RPM NEVRAs instead.

Repository only, additional packages (run in the same root shell).
If an existing Apache workload is active, check RPMs first and arrange
any necessary package installation through approved maintenance; do not
run a package transaction against an active Apache workload for this test:

```bash
# Check for a conflicting installed mod_wsgi or existing Apache workload first.
rpm -qa | grep -E '(^|-)mod_wsgi' || :
systemctl is-active httpd.service || :
ss -ltn
"${DNF[@]}" install httpd mod_ssl "$WSGI_RPM" audit mailcap
rpm -q httpd mod_ssl "$WSGI_RPM" mailcap selinux-policy-targeted
test -r /etc/mime.types
rpm -ql "$WSGI_RPM" | grep -E 'conf(\.modules)?\.d|mod_wsgi\.so'
```

Only one version of mod_wsgi can be loaded in this Apache installation.
Stop rather than replacing another workload's module. Clients do not need
Apache, mod_ssl or mod_wsgi. GDM, XRDP, SSH and console functionality are
existing OS test prerequisites; this guide does not install or reconfigure
any of those authentication services.

### 2.2 Source transfer and root-protected installation

On a connected, trusted Git checkout of RollCall, select the reviewed Phase 8
implementation or the PR revision including this guide. Record the exact
commit and create a source archive; no build, git metadata, credentials or
database need be transferred:

```bash
git rev-parse HEAD
git archive --format=tar.gz --prefix=rollcall-test/ -o rollcall-test.tar.gz HEAD
sha256sum rollcall-test.tar.gz > rollcall-test.tar.gz.sha256
```

Transfer that archive and authenticated checksum through the approved air-gap
procedure. Verify the checksum against the separately trusted value on every
test host, then as root (from the transfer directory):

```bash
sha256sum -c rollcall-test.tar.gz.sha256
# Run once per fresh host, including a co-located repository/client.
for path in /opt/rollcall-test /etc/rollcall-test /run/rollcall-test \
  /etc/tmpfiles.d/rollcall-test.conf /var/lib/rollcall-test \
  /run/rollcall-test-httpd /etc/tmpfiles.d/rollcall-test-httpd.conf \
  /etc/httpd/conf.d/rollcall-test.conf /etc/httpd/conf/rollcall-test.conf \
  /etc/pki/tls/certs/rollcall-test.crt /etc/pki/tls/private/rollcall-test.key \
  /var/log/httpd/rollcall-test-error.log /var/log/httpd/rollcall-test-access.log \
  /etc/systemd/system/rollcall-test-{client.service,server.service,httpd.service,proxy.socket,admin.socket}
do
  if test -e "$path" || test -L "$path"; then
    echo "Existing test path: $path; stop"
    exit 1
  fi
done
tar -tzf rollcall-test.tar.gz | head -20
# Extract only the reviewed git archive, whose paths start with rollcall-test/.
umask 022
tar --no-same-owner --no-same-permissions -xzf rollcall-test.tar.gz -C /opt
chown -R root:root /opt/rollcall-test
chmod -R go-w /opt/rollcall-test
test -d /opt/rollcall-test/src/rollcall || exit 1
find /opt/rollcall-test -type l -print  # expect no symlinks
install -d -o root -g root -m 0755 /opt/rollcall-test/bin /etc/rollcall-test
```

Do not run privileged Python from a user-writable checkout/current directory.
Use the protected source tree and explicitly selected interpreter. Install
the user CLI wrapper on all hosts; install the administrative wrapper only
on the repository (server or combined host). Repeat the `PY` selection above
if the root shell was closed.

```bash
cat > /opt/rollcall-test/bin/rollcall <<WRAPPER
#!/bin/sh
cd /opt/rollcall-test || exit 1
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONPATH=/opt/rollcall-test/src PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 $PY -m rollcall.client.cli --socket /run/rollcall-test/query.sock "\$@"
WRAPPER
chmod 0755 /opt/rollcall-test/bin/rollcall
/opt/rollcall-test/bin/rollcall --version
```

**Repository host only:**

```bash
cat > /opt/rollcall-test/bin/rollcall-admin <<WRAPPER
#!/bin/sh
cd /opt/rollcall-test || exit 1
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONPATH=/opt/rollcall-test/src PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 $PY -m rollcall.server.admin_cli --socket /run/rollcall-test/admin.sock "\$@"
WRAPPER
chmod 0755 /opt/rollcall-test/bin/rollcall-admin
/opt/rollcall-test/bin/rollcall-admin --help
```

The admin wrapper is not installed on a client-only host. Rerunning the
current test installer on an earlier client-only deployment removes the
unchanged legacy wrapper and its installer-managed fapolicyd trust entry.
The source tree still contains all components for test convenience, not the
eventual separately installable RPM layout.

Create the shared root-owned runtime directory via a test-specific tmpfiles
entry so it exists after a reboot on both RHEL releases. Do not have the two
services independently remove the same runtime directory.

```bash
cat > /etc/tmpfiles.d/rollcall-test.conf <<'CONF'
d /run/rollcall-test 0755 root root -
CONF
systemd-tmpfiles --create /etc/tmpfiles.d/rollcall-test.conf
ls -ldZ /run/rollcall-test /opt/rollcall-test /etc/rollcall-test
```

## 3. Repository host only: central authority

### 3.1 Separate service and role identities

As root, on the isolated repository only, first verify that none of the
following test names is already in use with `getent passwd` and `getent group`.
If there is a collision, stop. Create new system identities (no login),
a connection-access group, and three independent application roles:

```bash
groupadd -r rollcall-test-svc
useradd -r -g rollcall-test-svc -M -s /sbin/nologin rollcall-test-svc
groupadd -r rollcall-test-proxy
useradd -r -g rollcall-test-proxy -M -s /sbin/nologin rollcall-test-proxy
groupadd -r rollcall-test-local
groupadd -r rollcall-test-auditors
groupadd -r rollcall-test-admins
groupadd -r rollcall-test-enrollment
id rollcall-test-svc
id rollcall-test-proxy
```

The proxy is **not** in the local socket-access group or any application
role. The database directory must exist, be owned by the central service UID,
and have no group/other permissions. Never edit its SQLite tables directly.

```bash
test ! -e /var/lib/rollcall-test || { echo 'Existing data; stop'; exit 1; }
install -d -o rollcall-test-svc -g rollcall-test-svc -m 0700 /var/lib/rollcall-test
cat > /etc/rollcall-test/server.conf <<'CONF'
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
chown root:rollcall-test-svc /etc/rollcall-test/server.conf
chmod 0640 /etc/rollcall-test/server.conf
```

Root can perform repository-local administration without additional groups.
For later role tests grant only the required role to a pre-existing,
disposable test account on the repository. The ordinary user need not have
a repository account to read their own records from an enrolled host.
See §6.2 before changing memberships.

### 3.2 Two root-created socket units, one unprivileged authority

Set repository-specific values in the root shell; check DNS and local
address before proceeding. All clients use the exact same `ORIGIN`.

```bash
REPO_DNS='repository.example.test'  # replace, lower case, certificate SAN
REPO_IP='192.0.2.10'               # replace, actual test IPv4 address
REPO_PORT=8443                 # replace with the selected repository port
ORIGIN="https://$REPO_DNS"
if [[ $REPO_PORT != 443 ]]; then ORIGIN+=":$REPO_PORT"; fi
getent ahostsv4 "$REPO_DNS"
ip -4 address show
PROXY_UID=$(id -u rollcall-test-proxy)
```

The central service intentionally rejects root execution and requires
**both** named socket descriptors (`proxy`, `local`). They are distinct
filesystem sockets created by PID 1 with different access groups. Do not
start the authority using a bare `python -m ...service` command.

```bash
cat > /etc/systemd/system/rollcall-test-proxy.socket <<'UNIT'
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

cat > /etc/systemd/system/rollcall-test-admin.socket <<'UNIT'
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

cat > /etc/systemd/system/rollcall-test-server.service <<UNIT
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
chmod 0644 /etc/systemd/system/rollcall-test-{proxy.socket,admin.socket,server.service}
restorecon -v /etc/systemd/system/rollcall-test-{proxy.socket,admin.socket,server.service}
systemd-analyze verify /etc/systemd/system/rollcall-test-{proxy.socket,admin.socket,server.service}
systemctl daemon-reload
systemctl start rollcall-test-proxy.socket rollcall-test-admin.socket
systemctl start rollcall-test-server.service
systemctl status --no-pager rollcall-test-server.service
ls -lZ /run/rollcall-test/
stat -c '%U %G %a %n' /run/rollcall-test/*.sock
```

Expect root-owned 0660 sockets, one group per socket; the central process
runs as `rollcall-test-svc`. Verify the proxy cannot read the database or
connect to the administrative socket by DAC:

```bash
runuser -u rollcall-test-proxy -- test -r /var/lib/rollcall-test/rollcall.sqlite3
echo "proxy database read check exit (expect 1): $?"
runuser -u rollcall-test-proxy -- test -w /run/rollcall-test/admin.sock
echo "proxy admin socket write check exit (expect 1): $?"
/opt/rollcall-test/bin/rollcall-admin hosts --all
```

Expect a successful local query (initially no visible hosts/coverage
incomplete), not a transport error. The DB is initialized by the authority.
If local access fails, check `journalctl -u rollcall-test-server.service -b -n 30`,
socket descriptor names/ownership, config, and SELinux before attempting HTTPS.
Do not loosen permissions or run the authority as root.

## 4. Repository host: TLS, Apache and SELinux

### 4.1 Test certificate

Prefer the site's approved internal CA: install a server certificate with a
DNS SAN matching `REPO_DNS` and its required chain in
`/etc/pki/tls/certs/rollcall-test.crt`, corresponding private key in
`/etc/pki/tls/private/rollcall-test.key`, and independently distribute the
trusted CA chain as `/etc/rollcall-test/ca.pem`. The certificate/key/CA must
comply with site cryptographic policy; root owns the files and private key
mode is 0600. Do not add the test CA to system-wide trust.

If approved for disposable test VMs, generate a separate short-lived test
CA and RSA-3072 leaf on the repository, **once**, in a fresh root-only
directory. Do not reuse it for production. The commands use OpenSSL's
supported certificate extensions and SHA-256, not insecure verification
overrides. If the site requires a managed CA, skip these commands.

```bash
test ! -e /root/rollcall-test-pki || { echo 'Existing PKI; stop'; exit 1; }
install -d -m 0700 /root/rollcall-test-pki
(
  set -e
  umask 077
  cd /root/rollcall-test-pki
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 30 \
    -subj '/CN=RollCall isolated test CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout ca.key -out ca.pem
  openssl req -new -newkey rsa:3072 -nodes -sha256 \
    -subj "/CN=$REPO_DNS" -keyout server.key -out server.csr
  cat > server.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$REPO_DNS
EXT
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 14 -sha256 -extfile server.ext -out server.crt
  openssl verify -CAfile ca.pem -purpose sslserver -verify_hostname "$REPO_DNS" server.crt
  install -o root -g root -m 0644 server.crt /etc/pki/tls/certs/rollcall-test.crt
  install -o root -g root -m 0600 server.key /etc/pki/tls/private/rollcall-test.key
  install -o root -g root -m 0644 ca.pem /etc/rollcall-test/ca.pem
)
restorecon -v /etc/pki/tls/certs/rollcall-test.crt \
  /etc/pki/tls/private/rollcall-test.key /etc/rollcall-test/ca.pem
```

Keep the CA private key and leaf private key on the repository only.
Transfer just the public CA file to clients via the trusted channel;
verify its SHA-256 fingerprint out of band. A wrong CA/hostname is a
failure, never a reason to use `curl -k`.

### 4.2 Test-only Apache configuration

Use the vendor modules (only the matched mod_wsgi), not the installed
default virtual hosts. The test Apache instance listens **only** on the
designated address and selected HTTPS port (default 8443), uses a different
PID/runtime directory and logs, and does not edit or enable `httpd.service`.
Check the selected endpoint with `ss -H -ltn "sport = :$REPO_PORT"`, including
wildcard/dual-stack listeners. An established Apache service may coexist on
a different nonconflicting endpoint if its compatible vendor modules are
already installed and its configuration is left unchanged. Do not stop,
reload or restart another Apache service to make room. The dedicated
configuration is stored at `/etc/httpd/conf/rollcall-test.conf`, outside
the standard Apache conf.d include directory. Only the dedicated service
and its diagnostic commands load it with `-f`. No conditional defines are
needed. Do not copy or append these standalone settings into the default
virtual host configuration.

```bash
install -d -o root -g root -m 0755 /opt/rollcall-test/wsgi /opt/rollcall-test/empty-www
cat > /opt/rollcall-test/wsgi/rollcall.wsgi <<'PYTHON'
from rollcall.server.wsgi import create_application
application = create_application("/run/rollcall-test/https-proxy.sock", listener_uid=0)
PYTHON
chmod 0644 /opt/rollcall-test/wsgi/rollcall.wsgi

cat > /etc/httpd/conf/rollcall-test.conf <<CONF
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
chmod 0644 /etc/httpd/conf/rollcall-test.conf
restorecon -v /etc/httpd/conf/rollcall-test.conf
```

The proxy service account has no login home directory; the
`home=/opt/rollcall-test` WSGI daemon option explicitly sets its initial
working directory to the root-owned, read-only application tree.

The explicit `TypesConfig /etc/mime.types` directive uses the MIME
table provided by the distribution mailcap package instead of the Apache
upstream relative default `conf/mime.types`. The isolated configuration
does not load the standard httpd.conf.

Use a stricter site TLS protocol restriction if applicable; never broaden
site crypto policy. The module files loaded from `conf.modules.d` must
include exactly one matching `wsgi_module`, `ssl_module`,
`reqtimeout_module`, and one MPM. Check the installed vendor RPM file list
if the module load location differs; include only the vendor module-load
file, not the default `conf.d/ssl.conf` or other virtual hosts. The sample
limits are initial isolated-test values; installed versions and exact
timeout behavior remain validation targets. If a vendor Apache/mod_wsgi
directive is rejected, record the RPM versions and error rather than
removing deadlines or using embedded/Python HTTP serving.

### 4.3 SELinux checkpoint (enforcing)

Use persistent narrow file contexts for root-owned read-only test code, the
Apache runtime, and the **proxy socket only**. Test configuration, repository
data, private keys, and the admin socket are not Apache content. On an
unmodified site policy the labels below are a starting point, **not proof
that the cross-domain connecting socket permission is present**.

Inspect local context customizations before adding rules; stop if a matching
rule is owned by another workload. On RHEL, `/run` and `/var/run` are
equivalent for file-context matching; if `semanage` reports an equivalency
substitution, use the suggested canonical prefix instead and record the
actual expression for rollback.

```bash
getenforce   # must be Enforcing
semanage fcontext -l -C
semanage fcontext -a -t httpd_sys_content_t '/opt/rollcall-test(/.*)?'
semanage fcontext -a -t httpd_var_run_t '/var/run/rollcall-test-httpd(/.*)?'
semanage fcontext -a -t httpd_var_run_t '/var/run/rollcall-test/https-proxy\.sock'
restorecon -Rv /opt/rollcall-test
restorecon -v /run/rollcall-test/https-proxy.sock
ls -lZ /run/rollcall-test/
matchpathcon -V /run/rollcall-test/https-proxy.sock
# The admin.sock and database must not receive the Apache content/socket type.
```

TCP 8443 is normally included in RHEL's Apache `http_port_t` policy.
Check `semanage port -l | grep '^http_port_t'` for the selected TCP port,
including ranges, on the actual repository host. If it is not authorized,
select an already-authorized port or ask the site SELinux administrator
to review the requested port. The installer does not change port labels;
do not relabel another service's port. Leave all existing SELinux booleans and enforcement unchanged.
Systemd creates the listeners; an AVC on the Unix stream `connectto`
permission can be distinct from a filesystem `sock_file` denial.

Create the runtime directory explicitly before any Apache configuration
check, and make it available after reboot with a server-only tmpfiles
entry. Preserve it after a failed start or stop for diagnostics. The
socket label is verified during startup and reapplied if needed after
socket recreation.

```bash
cat > /etc/tmpfiles.d/rollcall-test-httpd.conf <<'CONF'
d /run/rollcall-test-httpd 0755 root root -
CONF
chmod 0644 /etc/tmpfiles.d/rollcall-test-httpd.conf
systemd-tmpfiles --create /etc/tmpfiles.d/rollcall-test-httpd.conf
restorecon -R /run/rollcall-test-httpd
ls -ldZ /run/rollcall-test-httpd

cat > /etc/systemd/system/rollcall-test-httpd.service <<'UNIT'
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
chmod 0644 /etc/systemd/system/rollcall-test-httpd.service
restorecon -v /etc/systemd/system/rollcall-test-httpd.service
systemd-analyze verify /etc/systemd/system/rollcall-test-httpd.service
systemctl daemon-reload
systemctl start rollcall-test-httpd.service
systemctl status --no-pager rollcall-test-httpd.service
/usr/sbin/httpd -M -f /etc/httpd/conf/rollcall-test.conf | grep -E 'mpm_|wsgi|ssl|reqtimeout'
ss -ltnp
ps -eZ | grep -E 'httpd|rollcall|wsgi'
```

Expect the selected HTTPS port only on the designated address for this test service; no new
plaintext/TCP repository listener. Confirm Apache is in its normal
SELinux HTTP domain and the WSGI daemon runs with
`rollcall-test-proxy` UID (check `ps -eo user,pid,args` locally). Use
the proxy and admin group checks above if there is any doubt.

If the dedicated runtime directory is missing, verify the test tmpfiles
entry and recreate it using the above `systemd-tmpfiles --create` command.
Inspect `journalctl -u rollcall-test-httpd.service -b` for a failed
startup or dependency before retrying. A directory's existence alone does
not prove Apache started successfully.

If Apache starts but forwarding fails, reproduce just the harmless
malformed challenge test in §4.5 and inspect locally:

```bash
journalctl -u rollcall-test-httpd.service -u rollcall-test-server.service -b -n 30
tail -30 /var/log/httpd/rollcall-test-error.log
ausearch -m AVC,USER_AVC -ts recent
ls -lZ /run/rollcall-test/ /opt/rollcall-test/wsgi/ /run/rollcall-test-httpd/
```

Correct actual label/DAC/configuration problems first. A remaining
`connectto` denial from the HTTP domain to the systemd-created stream
may require a narrowly reviewed site-specific SELinux policy; the exact
packaged policy is not implemented in this phase. If so, **stop the
HTTPS tests at this checkpoint** and report the AVC class/permission,
source/target SELinux *types*, endpoint alias (proxy/admin) and RPM versions
without raw paths or host identifiers. Do not set permissive mode, enable
broad HTTP network-connect booleans, relabel the admin socket/database,
or blindly install an `audit2allow` module. Merely having an
`httpd_var_run_t` pathname does not prove a socket's peer security
context is authorized. It is preferable to resolve a blocked connection
with the actual RHEL policy evidence before proceeding. Record a blocked
test as BLOCKED, not a passing test.

### 4.4 Firewall / connectivity

Only the repository must accept test HTTPS. If the site's approved network
policy already permits the dedicated test segment, no change is needed.
Otherwise have the administrator explicitly allow the test client's source
address(es) in the correct active firewalld zone. Example runtime-only
source-scoped rule (replace zone, subnet/address and repository IPv4;
record whether the rule already existed). Do not apply on production,
enable a second public listener or change SSH/firewall defaults.

```bash
firewall-cmd --get-active-zones
ZONE='replace-with-test-interface-zone'
CLIENT_CIDR='192.0.2.0/24'  # replace; prefer exact /32 per client where practical
RULE="rule family=ipv4 source address=$CLIENT_CIDR destination address=$REPO_IP port port=$REPO_PORT protocol=tcp accept"
firewall-cmd --zone="$ZONE" --query-rich-rule="$RULE"
# Only if absent and explicitly approved:
firewall-cmd --zone="$ZONE" --add-rich-rule="$RULE"
```

If firewalld is not the host's policy manager, use the site's normal
approved ACL process instead. Runtime permissions disappear after a
firewall restart/reboot: reapply only the recorded test rule when needed.
Do not use `--runtime-to-permanent` or disable firewalld.

### 4.5 Smoke tests before enrollment

From the repository, then from each client after installing the trusted
CA (§5.1), set `REPO_DNS`, `REPO_IP`, `REPO_PORT`, `ORIGIN` as above and test:

```bash
# TLS plus proxy-to-authority IPC: valid JSON but intentionally malformed claim.
curl --silent --show-error --max-time 10 --cacert /etc/rollcall-test/ca.pem \
  -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
  --data '{}' "$ORIGIN/v1/challenges"
# Expected HTTP 400 / invalid_request from the central API, not 503.
curl --silent --show-error --max-time 10 --cacert /etc/rollcall-test/ca.pem \
  -w '\nHTTP %{http_code}\n' "$ORIGIN/v1/queries"
# Expected HTTP 405 (GET not allowed).
curl --silent --show-error --max-time 10 --cacert /etc/rollcall-test/ca.pem \
  -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
  --data '{}' "$ORIGIN/v1/queries"
# Expected HTTP 400; no data without authenticated proof.
curl --silent --show-error --max-time 10 --cacert /etc/rollcall-test/ca.pem \
  -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
  --data '{}' "$ORIGIN/v1/remove"
# Expected HTTP 404; no remote privileged mutation route.
```

Negative TLS test: with the DNS-only sample certificate, trying the
IP-literal URL with the trusted CA must fail hostname validation
(`curl` exits nonzero, no application response). For a site certificate
with IP/wildcard SANs, choose an explicitly nonmatching name via
`--resolve` pointed at the test IP. Do not send any actual report.

```bash
curl --silent --show-error --max-time 10 --cacert /etc/rollcall-test/ca.pem \
  "https://$REPO_IP:$REPO_PORT/v1/challenges"
```

A failed certificate, connection, 503, or other unexpected response is a
blocker. Do not proceed to enrollment if the positive TLS example cannot
reach the authority. These probes contain no actual enrollment or session
information.

## 5. Participating hosts: enrollment and reporter

Perform this section independently on RHEL 8.10 and RHEL 9 (also on the
repository itself if co-locating the client). The test wrappers, runtime
directory and interpreter from §2 must already exist.

### 5.1 Trust and discover enrollment identity (client root)

Install the independently transferred public CA only. Keep the filename
consistent with the following config, and do not change the system trust
store. Confirm the fingerprint matches the repository's trusted copy.

```bash
install -o root -g root -m 0644 /path/to/trusted/ca.pem /etc/rollcall-test/ca.pem
openssl x509 -in /etc/rollcall-test/ca.pem -noout -fingerprint -sha256
# Set to the repository's exact values, not this client's hostname:
REPO_DNS='repository.example.test'
REPO_IP='192.0.2.10'
REPO_PORT=8443                 # replace with the selected repository port
ORIGIN="https://$REPO_DNS"
if [[ $REPO_PORT != 443 ]]; then ORIGIN+=":$REPO_PORT"; fi
getent ahostsv4 "$REPO_DNS"
```

Perform the §4.5 HTTPS smoke tests. For normal host authentication use an
existing approved SSH host private key (RSA/ECDSA supported subject to
system crypto policy; Ed25519 is not allowed in FIPS mode). Verify the
selected key actually belongs to that client:

```bash
KEY=/etc/ssh/ssh_host_rsa_key
stat -c '%U %a %n' "$KEY" "$KEY.pub"   # private key root-owned, no group/other access
ssh-keygen -lf "$KEY.pub"
# Verify the public key corresponds to the private key (compare fingerprints locally).
ssh-keygen -y -f "$KEY" | ssh-keygen -lf -
umask 077
/opt/rollcall-test/bin/rollcall enrollment-info > /root/rollcall-test-enrollment.json
```

The enrollment-info file contains the derived machine ID, boot UUID and
possibly real network attributes; keep it private. It does not transmit
the raw machine ID or private key. Transfer the derived machine identifier
and selected **public** key only to the repository admin using an approved,
independently verified channel. Inspect the JSON locally and use
`result.derived_machine_id`. Confirm the public key fingerprint independently;
do not discover it from an unauthenticated network service.

If the existing SSH key is unsupported or the site prefers separate test
credentials, create a distinct dedicated key without modifying any SSH
configuration, on this disposable host only:

```bash
KEY=/etc/rollcall-test/host-key
test ! -e "$KEY" && test ! -e "$KEY.pub" || { echo 'Existing key; stop'; exit 1; }
ssh-keygen -t rsa -b 3072 -N '' -f "$KEY"
chmod 0600 "$KEY"
ssh-keygen -lf "$KEY.pub"
```

For this alternative, enroll with `--kind dedicated`. The private key
always stays on that client. Never transmit CA private keys, SSH private
keys, raw machine IDs or real session inventories as test evidence.

### 5.2 Repository-local enrollment (repository root or authorized enroller)

Use the derived ID and trusted public key for **one** client at a time.
The following variables are placeholders; replace all three. The public
key file must be a regular file available locally on the repository and
not a private key. Set `KEY_KIND=dedicated` if the alternate key was used.

```bash
ADMIN=/opt/rollcall-test/bin/rollcall-admin
DERIVATIVE='replace-with-64-character-derived-machine-id'
PUBLIC_KEY='/root/verified-client-rsa.pub'
CLIENT_NAME='replace-with-client-display-hostname'
KEY_KIND=ssh_host
"$ADMIN" enroll --machine-derivative "$DERIVATIVE" --public-key "$PUBLIC_KEY" \
  --kind "$KEY_KIND" --hostname "$CLIENT_NAME" \
  --json
```

The optional `--reason` defaults to "Initial host enrollment" for routine
enrollment. An explicit reason remains mandatory for duplicate-machine
enrollment and all other privileged mutations.

Expect `ok:true`, a central `result.host_id` and
`result.credential_ref`. Record them privately per client. Do not retry
blindly after a lost write acknowledgement; verify state using the
administrative CLI before retrying. If the operator cannot establish the
returned ID, resolve the enrollment uncertainty before proceeding rather
than creating a duplicate host. Duplicate machine IDs/keys require
independent resolution, not automatic confirmation. Do not use
`--confirm-duplicate-machine` merely to make a clone report.

Before startup, `"$ADMIN" hosts --all --verbose` should show this newly
enrolled host as unknown/not verified, not as a verified zero-session host.

### 5.3 Client service (client root)

Paste the assigned UUID from the repository, confirm the correct private key
path and restore `PY` selection from §2 if needed. `client.conf` contains
no key bytes, but protect it from changes by ordinary users. Preserve the
five-second discovery deadline for the RHEL 8 follow-up.

```bash
HOST_ID='replace-with-assigned-host-uuid'
# KEY must be the selected key from §5.1; ORIGIN must match repository exactly.
cat > /etc/rollcall-test/client.conf <<CONF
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
chmod 0600 /etc/rollcall-test/client.conf
chown root:root /etc/rollcall-test/client.conf
restorecon -v /etc/rollcall-test/client.conf /etc/rollcall-test/ca.pem

cat > /etc/systemd/system/rollcall-test-client.service <<UNIT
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
ExecStart=$PY -m rollcall.client.reporter --config /etc/rollcall-test/client.conf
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
chmod 0644 /etc/systemd/system/rollcall-test-client.service
restorecon -v /etc/systemd/system/rollcall-test-client.service
systemd-analyze verify /etc/systemd/system/rollcall-test-client.service
systemctl daemon-reload
systemctl start rollcall-test-client.service
systemctl status --no-pager rollcall-test-client.service
journalctl -u rollcall-test-client.service -b -n 20 -o cat
ls -lZ /run/rollcall-test/query.sock
```

Expect a root-created 0666 query socket (connect access is not app
authorization), one root reporter, and "Complete inventory acknowledged"
when the first complete report succeeds. On the repository:

```bash
/opt/rollcall-test/bin/rollcall-admin hosts --all --verbose
/opt/rollcall-test/bin/rollcall-admin list --all --verbose
```

Expect the newly enrolled host to become recent with a current boot and
last complete inventory time. First boot normally establishes a generation
without manual reboot approval if identity is unique. If startup is held,
use repository-local `enrollment-status --host HOST_UUID --json`;
do not approve a boot unless continuity was independently verified. If
reporting fails, check TLS, root permissions on key/config/CA, correct UUID,
current system policy, SELinux AVCs and matching audience; no timeout
increase as first remedy.

Start commands are runtime only. Do not enable automatic startup on a
normal host. Reboot test §6.7 contains the explicit test-only enable/disable
steps. **For PAM and login notification tests, use the separate Phase 9 opt-in checklist above.**
The reporter observes existing OS sessions asynchronously.

## 6. End-to-end test checklist (repeat on both RHEL client versions)

Use the wrapper commands, not raw JSON for routine manual session
comparison. The default table may switch to labeled rows on a narrow
terminal; `--verbose` supplies the complete session key and extra
details. CLI lists intentionally contain real authorized values: inspect
locally, do not copy them out of the air gap. The standalone discovery
diagnostic remains anonymized by default.

Repository root shell convenience: `ADMIN=/opt/rollcall-test/bin/rollcall-admin`.
Client test user's shell: `RC=/opt/rollcall-test/bin/rollcall`.
In each command using `HOST_ID`, `BOOT_ID`, `SESSION_ID`, `TEST_USER`,
`TEST_UID` or `CREDENTIAL`, set these variables from the actual local
test values, not a placeholder. Allow a successful `Complete inventory acknowledged`
after initial startup or recovery. In quiet operation changes should
normally appear within a few seconds, and the periodic snapshot every
50–70 seconds plus bounded capture/report time repairs missed events.
Do not fail a sub-second session merely because it was never observed;
compare stable OS state and the next successful complete inventory.
Use about 90 seconds for ordinary eventual convergence and up to two
minutes after an outage (backoff can reach 60 seconds); if not convergent,
record which step was blocked and continue only when healthy.

### 6.1 E01/E02 — baseline and session lifecycle

1. On the repository run `"$ADMIN" hosts --all --verbose` and
   `"$ADMIN" list --all --host "$HOST_ID" --verbose`.
   On the corresponding client, log in as the intended test user and run
   `loginctl list-sessions`; inspect selected rows with
   `loginctl show-session SESSION_ID`. Root can compare the earlier
   standalone diagnostic if useful:
   ```bash
   cd /opt/rollcall-test
   PYTHONPATH=/opt/rollcall-test/src "$PY" -m rollcall.client.discovery --details --table --no-anonymize
   ```
   **Pass:** all stable OS-recognized sessions (including closing and
   greeters if present) appear once with the correct host, ID, username,
   UID and available type/service/TTY/display/origin/state. Unknown optional
   fields stay unknown. Compare OS idle separately from freshness.
2. Establish and log out of an interactive SSH session, and run one
   short-lived interactive and one noninteractive SSH command. Observe
   known stable sessions appear and disappear only after logind recognizes
   creation/absence. Compare after a complete inventory.
3. Create a text console session if available, and a GDM graphical session.
   Use multiple simultaneous sessions where supported. GDM does not permit
   concurrent same-user sessions on the same host; test different users
   instead. Test XRDP session establishment, disconnect and reconnect to
   the **same desktop** and then actual logout. A disconnected but still
   OS-recognized session must remain. Do not assume GDM greeter or XRDP
   display manager entries are human sessions or should be omitted.
4. Observe a closing state opportunistically; leave it alone. It remains
   while logind recognizes it. Do not alter systemd-logind or force a
   delayed closing session. Do not kill the session via RollCall.
5. Optional lifecycle-hint test, client root:
   `systemctl kill --kill-who=main --signal=SIGUSR1 rollcall-test-client.service`.
   This asks the reporter to re-observe the OS and makes no claim that a
   particular session started or ended. Verify no spurious termination.

### 6.2 E03 — own-read, roles and identity pair

On each client, as an ordinary logged-in user (not sudo):

```bash
RC=/opt/rollcall-test/bin/rollcall
id
"$RC" list
"$RC" list --verbose
"$RC" list --host "$HOST_ID"
"$RC" list --user "$TEST_USER" --uid "$TEST_UID"
"$RC" list --user DIFFERENT_TEST_USERNAME
"$RC" list --all
echo "all-read exit for ordinary account (expect 3): $?"
"$RC" hosts
"$RC" status
```

Set `TEST_USER` and `TEST_UID` to the account's actual name and number
(`id -un`, `id -u`). **Pass:** own known sessions only, filters combine
without granting access, another user's filter returns no matching
sessions, unentitled all-read explicitly denied, own hosts/status scope
limited. A client UID 0 must not receive implicit all-read merely because
it is root (unless the matching root identity is centrally granted a role).
Repository-local UID 0 via the admin socket can read all.

With existing disposable accounts or site-approved provisioning, arrange
matching name + UID on both clients; confirm own sessions on both hosts
appear. If possible arrange same name/different UID and same UID/different
name on separate clients: verify those are separate identities. Do not
modify a production account or UID to construct this test. Record
unavailable combinations as not tested.

For role separation, assign **existing test accounts** on the repository
host only to the following role groups. The optional DAC connection group
permits connecting to admin.sock but alone grants no app permissions.
Use different accounts for independent roles, verify their exact repository
NSS name+UID, and establish a new OS login to pick up file-access groups.
As repository root, substitute actual account names:

```bash
AUDITOR='replace-with-test-account'
SESSION_ADMIN='replace-with-different-test-account'
ENROLLER='replace-with-third-test-account'
usermod -aG rollcall-test-auditors,rollcall-test-local "$AUDITOR"
usermod -aG rollcall-test-admins,rollcall-test-local "$SESSION_ADMIN"
usermod -aG rollcall-test-enrollment,rollcall-test-local "$ENROLLER"
```

Run the CLI through actual logged-in identities where possible. On a
participating host with the matching username **and** UID, auditor/admin
read-all succeeds via `rollcall list --all`, but no remote mutation route
exists. An enrollment-only account cannot read all unless separately granted
an all-read role. On the repository, the auditor can run
`rollcall-admin list --all` but cannot remove/enroll; the session admin can
remove with a reason but cannot enroll; the enrollment admin can inspect
enrollment status but cannot remove/read all. Attempt denial using a
disposable test record (individual remove command from §6.5), verify the
record remains. Never give these accounts sudo for role-denial tests;
sudo root would intentionally change the peer identity. If testing a
client-only host, verify that `/opt/rollcall-test/bin/rollcall-admin` is absent
and no local repository admin socket exists. Use `rollcall hosts --all` for
authorized remote reads.

### 6.3 E04 — unreachability, staleness and recovery

1. Keep a recognizable test session active on each client. Confirm both are
   recent. Stop just **one** client's reporter
   (`systemctl stop rollcall-test-client.service` as client root).
   Leave logind/SSH unchanged. Let the repository age past three minutes
   (at least 185 seconds after the last accepted report). The stopped
   host's records must remain; freshness becomes unverified/stale and the
   other reporter continues updating. Its local query socket is unavailable,
   not an empty success: `"$RC" list --json` exits 4 with `ok:false`.
2. While the reporter is stopped, actually log out of one test OS session
   and start another. Confirm the earlier record is retained centrally
   until fresh evidence arrives. Restart the reporter; a fresh complete
   inventory must remove the truly absent session, add the new one and
   retain any closing/active sessions still recognized by the OS.
3. Simulate a repository **network/API outage** without interrupting SSH
   by stopping only the dedicated HTTPS instance on the repository:
   `systemctl stop rollcall-test-httpd.service`. Keep the central authority
   and both reporters running. On a client, `time "$RC" list --json`
   should fail explicitly and promptly (default five-second deadline plus
   small startup overhead), not hang, claim zero, or block OS logins.
   Repository-local admin queries still work and must retain records.
   Log out and back in during the outage. Observe retry/backoff, not a
   continuously growing process count. Do not shut down a network
   interface or edit SSH firewall rules.
4. Restore the test HTTPS service
   (`systemctl start rollcall-test-httpd.service`). Verify both reporters
   recover and complete inventories accurately reflect current logind
   state within the recovery window. No stale observation should erase a
   newly established session. An incomplete capture/connection failure/age
   alone may **never** establish absence.

### 6.4 E05 — restart persistence and quiet complete-empty

1. With stable sessions, stop both client reporters. On the repository,
   inspect current inventory; restart only
   `rollcall-test-server.service` leaving its two socket units active.
   The same known sessions and host state should be retained after restart
   (freshness may age). Check `rollcall-test-httpd.service` and start it
   again if stopped by the server dependency. Repeat the HTTPS smoke
   test before restarting reporters. Verify that new generations
   and fresh inventories reconcile normally. No SQLite file operations.
2. Only where feasible, observe a host with **genuinely zero** logind
   sessions. Use an independently systemd-started reporter; close all
   logins, including the administrative SSH login. A GDM greeter or
   background logind session prevents this test. From the repository,
   wait for a successful complete inventory and recent host count zero.
   For independent local corroboration on the client, before logging out
   schedule a one-shot anonymous diagnostic:

   ```bash
   cd /opt/rollcall-test
   systemd-run --unit=rollcall-test-zero-check --on-active=45s \
     --setenv=PYTHONPATH=/opt/rollcall-test/src \
     --setenv=PYTHONDONTWRITEBYTECODE=1 --setenv=PYTHONNOUSERSITE=1 \
     --property=WorkingDirectory=/opt/rollcall-test \
     "$PY" -m rollcall.client.discovery
   ```

   Exit all sessions before the timer runs; inspect the repository after
   a recent full inventory. On next login inspect
   `journalctl -u rollcall-test-zero-check.service -o cat` locally.
   The diagnostic must show `complete:true` and `observed_count:0` for
   that quiet window for this test to count. A tmux process is not by itself
   proof of zero sessions. If a greeter or another OS-recognized session
   remains, mark zero-session test not achieved rather than forcing it.
   Compare to the stale reporter in E04: its count alone cannot establish
   verified emptiness.

### 6.5 E06 — repository-local administrative override

Use a live, stable disposable test login, not an essential admin session.
Stop its host reporter temporarily so it cannot immediately restore the
record. From repository root use the exact triple from the verbose CLI;
set the variables privately.

```bash
"$ADMIN" list --all --host "$HOST_ID" --verbose
"$ADMIN" remove --host "$HOST_ID" --boot "$BOOT_ID" --session "$SESSION_ID" \
  --reason 'isolated manual override test' --json
"$ADMIN" list --all --host "$HOST_ID" --verbose
```

**Pass:** only the specified repository record is removed, with successful
attributed operation; actual OS session remains alive according to logind.
Other host/user records are unchanged. Restart the reporter: a new
authoritative observation may restore that still-existing session.

Test rejected bulk operation without `--confirm`:

```bash
"$ADMIN" remove --host "$HOST_ID" --user "$TEST_USER" --uid "$TEST_UID" \
  --reason 'test missing confirmation'
echo "expect 2 (argument rejection): $?"
```

Then stop the reporter and explicitly confirm the exact user/UID scope
(or, only on a fully disposable host, the entire host scope), verify
records only in that scope are gone, and restart the reporter to
restore still-existing sessions:

```bash
"$ADMIN" remove --host "$HOST_ID" --user "$TEST_USER" --uid "$TEST_UID" \
  --reason 'isolated bulk override test' --confirm --json
# Separate entire-host test, only if all known records are disposable:
# "$ADMIN" remove --host "$HOST_ID" --all-host --reason 'isolated host override' --confirm --json
```

The API is the sole mutation path; no SQL writes. If the command reports
`outcome_unknown:true`, inspect the record and do not automatically retry.

### 6.6 E07 — boot transition requires independent verification

This test requires a disposable client VM and an independent console.
If the client is also the repository, choose the other client for the
reboot test. Keep a previously reported test session so prior-boot
retention can be seen. Privately record the existing boot ID, host UUID,
credential reference and trusted VM identity from the repository. To
exercise automatic reconnect after reboot, explicitly enable only the
client test service, then reboot the client from its console:

```bash
systemctl enable rollcall-test-client.service
systemctl reboot
```

After the client has restarted, its reporter should attempt a new
generation, but a changed boot identifier with no independent approval
must not remove prior-boot sessions. On the repository:

```bash
"$ADMIN" enrollment-status --host "$HOST_ID" --json
"$ADMIN" hosts --all --verbose
"$ADMIN" list --all --host "$HOST_ID" --verbose
```

Expect identity hold/rejected new boot and retained old known records.
Independently observe the same actual VM/physical host rebooted (e.g.
trusted hypervisor identity/console and provisioning record, not the
newly asserted key or machine ID alone). On that client console,
obtain the new boot UUID via root-only enrollment-info; do not export
the raw machine ID. Only if verified, set `NEW_BOOT`, `OLD_BOOT` and
`CREDENTIAL` from the privately checked values. On the repository:

```bash
"$ADMIN" approve-instance --host "$HOST_ID" --credential "$CREDENTIAL" \
  --boot "$NEW_BOOT" --prior-boot "$OLD_BOOT" \
  --reason 'verified same isolated VM via trusted console/provisioning' \
  --confirm-independent-verification --json
```

This is an exact short-lived approval (ten minutes); the client must
prove possession in a fresh matching generation request. Approval itself
is not arbitrary deletion. Retry/backoff should recover; if necessary,
restart the test reporter to request a fresh grant. **Pass:** prior-boot
records removed on the verified transition, current boot inventory
accurate, no false merging or cross-host deletion. If continuity is
ambiguous, leave the host held; do not approve. Testing a copied
machine-ID/key clone is not required in this manual smoke pass and must
never be "resolved" by assuming it is a reboot. Disable test automatic
startup afterward (`systemctl disable rollcall-test-client.service`).

### 6.7 E08 — credential disable / rotation (optional controlled test)

Use a disposable enrolled host with active test sessions, preferably a
dedicated test signing key. Repository root:

```bash
"$ADMIN" disable --host "$HOST_ID" --reason 'isolated disable test' --json
"$ADMIN" hosts --all --verbose
"$ADMIN" list --all --host "$HOST_ID"
```

Expect disabled host reporting denied/retained records. Re-enable
(`"$ADMIN" enable --host "$HOST_ID" --reason 'isolated re-enable test' --json`)
and confirm fresh recovery. Rotation/revocation tests are optional if
existing host key policy forbids changing enrollment during this pass:
generate a **new dedicated application key file** (do not change sshd
keys), transfer only trusted public key, then on repository:

```bash
# NEW_PUBLIC_KEY: regular trusted public-key file on repository.
"$ADMIN" rotate --host "$HOST_ID" --public-key "$NEW_PUBLIC_KEY" --kind dedicated \
  --reason 'isolated key rotation test' --json
```

The old key is revoked/fenced by rotation, previous known sessions stay
visible, and host ID remains stable. Confirm attempts still using old
key do not update inventory. As client root stop the reporter, point
`key_path` in protected client.conf at the new private key and start
the reporter. Verify successful fresh inventory on the same boot, host
and credential returned by rotation. A separate revoke test
(`"$ADMIN" revoke --host "$HOST_ID" --credential "$CREDENTIAL" --reason 'isolated revoke test' --json`)
similarly fails closed and preserves records; to recover, rotate to a
fresh independently verified test key, not the revoked key. Avoid
running this optional test on a shared/essential host.

### 6.8 E09 — RHEL 8 intermittent discovery deadlines (also repeat on RHEL 9)

With stable reporting on both machines, for at least 5–10 minutes create
and remove a mixture of allowed SSH/console/graphical sessions, including
XRDP disconnect/reconnect where available. Also allow idle periods. Watch
the repository admin table, compare stable results to `loginctl`, and
leave the configured discovery deadline **5 seconds**. On each client:

```bash
# Counts only; do not share raw journal entries.
journalctl -u rollcall-test-client.service --since '10 minutes ago' -o cat \
  | grep -c 'Complete inventory acknowledged'
journalctl -u rollcall-test-client.service --since '10 minutes ago' -o cat \
  | grep -c 'Reporting incomplete (discovery)'
journalctl -u rollcall-test-client.service --since '10 minutes ago' -o cat \
  | grep -c 'Reporting incomplete (transport or validation)'
```

Counts are operational events, not counts of OS sessions; a discovery
failure could be deadline, inconsistent membership or another capture
failure. If a failure occurs, verify the affected records are retained
until a fresh complete inventory or verified individual termination and
the reporter recovers without unbounded work. If more diagnosis is needed,
run a separate finite, automatically anonymized local diagnostic in a
root shell during comparable activity (do not share `--no-anonymize`
output). This independent collector is not the actual reporter and adds
some load; record if it ran concurrently.

```bash
cd /opt/rollcall-test
PYTHONPATH=/opt/rollcall-test/src "$PY" -m rollcall.client.discovery \
  --watch 300 --interval 1 --timeout 5 --changes-only --table
```

Record the count of failures by displayed reason and whether
session accuracy recovered after the next successful complete capture.
Do not increase the deadline merely to hide failures. If no failure
recurs, record "not reproduced"; do not claim the intermittent problem
has been conclusively resolved.

## 7. Result sheet and troubleshooting

Use one row per test per participating OS and note the repository OS.
Report PASS / FAIL / BLOCKED / NOT RUN (for the opportunistic tests,
NOT OBSERVED is fine). No real usernames, UIDs, addresses, hostnames,
credential fingerprints, boot/session identifiers, raw inventories,
certificates or private keys should leave the air-gapped environment.
Only record pseudonymous host labels (R8/R9, A/B) and numeric counts.
For the authorized CLI comparisons, a verbal confirmation suffices.

| Test | RHEL 8 client | RHEL 9 client | Notes (sanitized only) |
|---|---|---|---|
| S01 package/version/SELinux | | | repo RHEL version; RPM versions |
| S02 local and HTTPS probes, wrong-name rejection | | | HTTP codes, exit status |
| S03 enrollment and initial complete | | | result status/time-to-recent |
| S04 optional existing Apache coexistence | | | existing service/site unchanged; selected port succeeds |
| E01 stable loginctl correspondence | | | match / mismatch |
| E02 SSH/console/GDM/XRDP/concurrency, closing | | | combinations exercised |
| E03 identity/filters/role denials | | | combinations, expected exit |
| E04 reporter/network outage and recovery | | | stale retained? convergence time |
| E05 restart persistence and optional complete-empty | | | observed/unknown/zero |
| E06 administrative removal/restore, bulk confirmation | | | scope and outcomes |
| E07 reboot hold/verified transition | | | retained then reconciled |
| E08 disable/enable and optional key rotation/revoke | | | recovery |
| E09 activity/deadline follow-up | | | counts and recovery |
| SELinux enforcing throughout | | | yes / blocker type |

**Optional S04 (coexistence):** on an isolated host already running a test
Apache website with compatible required RPMs installed, record the existing
service's active status, main PID and a known benign website response before
install. Run the installer with `--allow-existing-apache --port 8443` (or an
approved free port), and repeat those checks after installation, after a
RollCall-only restart, and after uninstall. The existing site must remain
reachable with the original service and configuration intact, while the
RollCall HTTPS probe succeeds during deployment. Check the default
Apache configuration with its normal flags: its configuration test and
virtual host listing must not include the standalone RollCall configuration. Do not restart
the existing service just to check it. A deliberately occupied
selected endpoint must be refused even with the flag. Do not conduct this
test against a production service.

Repeat S01/S02 and the server-side portions with the repository on the
other RHEL version. Actual PAM display, session module, installed RPM
upgrade/uninstall and production-scale acceptance are not covered by
this Phase 8 test.

Common checks:
- CLI fails at Python import with `PermissionError: [Errno 1] Operation not
  permitted`: check `systemctl is-active fapolicyd` and
  `sudo ausearch -m FANOTIFY -ts recent -i`. The source installer registers
  code automatically if fapolicyd is active; rerun the current installer
  to generate its trust file if prepared with an earlier installer
  using identical Python source. For an explicitly manual deployment,
  register only reviewed application files with a site-approved dedicated
  trust file and run `sudo fapolicyd-cli --update`. Refer to Red Hat's
  [RHEL 9 security hardening guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/security_hardening/security_hardening)
  and the installed fapolicyd.trust manual for syntax. Do not disable the
  daemon or widen policy rules to make imports succeed.
- Local admin unavailable: verify both named socket units, service
  UID, root socket ownership, config/data permissions. For CLI authorization
  denial check `id`, central `getent` name/UID and role membership; a new login
  may be needed for the socket DAC group. Do not change ownership to fix a
  role failure.
- HTTPS 503: check the proxy user, both authority sockets and SELinux
  checkpoint. GET 405 alone does not prove proxy connectivity; malformed
  POST returning 400 does. TLS errors: inspect DNS, clock, SAN, CA and
  crypto policy; do not use any verification bypass.
- Host unknown/held/disabled/incomplete: check enrollment status via root
  local CLI; ensure same audience/UUID, correct trusted private key, proof
  and boot status. Do not delete the database or re-enroll to clear a hold.
- Local user query unavailable while the reporter is running: check root
  query.sock and root-owned path, exact NSS user, bounded worker capacity;
  inspect reporter journal locally. Do not expose the private key or add
  permission to the admin socket. If the first capture/report failed,
  allow bounded backoff and fresh recovery before retesting.
- If a test repeatedly fails, stop the specific test component and record
  a sanitized failure category. Do not modify PAM, use insecure TLS,
  disable SELinux, or relax timeouts to obtain a pass.

## 8. Cleanup / rollback (explicit, test-only)

Stop reporters on **every participating host first**, then the repository
test services/socket units. These commands do not touch sshd, GDM, XRDP,
default httpd.service, PAM or any RPM-owned RollCall service.

**Each participating host, root:**

```bash
systemctl disable --now rollcall-test-client.service
systemctl stop rollcall-test-zero-check.timer rollcall-test-zero-check.service 2>/dev/null || :
rm -f /etc/systemd/system/rollcall-test-client.service
systemctl daemon-reload
```

**Repository root**, before deleting configuration, preserve test evidence
locally under a private root-only directory if desired. Stop the HTTP
endpoint before the authority; stop both socket units to prevent
reactivation. Do not delete a database that you intend to inspect/retain.

```bash
systemctl stop rollcall-test-httpd.service
systemctl stop rollcall-test-proxy.socket rollcall-test-admin.socket rollcall-test-server.service
systemctl disable rollcall-test-proxy.socket rollcall-test-admin.socket 2>/dev/null || :
rm -f /etc/systemd/system/rollcall-test-{httpd.service,server.service,proxy.socket,admin.socket}
systemctl daemon-reload
# Optional local-only retained results; repository stopped, no live database copy.
install -d -o root -g root -m 0700 /root/rollcall-test-results
test ! -e /root/rollcall-test-results/repository-data && \
  mv /var/lib/rollcall-test /root/rollcall-test-results/repository-data
```

Remove only the exact firewall rule you added in §4.4 (if still present;
do not remove a pre-existing identical rule). In the same root shell with
the recorded values: `firewall-cmd --zone="$ZONE" --remove-rich-rule="$RULE"`.
Undo only the SELinux file contexts created by this procedure (use the
actual expressions recorded, including any canonical prefix adjustment):

```bash
semanage fcontext -d '/opt/rollcall-test(/.*)?'
semanage fcontext -d '/var/run/rollcall-test-httpd(/.*)?'
semanage fcontext -d '/var/run/rollcall-test/https-proxy\.sock'
rm -f /etc/httpd/conf/rollcall-test.conf /etc/tmpfiles.d/rollcall-test-httpd.conf
# Only after the dedicated service has stopped; do not remove other runtimes:
rmdir /run/rollcall-test-httpd 2>/dev/null || :
# Test-specific leaf only, never remove site CA or existing SSH material:
rm -f /etc/pki/tls/certs/rollcall-test.crt /etc/pki/tls/private/rollcall-test.key
```

If the internal test CA was generated, retain its private root-only
directory until the test is intentionally discarded; do not reuse the
temporary test CA. Remove only memberships added to disposable accounts
in §6.2 (`gpasswd -d ACCOUNT GROUP` for each added membership). Remove
the two test-only service users and test groups **only if created by this
procedure**, after preserving any private data and stopping services.
Do not remove site-managed accounts, delete any SSH host keys, or remove
vendor RPMs shared by other workloads. On the repository, after the above
checks, the identities created in §3.1 can be removed as follows. Retained
database files may still carry their numeric service UID; keep the retained
directory root-only.

```bash
userdel rollcall-test-proxy
userdel rollcall-test-svc
groupdel rollcall-test-proxy
groupdel rollcall-test-svc
groupdel rollcall-test-local
groupdel rollcall-test-auditors
groupdel rollcall-test-admins
groupdel rollcall-test-enrollment
```

The test-specific Apache logs can be retained privately or discarded once
no longer needed. Do not remove the shared Apache log directory.

**All hosts:** after verifying no test service or socket is active and
that the three directories exclusively contain disposable test artifacts,
remove the test-specific tmpfiles entry and test directories, or move the
source/configuration to a private retained-evidence directory. Root-owned
configuration and retained session data are sensitive. Confirm paths
carefully; do not expand variable paths or remove default RollCall paths.

```bash
rm -f /etc/tmpfiles.d/rollcall-test.conf
ls -ld /opt/rollcall-test /etc/rollcall-test /run/rollcall-test
# After explicit confirmation that their contents are disposable:
rm -r /opt/rollcall-test /etc/rollcall-test
# Reporter lock may remain; remove only after confirming the reporter is stopped.
rm -f /run/rollcall-test/reporter/lock
rmdir /run/rollcall-test/reporter /run/rollcall-test 2>/dev/null || :
getenforce
systemctl list-units 'rollcall-test-*' --all
```

VM snapshot rollback is the simplest way to return an isolated disposable
installation to its original state. If retaining evidence, do not restart
from a restored repository DB as if it were the current repository;
the documented fresh-grant recovery policy still applies. See
[storage design](storage-design.md) for the distinction between backup and
operational recovery. Phase 10 RPM installation and upgrade procedures
will replace these manual steps.

## References / verification

Project contracts: [transport design](transport-design.md),
[authentication design](authentication-design.md), [host reporting design](host-reporting-design.md),
[CLI design](cli-design.md), [session discovery design](session-discovery-design.md).
Vendor references used for this guide (download via the approved connected
environment if needed; no live web access is required for the test):

- [RHEL 8 Python installation and mod_wsgi compatibility](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings);
  [RHEL 8 package manifest](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/package_manifest/index).
- [RHEL 9 package manifest](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/package_manifest/index);
  [RHEL 9 Apache and TLS](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/deploying_web_servers_and_reverse_proxies/setting-apache-http-server_deploying-web-servers-and-reverse-proxies).
- [RHEL 8 SELinux configuration and troubleshooting](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/using_selinux/index);
  [RHEL 9 SELinux denial troubleshooting](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/troubleshooting-problems-related-to-selinux_using-selinux).
- [systemd socket activation](https://www.freedesktop.org/software/systemd/man/systemd.socket.html);
  consult installed `systemd.socket(5)` / `systemd.service(5)` for the
  target version.
- [mod_wsgi daemon directive options](https://modwsgi.readthedocs.io/en/latest/configuration-directives/WSGIDaemonProcess.html);
  verify actual installed vendor directives with `httpd -t`.

The example configuration must be verified on each target with its
installed vendor software and enforcing policy before a production
configuration is finalized. This is a documentation-only test plan.
