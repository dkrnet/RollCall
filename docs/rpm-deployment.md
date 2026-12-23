# Phase 10 RPM deployment — payload candidate

**Status:** development candidate; owner-confirmed basic live RPM operation
and enforcing login-notice matrix on RHEL 8/9. Not a production release.
The RPM-managed policy, setup commands and package payload have been exercised
on target hosts; see the [confinement plan](selinux-deployment.md) and
[Phase 10c acceptance checklist](#phase-10c-acceptance-checklist) for remaining
qualification. The source-test installer is a separate development path.
Do not install the broad source-test SELinux grants on a production host or
disable SELinux/fapolicyd to make this candidate work. RollCall supports sites
that already run SELinux enforcing, permissive or disabled; setup and services
do not require SELinux to be enabled or change the site's mode.

## Supported targets and build dependencies

| Target | Python interpreter | Crypto RPM | Apache WSGI RPM (server only) |
| --- | --- | --- | --- |
| RHEL 8.10 | /usr/bin/python3.12 | python3.12-cryptography | python3.12-mod_wsgi |
| RHEL 9 | /usr/bin/python3.9 | python3-cryptography | python3-mod_wsgi |

The source-test installer has been exercised with these distribution packages
on the owner's RHEL 8/9 hosts. Red Hat documents the concurrent Python suite
exception for mod_wsgi on RHEL 8 ([Python installation documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/epub/configuring_basic_system_settings/managing_services_with_systemd-services-restart))
and the RHEL 9 [package manifest](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/package_manifest/repositories).
Never replace a different Python mod_wsgi on an established Apache host just
to install RollCall. Inspect the proposed DNF transaction and select a compatible
repository host if necessary. The standalone listener cannot resolve a
system-wide mod_wsgi RPM conflict.

Build on each target using subscribed/site-approved mirrored RPM repositories:
`rpm-build`, `make`, `systemd-rpm-macros`, `selinux-policy-devel`, `findutils`, `coreutils`, and the
selected Python RPM and cryptography RPM. Client or combined builds also
require `gcc` and `pam-devel`; server-only builds do not. Runtime dependencies are declared in the SPEC, including
logind libraries for the client, GTK3 only for the optional client-gui add-on, and httpd/mod_ssl/version-matched
mod_wsgi for the server. No PyPI dependency, system Python alternatives change,
or build-time network download is required. The packaging helper stages code
directly into the selected interpreter's vendor site-packages and compiles
bytecode with that interpreter. The native PAM bridge makes the client
architecture-specific; common/server contain architecture-independent source
and bytecode. Build and test separately on the two RHEL versions.

Example from a reviewed Git checkout, on an isolated builder:

```bash
mkdir -p ~/rpmbuild/{SOURCES,SPECS,BUILD,RPMS,SRPMS}
git archive --format=tar --prefix=rollcall-0.1.0/ HEAD |
  gzip -n > ~/rpmbuild/SOURCES/rollcall-0.1.0.tar.gz
cp packaging/rollcall.spec ~/rpmbuild/SPECS/
rpmbuild -ba ~/rpmbuild/SPECS/rollcall.spec
```

The SPEC automatically creates a private temporary directory under RPM's
configured build directory (normally `~/rpmbuild/BUILD`) for each build phase,
exports `TMPDIR` to build tools, debug-info extraction and regression tests,
and removes it on shell exit, including ordinary build failures. No manual
temporary directory or environment setting is required. The builder's site
policy must permit normal build-artifact access within its build directory;
RollCall does not modify fapolicyd or SELinux policy to enable builds.

### Select the RPMs to build

Run the desired command against the same SPEC and source archive:

| Command (from the source checkout) | Application RPMs produced |
| --- | --- |
| `rpmbuild -bb --with client packaging/rollcall.spec` | common + client + client-gui |
| `rpmbuild -bb --with server packaging/rollcall.spec` | common + server |
| `rpmbuild -bb --with all packaging/rollcall.spec` | common + client + client-gui + server |
| `rpmbuild -bb packaging/rollcall.spec` | common + client + client-gui + server (default) |

`--without server` and `--without client` are equivalent to selecting
the other role. Both positive role options together also select both.
Conflicting choices (including excluding both roles or combining
`--with all` with a role exclusion) are rejected. Client-only and
server-only builds compile and stage only the selected role plus common,
including the corresponding SELinux modules. A server-only build does not
compile the PAM module or require PAM development headers. The common RPM
is always built. Use the same reviewed source revision and version/release
for separately built role packages; do not mix different source revisions
with identical version/release. Existing RPMs from earlier builds remain
in the output directory; inspect the current build output.

Use only the resulting packages from the matching platform, architecture
and same build. The version/release is a pre-release placeholder, not an
approved release tag. Check `rpm -qpl`, `rpm -qpR`, and `rpm -qp --scripts`
for each artifact before approving installation. A basic build and the
%check stage do not constitute SELinux or real login acceptance.

## Package layout and activation boundaries

- `rollcall-common`: shared Python code, root-owned runtime parent and docs.
- `rollcall-server`: central service, local admin CLI in /usr/sbin, two
  distinct Unix sockets, isolated PAM enrollment helper, dedicated PAM auth/account stack, vendor acl dependency, standalone /etc/httpd/conf/rollcall.conf, WSGI
  script and server configuration. Dedicated non-login accounts rollcall
  (database owner) and rollcall_proxy (WSGI process); neither may administer
  hosts merely by running as a service account.
- `rollcall-client`: root reporter, /usr/bin/rollcall, native PAM module,
  terminal notice helper and inert sample login hooks. It has no GTK3 dependency;
  OS session discovery (including graphical sessions) remains available.
- `rollcall-client-gui`: optional graphical launcher, renderer modules and GTK3
  dependency. It requires the exact matching client; it has no separate service
  or policy module. Neither client package installs rollcall-admin or Apache.
Each role RPM owns its compiled policy module; common owns the shared runtime
parent policy. RPM installs or replaces each module at priority 200 and relabels its
standard paths. Final erase removes only that package’s module; upgrade
does not remove the replacement policy. Verify modules and labels before
service activation using the confinement plan.

The base client and server depend on the exact matching common version/release, not on one another. Install both to track the repository host. Package scriptlets
create required server identities and runtime directory and reload systemd
unit metadata. They do not enable/start services, enroll, edit login stacks,
change the firewall, install additional site SELinux grants, modify fapolicyd rules,
or remove dependencies. Config files use `%config(noreplace)`.
On final role removal only that role's services are stopped/disabled;
accounts and database contents remain. Remove any manually activated PAM
lines/hooks **before** erasing the client package.

The following are **configuration plans for later policy-qualified testing**,
not directions to bypass the outstanding SELinux acceptance gate.

### Repository

#### Recommended RPM server setup

On the repository host, run the server-only setup command as root after
installing rollcall-common and rollcall-server. For an isolated test with
no existing TLS credentials:

```bash
sudo rollcall-server-setup repository.example --generate-test-tls
```

Use the actual repository DNS name. The default HTTPS port is 8443; use
`--port PORT` for a site-approved SELinux HTTP port. The command resolves
the name to a single non-loopback IPv4 listener; if DNS has multiple IPv4
addresses specify the intended local address with `--listen-address IP`.
IPv6-only and custom endpoint maintenance use the manual procedure below.

For a site-signed certificate, first place the three files at the standard
paths below, then run `sudo rollcall-server-setup repository.example`.
Alternatively supply all three existing site-managed TLS paths:

```bash
sudo rollcall-server-setup repository.example \
  --cert /etc/pki/tls/certs/repository.crt \
  --key /etc/pki/tls/private/repository.key \
  --ca /etc/pki/tls/certs/ca-bundle.crt \
  --enable-api-enrollment
```

Use absolute paths without whitespace or Apache metacharacters, with root-owned,
protected directories and regular files (protected file symlinks, including the
standard RHEL CA bundle link, are supported). Private keys must be root-only and
unencrypted for unattended Apache startup. The certificate must have a matching
DNS SAN, valid chain and matching private key. Apache references the supplied
certificate and key paths directly, and setup records the supplied CA path
for verified HTTPS startup and subsequent setup retries. RollCall does not
install persistent copies, change ownership/mode/SELinux labels, or erase
these external files on RPM uninstall. The administrator must provide suitable
Apache-readable SELinux labels and manage renewal, including the certificate
chain. After certmonger renews a certificate, arrange for its post-save hook
to reload the dedicated Apache instance (or restart
`rollcall-httpd.service`); restarting the central service alone does not
reload Apache TLS. A supported explicit restart command is
`sudo systemctl restart rollcall-httpd.service`. For clients use platform
trust or independently distribute and verify the original public CA bundle;
the external mode does not create /etc/rollcall/repository-ca.pem.

Test TLS is
explicitly opt-in: it generates a 30-day RSA/SHA-256 CA and server certificate
with DNS SAN using the vendor OpenSSL utility. Its CA private key is not
retained after successful generation; the protected
/etc/rollcall/server-setup-test-pki directory retains the generated leaf key,
certificate and public CA so that interrupted installation can be resumed.
No automatic rotation, renewal, or trust-anchor replacement occurs; test
credentials are not for production. Verify the test CA independently when
enrolling clients. An expired test certificate requires deliberate
administrator-led replacement and client trust review.

The command configures the default packaged standalone Apache listener and
repository HTTPS audience, restores labels on the affected configuration and
RollCall-managed TLS files, uses the dedicated unit’s Apache configuration preflight, starts only rollcall-httpd.service
(and its required central service/sockets), probes the actual HTTPS API
with certificate and hostname verification, and checks the protected local
admin status. The central service initializes its database automatically.
It never changes the server database directly, overwrites different TLS
material, adopts a different configured endpoint, or starts unrelated
Apache. Repeat the same command to resume after a service or configuration
failure; existing valid TLS, site settings and database are preserved. It
does not restart a running configured instance. For changes to the configured external TLS paths or endpoint, use planned
manual maintenance. To migrate an existing setup using the standard copied
paths, first stop the RollCall services and admin socket, then rerun setup
with the three original site-managed paths (same endpoint); the old copies
are left untouched. Do not remove retained database state to bypass a conflict.
If setup reports a failure, inspect `httpd -t -f /etc/httpd/conf/rollcall.conf`
and `journalctl -u rollcall-server -u rollcall-httpd` before retrying.

#### Restart or uninstall the configured repository

To stop and start the complete RollCall repository stack after a change or
upgrade, without changing configuration or data:

```bash
sudo rollcall-server-setup --restart
```

This stops the dedicated Apache service, central repository service, proxy,
admin and enrollment authentication sockets, and any active enrollment PAM
helpers; reloads systemd unit definitions; starts the dedicated Apache service
and its required repository units; and checks the active units and local admin
status. It does not alter boot enablement or touch the client reporter,
database, firewall, or any TLS files.

For a clean repository reset (not a package erase):

```bash
sudo rollcall-server-setup --uninstall --yes
```

**Warning:** this permanently deletes the configured repository's SQLite
database, including all sessions, enrolled hosts, credentials, audit and
ordering state, and its exact WAL/SHM/journal sidecars. Back up any needed
repository data before running it. The command requires root and explicit
`--yes`, stops/disables all repository units, restores the three server RPM
configuration files to their pristine packaged defaults, and removes only
the setup-managed admin socket override. It preserves the private data
directory and unrelated files (including backups), all server and client RPMs,
client state and services, PAM configuration, all TLS files (including managed
test TLS and saved test PKI), site ACL overrides, firewall rules, service
accounts and logs. It never directly edits individual database records; this
is an explicit offline destruction of the repository. The setup lock is
retained for safe retries. Once reset, repeating the operation does not delete
a separate database left at the default path. A failed reset may leave the
server stopped/disabled; address the reported problem before retrying.

Run uninstall while the updated server RPM is still installed. Reinitialize
with normal server setup and the same still-valid TLS files (or supply new
paths). Old clients retain their former enrollment identities and must be
re-enrolled against the new repository; uninstall does not modify them. If
you intend to erase the RPMs too, do so separately after the reset. Both
maintenance options are standalone and cannot be combined with setup flags
or a hostname.

Set authorization groups at initial setup, before the first service start:

```bash
sudo rollcall-server-setup repository.example --generate-test-tls \
    --admins-group site-rollcall-admins \
    --auditors-group site-rollcall-auditors \
    --enrollment-group site-rollcall-enrollment \
    --enable-api-enrollment
```

Use canonical group names returned by `getent group GROUP`; both local and
centrally managed POSIX groups use the same NSS lookup. FreeIPA, Active
Directory and LDAP are examples of identity providers that can expose such
groups through SSSD. SSSD is a client-side identity and authentication
service, not a separate kind of group. RollCall has no direct dependency
on a particular identity provider or on SSSD. All group options are optional:
defaults are rollcall_admins,
rollcall_auditors, rollcall_enrollment, and rollcall_local (or previously saved
settings). `--local-group GROUP` selects an optional additional socket-access
group (not an authorization role by itself). Setup validates NSS names and
reverse GID lookups, preserves other config values, and configures the
root-owned admin socket with ACLs for all three role groups. Members do not
also need to join rollcall_local. The setup-managed systemd drop-in applies
the ACL at every socket startup, using resolved numeric GIDs to avoid a boot
dependency on directory-service availability. No manual daemon restart or reboot is needed after
initial setup; `systemctl daemon-reload` is done before startup. Check the
actual socket ACL using `getfacl -n /run/rollcall/admin.sock`.
If changing an existing running site's role names or GIDs, stop the RollCall
services and admin socket first and rerun setup; no live role reconfiguration
is attempted. Re-run setup after group GID changes. A user whose memberships
were changed since login still needs a new login to obtain kernel groups.
Unrelated manual admin socket drop-ins require manual maintenance.
The setup-managed drop-in is retained with configuration across RPM erase;
remove it explicitly when intentionally discarding the configuration.

Add `--enable` to enable RollCall at boot after verification. By default
the firewall is not modified. With site authorization, explicitly add
`--firewall-zone ZONE` to open the selected TCP port in that existing
firewalld zone both immediately and permanently after successful startup;
no firewall daemon or other zone/port is changed. If firewalld is not
installed or running, omit the option and use the site's firewall procedure.
Enrollment/admin NSS groups, PAM activation and host enrollment remain
separate administrator decisions. The RPM transaction never invokes setup.

#### Manual repository setup

Choose an unused SELinux-permitted HTTPS port, preferably 8443. The packaged
Apache config listens only on loopback until the administrator explicitly
sets the desired address and DNS name. It is outside conf.d and only the
dedicated rollcall-httpd.service loads it. Do not add it to another Apache
instance's include list. Configure site-provided server certificate/key,
make the independently verified public CA bundle (no private key) available for administrator-verified CA distribution, at its original path or the conventional `/etc/rollcall/repository-ca.pem`, and set
ROLLCALL_AUDIENCE in /etc/sysconfig/rollcall-server to the exact HTTPS
origin (including port). Ensure the TLS certificate SAN matches that name.
Check the site Apache modules, socket permissions and labels; do not change
another service's port or TLS policy. Firewall opening is an explicit site
decision, not an RPM install action.

The root-owned proxy socket remains restricted to rollcall_proxy. The
repository-local admin socket uses rollcall_local by default, with ACLs for
the three configured role groups when configured through server setup.
For manual deployment without the setup-managed drop-in, configure an
appropriate local socket access group separately, and ensure all local
administrative users belong to it. Never grant the proxy account local
administrative socket access. The central service checks role membership
independently on every request, including for centrally managed identities exposed through NSS.
Enrollment requires the configured enrollment group, including root.
Use a fresh login if the user's OS supplementary group membership changed;
membership already present in the current login is sufficient.
Preserve the 0700 rollcall-owned /var/lib/rollcall directory.

After policy qualification and configuration, start explicitly via
`systemctl start rollcall-httpd.service` (creates the Apache runtime directory,
validates the Apache configuration, and pulls in the central service and both
sockets). Once the runtime directory exists, use
`httpd -t -f /etc/httpd/conf/rollcall.conf` for a standalone configuration check; enable only after successful site acceptance. Check the actual
TLS endpoint with the verified CA, and use
`journalctl -u rollcall-server -u rollcall-httpd` for diagnostics.

### Client and PAM

If not already enabled through `--enable-api-enrollment` during server setup, explicitly enable routine enrollment in `/etc/rollcall/server.conf`:

```ini
[authorization]
api_enrollment = true
```

If changing an already running repository, restart the upgraded repository services (including the new socket). For first setup with --enable-api-enrollment, no restart is needed. Verify the listener is active:

```bash
sudo systemctl daemon-reload
sudo systemctl stop rollcall-httpd rollcall-server rollcall-admin.socket rollcall-proxy.socket rollcall-enrollment-auth.socket
sudo systemctl start rollcall-httpd
sudo systemctl status rollcall-enrollment-auth.socket
```

Add the enrollment account to the configured repository NSS enrollment group
(default `rollcall_enrollment`). Root has no implicit enrollment privilege.
For a local account, e.g. `sudo usermod -aG rollcall_enrollment enrollment-admin`.
Centrally managed accounts use their normal directory group membership. The
repository NSS and PAM configuration must resolve the account and permit
its password authentication and account access.
The dedicated PAM service `/etc/pam.d/rollcall-enrollment` includes the site's
system-auth authentication and account rules; single-password authentication
only, not MFA/challenge-response or expired-password changes. No SSH session,
remote sudo or local admin socket membership is required for REST enrollment.
Five authentication attempts per minute across the repository and one active
request are permitted. Disable the endpoint when not needed.

Install the matching common and base client RPMs on every reporting host. On
GDM or XRDP hosts also install the matching `rollcall-client-gui` RPM. When
using an enabled RPM repository containing all packages, DNF's default weak
dependency handling can select the GUI add-on automatically when the client
and GDM or XRDP are installed. With local RPM files, explicitly supply the
GUI RPM on graphical hosts, omit it on headless hosts, and avoid wildcard
installs of all output RPMs. Install or upgrade the matching client and GUI
add-on together on existing graphical deployments so graphical notices
remain available. Removing a dependency does not automatically erase
previously installed GTK packages; leave unrelated system packages alone.

PAM activation on a headless client needs only the base RPM. If a supported
graphical PAM stack exists, setup requires the GUI add-on before changing
any stacks. After adding GUI support to an enrolled client, rerun
`sudo rollcall-setup --enable-pam` to configure the supported stacks.
Run `--disable-pam` before removing the graphical add-on if its hooks are
active; this also disables terminal notices, which may be re-enabled on a
headless host once graphical stacks are removed. Deactivation can still
recognize the installed hooks if the GUI add-on was already removed.

After installing the appropriate client RPMs, run:

```bash
sudo rollcall-setup repository.example --user enrollment-admin
# optional port or PAM activation:
sudo rollcall-setup repository.example --port 443 --user enrollment-admin --enable-pam
```

The password is prompted without echo after TLS validation. Without --user,
setup prompts for the username too. For automation, prefer --user and
--password-stdin, supplying a single line from a protected secret source.
For file-based provisioning, use:

```bash
sudo rollcall-setup repository.example --user enrollment-admin \
  --password-file /run/rollcall-enrollment-password
```

The file must be a regular file owned by root (UID 0), with mode exactly
0400 or 0600, no symbolic or hard links. It must contain one nonempty
UTF-8 password line of at most 1024 bytes, optionally terminated by LF
(no CR, embedded newline or NUL); leading/trailing spaces are preserved.
The file is opened only after TLS validation and only for an actual
enrollment attempt. RollCall never modifies or deletes it. Provision it
in a trusted root-controlled directory, preferably temporary storage
under /run, and remove it when no longer needed. Keep it out of backups,
images, logs and source control. Use a least-privilege enrollment account.
A secret source piped or redirected through --password-stdin is not
subject to password-file permission checks.

Explicit command-line input is also supported:

```bash
sudo rollcall-setup repository.example --user enrollment-admin \
  --password='EXAMPLE_PASSWORD'
```

The latter emits a warning: process listings, shell history, sudo and audit
logs can expose the password even when it comes from a shell variable.
Use only when explicitly required by provisioning and approved by site
policy. All three explicit password options are mutually exclusive and require
--user. They can be combined with --enable-pam for ordinary enrollment,
but not with standalone PAM activation/deactivation.
Default HTTPS port is 8443. CA trust must already exist on the client
(e.g. the site CA installed in the RHEL trust store); alternatively use
`--ca-file PATH --ca-sha256 TRUSTED_DIGEST` with an independently verified
digest. Standard RHEL PEM trust bundles with comment lines are accepted;
private keys and unrelated non-comment data are rejected. Never download and
blindly trust a CA from the endpoint.
Setup pins the verified public CA bundle, selects a compatible host key or
creates a dedicated key, submits only the public key and identity attributes
with the enrollment credentials over HTTPS, and persists the confirmed UUID.
Private keys remain on the client; passwords are never stored.

For enrollment failures, the client receives a generic authorization error.
On the repository inspect:

```bash
sudo journalctl -u rollcall-server.service -n 100 --no-pager
sudo journalctl -u 'rollcall-enrollment-auth@*.service' -n 100 --no-pager
```

The central service logs fixed categories (disabled endpoint, invalid credentials,
PAM/helper failure, NSS or enrollment-group denial, authentication budget,
invalid host key/identity, duplicate machine identity or credential conflict).
Repeated categories are suppressed for 60 seconds. The PAM helper provides
more specific NSS/authentication/account-policy diagnostics and PAM status
numbers. No RollCall diagnostic includes passwords, usernames, host details,
public keys or raw request content. The configured server log level must
allow warnings. Existing PAM modules may also produce their own site logs.

Root-only state in /etc/rollcall/client-setup/ survives ordinary RPM erase unless explicit client uninstall is run first. Exact retries
after lost acknowledgements recover the assigned UUID without another mutation.
Changed origin, key or CA requires manual recovery. Already configured clients
continue reporting and do not need reenrollment. Setup restarts the reporter
but does not enable it at boot unless explicitly requested with --enable.
Confirm receipt of inventory.
For explicit conflict resolution use local rollcall-admin and a verified public
key; only a member of the enrollment group can perform credential management.

Once policy and configuration are qualified, explicitly enable boot startup:

```bash
sudo rollcall-setup --enable
# Or request enablement after successful enrollment (optionally with PAM):
sudo rollcall-setup repository.example --user enrollment-admin --enable --enable-pam
```

Standalone --enable requires an already-enrolled active reporter; it verifies
service activity, enables the unit at boot and verifies enablement, without
restarting the service or changing enrollment/PAM. If stopped, run
`sudo rollcall-setup --restart` first. When combined with enrollment or
PAM activation, enablement follows their successful completion. Journal diagnostics:
`journalctl -u rollcall-client`. The client has a private local query
listener; the reporter must be root for validated local peer identities,
logind and private host key access.

Explicitly enable PAM after enrollment and reporter startup:

```bash
sudo rollcall-setup --enable-pam
# Or request activation after successful client enrollment:
sudo rollcall-setup repository.example --user enrollment-admin --enable-pam
```

Keep an independent root recovery session open. Activation checks the installed
module, helpers and active reporter's standard PAM socket type, root ownership
and permissions in all modes, and SELinux labels when enabled; it appends the optional directive once to existing supported
`login`, `sshd`, `gdm-password` and `xrdp-sesman` service-specific stacks and
installs the corresponding terminal profile and graphical desktop hooks.
It never changes shared authselect stacks. Exact previously manually installed
sample lines/hooks are recognized. Backups of each changed stack are retained
under the root-private `/etc/rollcall/pam-setup/` directory. Modified or
duplicate RollCall entries, shared stack references and unrelated hook
content require manual review, not automatic overwrite. Other site edits
remain intact. Test a fresh login; `touch ~/.hushlogin` suppresses RollCall
terminal notices and failure messages on both console and interactive SSH
logins. Remove the marker to restore normal notices. Session reporting,
graphical notices and explicit CLI queries are unaffected. Activation alone does not enable reporter startup at boot; use --enable explicitly.

To disable login notices without removing the client:

```bash
sudo rollcall-setup --disable-pam
```

This removes only the exact recognized optional lines and unchanged RollCall
hooks; the reporter and enrollment remain configured. Neither command needs
a repository hostname in standalone mode. If interrupted, resolve any
reported conflict and repeat the command. Do not remove the PAM RPM while it
is still referenced by a manually customized stack. Manual setup remains
possible using the samples in `/usr/share/doc/rollcall/pam`.

#### Restart or uninstall the configured client

```bash
sudo rollcall-setup --restart
```

This restarts the reporter and its in-process listeners, reloads systemd unit
definitions and checks service activity. It preserves client configuration,
enrollment, pinned CA, keys, PAM integration and boot enablement. No repository
hostname or enrollment credentials are needed.

For an explicit local client reset, back up any required RollCall enrollment
credentials first, then run:

```bash
sudo rollcall-setup --uninstall --yes
```

This root-only operation requires explicit confirmation. It first deactivates
only the recognized RollCall PAM lines and hooks, refusing modified or
unrelated entries. It stops the reporter, verifies it is inactive, disables
boot startup, restores the client configuration from the matching RPM's
pristine defaults, and deletes the exact local setup artifacts
`state.json`, `ca.pem`, `host-key` and `host-key.pub` under
`/etc/rollcall/client-setup/`, if present. The setup lock and PAM backups
remain for safe retries and recovery. No other file in that directory is
deleted. System CA trust, separately managed CA/key files, SSH host keys,
password files, all RPMs, firewall rules, any co-installed server and its
database remain unchanged.

Uninstall does not send any network request, revoke a credential, remove a
repository host record or terminate sessions. A clean re-enrollment with
the same SSH host key and machine identity can recover its prior active
binding. If the client previously used its now-deleted dedicated key, a
changed signing key requires explicit authorized repository credential
recovery (verify the new public key and use local `rollcall-admin rotate`
as appropriate). For a retired host, perform any desired authorized
repository-side disable/revocation and session cleanup separately.
Run before erasing client RPMs. Both lifecycle options are standalone;
do not combine them with enrollment or PAM options. If interrupted or
refused, inspect the failure and rerun; PAM may already be disabled or the
reporter stopped. Preserve an independent root recovery session.

Owner reported successful basic RPM repository and reporter operation across
RHEL 8/9 server/client combinations; FreeIPA-managed group access worked on the
RHEL 8 repository after a full service/socket restart and fresh login, with
RHEL 8 and 9 clients. After the cgroup/IP policy corrections in PRs #78 and
#79, the owner also confirmed all four PAM services work on both RPM-installed
client versions with SELinux enforcing. See the recorded matrix below.

## Upgrade, rollback and acceptance

Back up configuration, public CA, protected TLS/host keys where appropriate,
and repository state through site-approved protected storage. Stop the
affected RollCall services and sockets before a maintenance backup or
upgrade; do not stop an unrelated Apache instance. Use the repository
SQLite consistent backup mechanism in docs/storage-design.md or a protected
cold copy of the **entire** stopped data directory, including any SQLite
sidecars. Keep backups out of public package artifacts. Restore only to an
inactive repository with correct ownership and labels. Do not try to run an
old binary against a newer database schema; restore the matching pre-upgrade
backup and package/config set together if rollback is needed.

Upgrade the matching package set in one transaction. Inspect .rpmnew and
.rpmsave files rather than overwrite site settings; explicitly restart the
updated services after the transaction. No automatic repository-side unenrollment occurs
on RPM erase or explicit client uninstall. Do not remove the existing server database for client
reinstallation testing.

## Phase 10c acceptance checklist

### Results reported by the owner (2026-12-21)

| Repository version | RHEL 8 reporter | RHEL 9 reporter |
| --- | --- | --- |
| RHEL 8 | Basic operation passed | Basic operation passed |
| RHEL 9 | Basic operation passed | Basic operation passed |

| Login service (RPM client, SELinux enforcing) | RHEL 8 | RHEL 9 |
| --- | --- | --- |
| Console | Pass | Pass |
| SSH | Pass | Pass |
| GDM | Pass | Pass |
| XRDP | Pass | Pass |

Other reported results:

- Basic automated RPM client setup and enrollment worked with the previous SSH-based workflow; the replacement HTTPS workflow and setup-time group ACLs have not yet been tested on live RHEL.
- FreeIPA-managed groups worked with the RHEL 8 repository after a full
  restart of the repository services/sockets and a fresh login.
- RHEL 9 uninstall/reinstall successfully auto-enrolled again against the
  updated RHEL 8 repository. Exact same-UUID/credential preservation has not
  yet been separately recorded for both releases.
- A user's .hushlogin was observed to suppress console notices; explicit
  helper-side suppression now also covers SSH and requires live validation.
- RHEL 8 graphical correlation required legacy cgroup traversal/metadata
  permissions; RHEL 9 passed after the initial cgroup fix. PR #79 addressed
  the RHEL 8 AVCs and confined IP address collection, with no net_admin grant.
  Its [regression workflow](https://github.com/dkrnet/RollCall/actions/runs/50910018588)
  succeeded. This is not an independently collected live artifact/negative
  test record.

### Remaining checks (run in order on authorized isolated hosts)

For each step record RHEL release, source revision, matching RPM version/release,
role(s), SELinux state, fapolicyd state where applicable, pass/fail/not exercised,
and the observed result. Redact host/user/session identifiers and secrets when
sharing evidence. Keep a separate privileged console/recovery path available
for PAM, service, policy and package lifecycle tests.

1. **Baseline and package inspection (RT-PKG-001/002, RT-PAM-005).**
   - [ ] On isolated RHEL 8/9 hosts already configured with SELinux disabled,
     verify RPM installation, server setup/restart, REST enrollment, reporter
     startup/reporting and PAM enablement/notices, including GUI services when
     installed. Confirm the site's SELinux state remains unchanged and unsafe
     PAM socket metadata is rejected. Retain the separate enforcing tests.
   - [ ] On both RHEL builds, inspect actual all/default, independent client
     and independent server RPM artifacts, dependencies and scriptlets with
     the build commands above. Check exact common dependency, expected
     interpreter, native PAM module where selected, role-only files/policy
     and no automatic PAM/enrollment/firewall modifications.
   - [ ] On each installed host, inspect the role modules and labels and
     verify both overall enforcement and that neither RollCall domain is
     permissive. Review AVCs and confirm real report freshness, hostname
     refresh, and no recurring IP execution failures. Host IP/MAC values
     are not exposed by the current host-list projection; verifying the
     persisted address set needs a separately reviewed read-only diagnostic,
     not a direct live database mutation. Confirm fapolicyd RPM trust and
     actual code execution if active; if not active, mark that case untested.

   Read-only initial commands (on each host):
   ```bash
   cat /etc/redhat-release
   rpm -q rollcall-common rollcall-client rollcall-client-gui rollcall-server
   getenforce
   sudo semanage permissive -l
   sudo semodule -lfull | grep rollcall
   systemctl is-active fapolicyd
   ps -eZ | grep rollcall
   sudo ls -lZ /run/rollcall/
   sudo ss -xlZz | grep /run/rollcall/
   sudo ausearch -m AVC,USER_AVC -ts recent
   ```

   On a repository, run `rollcall-admin hosts --all --verbose` as an authorized
   administrator; on each client, run `rollcall list` as a regular user.
   Compare the recent last-report and last-complete timestamps with normal
   report cadence (default approximately one minute). A role RPM not
   installed on a role-only host is expected.

2. **Service restart, reboot and interruption (RT-042/043/044/045,
   RT-TIME-001, RT-PKG-001).**
   - [ ] Keep a test user's session open; stop just one reporter and confirm
     last-known records remain visible/stale after the configured freshness
     interval. Log the test user out while the reporter is down; restart
     it and verify a fresh complete inventory reconciles the absent session.
     No records on other hosts are deleted. Repeat on each release.
   - [ ] Restart the dedicated repository stack (not unrelated httpd):
     stop rollcall-httpd, rollcall-server, rollcall-admin.socket,
     rollcall-proxy.socket and rollcall-enrollment-auth.socket, then start rollcall-httpd. Check state and host
     UUID persistence, socket labels and fresh inventories from both clients.
   - [ ] On disposable hosts explicitly enable the appropriate service
     (`rollcall-client` or `rollcall-httpd`) if boot startup is desired;
     reboot and check the service, expected domain and labels. A changed
     client boot ID without independent continuity proof must be held;
     independently verify identity before any approve-instance operation
     and verify prior-boot reconciliation only after approval. Restore
     original enablement choices afterward.
   - [ ] With reporter or repository unavailable, test all login paths
     (including logout) and verify ordinary login still succeeds within
     the approved bounded display behavior; re-enable normal reporting.
     Confirm no accumulation of workers or orphan notices.

3. **Enrollment, PAM and package lifecycle (RT-ENROLL-003/004,
   RT-SETUP-GROUP-001, RT-PAM-003/004, RT-PKG-001).**
   - [ ] Exercise separate role installations and combined installation on
     each release. Check initial inactivity, no enrollment or added PAM
     lines before explicit setup. Configure distinct existing local and centrally managed
     role groups and enable REST enrollment before first startup; verify
     existing members can connect without rollcall_local membership or
     restart, unauthorized accounts cannot, and ACLs persist on recreation.
     Test disabled endpoint, valid/wrong passwords, locked/expired accounts,
     unauthorized group membership, root with/without membership, password
     stdin, protected password file (including unsafe mode/owner/link rejection),
     both interactive prompt modes and explicit password argument with
     warning, rate limiting, exact retry, dedicated-key
     fallback, system CA trust, explicit verified CA and wrong CA/hostname.
     Verify no passwords in application logs, child arguments or persisted setup
     files; explicit --password can expose initial argv and external OS logs.
   - [ ] Run standalone --disable-pam and --enable-pam on each existing
     enrolled client; verify only managed entries/hooks change, no enrollment
     change and all four notices return after reactivation.
   - [ ] Record the host UUID and enrollment-status before an isolated
     upgrade and repeat after restart; ensure matching common dependencies,
     role policy replacement, restored labels, preserved config/CA/key,
     complete reports and the login matrix. Use matching old/new RPM sets
     and retain a protected backup for rollback.
   - [ ] Disable PAM explicitly, erase just the client role, and verify
     retained enrollment/config, removed role policy, other role and
     common policy unaffected. Reinstall, enroll if needed, verify exact
     UUID and key continuity and all four notices. Repeat on RHEL 8/9.
     Test server-only erase/reinstall separately with backups; verify
     shared common removal only after both roles, policy cleanup and data
     retention. Do not remove the server host record to force a test pass.

4. **Confinement and coexistence (RT-PKG-001/002, RT-PAM-002/005).**
   - [ ] Verify real server/proxy/client process and socket peer labels,
     private PAM socket permissions, root enrollment-helper domain/socket isolation, proxy/admin separation, unauthorized
     user/Apache access refusal, key and database protection, and properly
     authorized group access on both releases. Follow the
     [confinement plan](selinux-deployment.md); do not widen policy to
     make a negative test succeed.
   - [ ] Test the separate Apache instance alongside an unrelated
     compatible site, before/during/after RollCall install, restart and
     erase. Verify other site's service/config/port/TLS remain unaffected.
     Test fapolicyd enforcement with the RPM backend on both targets
     when configured; do not weaken site policy.

5. **Backup, restore and rollback (RT-STORAGE-002, RT-PKG-001).**
   - [ ] In a disposable repository, record known host IDs, session
     records and last report/complete inventory, stop the dedicated
     services/sockets, back up the entire data directory/config/key and
     matching RPM set in protected storage, then validate recovery into
     an inactive isolated repository using the procedures above.
     Check database ownership/labels and persistence before restarting
     clients; verify reporting resumes normally. Never overwrite a live
     repository or run an older binary against a newer schema.
   - [ ] Exercise matching pre-upgrade RPM + compatible backup rollback
     on the disposable host, including policy replacement, service startup,
     retained configuration and preserved identity. Record results.

Phase 10 remains open until the relevant checks are passed, with any
unexercised security-dependent deployment case explicitly resolved before
release. Phase 11 covers comprehensive system acceptance, supported scale
and security review; the initial login matrix does not replace those gates.
