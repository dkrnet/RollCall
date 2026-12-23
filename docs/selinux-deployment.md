# Phase 10b — production confinement candidate and qualification

Status: candidate for isolated enforcing RHEL 8.10 and 9 testing, **not yet
qualified for production**. The earlier source-test policy is not transferable.
No target policy load, live login, or enforcement change is part of ordinary CI.
Use the vendor `selinux-policy-devel` kit during RPM builds. The policy sources
are compiled against each target; separate EL-compatible compile checks are not
vendor runtime qualification.

## Boundary design

Three policy modules match the independent RPMs. Each owns its own .pp payload.

| RPM/module | Purpose |
| --- | --- |
| common / rollcall_common | Exact root-owned /run/rollcall parent |
| client / rollcall_client | Dedicated rollcall_client_t domain; protected client configuration/key, lock, separate PAM hint/login and query/claim sockets |
| server / rollcall_server | Dedicated rollcall_server_t domain; server config/DB, distinct admin and proxy sockets; separate root rollcall_enrollment_auth_t PAM helper and private enrollment-auth socket |

The server stays unprivileged; systemd creates its named socket-activation
listeners as root with the configured socket groups. The kernel socket
context must be the server domain, not init_t; verify this on each target.
Apache stays in the vendor httpd_t domain. It can connect only via the
proxy-labeled RollCall path in the candidate module, while the existing
DAC group and SO_PEERCRED check distinguish the RollCall proxy UID from
unrelated Apache workers. No Apache grant for the admin socket or database.
The administrator path is available to logged-in user domains subject to DAC
and existing server-side NSS authorization. Setup applies role-group ACLs on the root-owned admin socket at every startup without granting application privileges; the proxy and enrollment-auth sockets do not receive these ACLs. Both admin and proxy paths target the same server
domain but distinct files. No grant to connect to init_t or an unconfined
service domain is added.

The optional REST enrollment path uses a distinct root-owned, socket-activated
PAM helper (rollcall_enrollment_auth_t). Its socket is mode 0660, group rollcall,
and the helper validates the repository UID; the repository verifies the root
listener. The helper performs only password/account checks, uses a separate
labeled libffi tmpfs type, and has no direct database or admin socket access.
Only the repository domain is permitted to connect to its socket. The helper
uses the vendor `logging_send_audit_msgs` interface to submit PAM audit records
without granting audit administration or direct audit-log access. The
enrollment helper policy, actual PAM behavior for local and centrally managed accounts, lockout handling,
socket activation labels and admin socket ACLs remain new enforcing-target gates.

The client uses named transitions for each recreated Unix socket and its lock
directory. PAM peer rules are optional for individual vendor service domains;
the existing root-only socket DAC and kernel credential checks remain.
User domains get only the query/notice path access, not the private PAM socket
paths. The role policy does not grant arbitrary peer-domain connect or send.
For XRDP, verify xrdp-sesman's actual vendor/EPEL domain and the PAM path;
do not relabel XRDP or add a shared unconfined-service grant to make it work.
Logind D-Bus policy grants peer messaging, not method-specific authorization;
RollCall's read-only implementation and logind's own authorization remain
essential. The reporter may read process state required for correlation and
the vendor SSH host-key type (read only), or its dedicated RollCall key.
The type cannot distinguish individual SSH host keys; the protected client
configuration selects one key. No arbitrary port-connect permission: the
repository HTTPS port must be labeled http_port_t on the client. Default 8443
and standard 443 are in the vendor HTTP port set; check actual policy for
custom ports rather than reassign another service's port. NSS/DNS access is
also necessary for OS identity and repository name resolution.

The packaged reporter's ctypes callbacks use vendor libffi memory-backed
trampolines. Its policy assigns newly created tmpfs files the
`rollcall_client_tmpfs_t` type and permits mapping those files, including
executable trampoline mappings, without generic `tmpfs_t` write permission
or a process-wide `execmem` grant. Packaged Python workers also retain
the parent launcher's isolated mode. The earlier source-test service
used a shared unconfined service domain and disabled user sites by
environment, so its success did not exercise these RPM policy boundaries.
Check for complete inventory receipt and absence of libffi/user-site AVCs
in the actual installed reporter domain on both targets.

The graphical-session worker uses libsystemd to identify the cgroup
hierarchy for verified session correlation. The client policy permits
`cgroup_t:filesystem getattr` through `fs_getattr_cgroup`. Owner testing
then confirmed all four login notices under enforcing RHEL 9. RHEL 8
still failed graphical correlation; XRDP worked with only the reporter
domain permissive. The RHEL 8 legacy hierarchy produced additional AVCs
for `tmpfs_t:filesystem getattr` and `cgroup_t:dir search`. The policy
adds only those metadata and traversal permissions, not directory listing,
file reads, hierarchy mutation or generic tmpfs file writes.

Host address collection uses the fixed read-only command
`/usr/sbin/ip -j address show`. RHEL 8 AVCs denied map, execute_no_trans,
read, open and execute on `ifconfig_exec_t:file`. The client policy uses
`sysnet_exec_ifconfig` to execute vendor tools with that label in the
reporter domain, without transitioning to ifconfig_t or granting net_admin
or netlink mutation. A net_admin denial during discovery was also reported;
do not grant that capability without a demonstrated legitimate need.
After PR #79 the owner confirmed all four login services on both target
versions with SELinux enforcing. Host IP/MAC data refresh, continued
absence of relevant AVCs, and the remainder of the
[Phase 10c acceptance checklist](rpm-deployment.md#phase-10c-acceptance-checklist)
still need explicit evidence. Permissive testing is diagnostic only;
normal audit behavior and enforcing mode must be restored.

The reporter and repository service units specify dedicated SELinux process
contexts and retain NoNewPrivileges. The enrollment authentication helper also
specifies a dedicated context. They do not silently select an unconfined fallback if an
enabled policy lacks the role type. None requires SELinux to be enabled;
systemd ignores the SELinuxContext directive when disabled. PAM readiness still
requires the correct socket type, root ownership and mode, and verifies the
role label whenever SELinux is enabled (including permissive mode). Named file transitions and file contexts
provide matching labels across recreation/reboot. The packaged setup
relabels its protected config and client-setup directory before starting the
reporter. Custom config/data/key/runtime paths are **not automatically
labeled**; use the standard paths for initial acceptance, and require
separately reviewed site contexts for overrides.

## RPM-managed installation and maintenance

Install the matching RPMs normally on an isolated RHEL 8.10 or 9 test host
with targeted SELinux enforcing. Each package installs or replaces its own
compiled policy at priority 200 as part of its installation/upgrade scriptlet.
Common policy is installed before the dependent server/client policy. The
scriptlets relabel existing standard paths for that role, including retained
configuration and data; common relabels only the shared runtime directory,
not its contents. Missing optional paths are ignored. No manual module load
or relabel step is needed. No services are enabled or started, no PAM stacks
are edited, and no firewall, SELinux enforcement, boolean or local context
configuration is changed. If SELinux is disabled, the targeted policy store
is still updated; live relabeling is skipped. The server and client support
SELinux-disabled sites without changing site settings. Qualify disabled-host
operation separately from the enforcing confinement acceptance tests. Other
SELinux policy types remain outside the targeted-policy qualification.

The RollCall module names at priority 200 are reserved for the RPMs,
including modules loaded manually from the previous candidate. Before
migrating, inspect `semodule -lfull` for conflicting site-owned modules at
other priorities or local contexts using `semanage fcontext -l -C`; resolve
conflicts separately rather than overriding them. Remove earlier source-test
deployments through their own cleanup procedure. Never install the temporary
broad test policy alongside these modules.

After the transaction verify `semodule -lfull` shows the role modules at
priority 200. Before activation, compare `ls -Zd` and `matchpathcon -V`
with expected labels. On activation verify `ps -eZ` and both path and kernel
socket peer contexts (e.g. `ss -xlZz` and local policy/audit inspection).
Stop if socket activation does not use the expected service context; do not
grant access to init_t as a workaround. Do not relabel SSH host keys,
unrelated Apache data or site PAM files.

Before upgrading, stop the affected services and sockets, preserve the
previous RPM set and central consistent backup, and install the matching
RPMs in one transaction; policy is replaced automatically before restarting.
On final removal, deactivate client PAM hooks first if applicable. RPM stops
the affected role's services before erasing its module; only the erased
role's priority-200 policy is removed. Common must remain installed until
both role packages are removed. Standard retained data/config paths are
relabeled to the remaining policy without deleting retained state. During
an upgrade the old RPM's erase scriptlet does not remove the replacement
module. For rollback reinstall the matching earlier RPM set and compatible
data backup; the pre-automatic-policy candidate still needs its documented
manual policy activation if rolled back to that version.

Policy installation/removal or relabel failures are reported as RPM scriptlet
errors, not silently ignored. RPM does not roll back a failed scriptlet;
inspect the diagnostic and verify the modules and labels, repair the cause
and reinstall the affected package before starting services. Manual recovery
of a failed erase may require removing its priority-200 module and restoring
labels on retained paths; do not remove other priorities or modules.

## fapolicyd

Use the RHEL RPM trust backend for **all executable RollCall payloads**:
Python source/bytecode, native PAM module, launchers, WSGI script and packaged
login hook examples. Do not add a secondary RollCall trust manifest,
trust wildcard paths, change rules, or stop/restart fapolicyd. Vendor
documentation explains RPM trust and the RPM package-manager plugin:

- [RHEL 8 security hardening — fapolicyd](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening)
- [RHEL 9 security hardening](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/security_hardening/index)
- [RHEL 9 using SELinux — custom policy](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/using_selinux/red_hat_enterprise_linux-9-using_selinux-en-us.epub)

Before service activation on hosts with active fapolicyd, verify the RPM
trust backend is configured, the package transaction refreshed it, RPM code
ownership/digests remain valid, and the installed code is trusted
(`fapolicyd-cli --check-trustdb`, `rpm -V rollcall-common` and installed role
packages, and vendor-supported trust database inspection). Configuration-file
changes are expected; do not blindly repair them or trust altered executable
files. Some older update paths need an authorized manual
`fapolicyd-cli --update` to refresh RPM trust; verify with site policy.
For explicitly activated profile/autostart hooks prefer symlinks to the
RPM-owned example files, after reviewing contents, rather than copying
executables into untrusted paths; confirm actual execution and trust on both
targets. No additional fapolicyd trust entries are needed by the intended
deployment; sites with stricter rules must review independently. This does
not claim all site policies will permit the code.

## Required live acceptance on each vendor RHEL version

- Build the actual RPM and policy using the installed vendor development kit;
  inspect manifests and module contents. Do not treat CI compilation as
  sufficient. Check independent role and combined installs.
- Confirm targeted enforcing state and all expected role, socket and file
  labels, including after repeated restart and boot. Inventory + CLI + PAM
  SSH/console/GDM/XRDP must work, and login/logout must remain best effort.
- Confirm the actual UNIX peer labels on the repository and enrollment helper sockets, proxy UID
  and local authorization, ordinary/privileged user query roles, and that
  an unrelated Apache worker cannot perform local admin requests or read DB.
- Verify non-privileged users cannot connect to the private PAM paths, cannot
  write the public socket path or key files, and cannot access persisted data.
  Exercise the existing forged-identity and unauthorized query/report cases.
- Confirm HTTPS REST enrollment with existing host-key and dedicated-key selection under enforcement, TLS validation, local and centrally managed PAM/account checks, root group checks, helper isolation, exact re-enrollment, CA and UUID persistence, and NSS role-group socket ACLs after startup and recreation.
- Verify repository port selection, fapolicyd trust with enforcement and
  actual login helper imports, upgrade, uninstall (one role vs both),
  unrelated Apache coexistence and backup/rollback.
- Review recent AVC and FANOTIFY denials using `ausearch` under site
  security procedures. Do not auto-generate broad policy, disable enforcement
  or share unredacted logs. Adjust only narrowly justified permissions in a
  reviewed follow-up; absence of a denial alone does not establish security.

