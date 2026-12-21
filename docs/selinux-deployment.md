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
| server / rollcall_server | Dedicated rollcall_server_t domain; server configuration, repository database, distinct admin and proxy socket paths |

The server stays unprivileged; systemd creates its named socket-activation
listeners as root with the configured socket groups. The kernel socket
context must be the server domain, not init_t; verify this on each target.
Apache stays in the vendor httpd_t domain. It can connect only via the
proxy-labeled RollCall path in the candidate module, while the existing
DAC group and SO_PEERCRED check distinguish the RollCall proxy UID from
unrelated Apache workers. No Apache grant for the admin socket or database.
The administrator path is available to logged-in user domains subject to DAC
and existing server-side NSS authorization. Both paths target the same server
domain but distinct files. No grant to connect to init_t or an unconfined
service domain is added.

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

Both service units specify the dedicated SELinux process context and retain
NoNewPrivileges. They do not silently select an unconfined fallback if an
enabled policy lacks the role type. Named file transitions and file contexts
provide matching labels across recreation/reboot. The packaged setup
relabels its protected config and client-setup directory before starting the
reporter. Custom config/data/key/runtime paths are **not automatically
labeled**; use the standard paths for initial acceptance, and require
separately reviewed site contexts for overrides.

## Explicit installation and maintenance

RPM installation only places compiled policy files under
/usr/share/selinux/packages/targeted. It does not load policy, edit site
contexts, start services, edit login PAM stacks, or change firewall rules.
This is intentional: an administrator must inspect and install only the
applicable role modules before starting services. Review installed module
names and priorities with `semodule -lfull`; if any matching RollCall
module exists at an unexpected priority, resolve that conflict by review,
not by overriding it. Remove earlier source-test deployments through their
own cleanup procedure before proceeding. Never install the temporary broad
test policy alongside these modules.

On an isolated, enforcing targeted-policy test host, after installing the
matching packages, as root install the common and applicable role modules
in a single transaction (example for combined host):

```bash
cd /usr/share/selinux/packages/targeted
semodule -X 200 -i rollcall_common.pp rollcall_server.pp rollcall_client.pp
```

For client-only or server-only, omit the other role module. Check the
actual installed priority/types with `semodule -lfull`; do not change existing
system booleans or enforcement. Relabel only RollCall-owned standard
paths that exist, including the shared runtime parent and the relevant
service entrypoint, server data/config and Apache WSGI/empty-www directories
or client config and setup directory. For a combined host before first start:
```bash
restorecon -v /run/rollcall /usr/libexec/rollcall/server /usr/libexec/rollcall/reporter
restorecon -v /etc/rollcall/server.conf /etc/rollcall/client.conf
restorecon -Rv /var/lib/rollcall /usr/libexec/rollcall/wsgi /usr/libexec/rollcall/empty-www
# Only if already present:
test ! -d /etc/rollcall/client-setup || restorecon -Rv /etc/rollcall/client-setup
```
Do not relabel SSH host keys, unrelated Apache data, or site PAM files.
On activation, compare `ls -Zd`, `matchpathcon -V`, `ps -eZ`, and socket
contexts with the expected module types. Verify both path and kernel socket
peer context (e.g. with `ss -xlZz` and local policy/audit inspection). Stop
if socket activation does not use the expected service context; do not
grant access to init_t as a workaround. Also verify any pre-existing
local-context overrides using `semanage fcontext -l -C`.

Before an RPM upgrade, stop the affected services and sockets, preserve
the previous policy/package set and central consistent backup, and after
installing reviewed matched RPMs explicitly reload the corresponding
priority-200 modules and relabel the exact paths before restarting. Do not
remove preserved state. On final role removal, first deactivate its PAM
hooks if applicable, stop its services (including server sockets) and
remove only that role's expected priority-200 module (`semodule -X 200 -r
rollcall_client` or `rollcall_server`). Only remove the common module after
both role modules are removed. Confirm no foreign module owns the name.
Relabel retained RollCall data/config paths to the now-applicable default
labels; do not delete them. RPM erase does not unload policy automatically:
site-managed policy state is deliberately separate from package transactions.
For rollback reinstall the exact earlier package and policy versions together
with the corresponding compatible data backup and restore the path labels.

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
- Confirm the actual UNIX peer labels on both repository sockets, proxy UID
  and local authorization, ordinary/privileged user query roles, and that
  an unrelated Apache worker cannot perform local admin requests or read DB.
- Verify non-privileged users cannot connect to the private PAM paths, cannot
  write the public socket path or key files, and cannot access persisted data.
  Exercise the existing forged-identity and unauthorized query/report cases.
- Confirm both direct SSH host-key and dedicated-key setup under enforcement,
  HTTPS TLS validation, re-enrollment, CA and UUID persistence, and DNS/NSS
  behavior including any supported domain configuration.
- Verify repository port selection, fapolicyd trust with enforcement and
  actual login helper imports, upgrade, uninstall (one role vs both),
  unrelated Apache coexistence and backup/rollback.
- Review recent AVC and FANOTIFY denials using `ausearch` under site
  security procedures. Do not auto-generate broad policy, disable enforcement
  or share unredacted logs. Adjust only narrowly justified permissions in a
  reviewed follow-up; absence of a denial alone does not establish security.
