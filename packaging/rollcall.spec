# SPDX-License-Identifier: AGPL-3.0-only
# Development candidate only; release version requires owner approval.
# SELinux store operations deliberately propagate errors. Only targeted policy
# at the reserved package priority is modified; no site-wide relabel.
%if 0%{?rhel} == 8
%global rc_python /usr/bin/python3.12
%global rc_purelib %{_prefix}/lib/python3.12/site-packages
%global rc_python_rpm python3.12
%global rc_crypto_rpm python3.12-cryptography
%global rc_wsgi_rpm python3.12-mod_wsgi
%elif 0%{?rhel} == 9
%global rc_python /usr/bin/python3.9
%global rc_purelib %{_prefix}/lib/python3.9/site-packages
%global rc_python_rpm python3
%global rc_crypto_rpm python3-cryptography
%global rc_wsgi_rpm python3-mod_wsgi
%else
%{error:RollCall requires RHEL 8.10 or RHEL 9}
%endif
# Compile against the selected runtime, not the RHEL 8 platform Python.
%global __python3 %{rc_python}
%global __brp_python_bytecompile %{nil}

Name:           rollcall
Version:        0.1.0
Release:        0.1.dev0%{?dist}
Summary:        Distributed OS session tracking
License:        AGPL-3.0-only
URL:            https://github.com/dkrnet/RollCall
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  %{rc_python_rpm}
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pam-devel
BuildRequires:  systemd-rpm-macros
BuildRequires:  selinux-policy-devel
BuildRequires:  findutils
BuildRequires:  %{rc_crypto_rpm}

%description
RollCall is a repository and host agent for distributed OS session observation.

%package common
Summary:        Shared RollCall models and protocols
BuildArch:      noarch
Requires:       %{rc_python_rpm}
Requires:       %{rc_crypto_rpm}
Requires:       selinux-policy-targeted
Requires(post): selinux-policy-targeted
Requires(postun): selinux-policy-targeted
Requires:       policycoreutils
Requires(post): policycoreutils
Requires(post): libselinux-utils
Requires(postun): policycoreutils
Requires(postun): libselinux-utils
Requires(post): systemd
%description common
Shared protocol, configuration and authentication code.

%package server
Summary:        RollCall repository and local administration
BuildArch:      noarch
Requires:       rollcall-common = %{version}-%{release}
Requires(post): rollcall-common = %{version}-%{release}
Requires(postun): rollcall-common
Requires:       httpd
Requires:       mod_ssl
Requires:       %{rc_wsgi_rpm}
Requires:       mailcap
Requires:       bash
Requires:       coreutils
Requires:       policycoreutils
Requires(post): policycoreutils
Requires(post): libselinux-utils
Requires(postun): policycoreutils
Requires(postun): libselinux-utils
Requires(pre):  shadow-utils
Requires(pre):  glibc-common
Requires(pre):  coreutils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%description server
Central repository service, protected local administration and dedicated
Apache HTTPS configuration. Requires explicit deployment configuration.

%package client
Summary:        RollCall host agent, user query and PAM integration
Requires:       rollcall-common = %{version}-%{release}
Requires(post): rollcall-common = %{version}-%{release}
Requires(postun): rollcall-common
Requires:       systemd
Requires:       systemd-libs
Requires:       pam
Requires:       gtk3
Requires:       openssh-clients
Requires:       bash
Requires:       coreutils
Requires:       policycoreutils
Requires(post): policycoreutils
Requires(post): libselinux-utils
Requires(postun): policycoreutils
Requires(postun): libselinux-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%description client
Privileged host reporter, user CLI, and optional login notification
components. Does not enroll or modify PAM on installation.

%prep
%autosetup

%build
make -C pam CC="%{__cc}" CFLAGS="%{optflags}" LDFLAGS="%{?build_ldflags}"
make -C packaging/selinux -f /usr/share/selinux/devel/Makefile rollcall_common.pp rollcall_client.pp rollcall_server.pp

%install
%{rc_python} packaging/stage.py --root "%{buildroot}" \
    --python "%{rc_python}" --purelib "%{rc_purelib}" \
    --libdir "%{_libdir}" --unitdir "%{_unitdir}" --tmpfilesdir "%{_tmpfilesdir}" \
    --policy-dir packaging/selinux
# Generate deterministic bytecode for the chosen interpreter, with deployed paths.
%{rc_python} -m compileall -q -f --invalidation-mode checked-hash \
    -s "%{buildroot}" "%{buildroot}%{rc_purelib}/rollcall"

%check
PYTHONPATH=src %{rc_python} -m unittest discover -s tests -p test_packaging.py
PYTHONPATH=src %{rc_python} -m unittest discover -s tests -p test_setup.py
PYTHONPATH=src %{rc_python} -m unittest discover -s tests -p test_selinux_policy.py

%pre server
set -e
for group in rollcall rollcall_proxy rollcall_local rollcall_admins rollcall_auditors rollcall_enrollment; do
    getent group "$group" >/dev/null || groupadd -r "$group"
done
for account in rollcall rollcall_proxy; do
    if getent passwd "$account" >/dev/null; then
        # Do not silently adopt a login-capable or mismatched user.
        test "$(id -gn "$account")" = "$account"
        test "$(id -u "$account")" != 0
        test "$(id -g "$account")" != 0
        case "$(getent passwd "$account" | cut -d: -f7)" in
            /sbin/nologin|/usr/sbin/nologin) ;;
            *) echo "RollCall requires a dedicated non-login account: $account" >&2; exit 1;;
        esac
    else
        home=/var/lib/rollcall
        [ "$account" != rollcall_proxy ] || home=/usr/libexec/rollcall
        useradd -r -M -g "$account" -d "$home" -s /sbin/nologin "$account"
    fi
done
test "$(id -u rollcall)" != "$(id -u rollcall_proxy)"

%post common
# Replace the package-owned priority-200 module, including on upgrade.
semodule -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/rollcall_common.pp || exit 1
# Runtime directory creation only; no service preset or activation.
systemd-tmpfiles --create %{_tmpfilesdir}/rollcall.conf || :
if selinuxenabled; then
    restorecon -i /run/rollcall || exit 1
fi

%post server
# Replace the package-owned priority-200 module, including on upgrade.
semodule -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/rollcall_server.pp || exit 1
if selinuxenabled; then
    restorecon -Ri /usr/libexec/rollcall/server /etc/rollcall/server.conf \
        /var/lib/rollcall /run/rollcall/https-proxy.sock /run/rollcall/admin.sock \
        /run/rollcall-httpd /usr/libexec/rollcall/wsgi /usr/libexec/rollcall/empty-www || exit 1
fi
systemctl daemon-reload >/dev/null 2>&1 || :

%post client
# Replace the package-owned priority-200 module, including on upgrade.
semodule -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/rollcall_client.pp || exit 1
if selinuxenabled; then
    restorecon -Ri /usr/libexec/rollcall/reporter /etc/rollcall/client.conf \
        /etc/rollcall/client-setup /run/rollcall/reporter \
        /run/rollcall/pam-hint.sock /run/rollcall/pam-login.sock \
        /run/rollcall/query.sock /run/rollcall/pam-notice.sock || exit 1
fi
systemctl daemon-reload >/dev/null 2>&1 || :

%preun server
if [ "$1" -eq 0 ]; then
    systemctl disable --now rollcall-httpd.service rollcall-admin.socket rollcall-proxy.socket >/dev/null 2>&1 || :
    systemctl stop rollcall-server.service >/dev/null 2>&1 || :
fi

%preun client
if [ "$1" -eq 0 ]; then
    systemctl disable --now rollcall-client.service >/dev/null 2>&1 || :
fi

%postun common
# Do not remove the replacement module during an RPM upgrade.
if [ "$1" -eq 0 ]; then
    semodule -s targeted -X 200 -r rollcall_common || exit 1
    if selinuxenabled; then
        restorecon -i /run/rollcall || exit 1
    fi
fi

%postun server
# Do not remove the replacement module during an RPM upgrade.
if [ "$1" -eq 0 ]; then
    semodule -s targeted -X 200 -r rollcall_server || exit 1
    if selinuxenabled; then
        restorecon -Ri /usr/libexec/rollcall/server /etc/rollcall/server.conf \
        /var/lib/rollcall /run/rollcall/https-proxy.sock /run/rollcall/admin.sock \
        /run/rollcall-httpd /usr/libexec/rollcall/wsgi /usr/libexec/rollcall/empty-www || exit 1
    fi
fi
systemctl daemon-reload >/dev/null 2>&1 || :

%postun client
# Do not remove the replacement module during an RPM upgrade.
if [ "$1" -eq 0 ]; then
    semodule -s targeted -X 200 -r rollcall_client || exit 1
    if selinuxenabled; then
        restorecon -Ri /usr/libexec/rollcall/reporter /etc/rollcall/client.conf \
        /etc/rollcall/client-setup /run/rollcall/reporter \
        /run/rollcall/pam-hint.sock /run/rollcall/pam-login.sock \
        /run/rollcall/query.sock /run/rollcall/pam-notice.sock || exit 1
    fi
fi
systemctl daemon-reload >/dev/null 2>&1 || :

%files common
%license LICENSE
%dir %{rc_purelib}/rollcall
%{rc_purelib}/rollcall/__init__.py
%{rc_purelib}/rollcall/__pycache__
%{rc_purelib}/rollcall/common
%dir %{_sysconfdir}/rollcall
%dir %{_libexecdir}/rollcall
%dir %{_docdir}/rollcall
%{_docdir}/rollcall/README.md
%{_docdir}/rollcall/rpm-deployment.md
%{_docdir}/rollcall/selinux-deployment.md
%{_datadir}/selinux/packages/targeted/rollcall_common.pp
%{_tmpfilesdir}/rollcall.conf
%ghost %dir /run/rollcall

%files server
%{rc_purelib}/rollcall/server
%{_sbindir}/rollcall-admin
%{_libexecdir}/rollcall/server
%{_libexecdir}/rollcall/wsgi
%dir %{_libexecdir}/rollcall/empty-www
%attr(0700,rollcall,rollcall) %dir %{_localstatedir}/lib/rollcall
%config(noreplace) %attr(0640,root,rollcall) %{_sysconfdir}/rollcall/server.conf
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/sysconfig/rollcall-server
%config(noreplace) %{_sysconfdir}/httpd/conf/rollcall.conf
%{_unitdir}/rollcall-server.service
%{_unitdir}/rollcall-httpd.service
%{_unitdir}/rollcall-proxy.socket
%{_unitdir}/rollcall-admin.socket
%{_datadir}/selinux/packages/targeted/rollcall_server.pp

%files client
%{rc_purelib}/rollcall/client
%{_bindir}/rollcall
%{_sbindir}/rollcall-setup
%{_libexecdir}/rollcall/reporter
%{_libexecdir}/rollcall/login-notice
%{_libexecdir}/rollcall/graphical-notice
%{_libdir}/security/pam_rollcall.so
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/rollcall/client.conf
%{_unitdir}/rollcall-client.service
%{_docdir}/rollcall/pam
%{_datadir}/selinux/packages/targeted/rollcall_client.pp

%changelog
* Sun Dec 20 2026 RollCall Contributors - 0.1.0-0.1.dev0
- Initial Phase 10 RPM payload and inactive deployment units.
