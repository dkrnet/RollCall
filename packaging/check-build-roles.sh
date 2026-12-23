#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Validate actual RPM conditional parsing using the target's rpmspec; no build
# or package installation occurs. Run from the checkout or pass an absolute SPEC.
# Use the same CLI macros as rpmbuild --with/--without; rpmspec availability
# of those CLI switches varies by vendor RPM version.
set -euo pipefail
spec=${1:-packaging/rollcall.spec}
release=${2:?Supply the RHEL major version (8 or 9)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

check() {
    local expected=$1
    shift
    echo "Checking $expected: $*"
    rpmspec --define "rhel $release" "$@" -P "$spec" > "$tmp/parsed"
    # The vendor parser must expand the TMPDIR setup in every build phase.
    test "$(grep -Fc 'export TMPDIR="$rc_tmpdir"' "$tmp/parsed")" -eq 4
    # Regression guard: verify both target interpreter selections through
    # the vendor parser (EL8 RPM 4.14 cannot parse newer conditional syntax).
    if [[ "$release" == 8 ]]; then
        grep -Eq '^BuildRequires:[[:space:]]+python3\.12$' "$tmp/parsed"
        grep -Eq '^BuildRequires:[[:space:]]+python3\.12-cryptography$' "$tmp/parsed"
        grep -Fq -- '--python "/usr/bin/python3.12"' "$tmp/parsed"
        if [[ "$expected" != client ]]; then
            grep -Eq '^Requires:[[:space:]]+python3\.12-mod_wsgi$' "$tmp/parsed"
        fi
    else
        grep -Eq '^BuildRequires:[[:space:]]+python3$' "$tmp/parsed"
        grep -Eq '^BuildRequires:[[:space:]]+python3-cryptography$' "$tmp/parsed"
        grep -Fq -- '--python "/usr/bin/python3.9"' "$tmp/parsed"
        if [[ "$expected" != client ]]; then
            grep -Eq '^Requires:[[:space:]]+python3-mod_wsgi$' "$tmp/parsed"
        fi
    fi
    rpmspec --define "rhel $release" "$@" -q --builtrpms --qf '%{NAME}\n' "$spec" \
        | grep -Ex "rollcall-(common|client|client-gui|server)" | sort -u > "$tmp/packages"
    printf '%s\n' rollcall-common > "$tmp/expected"
    for role in client server; do
        if [[ "$expected" == all || "$expected" == "$role" ]]; then
            printf 'rollcall-%s\n' "$role" >> "$tmp/expected"
            grep -q "^%files $role" "$tmp/parsed"
            grep -q "^%post $role" "$tmp/parsed"
            grep -q "^%postun $role" "$tmp/parsed"
            grep -Eq "^make -C packaging/selinux .*rollcall_${role}\\.pp" "$tmp/parsed"
            grep -Eq -- "--policy-dir .*--role $role" "$tmp/parsed"
        else
            ! grep -Eq "^%(package|files|pre|post|preun|postun) $role" "$tmp/parsed" || return 1
            ! grep -Eq "^make -C packaging/selinux .*rollcall_${role}\\.pp" "$tmp/parsed" || return 1
            ! grep -Eq -- "--policy-dir .*--role $role" "$tmp/parsed" || return 1
        fi
    done
    if [[ "$expected" != server ]]; then
        printf '%s\n' rollcall-client-gui >> "$tmp/expected"
        grep -q '^%files client-gui
    diff -u "$tmp/expected" "$tmp/packages"
    if [[ "$expected" == server ]]; then
        ! grep -Eq '^BuildRequires:[[:space:]]+(pam-devel|gcc)$|^make -C pam ' "$tmp/parsed" || return 1
    else
        grep -Eq '^BuildRequires:[[:space:]]+pam-devel$' "$tmp/parsed"
        grep -q '^make -C pam ' "$tmp/parsed"
    fi
}
check all
check all --define "_with_all 1"
check all --define "_with_client 1" --define "_with_server 1"
check client --define "_with_client 1"
check client --define "_without_server 1"
check server --define "_with_server 1"
check server --define "_without_client 1"
check client --define "_with_client 1" --define "_without_server 1"
check server --define "_with_server 1" --define "_without_client 1"
for excluded in client server; do
    if rpmspec --define "rhel $release" --define "_with_all 1" --define "_without_${excluded} 1" -P "$spec" > /dev/null 2>&1; then
        echo "Unexpected success for conflicting all and $excluded options" >&2
        exit 1
    fi
done
if rpmspec --define "rhel $release" --define "_without_client 1" --define "_without_server 1" -P "$spec" > /dev/null 2>&1; then
    echo "Unexpected success with no selected roles" >&2
    exit 1
fi
 "$tmp/parsed"
        test "$(grep -Ec '^Requires:[[:space:]]+gtk3
    diff -u "$tmp/expected" "$tmp/packages"
    if [[ "$expected" == server ]]; then
        ! grep -Eq '^BuildRequires:[[:space:]]+(pam-devel|gcc)$|^make -C pam ' "$tmp/parsed" || return 1
    else
        grep -Eq '^BuildRequires:[[:space:]]+pam-devel$' "$tmp/parsed"
        grep -q '^make -C pam ' "$tmp/parsed"
    fi
}
check all
check all --define "_with_all 1"
check all --define "_with_client 1" --define "_with_server 1"
check client --define "_with_client 1"
check client --define "_without_server 1"
check server --define "_with_server 1"
check server --define "_without_client 1"
check client --define "_with_client 1" --define "_without_server 1"
check server --define "_with_server 1" --define "_without_client 1"
for excluded in client server; do
    if rpmspec --define "rhel $release" --define "_with_all 1" --define "_without_${excluded} 1" -P "$spec" > /dev/null 2>&1; then
        echo "Unexpected success for conflicting all and $excluded options" >&2
        exit 1
    fi
done
if rpmspec --define "rhel $release" --define "_without_client 1" --define "_without_server 1" -P "$spec" > /dev/null 2>&1; then
    echo "Unexpected success with no selected roles" >&2
    exit 1
fi
 "$tmp/parsed")" -eq 1
        grep -Eq '^Supplements:.*rollcall-client.*gdm or xrdp' "$tmp/parsed"
    else
        ! grep -Eq '^%(package|files) client-gui$|^Requires:[[:space:]]+gtk3
    diff -u "$tmp/expected" "$tmp/packages"
    if [[ "$expected" == server ]]; then
        ! grep -Eq '^BuildRequires:[[:space:]]+(pam-devel|gcc)$|^make -C pam ' "$tmp/parsed" || return 1
    else
        grep -Eq '^BuildRequires:[[:space:]]+pam-devel$' "$tmp/parsed"
        grep -q '^make -C pam ' "$tmp/parsed"
    fi
}
check all
check all --define "_with_all 1"
check all --define "_with_client 1" --define "_with_server 1"
check client --define "_with_client 1"
check client --define "_without_server 1"
check server --define "_with_server 1"
check server --define "_without_client 1"
check client --define "_with_client 1" --define "_without_server 1"
check server --define "_with_server 1" --define "_without_client 1"
for excluded in client server; do
    if rpmspec --define "rhel $release" --define "_with_all 1" --define "_without_${excluded} 1" -P "$spec" > /dev/null 2>&1; then
        echo "Unexpected success for conflicting all and $excluded options" >&2
        exit 1
    fi
done
if rpmspec --define "rhel $release" --define "_without_client 1" --define "_without_server 1" -P "$spec" > /dev/null 2>&1; then
    echo "Unexpected success with no selected roles" >&2
    exit 1
fi
 "$tmp/parsed" || return 1
    fi
    sort -u "$tmp/expected" -o "$tmp/expected"
    diff -u "$tmp/expected" "$tmp/packages"
    if [[ "$expected" == server ]]; then
        ! grep -Eq '^BuildRequires:[[:space:]]+(pam-devel|gcc)$|^make -C pam ' "$tmp/parsed" || return 1
    else
        grep -Eq '^BuildRequires:[[:space:]]+pam-devel$' "$tmp/parsed"
        grep -q '^make -C pam ' "$tmp/parsed"
    fi
}
check all
check all --define "_with_all 1"
check all --define "_with_client 1" --define "_with_server 1"
check client --define "_with_client 1"
check client --define "_without_server 1"
check server --define "_with_server 1"
check server --define "_without_client 1"
check client --define "_with_client 1" --define "_without_server 1"
check server --define "_with_server 1" --define "_without_client 1"
for excluded in client server; do
    if rpmspec --define "rhel $release" --define "_with_all 1" --define "_without_${excluded} 1" -P "$spec" > /dev/null 2>&1; then
        echo "Unexpected success for conflicting all and $excluded options" >&2
        exit 1
    fi
done
if rpmspec --define "rhel $release" --define "_without_client 1" --define "_without_server 1" -P "$spec" > /dev/null 2>&1; then
    echo "Unexpected success with no selected roles" >&2
    exit 1
fi
