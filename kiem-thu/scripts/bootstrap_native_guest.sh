#!/bin/bash
# Administrator-only prerequisites inside the newly created disposable guest.
set -euo pipefail
test "$(id -u)" -eq 0
test "$(systemd-detect-virt --vm)" = kvm
grep -q '^disposable=true$' /etc/aegisx-disposable-lab
dnf install -y rust cargo clang bpftool elfutils-libelf-devel zlib-devel gcc make patch pkgconf-pkg-config libcap postgresql-server postgresql-contrib
if ! test -s /var/lib/pgsql/data/PG_VERSION; then
    postgresql-setup --initdb
fi
# The stock loopback host rules use ident. The dedicated VM uses SCRAM passwords.
sed -i -E '/^host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1\/32|::1\/128)/s/ident/scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
systemctl start postgresql
install -d -o aegisxlab -g aegisxlab -m 700 /home/aegisxlab/.local/bin /home/aegisxlab/source /home/aegisxlab/native-reports /home/aegisxlab/credential-lab
sha256sum /usr/lib/systemd/user/service.d/10-timeout-abort.conf
uname -r
test -r /sys/kernel/btf/vmlinux
