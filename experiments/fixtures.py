"""Realistic (Debian/Ubuntu-style) base files used by the scenario suite and the fuzzer."""
import random

_rng = random.Random(20260514)


def blob(n):
    return b"\x7fELF" + bytes(_rng.getrandbits(8) for _ in range(n))


SSHD = """# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#PermitRootLogin yes
PermitRootLogin prohibit-password
PasswordAuthentication no
#PasswordAuthentication yes
PubkeyAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
ClientAliveInterval 300
ClientAliveCountMax 2
Banner /etc/issue.net
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
AllowUsers alice bob
Match Address 10.0.0.0/8
    X11Forwarding no
"""

SYSCTL = """# /etc/sysctl.conf - local kernel parameters
#net.ipv4.ip_forward=1
kernel.randomize_va_space = 2
vm.swappiness = 60
net.ipv4.tcp_syncookies = 1
net.core.somaxconn = 1024
fs.file-max = 100000
"""

SUDOERS = """Defaults\tenv_reset
Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# User privilege specification
root\tALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo\tALL=(ALL:ALL) ALL
#includedir /etc/sudoers.d
"""

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
"""

SHADOW = """root:$6$rootsalt$Zr0otHashHashHashHashHashHash:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
alice:$6$alicesalt$AliceHashHashHashHashHashHash:19000:0:99999:7:::
bob:$6$bobsalt$BobHashHashHashHashHashHashHash:19000:0:99999:7:::
"""

GROUP = """root:x:0:
adm:x:4:alice
sudo:x:27:alice
docker:x:999:bob
alice:x:1000:
bob:x:1001:
"""

CRONTAB = """SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root
# m h dom mon dow user  command
17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )
"""

CRON_BACKUP = "30 2 * * * backup /usr/local/bin/backup.sh\n"
HOSTS = "127.0.0.1 localhost\n127.0.1.1 vm\n::1 ip6-localhost ip6-loopback\n"
RESOLV = "nameserver 10.0.2.3\nsearch lan\n"
FSTAB = "UUID=1111-2222 / ext4 defaults 0 1\nUUID=3333-4444 /boot ext4 defaults 0 2\n"
PAM_SSHD = "# PAM configuration for the Secure Shell service\n@include common-auth\naccount required pam_nologin.so\n@include common-account\nsession required pam_limits.so\n"
PAM_SUDO = "#%PAM-1.0\nsession required pam_env.so readenv=1 user_readenv=0\n@include common-auth\n@include common-account\n"
SOURCES = "deb http://archive.ubuntu.com/ubuntu noble main restricted\n"
SUDOERS_D = "alice ALL=(ALL) /usr/bin/systemctl status *\n"
SSHD_D = "X11Forwarding no\n"
ROOT_KEYS = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRootKeyRootKeyRootKeyRootKeyRootKey1234 root@admin\n"
ALICE_KEYS = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceKeyAliceKeyAliceKeyAliceKey567890 alice@laptop\n"
AUDIT = "-w /etc/passwd -p wa -k identity\n-w /etc/shadow -p wa -k identity\n"
TWPOL = "@@section FS\n(rulename = \"Critical\", severity = 100)\n{\n  /etc -> $(IgnoreNone)-SHa ;\n}\n"

BACKUP_SH = """#!/bin/bash
# nightly backup
set -e
SRC=/srv/data
DEST=/backup/$(date +%F)
mkdir -p "$DEST"
rsync -a "$SRC/" "$DEST/"   # sync
echo "done"
"""

DEPLOY_SH = """#!/bin/bash
cat > /etc/myapp/motd <<'EOF'
Welcome to myapp
EOF
systemctl restart myapp
"""

MONITOR_PY = '''#!/usr/bin/env python3
"""Simple service monitor."""
import os
import socket
import sys

DEBUG = False
TIMEOUT = 3


def check(host, port=22):
    """Return True if the host answers."""
    try:
        socket.create_connection((host, port), timeout=TIMEOUT).close()
        return True
    except OSError:
        return False


def main(argv):
    hosts = argv[1:] or ["localhost"]
    for h in hosts:
        print(h, "up" if check(h) else "down")
    if DEBUG:
        os.system("echo debug finished")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''

LS_V1, DPKG_V1, TWD = blob(4096), blob(4096), blob(2048)

# rel path -> (content, mode)
BASE = {
    "etc/ssh/sshd_config": (SSHD, 0o644), "etc/ssh/sshd_config.d/10-local.conf": (SSHD_D, 0o644),
    "etc/sysctl.conf": (SYSCTL, 0o644), "etc/sudoers": (SUDOERS, 0o440),
    "etc/sudoers.d/90-alice": (SUDOERS_D, 0o440),
    "etc/passwd": (PASSWD, 0o644), "etc/shadow": (SHADOW, 0o640), "etc/group": (GROUP, 0o644),
    "etc/crontab": (CRONTAB, 0o644), "etc/cron.d/backup": (CRON_BACKUP, 0o644),
    "etc/hosts": (HOSTS, 0o644), "etc/resolv.conf": (RESOLV, 0o644), "etc/fstab": (FSTAB, 0o644),
    "etc/pam.d/sshd": (PAM_SSHD, 0o644), "etc/pam.d/sudo": (PAM_SUDO, 0o644),
    "etc/apt/sources.list": (SOURCES, 0o644), "etc/audit/audit.rules": (AUDIT, 0o640),
    "etc/tripwire/twpol.txt": (TWPOL, 0o600), "var/lib/tripwire/vm.twd": (TWD, 0o600),
    "root/.ssh/authorized_keys": (ROOT_KEYS, 0o600), "home/alice/.ssh/authorized_keys": (ALICE_KEYS, 0o600),
    "usr/local/bin/backup.sh": (BACKUP_SH, 0o755), "opt/app/deploy.sh": (DEPLOY_SH, 0o755),
    "opt/app/monitor.py": (MONITOR_PY, 0o755),
    "usr/bin/ls": (LS_V1, 0o755), "usr/bin/dpkg": (DPKG_V1, 0o755),
}
EXTRA_DIRS = ["etc/apt/sources.list.d", "tmp", "home/bob", "etc/ld.so.conf.d"]
