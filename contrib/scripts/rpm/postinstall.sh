#!/bin/sh
# rpm/postinstall.sh
set -e
if [ "$1" -eq 1 ]; then           # fresh install only
    /usr/libexec/vibecollector/create-system-user.sh
    conf=/etc/vibecollector.toml
    if [ ! -f "$conf" ]; then
        vibecollector-genconf > "$conf"
        chmod 640 "$conf"
        chown root:_vibecollector "$conf"
    fi
    if [ -d /run/systemd/system ]; then
        systemd-sysusers /usr/lib/sysusers.d/vibecollector.conf >/dev/null 2>&1 || :
        systemd-tmpfiles --create /usr/lib/tmpfiles.d/vibecollector.conf >/dev/null 2>&1 || :
        systemctl daemon-reload >/dev/null 2>&1 || :
        systemctl preset vibecollector.service >/dev/null 2>&1 || :
        systemctl start vibecollector.service >/dev/null 2>&1 || :
    fi
fi