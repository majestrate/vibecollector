#!/bin/sh
# preremove.sh  (deb)
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    systemctl stop vibecollector.service >/dev/null 2>&1 || true
    systemctl disable vibecollector.service >/dev/null 2>&1 || true
    systemctl --system daemon-reload >/dev/null || true
fi
exit 0