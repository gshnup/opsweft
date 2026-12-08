#!/bin/sh
set -eu

PUBKEY_SRC="/run/secrets/ansible_ssh_pub"
if [ ! -f "$PUBKEY_SRC" ]; then
    echo "Missing authorized public key at $PUBKEY_SRC" >&2
    exit 1
fi

install -d -m 0700 -o remediator -g remediator /home/remediator/.ssh
install -m 0600 -o remediator -g remediator "$PUBKEY_SRC" /home/remediator/.ssh/authorized_keys

/usr/sbin/nginx
exec /usr/sbin/sshd -D -e
