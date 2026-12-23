#!/bin/sh
# Installs the server or the agent on Debian/Ubuntu. Safe to run again to upgrade:
# existing configuration, keys and certificates are never overwritten.
#
#   sudo sh deploy/install.sh server server.example    # the name agents will use
#   sudo sh deploy/install.sh agent
set -eu
umask 022

PREFIX=/opt/sentinelle
CONFIG=/etc/sentinelle
UNITS=/etc/systemd/system
source_dir=$(cd "$(dirname "$0")/.." && pwd)
role=${1:-}
host=${2:-}

die() { echo "install: $*" >&2; exit 1; }

case $role in
    server) [ -n "$host" ] || die "usage: install.sh server NAME (DNS name of this server)"
            tools="python3 openssl" ;;
    agent)  tools="python3 nft" ;;
    *)      die "usage: install.sh server NAME | agent" ;;
esac
# goes into the certificate: nothing but a DNS name
case $host in *[!A-Za-z0-9.-]*) die "invalid name: $host" ;; esac
[ "$(id -u)" -eq 0 ] || die "run me with sudo"
for tool in $tools; do
    command -v "$tool" >/dev/null || die "$tool is missing (apt install python3-venv openssl nftables)"
done

id sentinelle >/dev/null 2>&1 || useradd --system --user-group --no-create-home \
    --shell /usr/sbin/nologin sentinelle

[ -x "$PREFIX/bin/pip" ] || python3 -m venv "$PREFIX" || die "apt install python3-venv"
"$PREFIX/bin/pip" install --quiet --upgrade "$source_dir"

install -d -m 750 -o root -g sentinelle "$CONFIG"
install -d -m 755 "$UNITS"
install -m 644 "$source_dir/deploy/sentinelle-$role.service" "$UNITS/"

if [ "$role" = server ]; then
    install -d -m 750 -o sentinelle -g sentinelle /var/lib/sentinelle
    if [ ! -e "$CONFIG/keys.json" ]; then
        echo '{}' > "$CONFIG/keys.json"
        chown sentinelle:sentinelle "$CONFIG/keys.json"
        chmod 600 "$CONFIG/keys.json"
    fi
    [ -e "$CONFIG/server.env" ] || install -m 600 "$source_dir/deploy/server.env.example" "$CONFIG/server.env"
    if [ ! -e "$CONFIG/cert.pem" ]; then
        openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
            -keyout "$CONFIG/key.pem" -out "$CONFIG/cert.pem" -subj "/CN=$host" \
            -addext "subjectAltName=DNS:$host,DNS:localhost,IP:127.0.0.1" \
            -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" 2>/dev/null \
            || die "openssl could not create the certificate"
        chown root:sentinelle "$CONFIG/key.pem"
        chmod 640 "$CONFIG/key.pem"
        chmod 644 "$CONFIG/cert.pem"
    fi
else
    [ -e "$CONFIG/agent.env" ] || install -m 600 "$source_dir/deploy/agent.env.example" "$CONFIG/agent.env"
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # on an upgrade, run the new code; a stopped service stays stopped
    systemctl try-restart "sentinelle-$role"
fi

if [ "$role" = server ]; then
    cat <<END

Server installed. Next:
  1. sudo $PREFIX/bin/defense machine add web1 --keys $CONFIG/keys.json
  2. sudo -u sentinelle $PREFIX/bin/defense user add admin --role admin --db /var/lib/sentinelle/defense.db
  3. sudo systemctl enable --now sentinelle-server
  4. copy $CONFIG/cert.pem (never key.pem) to each machine
END
else
    cat <<END

Agent installed. Next:
  1. put SENTINELLE_KEY, MACHINE and SERVER_URL in $CONFIG/agent.env
  2. copy the server's cert.pem to $CONFIG/cert.pem (readable by everyone is fine)
  3. sudo systemctl enable --now sentinelle-agent
  4. read "journalctl -u sentinelle-agent": it is a dry run until you add --apply
END
fi
