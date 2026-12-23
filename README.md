# Sentinelle Defense

Spots SSH password attacks across several servers, and blocks where they come from with
nftables. Python 3.9 or newer, no dependencies.

Three failures on `web1` and three on `web2` look harmless on each machine. Seen together,
they are a brute force attack.

    log ── agent ──HTTPS, signed──▶ server ── SQLite ── dashboard
             │                         │
          nftables ◀── block list ─────┘

This is a young project. Try it on test machines before trusting it with real ones.

## Install

    python3 -m venv .venv
    . .venv/bin/activate
    pip install .

## Try it

No server needed to see what the rules find:

    defense scan examples/auth.log
    sudo journalctl -o short-iso _UID=0 _COMM=sshd _COMM=sshd-session | defense scan -

## Install on real machines

On Debian or Ubuntu (`apt install python3-venv openssl nftables`), from a clone of this
repository:

    sudo sh deploy/install.sh server server.example    # on the server
    sudo sh deploy/install.sh agent                    # on each machine

The script creates the user, the virtual environment, the systemd unit, the configuration and,
on the server, a certificate valid for one year. It starts nothing new and prints the next
steps. Run it again to upgrade.

## Run it by hand

Without a certificate from your own authority, make one (replace `server.example` with the
name the agents use), then copy `cert.pem` (never `key.pem`) to each machine:

    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -keyout key.pem -out cert.pem \
        -subj "/CN=server.example" -addext "subjectAltName=DNS:server.example" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign"

The agent reads a log file. On systems without `/var/log/auth.log`, install `rsyslog`.

On the server, give each machine its own key:

    defense machine add web1     # once per machine, prints the key to give it
    defense user add alice --role admin
    defense server --keys keys.json --host 0.0.0.0 --cert cert.pem --tls-key key.pem \
        --never 192.0.2.0/24

On each machine:

    SENTINELLE_KEY=... defense agent /var/log/auth.log --url https://server:8443 \
        --machine web1 --never 192.0.2.0/24

**The agent applies nothing by default**: it prints the rules it would load. Once they look
right, add `--apply` (needs `CAP_NET_ADMIN`), and always list your administrators' addresses
with `--never`. If sshd does not listen on port 22, pass `--ssh-port`.

With a private certificate authority, give the agent `--ca ca.pem`.

`defense machine list` shows the machines, `defense machine remove web1` revokes one. A
running server picks up the change within a few seconds.

## Dashboard

It listens on `127.0.0.1:8444`, so reach it through an SSH tunnel
(`ssh -L 8444:127.0.0.1:8444 server`, then open `https://localhost:8444`; plain `http` if the
server runs without a certificate). `--dashboard-host` exposes it further, with TLS.

Viewers see blocks, alerts and agents. Admins can also unblock an address and read the audit
log. From the command line: `defense alerts`, `blocks`, `unblock IP`, `audit`, `user list`.

Set `SENTINELLE_WEBHOOK` to get new alerts in Slack or Mattermost.

## Rules

| Alert | Condition | Window | Severity |
|---|---|---|---|
| Brute force | 5 failures from one address | 5 min | medium |
| Slow brute force | 20 failures from one address | 1 h | medium |
| Password spraying | 4 accounts tried by one address | 5 min | high |
| Distributed attack | 5 addresses aiming at one account | 5 min | high |
| Login after failures | a success while one address reaches one of the first three | | critical |
| Login during distributed attack | a success from one of the addresses of a distributed attack | 5 min | critical |

Addresses are blocked for 60 minutes (`--block-minutes`). Distributed attacks are reported but
not blocked, not even after a successful login: their addresses may include a legitimate user
who mistyped a password. Check a "login during distributed attack" alert by hand.

Thresholds can be changed with `--rules rules.json`, for instance:

    {"failures": 8, "window_minutes": 10}

## Deployment

`deploy/` holds systemd units for both sides, and the `Dockerfile` builds the server. Neither
has been run in production yet.
Start from `deploy/agent.env.example` and `deploy/server.env.example`. The units expect the package in `/opt/sentinelle`, a
`sentinelle` system user and files in `/etc/sentinelle`, readable by that user only. On the
server, run the commands as that user:

    sudo -u sentinelle /opt/sentinelle/bin/defense alerts --db /var/lib/sentinelle/defense.db

## Security

- Every request is signed with the machine's key, and so is the block list sent back.
- TLS is mandatory beyond the local machine.
- Account names are chosen by attackers: they are escaped wherever they are shown.
- Dashboard passwords are hashed with scrypt, and failed logins are rate limited.
- **Any local user can write a fake `sshd` line with `logger`**, and get an innocent address
  blocked. Protect your own networks with `--never`.

## Limitations

- Never load tested; SQLite on a single server.
- Public key failures are not counted.
- Classic syslog dates are ambiguous during the hour repeated when clocks go back.
- If the log is rotated twice while the agent is stopped, the file in between is skipped.
  Compressed rotations are not read: use `delaycompress`.
- A distributed attack that also changes account every time goes unnoticed.
- Events are kept for 7 days; alerts and the audit log are never purged.

## Roadmap

- PostgreSQL for larger fleets
- Field testing with real certificates and real traffic

## Tests

    python -m unittest discover -s tests -t .
