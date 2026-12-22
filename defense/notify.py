"""Posts new alerts to a webhook (Slack, Mattermost, or anything accepting {"text": ...})."""
import http.client
import json
import sys
import urllib.request


def message(alerts):
    lines = []
    for a in alerts[:20]:
        # no backtick: the name must not be able to close the code block below
        account = f" on {a.account[:64]!r}".replace("`", "'") if a.account else ""
        lines.append(f"[{a.severity.upper()}] {a.rule} from "
                     f"{a.ip or 'several addresses'}{account}")
    if len(alerts) > 20:
        lines.append(f"... and {len(alerts) - 20} more")
    text = "\n".join(lines)
    # account names are chosen by attackers: inside a code block, "@all" pings nobody
    # and links stay text. Slack also wants these three characters escaped.
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"```\n{text}\n```"


def notify(url, alerts):
    """A broken webhook is worth a warning, never a crash."""
    try:
        request = urllib.request.Request(url, json.dumps({"text": message(alerts)}).encode(),
                                         {"Content-Type": "application/json"})
        urllib.request.urlopen(request, timeout=5).close()
    except (OSError, ValueError, http.client.HTTPException) as error:
        print(f"webhook: {error}", file=sys.stderr)
