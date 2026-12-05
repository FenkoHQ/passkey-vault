#!/usr/bin/env python3
"""strfry write-policy plugin for a Fenko Vault sync relay.

Accepts an event only if all of these hold:
  - it is kind 30078 (Nostr application data, the kind Fenko Vault uses)
  - its d tag starts with a Fenko Vault sync prefix (pksync-v4- or pksync-v5-)
  - its author (event pubkey) is listed in the allowlist file

strfry checks the event id and signature before calling the plugin, so the
pubkey here is the key that signed the event.

Protocol (see the strfry plugin docs): one JSON request per line on stdin,
one JSON decision per line on stdout. Anything written to stderr lands in
strfry's log; this plugin writes one JSON object per decision there.

Allowlist file: one 64-character hex public key per line. Text after the key
and lines starting with '#' are ignored, so keys can carry a label:

  3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d  laptop

The file is read again whenever its modification time changes; no restart.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone

SYNC_KIND = 30078
SYNC_PREFIXES = {"pksync-v4-": "v4", "pksync-v5-": "v5"}
ALLOWLIST_PATH = os.environ.get("ALLOWLIST", "/app/policy/allowlist.txt")
PUBKEY = re.compile(r"^[0-9a-f]{64}$")

MSG_KIND = "blocked: this relay only accepts Fenko Vault sync events"
MSG_PUBKEY = "blocked: key not on this relay's allowlist"


class Allowlist:
    """Public keys from the allowlist file, reloaded when the file changes."""

    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.keys = frozenset()

    def contains(self, pubkey):
        self.refresh()
        return pubkey in self.keys

    def refresh(self):
        try:
            mtime = os.stat(self.path).st_mtime_ns
        except OSError as error:
            # A missing file allows nobody; say so once, not per event.
            if self.mtime != "missing":
                log({"event": "allowlist-missing", "path": self.path, "error": str(error)})
                self.mtime = "missing"
                self.keys = frozenset()
            return

        if mtime == self.mtime:
            return

        keys, skipped = parse(self.path)
        self.mtime = mtime
        self.keys = keys
        log({"event": "allowlist-loaded", "path": self.path, "keys": len(keys), "skipped": skipped})


def parse(path):
    """Keys from the file, and the count of non-empty lines that were not keys."""
    keys = set()
    skipped = 0
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            words = line.split()
            if not words or words[0].startswith("#"):
                continue

            key = words[0].lower()
            if not PUBKEY.match(key):
                skipped += 1
                continue
            keys.add(key)
    return frozenset(keys), skipped


def log(fields):
    """One JSON object per line on stderr, which strfry copies to its log."""
    line = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **fields}
    print(json.dumps(line, separators=(",", ":")), file=sys.stderr, flush=True)


def protocol(event):
    """'v4' or 'v5' from the d tag, or None when it is not a sync event."""
    for tag in event.get("tags") or []:
        if not isinstance(tag, list) or len(tag) < 2 or tag[0] != "d":
            continue
        value = str(tag[1])
        for prefix, name in SYNC_PREFIXES.items():
            if value.startswith(prefix):
                return name
        return None
    return None


def decide(request, allowlist):
    """(action, reason, message) for one plugin request."""
    event = request.get("event") or {}
    if request.get("type") != "new":
        return "reject", "request-type", "error: unexpected request"

    if event.get("kind") != SYNC_KIND or protocol(event) is None:
        return "reject", "not-sync", MSG_KIND

    if not allowlist.contains(event.get("pubkey")):
        return "reject", "pubkey", MSG_PUBKEY

    return "accept", "allowed", None


def main():
    allowlist = Allowlist(ALLOWLIST_PATH)
    allowlist.refresh()

    for line in sys.stdin:
        try:
            request = json.loads(line)
            event = request["event"]
        except (ValueError, KeyError, TypeError):
            # Without an event id there is nothing to answer; strfry times out and rejects.
            log({"event": "bad-input", "bytes": len(line)})
            continue

        action, reason, message = decide(request, allowlist)
        answer = {"id": event.get("id"), "action": action}
        if message:
            answer["msg"] = message
        print(json.dumps(answer, separators=(",", ":")), flush=True)

        log(
            {
                "event": "write",
                "action": action,
                "reason": reason,
                "id": event.get("id"),
                "pubkey": event.get("pubkey"),
                "kind": event.get("kind"),
                "proto": protocol(event),
                "created_at": event.get("created_at"),
                "bytes": len(event.get("content") or ""),
                "source": request.get("sourceType"),
                "ip": request.get("sourceInfo"),
            }
        )


if __name__ == "__main__":
    main()
