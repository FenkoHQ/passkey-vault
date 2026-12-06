# Running your own Fenko Vault sync relay

Fenko Vault syncs devices through Nostr relays. The apps ship with four public relays, and anyone can read the encrypted events stored on them. If you want sync traffic to stay on a server you control, run your own relay and point every device at it.

This folder has a working setup: [strfry](https://github.com/hoytech/strfry) behind [Caddy](https://caddyserver.com), in Docker Compose, with a write-policy plugin that accepts only Fenko Vault sync events from keys you list.

```
 devices ──wss://relay.example.org──> Caddy :443 ──ws──> strfry :7777 ──> LMDB database
                                       TLS, access log         │
                                                               └── allowlist.py (write policy)
                                                                     reads policy/allowlist.txt
```

Files:

| File | Purpose |
| --- | --- |
| `docker-compose.yml` | Two services, `strfry` and `caddy`, with log rotation and a health check |
| `Dockerfile` | Builds strfry 1.1.3 from source (there is no official image) and adds Python for the plugin |
| `strfry.conf` | Relay settings; anything not listed keeps strfry's default |
| `policy/allowlist.py` | Write-policy plugin |
| `policy/allowlist.example.txt` | Template for the allowlist |
| `Caddyfile` | TLS, WebSocket proxy, JSON access log |
| `.env.example` | Hostname and certificate contact address |

## What the relay has to support

This describes the sync protocol as the apps implement it today: protocol v5, plus the v4 bridge that runs beside it on chains created before v5.

**Event kind.** Every sync event is kind `30078`, an addressable event. The relay must keep only the newest event per author and `d` tag, as NIP-01 specifies for kinds 30000 to 39999. Fenko Vault uses no other kind.

**`d` tags.** v5 events use `pksync-v5-<tag>-<slot>-<part>`. v4 events use `pksync-v4-<chain id>` for short messages and `pksync-v4-<chain id>-<device id>-<type>-<part>` for vault copies. The plugin accepts these two prefixes and nothing else.

**Filters the apps send.**

- v5: `{"kinds":[30078], "#h":[...]}` with two or three tag values (the current 30-day tag, the previous one, and the next one near a rollover). No `since`, no `limit`.
- v4 bridge: `{"kinds":[30078], "#d":["pksync-v4-<chain id>"], "since":<now - 1 hour>, "limit":50}` and `{"kinds":[30078], "authors":[<chain key>], "#h":[<chain id>]}`.
- Fetching the missing parts of a split message: `{"authors":[<key>], "#d":[up to 50 addresses], "limit":50}`.

So the relay needs tag queries on `d` and `h`, author queries, and at least 50 results per filter. strfry's defaults cover all of this.

**Message size.** The apps never send a relay message (`["EVENT", ...]`) larger than 16 KiB. A larger message is split into parts of at most 12,000 characters each. The smallest v5 message is about 7 KB, because every message carries a post-quantum signature inside the encryption. A device's registration (its public keys) takes one or two parts. A vault copy grows with the vault: in a test, 100 passkeys took 7 parts. The apps refuse to sync a vault that needs more than 1,400 parts.

**What a device keeps on the relay.** Per device, for each 30-day tag period:

| Slot | Events | Notes |
| --- | --- | --- |
| `live` | 1 | presence and sync requests, replaced each time |
| `enrol` | 1 or 2 | the device's public keys |
| `heartbeat` | 1 | a digest of the device's vault |
| `update` | N | the device's copy of the vault, N parts |
| `response` | N | the copy sent in answer to a request |
| `roster` | a few | only when device approval is on |

When the tag rolls over, devices publish under the new tag and stop reading the one two periods back. The relay keeps the old events until you prune them (see [Retention](#retention)).

While the v4 bridge runs, each device also keeps one v4 vault copy (`update` and `response`, N parts each) under the chain key, and all devices on the chain share one v4 address for short messages. The bridge ends when every device has updated, or 90 days after a device first ran v5. When it ends, each device overwrites its v4 copy with an empty one.

**Timestamps.** Devices send their stored events again when they reconnect, with the original `created_at`, which can be up to about 30 days old. The relay must accept them. The apps already reject a peer clock more than 10 minutes ahead. strfry's defaults (15 minutes ahead, 3 years behind) fit.

**Acknowledgements.** The apps wait for an `OK` per event and retry those not acknowledged. They also wait for `EOSE` on their subscription before sending a vault copy, so a relay that never ends stored events delays sync until a timeout.

**Authentication.** The apps do not answer NIP-42 `AUTH` challenges, so a relay that requires AUTH to read or write will not work with them. strfry could not enforce that anyway. In strfry 1.1.3 the `auth` setting covers only NIP-70 protected events (events with a `-` tag): strfry sends an AUTH challenge only when a client publishes one of those, and it has no option to require AUTH before a `REQ` or before an ordinary `EVENT`. Its plugins decide writes only; there is no read policy. So with strfry, reads cannot be restricted at the relay, and turning `auth` on changes nothing for Fenko Vault. The one control that works is checking which key signed each event, which is what the plugin does.

## Install

You need a Linux host with Docker and the Compose plugin, a DNS name pointing at it, and ports 80 and 443 open. Caddy gets a certificate from Let's Encrypt on first start. The apps only accept `wss://` URLs with a certificate the device already trusts, so a self-signed certificate will not work.

```sh
cp .env.example .env                                  # set RELAY_HOST and ACME_EMAIL
cp policy/allowlist.example.txt policy/allowlist.txt  # add keys later, see below
chmod 755 policy/allowlist.py                         # strfry runs the plugin directly
docker compose up -d --build
```

The first build compiles strfry and takes a few minutes. Then check the relay from another machine:

```sh
curl -H 'Accept: application/nostr+json' https://relay.example.org/
```

It should print the relay's NIP-11 document with the name "Fenko Vault sync relay".

With an empty allowlist the relay accepts nothing. That is deliberate: add keys as described next.

## Find the keys for the allowlist

Under v5 every device signs with its own key, generated on the device. While the v4 bridge runs, devices also sign with one chain key that every device on the chain derives from the recovery phrase.

- **Extension:** click the sync button in the popup to open sync settings, then the **Devices** tab. **Relay keys** lists each device's key by name, and the chain key labelled "Chain key (older versions)" while the bridge runs.
- **Mobile app:** **Sync** tab, **Sync protocol v5** panel. Each device shows its key under its name; the chain key appears under **Relay keys** while the bridge runs.

Put one key per line in `policy/allowlist.txt`, with a label after it if you like. The plugin reads the file again when it changes; no restart needed.

A few things to plan for:

- A device's key appears in its own settings as soon as it joins a chain, before the other devices have heard of it. Add it then. Until you do, that device can read from your relay but everything it sends is rejected.
- A device gets a new key if the app is reinstalled, or if it leaves a chain and joins again. Add the new key.
- Each chain has its own device keys. The apps show the keys for the default chain only; they do not yet show a device's key for an extra chain. The relay log has it, but the log alone is not proof: anyone who knows your relay's address can send a sync-shaped event and produce a rejection line that looks exactly like your device's. Before adding a key from the log, tie it to your device:
  1. Find the public IP address your device connects from.
  2. Watch rejections: `docker compose logs -f --since 1m --no-log-prefix strfry | grep '"reason":"pubkey"'`.
  3. Join the chain on that device, or restart the app or browser, which makes it publish again.
  4. Add the key only if its rejections started when you acted, came from your device's address (the `ip` field), and no other unknown key showed up from that address at the same time. If anything does not match, add nothing and try again later.

  A key added by mistake lets its owner write without limit (see [Limits](#limits-of-this-setup)). If that happens, remove it and delete its events as described below. A relay reachable only from your own network or VPN does not have this problem, because strangers cannot reach it to fill the log.
- Removing a key stops new writes from it. Events already stored stay until you delete them: `docker compose exec strfry /app/strfry delete --filter '{"authors":["<key>"]}'`.
- The allowlist does not stop anyone from reading. Anyone who can reach the relay can download the stored ciphertext, and strfry has no setting that changes this (see [Authentication](#what-the-relay-has-to-support)). If you need to limit readers, do it at the network level, with firewall rules or by keeping the relay on a private network or VPN that every device can reach.

## Point the apps at your relay

Devices sync only through relays they have in common. Move every device, in this order:

1. Add your relay on every device, keeping the public ones for now.
   - **Extension:** options page, **Sync**, **Relay Servers**. Type `wss://relay.example.org` and click **Add**.
   - **Mobile app:** **Sync** tab, **Relays** box. Add the URL on its own line and tap **Save relays**.
2. Add each device's key to the allowlist and check that the device shows your relay as connected, with writes accepted (**Health** tab of sync settings in the extension, **Sync health** panel on the **Sync** tab in the mobile app).
3. Remove the public relays on every device. In the extension, click the remove button next to each one; it will not let you remove the last relay, which is why yours goes in first. In the mobile app, delete the lines and save. An empty list in the mobile app brings the defaults back.

Relay changes take effect on the next connection. Events your devices already published to the public relays stay there until those relays drop them. They are encrypted, but if that matters to you, move to your relay before you build up much history.

## Logs

Both containers log to Docker, which keeps them as JSON files on the host, rotated at 20 MB with 10 files kept per container (set in `docker-compose.yml` under `x-logging`).

**Write decisions.** The plugin writes one JSON object per event to its standard error, and strfry passes each one through to its own log unchanged (`docker compose logs --no-log-prefix strfry`). They are the lines that start with `{`.

| Field | Content |
| --- | --- |
| `ts` | time of the decision, UTC, ISO 8601 |
| `event` | `write` for a decision; `allowlist-loaded`, `allowlist-missing` or `bad-input` otherwise |
| `action` | `accept` or `reject` |
| `reason` | `allowed`, `pubkey` (key not listed), `not-sync` (wrong kind or `d` tag) |
| `id` | event id |
| `pubkey` | the key that signed the event |
| `kind` | event kind |
| `proto` | `v5`, `v4`, or `null` for non-sync events |
| `created_at` | the event's own timestamp |
| `bytes` | length of the encrypted content |
| `source`, `ip` | how the event arrived (`IP4`, `IP6`, ...) and the client address |

`allowlist-loaded` lines also carry `keys` (how many were read) and `skipped` (lines that were not keys). Watch for `skipped` above zero after editing the file.

**strfry's own log** is plain text, one line per occurrence: `Connect from <address>`, `Disconnect from <address>` with bytes sent and received, `Inserted event. id=...`, `Deleting event (d-tag)` when a newer event replaces an older one, and `write policy blocked event <id>: <message>` for every rejection. The health check adds an `HTTP request for [/]` line every 30 seconds.

**Caddy access log** (`docker compose logs caddy`) has one JSON object per HTTP request. For a WebSocket that is one line per connection, written when it closes. It includes the client address, the request headers (such as `User-Agent`, and `Origin` from browsers), status `101`, bytes read and written, and how long the connection lasted.

To ship logs elsewhere, change the Docker logging driver in `x-logging` (for example `journald`, `syslog`, `gelf` or `fluentd`), or point a collector such as Vector, Promtail or Fluent Bit at Docker's log files. Rotation then follows whatever the destination keeps.

Keep log retention short. Together these logs tie device keys to IP addresses and times, which is more than the relay database holds.

## What a relay operator can and cannot learn

This applies to you as the operator, and to anyone who reads the stored events.

**Cannot see:** passkeys, private keys, site names, user names, 2FA secrets, folder names, device names, or the recovery phrase. All of that is inside AES-GCM encryption under keys derived from the recovery phrase (or, with device approval on, a key shared only with approved devices). Under v5 the relay also never sees the chain id. The relay cannot forge or alter a sync message: the apps check the Nostr signature, the post-quantum signature inside the encryption, and the encryption's own integrity check. It can delay, drop or replay events.

**Can see, per event:** the signing key, `created_at`, the `d` and `h` tags, and the size of the encrypted content. From the `d` tag: the protocol version, the message type (presence, registration, heartbeat, vault copy, response, roster) and the part number. The number of parts in a vault copy gives the vault's approximate size. Roster events mean device approval is on.

**Can see from the connection:** the client IP address, when each device connects and for how long, and request headers such as `User-Agent` and `Origin`, which reveal the browser or app.

**What per-device keys make attributable.** Under v5 each event is signed by one device's key, and that key stays the same across tag periods. So an operator can tell which device sent each event, when each device is online, from which address, and how many devices share a chain (distinct keys under the same `h` tag). The `h` tag changes every 30 days, but the device keys link one period to the next. The relay never learns which person or device name goes with a key; only the labels you write in your own allowlist do that.

Under the v4 bridge, all devices sign with the one chain key, but the `d` tag carries the v4 chain id and device id in plain text, so vault copies are just as attributable to a device.

## Retention

Nothing in the protocol deletes old events. Prune them on a schedule.

v5 devices read only the current and previous 30-day tags, and a device that stays online publishes its stored events again in each new period. Events older than about 61 days are never read by a v5 device. v4 devices read their chain's vault copies regardless of age, but a v4 device that comes online asks the others for a fresh copy anyway.

Deleting events older than 90 days is safe for both:

```sh
docker compose exec -T strfry /app/strfry delete --age=7776000
```

Run it daily from cron or a systemd timer. A device that was offline longer than that loses nothing: it publishes again when it reconnects, and its vault lives on the device, not on the relay.

LMDB does not give space back to the disk after deletes. To shrink the file, compact it with strfry stopped:

```sh
docker compose stop strfry
docker compose run --rm --no-deps strfry compact /app/strfry-db/data.mdb.compacted
docker compose run --rm --no-deps --entrypoint mv strfry /app/strfry-db/data.mdb.compacted /app/strfry-db/data.mdb
docker compose start strfry
```

## Backup and restore

The relay database is a cache of encrypted copies. Every vault lives on the devices, and devices publish again when they connect, so a relay that loses its database refills itself as devices come online. What a lost database costs you: a device that stays offline cannot pass its changes to the others until it comes back.

If you still want backups, export the events:

```sh
docker compose exec -T strfry /app/strfry export > relay-backup.jsonl
```

To restore into an empty database:

```sh
docker compose stop strfry
docker compose run --rm -T --no-deps strfry import < relay-backup.jsonl
docker compose start strfry
```

The database lives in the Docker volume `fenko-relay_strfry-db`. A copy of the volume taken while strfry is stopped also works as a backup, as long as you restore it to the same strfry version.

## Upgrades

**strfry.** Change `STRFRY_REF` (and the image tag) in `docker-compose.yml`, then `docker compose up -d --build`. Read strfry's release notes first. strfry has changed its database format in the past; when that happens, export before the upgrade and import into an empty database after it, as above.

**Caddy.** `docker compose pull caddy && docker compose up -d caddy`. Pin a version instead of `caddy:2` if you want upgrades only when you choose them.

**Fenko Vault.** The plugin accepts kind 30078 with the `pksync-v4-` and `pksync-v5-` prefixes. If a future release changes the event format, its release notes will say so, and the plugin needs the new prefix before devices update.

After any upgrade, run the health checks below.

## Health checks

- `docker compose ps` shows `strfry` as `healthy`. The container checks its own NIP-11 document every 30 seconds.
- The `curl` command from [Install](#install), run from outside, checks DNS, TLS and the proxy.
- `docker compose logs --since 10m strfry | grep '"action":"accept"'` shows devices writing. Rejections with `"reason":"pubkey"` come from keys not on the allowlist: one of your devices, or anyone else who found the relay. Check a key as described in [Find the keys](#find-the-keys-for-the-allowlist) before adding it.
- strfry exposes Prometheus metrics on its internal port. Caddy blocks `/metrics` from outside; read them on the host with `docker compose exec strfry wget -qO- http://127.0.0.1:7777/metrics`.
- On a device, sync health shows each relay's state, how many writes it accepted, and the last rejection message. A key missing from the allowlist shows up there as `blocked: key not on this relay's allowlist`.

## Limits of this setup

- Reads are open to anyone who can reach the relay. Only writes are restricted. strfry 1.1.3 cannot require authentication for reads, so only network-level controls can close them.
- The plugin limits writes by key. It does not rate-limit; a listed device that misbehaves can fill the disk until you remove its key.
- One relay is one point of failure. If it is down, devices that use only this relay stop syncing until it is back. Running two relays on separate hosts, both listed on every device, avoids that; relays do not copy events between each other, and the apps publish to all of them.
