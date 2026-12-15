#!/usr/bin/env python3
"""
Shared helpers for os-abuseipdb scripts.

Copyright (c) 2026 Kai Schlestein
BSD 2-Clause.
"""
import json
import os
import sqlite3
import sys
import xml.etree.ElementTree as ET
from typing import Optional

CONFIG_XML = "/conf/config.xml"
STATE_DIR = "/var/db/abuseipdb"
STATE_DB = os.path.join(STATE_DIR, "state.sqlite")
BLOCKLIST_FILE = os.path.join(STATE_DIR, "blocklist.txt")
LOG_FILE = os.path.join(STATE_DIR, "abuseipdb.log")
PF_TABLE = "abuseipdb_blacklist"
PF_TABLE_SELFCARE = "abuseipdb_selfcare"
PF_TABLE_PERMABAN = "abuseipdb_permaban"

API_BASE = "https://api.abuseipdb.com/api/v2"


DEFAULT_CONFIG = {
    "general": {"enabled": "0", "api_key": ""},
    "blacklist": {
        "enabled": "0",
        "account_tier": "free",
        "confidence_min": "90",
        "max_ips": "10000",
        "include_ipv6": "0",
        "persist_days": "0",
        "history_mode": "off",
        "history_size": "7",
        "history_threshold": "4",
        "schedule": "0 3 * * *",
    },
    "reporter": {
        "enabled": "0",
        "min_hits": "3",
        "rate_limit_per_ip_min": "15",
        "daily_quota": "900",
        "default_categories": "14,15",
        "comment_template": "Blocked by os-abuseipdb; {count} hits, proto={protos}, ports={ports}",
        "dry_run": "1",
        "precheck": "1",
        "precheck_min_confidence": "25",
        # v0.14.0 (#12): manual override for the monitoring interface(s).
        # Empty = auto-detect WAN-like interfaces (gateway or dynamic addr).
        # Some static-IP setups carry a gateway only on a management
        # interface, which the heuristic then wrongly treats as the WAN —
        # listing the real uplink identifier(s) here (csv, e.g. "wan,opt1")
        # bypasses the heuristic entirely.
        "wan_ifaces": "",
        # v0.14.0 (#10): once an IP sits on the perma-block list, re-reporting
        # it achieves little (already neutralised locally, long known at
        # AbuseIPDB) and burns the daily quota that should go to fresh
        # attackers. Skip such IPs by default; set to 0 to keep reporting
        # perma-blocked IPs for maximum community contribution.
        "skip_permabanned": "1",
    },
    "selfcare": {
        "enabled": "0",
        "ttl_hours": "72",
    },
    "permaban": {
        "enabled": "1",
        "promote_threshold": "3",
        "promote_window_days": "14",
    },
    # v0.12.0: Suricata EVE-log reporting (issue #7). A second reporting
    # source alongside the firewall-log reporter. Submit-safety knobs
    # (dry_run, precheck, rate limit, daily quota) are deliberately shared
    # with the reporter section — this section only carries source-specific
    # settings.
    "suricata": {
        "enabled": "0",
        "eve_log": "/var/log/suricata/eve.json",
        "min_hits": "1",
        # Lowest priority level to include (1=high … 3=low). An alert is
        # kept when its severity number is <= this value, so 2 = high+medium.
        "min_severity": "2",
        "default_categories": "15",
        "comment_template": "Suricata IDS on OPNsense: {count} alert(s); {signatures}",
    },
    # v0.13.0: subnet/prefix aggregation for LOCAL defense (issue #8).
    # IPv6 attacks arrive in waves from the same prefix (address rotation
    # inside a /64), so blocking individual /128s is whack-a-mole. When
    # `threshold` distinct addresses from one prefix land in self-defense
    # within `window_hours`, the whole prefix is blocked locally instead.
    # Reporting to AbuseIPDB stays per-IP (the API takes no CIDR).
    "aggregate": {
        "enabled": "0",
        "prefix_v6": "64",     # CIDR length used to group IPv6 sources
        "prefix_v4": "24",     # CIDR length used to group IPv4 sources
        "threshold": "5",      # distinct IPs from one prefix -> block prefix
        "window_hours": "24",  # counting window for the threshold
        # After the prefix has been aggregated this many times (re-offended
        # after its self-defense TTL expired), promote the whole prefix to
        # the perma-block list. 0 = never auto-permaban a prefix.
        "permaban_after": "2",
    },
}


def ensure_state_dir() -> None:
    os.makedirs(STATE_DIR, exist_ok=True)


def _column_exists(db, table: str, col: str) -> bool:
    row = db.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r[1] == col for r in row)


def get_db() -> sqlite3.Connection:
    ensure_state_dir()
    db = sqlite3.connect(STATE_DB, timeout=10)
    # WAL gives us readers-don't-block-writers semantics, which matters
    # because the reporter keeps a long-lived connection open during a
    # cycle while record_quota() opens its own short-lived writer per
    # API call. busy_timeout adds a graceful retry window for whichever
    # transaction lands second. Both PRAGMAs are persistent on the DB
    # file, but setting them on every connect is harmless.
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=5000")
    except sqlite3.OperationalError:
        pass
    db.execute("""
        CREATE TABLE IF NOT EXISTS blacklist_runs (
            ts INTEGER PRIMARY KEY,
            ok INTEGER NOT NULL,
            ip_count INTEGER NOT NULL,
            quota_remaining INTEGER,
            message TEXT
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            ts INTEGER NOT NULL,
            ip TEXT NOT NULL,
            categories TEXT,
            ok INTEGER NOT NULL,
            message TEXT,
            PRIMARY KEY (ts, ip)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS report_dedupe (
            ip TEXT PRIMARY KEY,
            last_reported_ts INTEGER NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS selfcare_entries (
            ip TEXT PRIMARY KEY,
            added_ts INTEGER NOT NULL,
            expires_ts INTEGER NOT NULL,
            source TEXT,
            categories TEXT,
            removed_ts INTEGER
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS selfcare_history (
            ip TEXT PRIMARY KEY,
            first_seen_ts INTEGER NOT NULL,
            last_seen_ts INTEGER NOT NULL,
            occurrences INTEGER NOT NULL DEFAULT 1
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS permaban (
            ip TEXT PRIMARY KEY,
            added_ts INTEGER NOT NULL,
            source TEXT,
            note TEXT
        )
    """)
    # v0.7.0: persistent blacklist — when blacklist.persist_days > 0 the
    # downloader keeps every IP it ever saw for up to N days, instead of
    # replacing the table each run with the current AbuseIPDB top-N. Catches
    # sleeper IPs that drop out of today's hot 10k but become active again
    # later (Constantin's wishlist).
    db.execute("""
        CREATE TABLE IF NOT EXISTS blacklist_persistent (
            ip TEXT PRIMARY KEY,
            first_seen_ts INTEGER NOT NULL,
            last_seen_ts INTEGER NOT NULL
        )
    """)
    # v0.8.0: snapshot-rotation blacklist. Each successful download becomes
    # its own immutable snapshot. The active pf-alias is computed from a
    # GROUP BY ... HAVING COUNT(*) >= threshold over the N most recent
    # snapshots. Lets the operator trade alias size for reputation quality
    # (intersection of last 7 days = ~1-2k constant offenders).
    db.execute("""
        CREATE TABLE IF NOT EXISTS blacklist_snapshots (
            snapshot_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            PRIMARY KEY (snapshot_id, ip)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS blacklist_snapshot_meta (
            snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
            fetched_ts INTEGER NOT NULL,
            ip_count INTEGER NOT NULL,
            quota_remaining INTEGER
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS idx_snap_ip ON blacklist_snapshots (ip)")
    # v0.8.0: per-endpoint API quota history. Headers X-RateLimit-Remaining
    # and -Reset come back on every /report, /check, /blacklist call. We
    # log them all so the UI can show real-time-ish usage instead of
    # whatever the daily blacklist download last saw.
    db.execute("""
        CREATE TABLE IF NOT EXISTS api_quota_log (
            ts INTEGER NOT NULL,
            endpoint TEXT NOT NULL,
            remaining INTEGER,
            rate_limit INTEGER,
            reset_ts INTEGER,
            PRIMARY KEY (ts, endpoint)
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS idx_quota_endpoint_ts ON api_quota_log (endpoint, ts DESC)")
    # v0.13.0: prefix-aggregation state (issue #8). One row per prefix that
    # has crossed the aggregation threshold at least once. agg_count counts
    # the number of "waves" (re-aggregations after the previous self-defense
    # TTL expired); once it reaches aggregate.permaban_after the whole prefix
    # is promoted to the perma-block list.
    db.execute("""
        CREATE TABLE IF NOT EXISTS prefix_aggregate (
            prefix TEXT PRIMARY KEY,
            family INTEGER NOT NULL,
            first_seen_ts INTEGER NOT NULL,
            last_agg_ts INTEGER,
            agg_count INTEGER NOT NULL DEFAULT 0,
            permabanned_ts INTEGER
        )
    """)
    # v0.9.0: operator-managed whitelist (Constantin's wishlist). IPs in
    # this table never enter selfcare, never get reported to AbuseIPDB,
    # are excluded when the blacklist downloader writes the pf alias,
    # and are refused for permaban. The auto-promote scan ignores them
    # too. Strict bypass — meant for known-good remote-support endpoints
    # (PCVisit, AnyDesk, TeamViewer relays, …) that AbuseIPDB occasionally
    # flags as part of shared-IP buckets.
    db.execute("""
        CREATE TABLE IF NOT EXISTS whitelist (
            ip TEXT PRIMARY KEY,
            added_ts INTEGER NOT NULL,
            source TEXT,
            note TEXT
        )
    """)
    # v0.9.0: counter so the UI can show "X reports skipped because the
    # source IP is on the operator's whitelist". One row per skip path.
    db.execute("""
        CREATE TABLE IF NOT EXISTS whitelist_skips (
            ts INTEGER NOT NULL,
            ip TEXT NOT NULL,
            path TEXT NOT NULL,
            PRIMARY KEY (ts, ip, path)
        )
    """)
    # v0.15.0: /check result cache. Every run used to re-query /check for
    # every candidate IP, which drained the (account-wide) check quota by
    # early morning and then blocked all reporting via the precheck.
    db.execute("""
        CREATE TABLE IF NOT EXISTS check_cache (
            ip TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            confidence INTEGER NOT NULL,
            total_reports INTEGER NOT NULL
        )
    """)
    # v0.15.0: per-endpoint backoff after HTTP 429 — no further calls to
    # that endpoint until AbuseIPDB's quota reset.
    db.execute("""
        CREATE TABLE IF NOT EXISTS api_backoff (
            endpoint TEXT PRIMARY KEY,
            until_ts INTEGER NOT NULL
        )
    """)
    # Schema migrations — additive only, never destructive.
    if not _column_exists(db, "reports", "iface"):
        db.execute("ALTER TABLE reports ADD COLUMN iface TEXT")
    # v0.12.0: tag each report row with the source that produced it so the
    # Log tab and stats can tell firewall-log reports apart from Suricata
    # EVE-log reports. Existing rows default to 'firewall' (the only source
    # that existed before this migration).
    if not _column_exists(db, "reports", "source"):
        db.execute("ALTER TABLE reports ADD COLUMN source TEXT NOT NULL DEFAULT 'firewall'")
    if not _column_exists(db, "selfcare_entries", "iface"):
        db.execute("ALTER TABLE selfcare_entries ADD COLUMN iface TEXT")
    # v0.4.1: per-IP hit counter for the perma-block list.
    # cumulative_hits  = total over all reboots (delta-tracked from pf)
    # pf_last_seen     = pf counter at last sampling — for delta computation
    # last_hit_ts      = unix-ts of the last sample where the counter advanced
    if not _column_exists(db, "permaban", "cumulative_hits"):
        db.execute("ALTER TABLE permaban ADD COLUMN cumulative_hits INTEGER NOT NULL DEFAULT 0")
    if not _column_exists(db, "permaban", "pf_last_seen"):
        db.execute("ALTER TABLE permaban ADD COLUMN pf_last_seen INTEGER NOT NULL DEFAULT 0")
    if not _column_exists(db, "permaban", "last_hit_ts"):
        db.execute("ALTER TABLE permaban ADD COLUMN last_hit_ts INTEGER NOT NULL DEFAULT 0")
    db.commit()
    return db


def get_iface_map() -> dict:
    """Build a phys-name → identifier map from /conf/config.xml. e.g.
    {"vtnet0": "wan", "igb1": "opt1"}. Used to resolve filter-log
    interface names to OPNsense identifiers."""
    out = {}
    if not os.path.exists(CONFIG_XML):
        return out
    try:
        root = ET.parse(CONFIG_XML).getroot()
        ifaces = root.find("./interfaces")
        if ifaces is None:
            return out
        for child in ifaces:
            ident = child.tag
            if_node = child.find("if")
            if if_node is not None and if_node.text:
                out[if_node.text.strip()] = ident
    except Exception:
        pass
    return out


def get_local_networks() -> list:
    """Return a list of `ipaddress.ip_network` objects for every directly
    connected subnet on this OPNsense — both IPv4 and IPv6. Used by the
    reporter to suppress reports of source IPs that belong to our own LAN.

    The IPv4 case was historically handled by the RFC1918 check inside
    is_private(); for IPv6 the LAN clients carry **globally routable** GUA
    addresses out of the WAN-delegated prefix (or a previous, still-cached
    prefix while the ISP rotates the PD), so the global-vs-private split
    no longer maps cleanly onto local-vs-remote."""
    import ipaddress
    import subprocess
    out = []
    try:
        r = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return out
        for line in r.stdout.splitlines():
            s = line.strip()
            if s.startswith("inet ") and not s.startswith("inet 127."):
                parts = s.split()
                ip = parts[1]
                try:
                    nm = parts[parts.index("netmask") + 1]
                except (ValueError, IndexError):
                    continue
                if nm.startswith("0x"):
                    try:
                        prefix = bin(int(nm, 16)).count("1")
                    except ValueError:
                        continue
                else:
                    try:
                        prefix = int(nm)
                    except ValueError:
                        continue
                try:
                    out.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
                except ValueError:
                    pass
            elif s.startswith("inet6 ") and "fe80::" not in s and not s.startswith("inet6 ::1"):
                parts = s.split()
                ip = parts[1].split("%")[0]
                try:
                    prefix = int(parts[parts.index("prefixlen") + 1])
                    out.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
                except (ValueError, IndexError):
                    pass
    except Exception:
        pass
    return out


def get_wan_iface_phys_names() -> set:
    """Return the set of physical interface names (e.g. {'pppoe0','vtnet0'})
    that look WAN-like in OPNsense: any of (a) a configured static IPv4
    or IPv6 gateway, (b) ipaddr/ipaddrv6 set to a dynamic family like
    pppoe, dhcp, slaac, track6, etc.

    Used by the reporter to ignore block events captured on LAN / OPT-LAN
    interfaces — block events on LAN are typically egress drops where the
    "source" is one of our own clients, not an attacker."""
    out = set()
    if not os.path.exists(CONFIG_XML):
        return out
    try:
        root = ET.parse(CONFIG_XML).getroot()
        ifaces = root.find("./interfaces")
        if ifaces is None:
            return out
        # v0.14.0 (#12): manual override. When the operator has explicitly
        # named the monitoring interface(s) in reporter/wan_ifaces (a csv of
        # OPNsense identifiers like "wan,opt1", or their friendly descr like
        # "WAN,DSL"), trust that and skip auto-detection — some static-IP
        # setups have a gateway only on a management interface, which the
        # heuristic below would otherwise mis-pick as the WAN.
        override_node = root.find("./OPNsense/Abuseipdb/reporter/wan_ifaces")
        override_raw = (override_node.text or "").strip() if override_node is not None else ""
        if override_raw:
            wanted = {t.strip().lower() for t in override_raw.split(",") if t.strip()}
            for child in ifaces:
                ident = child.tag.lower()
                descr_node = child.find("descr")
                descr = (descr_node.text or "").strip().lower() if descr_node is not None else ""
                if ident in wanted or (descr and descr in wanted):
                    if_node = child.find("if")
                    if if_node is not None and if_node.text:
                        out.add(if_node.text.strip())
            # Explicit override wins even if it resolved to nothing — a typo
            # should surface as "no reports" rather than silently falling
            # back to a wrong auto-detected interface.
            return out
        wan_like_dyn_v4 = {"dhcp", "pppoe", "ppp", "l2tp", "pptp"}
        wan_like_dyn_v6 = {"dhcp6", "slaac", "6rd", "6to4", "track6"}
        for child in ifaces:
            gw = child.find("gateway")
            gw6 = child.find("gatewayv6")
            ipa = child.find("ipaddr")
            ipa6 = child.find("ipaddrv6")
            v4 = ipa.text if ipa is not None else None
            v6 = ipa6.text if ipa6 is not None else None
            is_wan = (
                (gw is not None and (gw.text or "").strip()) or
                (gw6 is not None and (gw6.text or "").strip()) or
                v4 in wan_like_dyn_v4 or
                v6 in wan_like_dyn_v6
            )
            if not is_wan:
                continue
            if_node = child.find("if")
            if if_node is not None and if_node.text:
                out.add(if_node.text.strip())
    except Exception:
        pass
    return out


def get_iface_descr_map() -> dict:
    """identifier → friendly description (the 'descr' field in OPNsense
    interface settings, falling back to identifier-uppercase if unset)."""
    out = {}
    if not os.path.exists(CONFIG_XML):
        return out
    try:
        root = ET.parse(CONFIG_XML).getroot()
        ifaces = root.find("./interfaces")
        if ifaces is None:
            return out
        for child in ifaces:
            ident = child.tag
            descr = child.find("descr")
            out[ident] = (descr.text.strip() if descr is not None and descr.text
                          else ident.upper())
    except Exception:
        pass
    return out


def get_config() -> dict:
    """Read current plugin config from config.xml, merged with defaults."""
    cfg = {section: dict(values) for section, values in DEFAULT_CONFIG.items()}

    if not os.path.exists(CONFIG_XML):
        return cfg

    try:
        tree = ET.parse(CONFIG_XML)
        root = tree.getroot()
        node = root.find("./OPNsense/Abuseipdb")
        if node is None:
            return cfg
        for section, fields in cfg.items():
            sec_node = node.find(section)
            if sec_node is None:
                continue
            for key in fields:
                val_node = sec_node.find(key)
                if val_node is not None and val_node.text is not None:
                    cfg[section][key] = val_node.text
    except Exception:
        pass
    return cfg


def log(msg: str) -> None:
    ensure_state_dir()
    import time
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(f"{ts}  {msg}\n")


def die(msg: str, code: int = 1) -> None:
    log(f"ERROR: {msg}")
    sys.stderr.write(msg.rstrip() + "\n")
    sys.exit(code)


def out_json(data: dict) -> None:
    sys.stdout.write(json.dumps(data))
    sys.stdout.flush()


def api_backoff_until(db, endpoint: str) -> int:
    """Epoch until which `endpoint` must not be called (0 = no backoff)."""
    import time as _time
    if db is None:
        return 0
    try:
        row = db.execute("SELECT until_ts FROM api_backoff WHERE endpoint = ?",
                         (endpoint,)).fetchone()
    except Exception:
        return 0
    if row and row[0] > int(_time.time()):
        return int(row[0])
    return 0


def set_api_backoff(db, endpoint: str, response) -> int:
    """Record a backoff after HTTP 429. Prefers Retry-After (seconds), then
    X-RateLimit-Reset (epoch), else one hour. Capped at 25 h so a bogus
    header can never silence the plugin for longer than a quota day."""
    import time as _time
    now = int(_time.time())
    until = now + 3600
    try:
        h = response.headers
        ra = h.get("Retry-After")
        rst = h.get("X-RateLimit-Reset")
        if ra is not None and str(ra).strip().isdigit():
            until = now + int(ra)
        elif rst is not None and str(rst).strip().isdigit() and int(rst) > now:
            until = int(rst)
    except (AttributeError, ValueError):
        pass
    until = max(now + 60, min(until, now + 25 * 3600))
    if db is not None:
        try:
            db.execute("INSERT OR REPLACE INTO api_backoff (endpoint, until_ts) VALUES (?, ?)",
                       (endpoint, until))
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
    return until


def record_quota(db, endpoint: str, response) -> None:
    # `db` may be None — record_quota then opens (and closes) its own
    # SQLite connection so module-level helpers like check_abuseipdb()
    # don't have to thread the handle through their call chain.
    """Persist X-RateLimit-* headers from a requests.Response so the UI
    can show fresh per-endpoint quota instead of the once-a-day blacklist
    snapshot. Silent on missing headers — AbuseIPDB sets them on every
    /report, /check, /blacklist response but a non-200 error path may
    skip them. Endpoint should be one of 'report', 'check', 'blacklist'."""
    import time as _time
    try:
        h = response.headers
    except AttributeError:
        return
    rem = h.get("X-RateLimit-Remaining")
    lim = h.get("X-RateLimit-Limit")
    rst = h.get("X-RateLimit-Reset")
    if rem is None and lim is None:
        return
    def _i(v):
        try:
            return int(v) if v is not None else None
        except (TypeError, ValueError):
            return None
    own_db = False
    if db is None:
        try:
            db = get_db()
            own_db = True
        except Exception:
            return
    try:
        try:
            db.execute(
                "INSERT OR REPLACE INTO api_quota_log "
                "(ts, endpoint, remaining, rate_limit, reset_ts) VALUES (?, ?, ?, ?, ?)",
                (int(_time.time()), endpoint, _i(rem), _i(lim), _i(rst)),
            )
            db.execute(
                "DELETE FROM api_quota_log WHERE ts < ?",
                (int(_time.time()) - 7 * 86400,),
            )
            db.commit()
        except Exception:
            # Quota persistence is best-effort — never let a transient
            # DB lock kill the surrounding /report or /check flow. The
            # next API call will retry the write soon enough.
            try:
                db.rollback()
            except Exception:
                pass
    finally:
        if own_db:
            try:
                db.close()
            except Exception:
                pass



# ---------------------------------------------------------------------------
# v0.9.0 — whitelist helpers
# ---------------------------------------------------------------------------

def is_whitelisted(db, ip: str) -> bool:
    """True when the IP appears in the operator-managed whitelist.

    Fast path is an O(log n) exact lookup via the PK index — safe on the
    per-candidate hot path of the reporter.

    v0.14.0 (#9): the whitelist may now also hold CIDR ranges (e.g. a
    mobile carrier's IPv6 prefix like 2a00:20::/32, whose addresses rotate
    per cell tower). When the exact lookup misses we fall back to subnet
    containment against the handful of range entries. The whitelist is
    operator-managed and small, so scanning the '/'-rows per miss is cheap.
    """
    if not ip:
        return False
    if db.execute("SELECT 1 FROM whitelist WHERE ip = ?", (ip,)).fetchone() is not None:
        return True
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for (entry,) in db.execute("SELECT ip FROM whitelist WHERE ip LIKE '%/%'").fetchall():
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


def record_whitelist_skip(db, ip: str, path: str) -> None:
    """Record a "would-have-acted-but-IP-was-whitelisted" event so the
    UI can show how often the whitelist actually intervenes. path is a
    short tag ('selfcare', 'report', 'blacklist', 'permaban_add',
    'permaban_promote') — useful when diagnosing why an IP isn't
    landing where the operator expected."""
    import time as _time
    try:
        db.execute(
            "INSERT OR REPLACE INTO whitelist_skips (ts, ip, path) "
            "VALUES (?, ?, ?)",
            (int(_time.time()), ip, path),
        )
        # Keep the table from growing forever — 30 days is plenty for
        # eye-balling whether the whitelist is doing anything useful.
        db.execute(
            "DELETE FROM whitelist_skips WHERE ts < ?",
            (int(_time.time()) - 30 * 86400,),
        )
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
