"""crowdstrike-programs — what is installed on every fleet host, over RTR.

The fleet counterpart of the local ``programs`` module, and deliberately the same
answer: the same sources, the same row, the same rules about what counts as a
program — so that "installed" means one thing whether you asked this machine or
four hundred of them.

It owns no credentials. Auth and the host list come from the ``crowdstrike``
capability; this module only knows how to ask a host what it has.

How it gets there
-----------------
Falcon has no endpoint that answers "the programs on this host", so the question
is asked on the host itself: an RTR session **per host** and one ``runscript``
for its platform, printing one program per line. One session per host rather than
one batch across many is the point of the screen — a batch returns when its
slowest member does, while here each host lands on its own and can be opened
while the rest are still going.

Read-only: the uninstall registry, the package databases and the app bundles are
inspected and nothing is changed. But read-only is a property of the script, not
of the permission, which is why ``run_hosts`` is declared.

Where the list comes from, per platform
---------------------------------------
* **Windows** — the three ``Uninstall`` views: machine-wide 64-bit, machine-wide
  32-bit, and **every loaded user hive** by SID. Not ``HKCU``: RTR runs as
  SYSTEM, so ``HKCU`` is SYSTEM's own profile and would report no per-user
  software on every host in the fleet.
* **Linux** — ``dpkg``, ``rpm``, ``flatpak`` and ``snap``, whichever are present.
* **macOS** — the application bundles, with "Obtained from" as the publisher,
  because an unsigned bundle is the thing worth seeing.

Methods
-------
  ui              -> the screen: fetch hosts, tick them, scan
  fetch           -> load the reachable inventory from ``crowdstrike``
  scan_selected   -> enumerate the ticked hosts
  scan_all        -> enumerate every listed host
  progress        -> one tick of the progress loop
  stop            -> call off what has not started
  open_host       -> one host's programs, in a tab (the double-click target)
  about           -> one program, in a tab
  programs        -> the same data as JSON, for other modules
  make_report     -> the last scan, or one host of it, handed to a report provider
"""

import json
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from limen_sdk import (
    Button,
    Catalog,
    Checkbox,
    Label,
    MenuItem,
    Module,
    Row,
    Separator,
    Table,
    Text,
    Window,
)

# The module's own strings. `host.locale()` is asked per render rather than
# once at start: the language is the application's setting and can change
# while the module is running.
CAT = Catalog.from_dir(os.path.dirname(os.path.abspath(__file__)), ("en", "uk"))
_lang = {"code": "en"}


def t(key, **args):
    """Translate for the language the host last reported."""
    return CAT.tr(_lang["code"], key, **args)


def _sync_locale():
    """Re-read the host's language before drawing.

    Asked each time rather than once at start, because it is the
    application's setting and the user can change it while the module is
    open. One round-trip per render, which is what the Rust modules do too.
    """
    try:
        _lang["code"] = m.host.locale()
    except Exception:  # noqa: BLE001
        pass  # keep the last language rather than failing to draw


CAP = "crowdstrike.programs"
m = Module("crowdstrike-programs", [CAP])

# The fetched inventory. Held so reopening the tab restores the list rather than
# re-querying the fleet.
_hosts = {"rows": None}
_status = {"msg": ""}

# Per-host scan state, the only thing shared between the worker threads and the
# dispatch thread — so every read and write of it takes `_lock`.
#
#   _jobs[host_id] = {hostname, platform, state, programs, error, notes}
#   state: "queued" | "scanning" | "done" | "failed" | "stopped"
_jobs = {}
_lock = threading.Lock()

# Workers must not log through `host`: the SDK's host bridge writes a frame to
# stdout and then reads stdin, and that is the JSON-RPC pipe. A second thread
# using it interleaves a write into the protocol and steals a line of the
# response. So workers put their lines here and the dispatch thread drains them
# on the next poll, where logging is safe.
_logq = queue.Queue()

# The running scan: the pool doing the work, and the flag that calls it off.
_run = {"pool": None, "stop": None, "started": 0.0}

# One host at a time per thread, and few enough threads not to be rate-limited
# off the Falcon API — the aim is that a small fleet finishes quickly, not that a
# large one arrives all at once.
MAX_WORKERS = 8

# A scan of a large fleet returns a lot of rows, and every one of them crosses
# the RTR response, this process, and the UI — so there is a cap per host.
#
# Set far higher than the device list's, because the shape of the data is
# different: a Windows host has tens to a few hundred entries in Add/Remove
# Programs, but an ordinary Linux host carries two to four thousand packages, and
# a cap of a few hundred would silently report a fraction of the machine and call
# it the answer. When it does bite, the host says so on its own row.
MAX_ROWS_PER_HOST = 5000

# How long the script itself may run on the endpoint. Falcon caps this at 600.
RTR_TIMEOUT = 600

# How long a poll waits before answering. The host re-invokes an `auto` action as
# soon as the view renders, so without this the progress loop would spin as fast
# as the two processes can exchange frames, for as long as the scan lasts.
POLL_SECONDS = 0.6


class _Stopped(Exception):
    """Raised inside a worker when Stop was pressed — a cancellation, not a
    failure, and shown as one."""


class _UnknownOS(Exception):
    """The host's OS is not one this module can read, so nothing is run on it."""

    def __init__(self, platform):
        super().__init__(f"unsupported OS: {platform}")
        self.platform = platform


# --------------------------------------------------------------------------- #
# Falcon RTR (auth and the inventory come from the crowdstrike capability).
# --------------------------------------------------------------------------- #
def _http(method, url, token, body=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    # Walking three registry views (or four package databases) takes longer
    # than a notification does, so the read timeout is generous.
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})


def _auth(host):
    """Bearer token + API base from the crowdstrike capability."""
    token = (host.call("crowdstrike", "token", {}) or {}).get("token")
    base = (
        (host.call("crowdstrike", "api", {}) or {})
        .get("base_url", "https://api.crowdstrike.com")
        .rstrip("/")
    )
    if not token:
        raise RuntimeError(
            "no CrowdStrike token — configure the crowdstrike module first"
        )
    return token, base


def _rtr_one(hid, platform, token, base, stop):
    """Enumerate ONE host and return its stdout.

    One RTR session per host rather than one batch across many: a batch returns
    when its slowest member does, and this module's whole point is that a finished
    host is usable while the others are still going. The cost is an init call per
    host, which is what the thread pool is for.

    Raises on failure — the caller turns that into the host's error state. Never
    touches `host`: this runs on a worker thread, and the SDK's host bridge is the
    JSON-RPC pipe on stdio, which only the dispatch thread may write to.
    """
    if stop.is_set():
        raise _Stopped()
    # Chosen first, so a host whose OS we cannot read costs no RTR session and
    # nothing is run on it.
    script = _script_for(platform)
    st, init = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-init-session/v1",
        token,
        {"host_ids": [hid], "timeout": 120},
    )
    batch_id = init.get("batch_id")
    if not batch_id:
        raise RuntimeError(f"no RTR session (RTR enabled for this host?) HTTP {st}")
    resources = init.get("resources") or {}
    if isinstance(resources, dict):
        for r in resources.values():
            for e in r.get("errors") or []:
                raise RuntimeError(str(e.get("message", e)))

    # Checked again: the session init is the slow part, and a Stop pressed during
    # it should not then go on to run a script on the machine.
    if stop.is_set():
        raise _Stopped()

    # The script travels inside a ```...``` block, so it must not contain one.
    # `-Timeout` before `-Raw`: the raw block ends at a fence, and anything
    # after that fence is ambiguous, so no argument goes there. The default is
    # short — walking three registry views on a large machine is not.
    command_string = f"runscript -Timeout={RTR_TIMEOUT} -Raw=```" + script + "```"
    st, res = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-admin-command/v1",
        token,
        {
            "batch_id": batch_id,
            "base_command": "runscript",
            "command_string": command_string,
        },
    )
    per_host = (res.get("combined", {}).get("resources", {}) or {}).get(hid)
    if per_host is None:
        raise RuntimeError(f"host did not answer the command (HTTP {st})")
    stdout = per_host.get("stdout") or ""
    stderr = (per_host.get("stderr") or "").strip()
    errs = "; ".join(str(e.get("message", e)) for e in per_host.get("errors") or [])
    if "#begin" not in stdout:
        # The script prints `#begin` before it does anything, so its absence does
        # not mean "this host has nothing installed" — it means the script did
        # not run, or ran and could not speak. Those need different answers, and
        # collapsing them into one empty string is how a swallowed output stream
        # came back as "the script returned nothing" with no clue why.
        raise RuntimeError(errs or stderr or "the script did not run on this host")
    return stdout


# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one program per line as
#     source|name|version|publisher|scope|location|user
# plus `#`-prefixed metadata lines. A flat line format rather than JSON on
# purpose: RTR hands back stdout as loose text and truncates it, and a truncated
# JSON document is worth nothing while a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character — one in here corrupts the
# command on the wire, so the Windows script escapes nothing and quotes with
# single quotes throughout.
# --------------------------------------------------------------------------- #

# Windows: the three `Uninstall` views the local `programs` module reads, with
# the same filtering — no `DisplayName` means it is not in Add/Remove Programs,
# `SystemComponent` means it is part of the OS, an update `ReleaseType` is a
# patch rather than a product, and a `ParentKeyName` means it belongs to one.
#
# The per-user view is read out of **HKU, not HKCU**. RTR runs as SYSTEM, so
# HKCU is SYSTEM's own profile and contains none of the installs the person
# using the machine made — reading it would report "no per-user software" on
# every host in the fleet, which is wrong and looks like an answer. Every loaded
# user hive is walked instead, and each row carries the SID it came from.
_WIN = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
$n = 0
# Builds a line, or $null for an entry that is not a program. It must not write
# anything itself: in PowerShell a function's output stream IS its return value,
# so a Write-Output in here would be swallowed by the caller's if-condition
# rather than reaching stdout — which is exactly how this script came to return
# nothing at all on a real host.
function Row($src, $p, $scope, $who) {
  $name = Clean $p.DisplayName
  if (-not $name) { return $null }
  if ($p.SystemComponent -eq 1) { return $null }
  $rt = Clean $p.ReleaseType
  if ($rt -eq 'Update' -or $rt -eq 'Hotfix' -or $rt -eq 'Security Update') { return $null }
  if ($p.ParentKeyName) { return $null }
  return (@($src, $name, (Clean $p.DisplayVersion), (Clean $p.Publisher),
            $scope, (Clean $p.InstallLocation), $who) -join '|')
}
try {
$sub = @(
  '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  '\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
# Machine-wide, both the 64-bit and the 32-bit view.
foreach ($branch in $sub) {
  $root = 'HKLM:' + $branch
  if (-not (Test-Path $root)) { continue }
  foreach ($k in @(Get-ChildItem $root)) {
    if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
    $line = Row 'registry-uninstall' (Get-ItemProperty $k.PSPath) 'machine' ''
    if ($line) { Write-Output $line; $n = $n + 1 }
  }
}
# Per user: every loaded profile hive, by SID. The _Classes hives are per-user
# class registrations rather than profiles, so they are skipped.
New-PSDrive -Name HKUsers -PSProvider Registry -Root HKEY_USERS | Out-Null
foreach ($u in @(Get-ChildItem 'HKUsers:\')) {
  $sid = $u.PSChildName
  if ($sid -notlike 'S-1-5-21-*') { continue }
  if ($sid -like '*_Classes') { continue }
  $who = $sid
  try {
    $acct = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
    if ($acct) { $who = Clean $acct }
  } catch { }
  foreach ($branch in $sub) {
    $root = 'HKUsers:\' + $sid + $branch
    if (-not (Test-Path $root)) { continue }
    foreach ($k in @(Get-ChildItem $root)) {
      if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
      $line = Row 'registry-uninstall' (Get-ItemProperty $k.PSPath) 'user' $who
      if ($line) { Write-Output $line; $n = $n + 1 }
    }
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux: what the package managers know, the same four the local module asks.
# Each tool is given its own tab-separated format and rebuilt into our line
# format by one awk, so a stray `|` in a maintainer string cannot shift a row's
# fields — which is the only way this format can be corrupted.
_LINUX = r"""
# Nothing reaches this machine's screen: stderr goes nowhere for the whole
# script, so a package manager that is not installed is silence rather than a
# line in somebody's terminal.
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
tidy() {
  awk -F'\t' -v src="$1" -v scope="$2" '
    { for (i = 1; i <= NF; i++) { gsub(/\|/, " ", $i); gsub(/\r/, "", $i) }
      print src "|" $1 "|" $2 "|" $3 "|" scope "|" $4 "|" }'
}
# Every source into one stream, and the cap applied once at the end of it. Held
# inside tidy instead, the cap would be per package manager — a machine with
# dpkg and snap and flatpak would return three times what was asked for.
{
  if command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\t\n' | tidy dpkg system
  fi
  if command -v rpm >/dev/null 2>&1; then
    rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t\n' | tidy rpm system
  fi
  if command -v flatpak >/dev/null 2>&1; then
    flatpak list --app --columns=name,version,origin,installation | tidy flatpak app
  fi
  if command -v snap >/dev/null 2>&1; then
    snap list | awk 'NR > 1 { print $1 "\t" $2 "\t" $5 "\t" }' | tidy snap system
  fi
} | awk -v lim="$LIMIT" '{ if (++c > lim) { print "#truncated"; exit } print }' 
"""

# macOS: the application bundles `system_profiler` reports. "Obtained from"
# (Apple / Mac App Store / Identified Developer / Unknown) is carried as the
# publisher, because on a triage question it is the more useful of the two —
# an unsigned bundle is the thing worth seeing.
_MAC = r"""
exec 2>/dev/null
echo '#begin'

system_profiler SPApplicationsDataType 2>/dev/null | awk -v lim=__LIMIT__ '
  function flush() {
    if (name == "") return
    gsub(/\|/, " ", name); gsub(/\|/, " ", ver); gsub(/\|/, " ", src); gsub(/\|/, " ", loc)
    if (++c > lim) { print "#truncated"; exit }
    print "bundle|" name "|" ver "|" src "|app|" loc "|"
    name = ""; ver = ""; src = ""; loc = ""
  }
  /^ {4}[^ ].*:$/ { flush(); name = $0; sub(/^ */, "", name); sub(/:$/, "", name); next }
  /^ *Version: /       { ver = $0; sub(/.*Version: /, "", ver); next }
  /^ *Obtained from: / { src = $0; sub(/.*Obtained from: /, "", src); next }
  /^ *Location: /      { loc = $0; sub(/.*Location: /, "", loc); next }
  END { flush() }
'
"""


# Falcon's `platform_name`, lowercased, to the script that can read that OS.
# Matched on a prefix because the field is not a closed set: "Windows", "Linux",
# "Mac" and "macOS" have all been seen in the wild.
_SCRIPTS = (("win", "win"), ("mac", "mac"), ("linux", "linux"), ("ubuntu", "linux"),
            ("rhel", "linux"), ("centos", "linux"), ("debian", "linux"),
            ("amazon", "linux"), ("suse", "linux"), ("oracle", "linux"))


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The enumeration script for a Falcon `platform_name`.

    Raises [`_UnknownOS`] rather than guessing. Guessing would mean falling
    through to the shell script, and on a Windows host that does not fail
    cleanly — it comes back empty, and that host then reads as a machine with
    **no software installed**. Which is the one wrong conclusion this module must
    never invite, so an OS we cannot name is a visible failure instead. Falcon
    also reports iOS, Android and Kubernetes nodes; none can be enumerated this
    way.
    """
    p = (platform or "").strip().lower()
    which = next((kind for prefix, kind in _SCRIPTS if p.startswith(prefix)), None)
    if which is None:
        raise _UnknownOS(platform or "(not reported)")
    body = {"win": _WIN, "mac": _MAC, "linux": _LINUX}[which]
    # This file is checked out with CRLF, so the literals above carry \r on
    # every line. PowerShell copes; /bin/sh does not — `LIMIT=400\r` compares
    # against a value with a carriage return in it and every `done` becomes an
    # unknown command. So the script is normalised to LF whichever platform it is
    # for, rather than leaving it to how this file happens to be checked out.
    script = body.replace("__LIMIT__", str(int(limit))).replace("\r\n", "\n")
    # The script is sent inside an RTR ```…``` block, so a backtick anywhere in it
    # — including in a comment written out of Markdown habit — closes that block
    # early and corrupts the command on the wire. It fails as a script that does
    # not run rather than as an error anybody sees, so it is caught here instead.
    if "`" in script:
        bad = next(n for n, line in enumerate(script.splitlines(), 1) if "`" in line)
        raise AssertionError(f"backtick in the {platform} script, line {bad}")
    return script


def _parse(stdout, hostname, host_id):
    """One host's stdout into program rows, plus what the metadata lines said.

    Deduplicated on (name, version, scope, user): a machine-wide product can be
    registered in both the 64-bit and the 32-bit `Uninstall` view, and the same
    package can be reported by two managers on Linux. The local `programs`
    module drops those the same way, so the two agree on what "installed" counts
    as.
    """
    seen, rows = set(), []
    flags = {"truncated": False, "error": ""}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#begin":
                pass  # only proves the script ran; `_rtr_one` already checked
            elif line == "#truncated":
                flags["truncated"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = [f.strip() for f in line.split("|")]
        if len(parts) < 6:
            continue
        source, name, version, publisher, scope, location = parts[:6]
        user = parts[6] if len(parts) > 6 else ""
        if not name:
            continue
        key = (name.lower(), version, scope, user)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "host": hostname,
            "host_id": host_id,
            "source": source,
            "name": name,
            "version": version,
            "publisher": publisher,
            "scope": scope,
            "location": location,
            "user": user,
        })
    rows.sort(key=lambda r: (r["name"].lower(), r["version"]))
    return rows, flags


# --------------------------------------------------------------------------- #
# Scanning: one worker per host, so a finished host is usable immediately.
# --------------------------------------------------------------------------- #
def _log(line):
    """Queue a line for the dispatch thread to log. Safe from any thread."""
    _logq.put(line)


def _set(hid, **fields):
    """Update one host's job state under the lock."""
    with _lock:
        job = _jobs.get(hid)
        if job is not None:
            job.update(fields)


def _worker(hid, token, base, stop):
    """Enumerate one host. Runs on a pool thread; touches only `_jobs` (locked),
    `_logq`, and the network."""
    with _lock:
        job = _jobs.get(hid)
        if job is None:
            return
        hostname, platform = job["hostname"], job["platform"]
    if stop.is_set():
        _set(hid, state="stopped")
        return
    _set(hid, state="scanning")
    try:
        stdout = _rtr_one(hid, platform, token, base, stop)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not rows and not notes:
            notes.append(t("note.empty"))
        _set(hid, state="done", programs=rows, notes=notes)
        _log(f"cs-programs: {hostname} — {len(rows)} program(s)")
    except _Stopped:
        _set(hid, state="stopped")
    except _UnknownOS as exc:
        _set(hid, state="skipped", error=str(exc))
        _log(f"cs-programs: {hostname} skipped — {exc}")
    except Exception as exc:  # noqa: BLE001
        _set(hid, state="failed", error=str(exc))
        _log(f"cs-programs: {hostname} failed — {exc}")


def _start(host, targets):
    """Queue `targets` and start the pool. Returns the status line.

    The token is fetched **here**, on the dispatch thread, and handed to the
    workers: asking for it from a worker would mean using the host bridge off the
    RPC thread.
    """
    if not targets:
        return t("status.none_selected")
    if _busy():
        return t("status.already_running")
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"cs-programs: auth failed: {exc}")
        return str(exc)

    stop = threading.Event()
    with _lock:
        _jobs.clear()
        for target in targets:
            _jobs[target["id"]] = {
                "hostname": target.get("hostname") or target["id"],
                "platform": target.get("platform", ""),
                "state": "queued",
                "programs": [],
                "error": "",
                "notes": [],
            }
    pool = ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets)))
    _run.update(pool=pool, stop=stop, started=time.time())
    for target in targets:
        pool.submit(_worker, target["id"], token, base, stop)
    # Nothing is waited on: the pool is left running and the view polls it, so
    # the dispatch thread returns to drawing immediately.
    host.log(f"cs-programs: scanning {len(targets)} host(s) on "
             f"{min(MAX_WORKERS, len(targets))} thread(s)")
    return t("status.starting", n=len(targets))


def _busy():
    """Whether any host is still queued or in flight."""
    with _lock:
        return any(j["state"] in ("queued", "scanning") for j in _jobs.values())


def _drain_log(host):
    """Move whatever the workers queued into the host log. Dispatch thread only."""
    while True:
        try:
            host.log(_logq.get_nowait())
        except queue.Empty:
            return


def _tally():
    with _lock:
        states = [j["state"] for j in _jobs.values()]
        programs = sum(len(j["programs"]) for j in _jobs.values())
    return {
        "total": len(states),
        "done": states.count("done"),
        "failed": states.count("failed"),
        "stopped": states.count("stopped"),
        "skipped": states.count("skipped"),
        "running": states.count("scanning") + states.count("queued"),
        "programs": programs,
    }


def _targets_from(rows):
    return [
        {"id": h["id"], "hostname": h.get("hostname", ""),
         "platform": h.get("platform", "")}
        for h in rows
        if h.get("id")
    ]


# --------------------------------------------------------------------------- #
# Methods.
# --------------------------------------------------------------------------- #
@m.method("fetch")
def fetch(params, host):
    """Load the reachable inventory from the crowdstrike capability."""
    try:
        inv = host.call("crowdstrike", "hosts", {})
        # Only reachable hosts: RTR cannot open a session to a host that is
        # offline, so listing them as scannable would only produce failures.
        rows = inv.get("accessible", []) if isinstance(inv, dict) else []
        _hosts["rows"] = rows
        _status["msg"] = t("status.reachable", n=len(rows))
    except Exception as exc:  # noqa: BLE001
        _hosts["rows"] = None
        _status["msg"] = t("status.fetch_failed", err=exc)
        host.log(f"cs-programs: fetch failed: {exc}")
    return m._view_spec()


@m.method("scan_selected")
def scan_selected(params, host):
    """Start scanning the ticked hosts."""
    rows = _hosts["rows"] or []
    selected = [h for h in rows if params.get(f"sel_{h.get('id')}")]
    _status["msg"] = _start(host, _targets_from(selected))
    return m._view_spec()


@m.method("scan_all")
def scan_all(params, host):
    """Start scanning every host in the current list."""
    _status["msg"] = _start(host, _targets_from(_hosts["rows"] or []))
    return m._view_spec()


@m.method("progress")
def progress(params, host):
    """One tick of the progress loop: drain the workers' log lines, wait a beat,
    and re-render.

    The wait is the throttle. The host re-invokes an `auto` action the moment the
    view renders, so answering immediately would spin the loop as fast as the two
    processes can pass frames.
    """
    _drain_log(host)
    if _busy():
        time.sleep(POLL_SECONDS)
    t = _tally()
    if t["running"]:
        _status["msg"] = (
            f"scanning — {t['done']} of {t['total']} done, "
            f"{t['programs']} program(s) so far"
        )
    else:
        _shutdown_pool()
        parts = [f"{t['done']} host(s) scanned", f"{t['programs']} program(s)"]
        if t["failed"]:
            parts.append(f"{t['failed']} failed")
        if t["stopped"]:
            parts.append(f"{t['stopped']} stopped")
        if t["skipped"]:
            parts.append(f"{t['skipped']} unsupported")
        _status["msg"] = " · ".join(parts)
    return m._view_spec()


def _shutdown_pool():
    """Let the finished pool go. Not blocking: every worker has already left."""
    pool = _run.get("pool")
    if pool is not None:
        pool.shutdown(wait=False)
        _run["pool"] = None


@m.method("stop")
def stop(params, host):
    """Call off the scan.

    A host already in flight finishes its current HTTP call — there is no way to
    un-ask a request that is out — but nothing new is started, and anything still
    queued is marked stopped rather than left looking as though it is coming.
    """
    ev = _run.get("stop")
    if ev is not None:
        ev.set()
    with _lock:
        for job in _jobs.values():
            if job["state"] == "queued":
                job["state"] = "stopped"
    host.log("cs-programs: stop requested")
    _status["msg"] = t("status.stopping")
    return m._view_spec()


# --------------------------------------------------------------------------- #
# One host's programs, in its own tab.
# --------------------------------------------------------------------------- #
def columns():
    """Column headings, in the current language. A function rather than a
    constant, which would freeze whichever language the module was imported in."""
    return [t("col.name"), t("col.version"), t("col.publisher"),
            t("col.source"), t("col.scope"), t("col.location")]


def _cells(r):
    # Scope carries the account for a per-user install: "user" alone answers the
    # wrong question on a shared machine, where *whose* matters more than that it
    # was somebody's.
    scope = r.get("scope", "")
    if r.get("user"):
        scope = f"{scope} · {r['user']}"
    return [r.get("name", ""), r.get("version", ""), r.get("publisher", ""),
            r.get("source", ""), scope, r.get("location", "")]


# Programs shown in a host tab, by row id, so `about` can resolve one. Keyed
# "<host id>:<index>" rather than by index alone: several host tabs are open at
# once, and row 3 means a different program in each.
_shown = {}

# The filter text per open host tab, so two tabs can be narrowed differently.
_query = {}


@m.method("open_host")
def open_host(params, host):
    """A finished host's programs, opened in a tab. The double-click target."""
    _sync_locale()
    hid = str(params.get("id", ""))
    with _lock:
        job = dict(_jobs.get(hid) or {})
    if not job:
        return Window(t("ui.col_host"), [Label(t("host.unknown"))]).to_spec()
    name = job["hostname"]
    if job["state"] != "done":
        return Window(name, [
            Label(name, style="heading"),
            Label(state_text(job["state"]), style="weak"),
            Label(job["error"], style="weak") if job["error"] else Separator(),
        ]).to_spec()

    # A filter typed in this tab arrives with the call; otherwise the one this
    # tab was last left with, so a refresh does not silently widen the list.
    if "query" in params:
        _query[hid] = params.get("query") or ""
    query = (_query.get(hid) or "").lower()

    programs = job["programs"]
    rows, ids = [], []
    for i, r in enumerate(programs):
        cells = _cells(r)
        if query and query not in " ".join(cells).lower():
            continue
        rid = f"{hid}:{i}"
        _shown[rid] = r
        ids.append(rid)
        rows.append(cells)

    by_scope = {}
    for r in programs:
        by_scope[r.get("scope", "?")] = by_scope.get(r.get("scope", "?"), 0) + 1
    breakdown = ", ".join(f"{n} {k}" for k, n in sorted(by_scope.items()))

    widgets = [
        Label(name, style="heading"),
        Label(t("host.summary", n=len(programs))
              + (f" — {breakdown}" if breakdown else ""), style="weak"),
    ]
    for note in job["notes"]:
        widgets.append(Label("! " + note, style="weak"))
    tools = [
        Text("query", label=t("ui.search"), placeholder=t("ui.search_hint"),
             default=_query.get(hid, "")),
        # Re-opens this same tab with the filter applied; the host id rides along
        # so the button knows which host it is filtering.
        Button(t("ui.filter"), calls="open_host", args={"id": hid}),
    ]
    if _has_reports():
        # This host alone, as this tab shows it. Not `open_in_tab`: the report
        # provider answers with a pop-up, and one opened into a tab of its own
        # leaves that tab empty.
        tools.append(Button(t("report.make"), calls="make_report", args={"id": hid}))
    widgets.append(Row(tools))
    widgets.append(Separator())
    if rows:
        if query:
            widgets.append(Label(t("ui.shown_of", shown=len(rows), total=len(programs)),
                                 style="weak"))
        widgets.append(Table(
            columns(), rows, row_ids=ids,
            menu=[MenuItem(t("program.about"), capability=CAP, method="about",
                           open_in_tab=True)],
            on_activate=(CAP, "about")))
    else:
        widgets.append(Label(
            t("ui.no_match") if query else t("host.nothing"), style="weak"))
    return Window(name, widgets).to_spec()


@m.method("about")
def about(params, host):
    """One program, opened in a tab."""
    _sync_locale()
    r = _shown.get(str(params.get("id", "")))
    if not r:
        return Window(t("program.window"), [Label(t("program.gone"))]).to_spec()

    def field(label, value):
        return Label(f"{label}: {value}" if value else f"{label}: —")

    scope = r.get("scope", "")
    if r.get("user"):
        scope = f"{scope} ({r['user']})"
    return Window(r.get("name") or t("program.window"), [
        Label(r.get("name") or t("program.unnamed"), style="heading"),
        Label(r.get("version") or "", style="weak"),
        Separator(),
        field(t("program.host"), r.get("host")),
        field(t("program.publisher"), r.get("publisher")),
        field(t("program.installed_for"), scope),
        field(t("program.known_from"), r.get("source")),
        field(t("program.location"), r.get("location")),
        Separator(),
        field(t("program.falcon_id"), r.get("host_id")),
    ]).to_spec()


# --------------------------------------------------------------------------- #
# The report, when a provider is installed.
# --------------------------------------------------------------------------- #
def _has_reports():
    """Whether a report provider is installed right now.

    Asked each draw rather than cached: `report.build` is optional, and a module
    installed while this tab is open should make the button appear.
    """
    try:
        return m.host.has_capability("report.build")
    except Exception:  # noqa: BLE001
        return False


def _by_source(rows):
    """How many programs each source accounts for, most first — the chart."""
    counts = {}
    for r in rows:
        source = r.get("source") or "—"
        counts[source] = counts.get(source, 0) + 1
    return [{"label": k, "value": v}
            for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def _host_report(hid, job):
    """One host as a report: what its tab shows, filter included — a report that
    quietly widened back out to every program would not be the thing the person
    asked for, and they would have no way to tell."""
    name = job["hostname"]
    query = (_query.get(hid) or "").lower()
    rows = [r for r in job["programs"]
            if not query or query in " ".join(_cells(r)).lower()]
    per_user = sum(1 for r in rows if r.get("scope") == "user")
    chart = _by_source(rows)
    return {
        "title": t("report.title_host"),
        "subtitle": t("report.subtitle_host", host=name, n=len(rows)),
        # Filed under the machine it is about. The report module adds the date; a
        # folder of files all called "programs" is one nobody can find anything in.
        "file_name": f"{name}_programs",
        "summary": [t("report.line_programs", n=len(rows)),
                    t("report.line_machine", n=len(rows) - per_user),
                    t("report.line_user", n=per_user)] + list(job["notes"]),
        "charts": [{"title": t("report.by_source"), "data": chart}] if chart else [],
        "sections": [{"heading": t("report.programs", n=len(rows)),
                      "columns": columns(), "rows": [_cells(r) for r in rows]}] if rows else [],
    }


def _fleet_report(jobs):
    """The fleet as a report: a line per host that was read — how much is on it,
    as the fleet screen lists it — and the hosts that were not. A host's every
    program is its own report, from its tab: here it would be hundreds of pages
    nobody asked for."""
    done = sorted((j for j in jobs.values() if j["state"] == "done"),
                  key=lambda j: j["hostname"].lower())
    # Listed rather than counted: an absent host is the one case where an empty
    # result means nothing at all.
    bad = sorted([j["hostname"], j["error"]] for j in jobs.values()
                 if j["state"] in ("failed", "skipped"))
    rows, everything, notes = [], [], []
    for j in done:
        per_user = sum(1 for r in j["programs"] if r.get("scope") == "user")
        rows.append([j["hostname"], str(len(j["programs"])),
                     str(len(j["programs"]) - per_user), str(per_user)])
        everything += j["programs"]
        notes += [f"{j['hostname']}: {note}" for note in j["notes"]]
    sections = []
    if rows:
        sections.append({
            "heading": t("report.hosts", n=len(rows)),
            "columns": [t("ui.col_host"), t("ui2.col_programs"), t("ui2.col_machine"),
                        t("ui2.col_user")],
            "rows": rows,
        })
    if bad:
        sections.append({"heading": t("ui.not_scanned", n=len(bad)),
                         "columns": [t("ui.col_host"), t("ui.col_why")], "rows": bad})
    chart = _by_source(everything)
    summary = [t("report.line_hosts", n=len(done)),
               t("report.line_programs", n=len(everything))]
    if bad:
        summary.append(t("report.line_not_read", n=len(bad)))
    return {
        "title": t("report.title"),
        "subtitle": t("report.subtitle_fleet", hosts=len(done), n=len(everything)),
        "file_name": "fleet_programs",
        "summary": summary + notes,
        "charts": [{"title": t("report.by_source"), "data": chart}] if chart else [],
        "sections": sections,
    }


def report_spec(hid=None):
    """The last scan as a report spec — with `hid`, one host of it — or `None`
    when there is nothing to report."""
    with _lock:
        jobs = {k: dict(j) for k, j in _jobs.items()}
    if hid is not None:
        job = jobs.get(hid)
        if not job or job["state"] != "done":
            return None
        spec = _host_report(hid, job)
    else:
        if not any(j["state"] in ("done", "failed", "skipped") for j in jobs.values()):
            return None
        spec = _fleet_report(jobs)
    # Always the provider's preview. What the document is — a PDF — the ground
    # it is printed on, and whether it is signed are decided there, beside the
    # thing being saved, by the module that owns the question.
    spec["format"] = "view"
    return spec


@m.method("make_report")
def make_report(params, host):
    """Hand the last scan — or, with ``{"id"}``, one host of it — to whatever
    report provider is installed."""
    _sync_locale()
    spec = report_spec(str(params.get("id") or "") or None)
    if spec is None:
        return Window(t("report.title"), [
            Label(t("report.nothing"), style="strong"),
        ]).to_spec()
    try:
        built = host.call("report.build", "build", spec)
    except Exception as exc:  # noqa: BLE001
        return Window(t("report.title"), [
            Label(t("report.failed"), style="strong"),
            Label(str(exc), style="weak"),
        ]).to_spec()
    # The provider answers with a screen of its own — it is the report.
    if isinstance(built, dict) and built.get("widgets") is not None:
        return built
    # A provider that writes a file and acknowledges with nothing. The one
    # shipped with Limen always answers with a screen; this is for any other.
    return Window(t("report.title"), [
        Label(t("report.written"), style="strong"),
    ]).to_spec()


@m.method("programs")
def programs(params, host):
    """The capability method: every scanned program as data, for other modules.

    Reports the last scan rather than starting one — a scan runs across the fleet
    and takes minutes, which is not something another module should set off by
    asking a question.

    ``{"name": "..."}`` narrows to programs whose name contains it, which is the
    question a banlist or a vulnerability check actually asks.
    """
    with _lock:
        if not _jobs:
            return {"error": "nothing scanned yet", "total": 0, "programs": []}
        rows = [r for j in _jobs.values() for r in j["programs"]]
        failed = {j["hostname"]: j["error"] for j in _jobs.values()
                  if j["state"] in ("failed", "skipped")}
        # Computed here rather than by calling `_busy()`: that takes `_lock`
        # too, and `_lock` is a plain Lock, not an RLock — so asking it from
        # inside this block deadlocks the module on the first scan that has
        # actually produced rows.
        pending = any(j["state"] in ("queued", "scanning") for j in _jobs.values())
    wanted = (params.get("name") or "").strip().lower()
    if wanted:
        rows = [r for r in rows if wanted in r["name"].lower()]
    return {
        "note": "Programs installed across CrowdStrike fleet hosts, read over RTR. "
                "Windows is the three uninstall registry views (machine 64-bit, "
                "machine 32-bit, and every loaded user hive); Linux is dpkg, rpm, "
                "flatpak and snap; macOS is the application bundles.",
        "scanning": pending,
        "total": len(rows),
        "hosts": len({r["host_id"] for r in rows}),
        "failed_hosts": failed,
        "programs": rows,
    }

# --------------------------------------------------------------------------- #
# The screen.
# --------------------------------------------------------------------------- #
# What each job state says, and which `Step` icon it gets. "pending" is the idle
# dot, "loading" the spinner, "done" the check — so a failed or stopped host
# reads as finished-and-not-ok rather than as still going, which is the one thing
# it must never look like.
def state_text(state):
    """What a host's row says it is doing, in the current language."""
    return t("state." + state) if state in (
        "queued", "scanning", "done", "failed", "stopped", "skipped") else state
_STATE_ICON = {
    "queued": "pending",
    "scanning": "loading",
    "done": "done",
    "failed": "pending",
    "stopped": "pending",
    "skipped": "pending",
}


class Step:
    """A progress step: an animated spinner that morphs into a check.

    Built as a raw spec rather than imported, because the Python SDK has no `Step`
    even though the host renders one. Same for the view's `auto` below.
    """

    def __init__(self, label="", state="pending"):
        self.label, self.state = label, state

    def to_spec(self):
        return {"kind": "step", "label": self.label, "state": self.state}


def _host_lines(widgets, rows):
    """One line per host: the tick box that selects it, and — once a scan has
    touched it — the live state beside it."""
    with _lock:
        jobs = {hid: dict(j) for hid, j in _jobs.items()}
    for h in rows:
        hid = h.get("id", "")
        job = jobs.get(hid)
        line = [Checkbox(f"sel_{hid}", label=h.get("hostname", "?"))]
        if job:
            text = state_text(job["state"])
            if job["state"] == "done":
                text = t("status.items", n=len(job["programs"]))
            elif job["state"] == "failed" and job["error"]:
                text = t("state.failed_why", why=job["error"][:60])
            line.append(Step(label=text, state=_STATE_ICON.get(job["state"], "pending")))
        widgets.append(Row(line))
        detail = "   ·   ".join(p for p in [
            h.get("os", ""),
            f"SN {h['serial']}" if h.get("serial") else "",
            h.get("tags", ""),
        ] if p)
        if detail:
            widgets.append(Label("      " + detail, style="weak"))


def _finished_table(widgets):
    """The hosts that have finished, double-click to open one.

    Separate from the lines above because a table row is what carries a
    double-click, and because it is the natural place to be told which hosts are
    ready to look at while the rest are still running.
    """
    with _lock:
        done = [(hid, dict(j)) for hid, j in _jobs.items() if j["state"] == "done"]
    if not done:
        return
    done.sort(key=lambda kv: kv[1]["hostname"].lower())
    rows, ids = [], []
    for hid, j in done:
        per_user = sum(1 for r in j["programs"] if r.get("scope") == "user")
        rows.append([j["hostname"], str(len(j["programs"])),
                     str(len(j["programs"]) - per_user), str(per_user)])
        ids.append(hid)
    widgets += [
        Separator(),
        Label(t("ui.scanned", n=len(rows)), style="strong"),
        Table([t("ui.col_host"), t("ui2.col_programs"), t("ui2.col_machine"),
               t("ui2.col_user")], rows,
              row_ids=ids, on_activate=(CAP, "open_host"),
              menu=[MenuItem(t("ui.open_host"), capability=CAP, method="open_host",
                             open_in_tab=True)]),
    ]


def _failed_table(widgets):
    """Hosts that were not read, listed rather than counted.

    An absent host is the one case where an empty result means nothing at all, so
    the operator has to know which machine to go and look at by hand. Hosts whose
    OS this module cannot read are in here too: they are not failures, but they
    are equally not answers, and leaving them out would quietly shrink the fleet.
    """
    with _lock:
        bad = [dict(j) for j in _jobs.values() if j["state"] in ("failed", "skipped")]
    if not bad:
        return
    widgets += [
        Separator(),
        Label(t("ui.not_scanned", n=len(bad)), style="strong"),
        Table([t("ui.col_host"), t("ui.col_why")], sorted([[j["hostname"], j["error"]] for j in bad])),
    ]


@m.ui
def ui():
    _sync_locale()
    widgets = [
        Label(t("ui.title"), style="heading"),
        Label(t("ui.subtitle"), style="weak"),
    ]

    rows = _hosts["rows"]
    running = _busy()
    toolbar = [Button(t("ui.fetch_hosts"), calls="fetch", primary=rows is None,
                      enabled=not running)]
    if rows:
        toolbar.append(Button(t("ui.scan_selected"), calls="scan_selected",
                              primary=True, enabled=not running))
        toolbar.append(Button(t("ui.scan_all"), calls="scan_all",
                              enabled=not running))
        # Only offered while there is something to stop, so it is never a button
        # that does nothing.
        if running:
            toolbar.append(Button(t("ui.stop"), calls="stop", danger=True))
    # Offered once a scan has something to say, and not while one is running:
    # a report of half a fleet reads like a report of the fleet.
    with _lock:
        scanned = any(j["state"] in ("done", "failed", "skipped") for j in _jobs.values())
    if scanned and _has_reports():
        toolbar.append(Button(t("report.make"), calls="make_report", enabled=not running))
    widgets.append(Row(toolbar))

    if _status["msg"]:
        widgets.append(Label(_status["msg"], style="weak"))

    if rows is not None:
        widgets.append(Separator())
        widgets.append(Label(t("ui.reachable", n=len(rows)), style="strong"))
        if not rows:
            widgets.append(Label(t("ui.no_reachable"), style="weak"))
        _host_lines(widgets, rows)

    _finished_table(widgets)
    _failed_table(widgets)

    spec = Window(t("ui.title"), widgets).to_spec()
    # While anything is still running, ask the host to call `progress` as soon as
    # this has drawn — that loop is what makes the spinners move and the finished
    # hosts appear one at a time. It stops being emitted the moment the work is
    # done, which is what ends the loop.
    if running:
        spec["auto"] = {"capability": CAP, "method": "progress", "args": {}}
    return spec


if __name__ == "__main__":
    m.run()
