# limen-crowdstrike-programs

What is installed on every CrowdStrike fleet host, read over Real Time Response.

The fleet counterpart of the local [`programs`](https://github.com/CRC-BARRACUDA/limen-programs)
module — the same sources, the same row, the same rules about what counts as a
program, so that "installed" means one thing whether you asked this machine or
four hundred of them.

## How it works

Falcon has no endpoint that answers "the programs on this host", so the question
is asked on the host itself: one RTR session **per host**, on a small thread pool.

Tick the hosts, press Scan, and the list fills in as answers arrive — a spinner
beside each host while it runs, and a double-click on any finished host opens its
programs in a tab **while the rest are still scanning**. Stop calls off whatever
has not started. One session per host rather than one batch across many is the
whole point: a batch returns when its slowest member does.

## Where the list comes from

| Platform | Sources |
|---|---|
| Windows | `Uninstall` registry — machine 64-bit, machine 32-bit, and **every loaded user hive** by SID |
| Linux | `dpkg`, `rpm`, `flatpak`, `snap` — whichever are present |
| macOS | application bundles, with *Obtained from* as the publisher |

The Windows per-user view is read out of **HKU, not HKCU**. RTR runs as SYSTEM,
so `HKCU` is SYSTEM's own profile: reading it would report *no per-user software*
on every host in the fleet — wrong, and indistinguishable from an answer. Every
loaded profile hive is walked instead and each row carries the account it came
from, because on a shared machine *whose* matters more than *somebody's*.

Entries without a `DisplayName`, OS components (`SystemComponent`), updates and
hotfixes (`ReleaseType`), and children of another product (`ParentKeyName`) are
dropped — exactly as the local module drops them.

Rows are deduplicated on (name, version, scope, account): a machine-wide product
is often registered in both the 64-bit and the 32-bit view, and the same package
can be reported by two managers on Linux.

## Nothing shows on the endpoint

Every PowerShell output stream is set to `SilentlyContinue`, the body is wrapped
so an unforeseen throw cannot surface, and on Unix `stderr` is closed for the
whole script. No files are written and no window is opened. Anything that went
wrong travels back to Limen as data — a note on that host's row — instead of
appearing on somebody's screen.

The scripts are read-only. But read-only is a property of the script, not of the
permission, so the permission stays the honest one — `run_hosts`. **This executes
code on your fleet**, and that is what you approve when you trust the module.

## It needs no privileges on your own machine

`network` and `run_hosts`, and nothing else. No `admin`, no `elevate`, no
`may_require_admin`: Limen's own process only makes HTTPS calls, so running Limen
as an administrator changes nothing about what this module can do.

The privilege it does need is **remote and Falcon-side** — the RTR admin tier,
for `runscript` — a scope on your API client, granted in the Falcon console.

## Requires

* The [`crowdstrike`](https://github.com/CRC-BARRACUDA/limen-crowdstrike) module,
  configured. It owns the credentials; this module owns none.
* RTR enabled, with the admin tier on the API client.

## Capability

Provides `crowdstrike.programs`.

```
programs                   -> the last scan as data
programs {"name": "7-zip"} -> only matching programs, across every scanned host
```

It reports the last scan rather than starting one: a scan runs across the fleet
and takes minutes, which is not something another module should set off by asking
a question. The `name` filter is the question a banlist or a vulnerability check
actually asks.

## Reports

With a report provider installed — the
[`report`](https://github.com/CRC-BARRACUDA/limen-report) module — a **Make
Report** button appears: on the fleet screen for the last scan, with a line per
host that was read — how many programs, machine-wide and per user — and a list
of the hosts that were not; and in a host's tab for that host alone, every
program its tab shows, filter included.

The button opens the provider's preview. What the document is, the ground it is
printed on and whether it is signed with your OpenPGP key are chosen there. A
host's report is filed under the host's name.

## Licence

GPL-3.0-or-later.
