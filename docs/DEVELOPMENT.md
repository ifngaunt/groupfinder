# Development

Group Finder is a native TS3 client plugin (plugin API **26**, Windows x64). All Qt windows live in TS3's own Qt.

`include/` and `src/plugin.h` are **byte-identical** to the
[TeamSpeak plugin SDK](https://github.com/teamspeak/ts3client-pluginsdk). Do not edit them; copy them from the SDK
when moving to a new API version.

## Build (MSVC + Qt, driven from WSL)

TS3 ships **Qt 5.15.2 built with MSVC 2019 x64** (`Qt5Core/Gui/Widgets.dll` in the TS3 install dir). The
plugin links against those DLLs, so it must be built with MSVC (MinGW C++ can't link MSVC-built Qt) in
**Release** (Debug would bind to `Qt5Cored.dll`). Never ship Qt DLLs in the package.

You need:
- WSL with `rsync`, `zip`, `unzip` and `objdump` (binutils).
- Visual Studio Build Tools 2022 with the C++ x64 tools, CMake and Ninja (ABI-compatible with MSVC 2019).
- Qt 5.15.2 `msvc2019_64` (only qtbase) in `%USERPROFILE%\Qt\5.15.2\msvc2019_64`, or anywhere else with `GF_QT_DIR` set.
  [aqtinstall](https://github.com/miurahr/aqtinstall) installs it without an account or admin rights; on Windows:
  `aqt install-qt windows desktop 5.15.2 win64_msvc2019_64 --archives qtbase --outputdir %USERPROFILE%\Qt`

```sh
scripts/build.sh build      # -> dist/groupfinder.dll, prints exports + checks DLL imports
scripts/build.sh test       # + unit tests (QtTest)
scripts/build.sh harness [modes]   # + plugin harness: lifecycle execute warn thread screenshots edit weekday modal alarm query limits unicode numeric midsession unload
scripts/build.sh all        # build + test + every harness mode
scripts/build.sh package    # -> dist/groupfinder-<version>.ts3_plugin
```

How the script works: mirrors the repo to `%LOCALAPPDATA%\groupfinder-build\src` (MSVC/Ninja are unreliable
on `\\wsl$` paths), writes a `run.bat` (vcvars64 + Qt on PATH) and runs it with `cmd.exe`. Output from Windows
processes is collected via files (QtTest stdout doesn't reach WSL): unit-test results in `testout/`, harness
logs + screenshots in `shots/` (copied to `dist/shots/`). cmd gotcha: always `set "X=Y"` (quoted) — an
unquoted `set X=Y || ...` keeps a trailing space. Override paths with `GF_QT_DIR` / `GF_BUILD_ROOT`.

The import allowlist (KERNEL32, USER32, Qt5Core/Gui/Widgets, VCRUNTIME140(_1), MSVCP140, api-ms-win-crt-*)
is enforced by `build.sh`; `ts3client_win64.exe` itself imports VCRUNTIME140_1 and MSVCP140, so those are
always present. Avoid `std::function`/iostreams etc. in plugin code to keep MSVCP140 out anyway.

Version: single source `project(groupfinder VERSION x.y.z)` in `CMakeLists.txt` → `GF_VERSION` define and
`Version =` in the packaged `package.ini` (rewritten at package time).

### Packaging (.ts3_plugin)

Zip with `package.ini` + `plugins/` at the root:
```
package.ini                                  (from groupfinder/package.ini, Platforms = win64)
plugins/groupfinder.dll
plugins/groupfinder/sound/default.wav        (asset dir name == DLL basename)
```

## Architecture

`src/plugin.c` (C) holds **every** `ts3plugin_*` export and all `/findgroup` + alarm logic (per-server alarm
slots and per-server group caches, both keyed by schid). Qt code: `src/meetings/` (scheduler, bridge
`src/gf_meetings.h`, kept separable for a later split), `src/query/` (Find Users + Connect Alarm windows, bridge
`src/gf_query.h`; reads/writes alarm settings through `src/gf_alarm.h`, implemented in plugin.c), and
`src/common/` (ts3api wrapper, `windowutil` = dialogParent()/WindowOwner, `guipost.h` = GUI-thread posting).

| File | Role |
|---|---|
| `src/plugin.c` | exports; finder (`split_quoted_args`, `build_groupsets_from_tokens`, `client_matches_sets`); per-server alarm + group caches; menus 1001, 1003–1005; hotkeys table `kHotkeys`; forwards to both bridges |
| `src/gf_meetings.h` / `meetings/gf_meetings.cpp` | C bridge. `init` creates `MeetingController` on Qt's GUI thread; every other entry point queues onto it (`QMetaObject::invokeMethod(..., Qt::QueuedConnection)`); `shutdown` deletes it (blocking-queued if off-thread) |
| `meetings/schedule.*` | `Schedule` + `nextOccurrence()` (QTimeZone, DST-aware, DST gap → +1 h), `describeRepeat()` — pure, unit-tested |
| `meetings/meeting.*` | `Meeting` struct, `MeetingStore` (INI via QSettings, `<TS3 config>/groupfinder_meetings.ini`), `splitChannelPath()` — pure, unit-tested |
| `meetings/firing.*` | `decide(meeting, occurrence, now)` → None/ShowWarning/Execute/Advance; 5-min missed grace — pure, unit-tested |
| `query/groupquery.*` | merge groups by name, CSV parse, AND/OR matching, alarm query ⇄ ticked groups — pure, unit-tested |
| `query/querycontroller.*`, `finderwindow.*`, `alarmwindow.*`, `groupchecklist.*` | per-server group lists from forwarded `onServerGroupList*Event`s (requests the list if missing), live results, alarm editing via `gf_alarm_get/set` |
| `src/gf_alarm.h` (impl. in plugin.c) | `GfAlarmConfig {enabled, query, sound}` per schid; SRWLOCK-guarded; file `<server name>_alarm.cfg` with `enabled=`, `query=`, `sound=` |
| `common/ts3api.*` | wrapper over `TS3Functions` (connected servers, channel tree in CHANNEL_ORDER order, resolve channel by path then id, move self w/ return code, `guiConnect` new tab, print, sound) |
| `meetings/meetingcontroller.*` | 1 s tick applying `decide()`; execute = move if connected to server UID (fallback host:port) else `guiConnect` + move after `STATUS_CONNECTION_ESTABLISHED`; owns all windows (`own()`), deletes them in its destructor |
| `meetings/schedulerwindow.*`, `meetingdialog.*`, `warnpopup.*` | Qt UI. Non-blocking only (`show()`/`open()`, never `exec()`). Warning pop-up is parentless + stays-on-top |

Menus: 1005 Find Users by Group…, 1001 Connect Alarm: Toggle, 1003 Meeting Scheduler… (all GLOBAL), 1004 Add
meeting here… (CHANNEL). 1002 (Connect Alarm Settings…) was retired in 1.4.1 — the alarm window opens from Find
Users ("Set as connect alarm…" with groups ticked, "Connect alarm settings…" with none). Hotkeys: `gf_open_finder`, `gf_open_meetings`,
`gf_join_next`, `gf_cancel_move`, `gf_alarm_toggle`, `gf_find_alarm`. `ts3plugin_configure` (Settings button)
opens the scheduler.

## TS3 plugin SDK rules that matter here

- Hooks are discovered by **exported symbol name**. Defining a `ts3plugin_*` function enables it; a
  prototype in `plugin.h` alone does nothing.
- `ts3plugin_apiVersion()` must equal the client's plugin API major version or the plugin won't load.
- Load order: `setFunctionPointers` → `init` → `registerPluginID` (copy the id) → `initMenus`/`initHotkeys`.
  The bridge is initialised at the end of `registerPluginID`.
- Memory from the client → `ts3Functions.freeMemory`. Memory given to the client (menus, hotkeys,
  `infoData`) → client calls our `ts3plugin_freeMemory` (`free`).
- `processCommand` returns 0 = handled, 1 = not handled.
- `onServerErrorEvent`: return 1 only for our own return codes (the bridge tracks them).
- Every window must be destroyed in `ts3plugin_shutdown` — including closed ones whose deferred delete
  hasn't run — or TS3 crashes after the DLL unloads.
- Callbacks can arrive on non-GUI threads: never touch widgets directly from a `ts3plugin_*` function. In the
  harness fake, anything that schedules Qt timers must hop to the main thread first.
- `getChannelIDFromChannelNames(schid, names, &id)`: `names` must end with an **empty string `""`**, not NULL —
  TS3 dereferences every entry until `""` (a NULL terminator crashed 1.3.0 on "Join now"; found via crash dump).
  The SDK header doesn't document this; when an API takes a list, check the TS3 ClientLib docs or a dump.
- Debugging real crashes: TS3 writes `%APPDATA%\TS3Client\crashdumps\ts3dump_*.zip`; extract and run
  `cdb.exe -z <dmp> -c ".ecxr;k 40;q"` (Windows SDK Debuggers\x64). Frames show as `groupfinder!ts3plugin_version+0x…`
  (nearest export): add that export's RVA, `objdump -d` the release DLL there, and map `call *0xNN(%reg)`
  on the TS3Functions pointer to slot NN/8 of `struct TS3Functions`.
- `guiConnect(PLUGIN_CONNECT_TAB_NEW_IF_CURRENT_CONNECTED, label, "host:port", serverPw, nick, channelPath, channelPw, "", …)`:
  empty strings = TS3 defaults. Channel path format is what `getChannelConnectInfo` returns ("Parent/Child").
- Useful unused API: `requestServerGroupClientList` (offline members), `onServerGroupClientAdded/DeletedEvent`,
  `infoTitle/infoData` (info panel), `CLIENT_AWAY`, `CLIENT_COUNTRY`, `setPluginMenuEnabled`.

## Testing

- `tests/test_*.cpp` (QtTest, one exe `gf_tests`): schedule math incl. DST, store round-trip/garbage, firing rules.
- `tests/plugin_harness.cpp` (`gf_harness <dll> <mode> <outdir>`): loads the real DLL with a fake
  `TS3Functions` (one server "Test Server"/UID1, channels Lobby/Ops/Ops→Briefing/AFK, self clid 5) and checks
  exports, menus (4), hotkeys (6), move/connect/not-found paths, warn pop-up countdown + buttons, calls from a
  worker thread, clean unload (asserts the DLL is really unmapped), edit/save + Qt settings cache after unload, the ticked weekday following the date (`weekday`),
  opening from inside a modal dialog, per-server alarms (`alarm`), both query windows end to end (`query`), long
  names/input (`limits`), non-ASCII plugin folder + sound (`unicode`), and that closing our windows never emits
  `lastWindowClosed`; writes
  screenshots. Each mode runs inside `app.exec()` (some Qt behaviour only happens in a running event loop),
  with `QT_QPA_PLATFORM=offscreen`.
- Not testable here: the real TS3 client (theme, `guiConnect` behaviour, real return codes). Before a release, check by
  hand: install the package; open every Plugins menu entry; right-click a channel → *Add meeting here…*; let a meeting
  with a warning start (pop-up, sound, *Don't move me*, *Move now*); a meeting on a server you are not connected to;
  the hotkeys; disabling the plugin while its windows are open.

## Known limits

- Alarm files are named after the server **name**, not its unique ID: servers with the same name share one alarm, and
  renaming a server loses it.
- Alarm matching needs all groups; there is no "any of these groups" mode. `/findgroup` (C) and the windows (C++) have
  separate matchers that must keep the same rules (`groupquery.cpp` mirrors `plugin.c`).
- Up to 8 cached servers and 16 alarm slots; beyond that the oldest is reused. More than 256 groups on a server, or
  more than 16 groups with the same name, exceed the matcher in `plugin.c`.
- `/findgroup alarm set` accepts group names that do not exist, without a warning.
- The windows read the server list only when they open, and show template and query groups too. Without permission to
  list groups they stay on "Loading groups…". When a group list arrives again, unsaved ticks in the alarm window are lost.
- Meetings: server and channel passwords are stored in plain text (like TeamSpeak bookmarks). Skipping a meeting is not
  saved, so editing it or restarting TeamSpeak brings the move back. Two running clients overwrite each other's list.

## Pitfalls

- Never use `QStringLiteral` in `src/`: its data lives in the DLL image, and Qt keeps some strings (settings keys, list
  item texts) after the DLL is unloaded, which crashes TS3. Use `QString::fromUtf8`. The harness mode `unload` checks this.
- Never leave `WA_QuitOnClose` set on a plugin window (see `MeetingController::own`).
- Never use the `_s` string functions (`strcpy_s`, `sprintf_s`) on user text in `plugin.c`: they terminate the process on
  overflow. Use `_strcpy` and `snprintf`, which truncate.
- TS3 paths are UTF-8. Open files with `utf8_fopen` and check them with `utf8_file_exists`; plain `fopen` reads the ANSI
  code page. Alarm files are also looked up under their old ANSI name, so older files still load.
- `icmp` ignores case for ASCII letters only.
