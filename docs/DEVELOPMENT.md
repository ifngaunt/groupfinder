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
scripts/build.sh harness [modes]   # + plugin harness: lifecycle execute warn thread screenshots edit weekday modal alarm query limits unicode numeric midsession password name server connect retry retrystop retrybusy retryjoin joinonce early skip skipkept skipdialog clients late renew monthly tabs focus match matchwindows missing switch servers subscribe sound drafts serverid grouplist joinuser help unsaved unload silent silenttab twoservers lostmove lostcancel lostjoin editkept sameserver sametab locked twotabs alarmlocked manytabs crowded earlylist owndialogs warnblocked markup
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
The `Description` in `package.ini` stays in double quotes: QSettings takes a value with commas for a list, and the
installer may read the file with it (not checked). `tests/test_package.cpp` checks this.

## Architecture

`src/plugin.c` (C) holds **every** `ts3plugin_*` export and all `/findgroup` + alarm logic (per-server alarm
slots and per-server group caches, both keyed by schid). Qt code: `src/meetings/` (scheduler, bridge
`src/gf_meetings.h`, kept separable for a later split), `src/query/` (Find Users + Connect Alarm windows, bridge
`src/gf_query.h`; reads/writes alarm settings through `src/gf_alarm.h`, implemented in plugin.c), and
`src/common/` (ts3api wrapper, `windowutil` = dialogParent()/showInFront()/WindowOwner, `guipost.h` = GUI-thread posting).

| File | Role |
|---|---|
| `src/plugin.c` | exports; finder (`split_quoted_args`, `build_groupsets_from_tokens`, `client_matches_sets`); per-server alarm + group caches; menus 1001, 1003–1005; hotkeys table `kHotkeys`; forwards to both bridges |
| `src/gf_meetings.h` / `meetings/gf_meetings.cpp` | C bridge. `init` creates `MeetingController` on Qt's GUI thread; every other entry point queues onto it (`QMetaObject::invokeMethod(..., Qt::QueuedConnection)`); `shutdown` deletes it (blocking-queued if off-thread) |
| `meetings/schedule.*` | `Schedule` + `nextOccurrence()` (QTimeZone, DST-aware, DST gap → +1 h), `startedWithin()` (a start that has just passed), monthly on a day number or on the first … fourth or last weekday (`MonthlyOn`), `describeRepeat()` — pure, unit-tested |
| `meetings/meeting.*` | `Meeting` struct, `MeetingStore` (INI via QSettings, `<TS3 config>/groupfinder_meetings.ini`; says if the file could not be read or written), `renewServer()` (new address, password or name of a connected server), `splitChannelPath()` — pure, unit-tested |
| `meetings/firing.*` | `decide(meeting, occurrence, now)` → None/ShowWarning/Execute/Advance; 5-min missed grace; the skipped start (`Meeting::skippedUtc`, INI key `skippedStart`) and when it is forgotten (`dropOldSkip`) — pure, unit-tested |
| `meetings/retry.*` | after a failed connection: which `public_errors*.h` numbers are temporary, their wording, `nextRetry()` / `decideRetry()` (at most 2 more attempts, 60 s apart, within the same 5 min; at once if the server is connected by then) — pure, unit-tested |
| `query/groupquery.*` | merge groups by name, CSV parse, matching (all or any of the groups), alarm query ⇄ ticked groups — pure, unit-tested |
| `query/querycontroller.*`, `finderwindow.*`, `alarmwindow.*`, `groupchecklist.*` | per-server group lists from forwarded `onServerGroupList*Event`s, live results, joining a person's channel (own return codes, like the meetings), alarm editing via `gf_alarm_get/set`; the alarm window keeps unsaved changes per server (`Draft`): only the settings changed there, the others follow the saved alarm, which a command can change meanwhile |
| `query/serverbox.*` | the "Server" box of both windows: follows connects and disconnects, keeps the selected server while it is not connected, and those with unsaved changes |
| `src/gf_alarm.h` (impl. in plugin.c) | `GfAlarmConfig {enabled, any, query, sound}` per schid; SRWLOCK-guarded; file `groupfinder_alarm_<unique ID in hex>.cfg` with `enabled=`, `query=`, `sound=`, `match=all\|any` (files up to 1.4.3 have no `match=`: all). While the file cannot be read, `gf_alarm_get` returns 0 and tries again the next time; nothing may be saved before that. Also `gf_groups_request()`: every request for a group list goes through `request_groups()` in plugin.c, one at a time per server and with an own return code; a refusal or 10 s without an answer (`gf_groups_late`, timed by the controller) becomes `GF_LIST_REFUSED` / `GF_LIST_LATE` for the chat and the windows |
| `common/ts3api.*` | wrapper over `TS3Functions` (connected servers, channel tree in CHANNEL_ORDER order, resolve channel by path then id, move self w/ return code, `guiConnect` in a tab where no connection is being made, print, sound) |
| `meetings/meetingcontroller.*` | 1 s tick applying `decide()`; execute = move if connected to server UID (fallback host:port) else `guiConnect` + move after `STATUS_CONNECTION_ESTABLISHED`; an early join only replaces the start if it works (`setJoined`), and no warning opens while it is connecting; one connection serves all meetings that wait for the same server; a new tab that stays disconnected for 30 s without an event has failed, too (`endSilentAttempts`); after connecting, the user is only moved if the tab is on the meeting's server and the start is not more than 5 minutes ago; a move that is not answered before the connection is lost has failed like a connection (`takeLostMoves`), and until then it can be cancelled like one; an edit keeps an early join and a closed warning as long as the start stays the same (`upsertMeeting`); results also go to the current tab (`report`); while the file cannot be read, nothing is saved, and the tick tries again (`load`); "Join next" prefers the meeting that began last, up to 30 min ago, unless the user is in its channel; renews the stored server data on every connect and writes the file only if it changed, also in an open dialog; owns all windows (`own()`), deletes them in its destructor |
| `meetings/schedulerwindow.*`, `meetingdialog.*`, `warnpopup.*` | Qt UI. Non-blocking only (`show()`/`open()`, never `exec()`). Warning pop-up stays on top, is shown without activating it and has no default button. It has no parent, except while an application-modal dialog is open (TS3's Options): then it belongs to that dialog, which would block its buttons otherwise. Dialog fields filled in for the user follow the picked channel/server until he changes them (`prefill`) |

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
- `onServerErrorEvent`: return 1 only for our own return codes (meetings, Find Users and the group list each track
  theirs). A missing right comes through `onServerPermissionErrorEvent` instead, which is forwarded to the same function.
- Never use `QTimer::singleShot` with a lambda in `src/`: its timer belongs to the event loop and fires after the unload.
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
  A current tab that is still connecting is not connected either, so pass `PLUGIN_CONNECT_TAB_NEW` then.
- Useful unused API: `requestServerGroupClientList` (offline members), `onServerGroupClientAdded/DeletedEvent`,
  `infoTitle/infoData` (info panel), `CLIENT_AWAY`, `CLIENT_COUNTRY`, `setPluginMenuEnabled`.

## Testing

- `tests/test_*.cpp` (QtTest, one exe `gf_tests`): schedule math incl. DST, store round-trip/garbage, firing and
  retry rules, group matching, `package.ini`.
- `tests/plugin_harness.cpp` (`gf_harness <dll> <mode> <outdir>`): loads the real DLL with a fake `TS3Functions` (one
  server "Test Server"/UID1, channels Lobby/Ops/Ops→Briefing/AFK, self clid 5) and checks exports, menus (4), hotkeys
  (6), move/connect/not-found paths, warn pop-up countdown + buttons, calls from a worker thread, clean unload (asserts
  the DLL is really unmapped), edit/save + Qt settings cache after unload, the ticked weekday following the date
  (`weekday`), the channel password, suggested name, nickname and preselected channel in the meeting dialog (`password`,
  `name`, `server`), failed connections and new attempts (`connect`, `retry`, `retrystop`, `retrybusy`, `retryjoin`, `joinonce`),
  early joins (`early`), skipped dates and finished meetings (`skip`, `skipkept`, `skipdialog`),
  a list that another running client has changed (`clients`), "Join next" after a start (`late`),
  connections that fail without an event (`silent`) while the user does something with that tab or another one
  (`silenttab`), meetings on two servers at once (`twoservers`),
  servers with a new address, password or name (`renew`), monthly meetings on a weekday (`monthly`), results in the current tab (`tabs`), the warning not taking the keyboard (`focus`), opening from inside a modal dialog,
  per-server alarms (`alarm`), both query windows end to end (`query`), all/any of the groups (`match`, `matchwindows`),
  alarm groups that do not exist (`missing`), switching the alarm (`switch`), windows that follow the server tabs
  (`servers`), the note about unsubscribed channels (`subscribe`), replaced alarm sounds (`sound`), unsaved changes in the
  alarm window (`drafts`, `unsaved`), alarms that belong to the unique ID and are taken over from old files (`serverid`),
  a group list that is refused or never comes (`grouplist`, waits 20 s), joining a person from the results (`joinuser`), the
  `/findgroup` help (`help`), a move over a dead connection (`lostmove`), also when it is too late to try again or not for
  a start (`lostjoin`) and when the user decides otherwise before it is noticed (`lostcancel`), a meeting that is edited
  after an early join or a closed warning (`editkept`), two meetings on one server (`sameserver`), also if the failed tab is used again (`sametab`), a meeting file that
  cannot be read or written (`locked`), one server in two tabs (`twotabs`), an alarm file that cannot be read
  (`alarmlocked`), 32 servers at once (`manytabs`), an alarm with many groups and many matches (`crowded`), a group list that comes before the connection is complete (`earlylist`), the plugin's
  windows and dialogs open at once, also while TeamSpeak is minimized (`owndialogs`), the warning while TS3's Options are
  open (`warnblocked`), names with characters like `&` and `<` in the warning and in the alarm window (`markup`), long names/input (`limits`), non-ASCII plugin folder + sound (`unicode`), and that closing our
  windows never emits `lastWindowClosed`; writes screenshots. Each mode runs inside `app.exec()` (some Qt behaviour only happens in a running event loop), with `QT_QPA_PLATFORM=offscreen`.
  `focus`, `retrystop`, `retrybusy`, `owndialogs` and `warnblocked` need real windows and each get a Windows desktop of
  their own, so nothing appears on the screen.
  `hookClock()` + `skipTime()` move the time that Qt sees, so no mode waits for minutes.
- Not testable here: the real TS3 client (theme, `guiConnect` behaviour, real return codes). Before a release, check by
  hand: install the package; open every Plugins menu entry; right-click a channel → *Add meeting here…*; let a meeting
  with a warning start (pop-up, sound, *Don't move me*, *Move now*); *Skip next* and *Undo skip*;
  a meeting on a server you are not connected to;
  one whose server cannot be reached, one whose server name does not exist, and one with a wrong server password
  (messages, sound, number of tabs);
  two at the same time on two servers you are not connected to (a tab for each);
  a meeting that starts while *Tools → Options* is open (the buttons of the warning);
  disconnecting some time after a meeting has moved you (no `[Meetings]` line may appear);
  the hotkeys, also while a dialog of the plugin is open, and with the windows already open while TeamSpeak is minimized; disabling the plugin while its windows are open.

## Known limits

- Alarm files up to 1.4.3 are named `<server name>_alarm.cfg`. If a server has no new file yet, its old one is read once and
  saved under the unique ID; the old file is never changed. A server without a readable unique ID still uses the name.
- `/findgroup` (C) and the windows (C++) have separate matchers that must keep the same rules (`groupquery.cpp` mirrors
  `plugin.c`). `tests/matchcases.h` runs the same cases through both. The windows tick group names; a saved ID that stands
  for only one of several groups with the same name gets a row of its own in the alarm window (`resolveQuery`).
- Up to 32 connected servers (`MAX_SERVERS`, about 300 KB of memory each). With more, the first one's group list is
  replaced, and its alarm by group name misses people without a message. Alarms by group ID still work.
- More than 2048 groups on a server, or more than 16 groups with the same name, exceed the matcher in `plugin.c` (with
  2048 or more, missing alarm groups are not reported).
- Template groups (type 0) are left out everywhere, since nobody can be a member of one; the windows do show query groups.
- Meetings: server and channel passwords are stored in plain text (like TeamSpeak bookmarks). One
  skipped start is stored per meeting; when it is over it stays in the file, without effect, until the next edit. Two
  running clients overwrite each other's list when meetings are added, edited, switched on or off, or removed. A skip and
  renewed server data change only these fields in the file (`MeetingStore::update`).
- Meetings: a server that is renamed while the user is connected keeps its old name in the list until he connects again.
- Meetings: the plugin never closes a server tab. A new attempt after a failed connection reuses the failed tab only while
  that is the current one; otherwise TeamSpeak opens another (3 tabs at most).
- Meetings: a tab of the user's that is still connecting is not waited for, since only a connected tab is compared with the
  meeting's server (`findServer`). The meeting then gets a tab of its own.
- Meetings: TS3 may report nothing if it does not find a server's address (seen in an old client log, not checked with a
  current client). The plugin gives such an attempt up after 30 s. If TS3 finds the address only after the next attempt has
  opened another tab, the user is connected in both.
- Meetings: a move over a dead connection is noticed only if TS3 reports the tab as disconnected before the server has
  answered. What the real client reports after sleep has not been checked.

## Pitfalls

- Never use `QStringLiteral` in `src/`: its data lives in the DLL image, and Qt keeps some strings (settings keys, list
  item texts) after the DLL is unloaded, which crashes TS3. Use `QString::fromUtf8`. The harness mode `unload` checks this.
- Never make a window the child of a dialog that belongs to it: Qt then loops forever. `dialogParent()` therefore never
  returns one of the plugin's own dialogs. The harness mode `owndialogs` checks this.
- `QSettings` takes a file that it cannot open for an empty one, and remembers that. Open it with `QFile` first, as
  `MeetingStore::load` does.
- Never leave `WA_QuitOnClose` set on a plugin window (see `MeetingController::own`).
- Never use the `_s` string functions (`strcpy_s`, `sprintf_s`) on user text in `plugin.c`: they terminate the process on
  overflow. Use `_strcpy` and `snprintf`, which truncate.
- TS3 paths are UTF-8. Open files with `utf8_fopen` and check them with `utf8_file_exists`; plain `fopen` reads the ANSI
  code page. Old alarm files are also looked up under their ANSI name, so they still load.
- Compare group names with `gf_query_same_name` (Qt, all letters). `icmp` ignores case for ASCII letters only.
