# Group Finder for TeamSpeak 3

A TeamSpeak 3 client plugin that finds online users by their server groups, alerts you when such a user connects, and moves you into your meeting channels on time. Made by PhysicsGaunt.

![Find Users window](imgs/finder.png)

## Features

- **Find users by group:** tick server groups and see who is online in all of them, and in which channel.
- **Connect alarm:** a sound and a chat message when someone in your chosen groups connects. Each server has its own alarm.
- **Meeting scheduler:** moves you into a channel at a set time, once or on a repeating schedule, with an optional warning first.
- **Hotkeys** for all of it, and `/findgroup` commands in the chat.

## Install

You need the 64-bit TeamSpeak 3 client for Windows, version 3.6.0 or newer.

1. Download the `.ts3_plugin` file from the [latest release](https://github.com/ifngaunt/groupfinder/releases/latest).
2. Close TeamSpeak and double-click the file.
3. Start TeamSpeak and enable **Group Finder Plugin** in *Tools → Options → Addons → Plugins*.

## Find users by group

Open *Plugins → Find Users by Group…*, pick a server and tick groups. The list shows everyone who is online in **all** ticked groups, with their channel, and refreshes every 3 seconds. The filter box finds groups by name or ID. Groups with the same name count as one.

- **Show in chat** prints the list as clickable names, so you can message or move people from there.
- **Set as connect alarm…** opens the alarm settings with the ticked groups filled in.

You can also type it in a chat tab, with group names or IDs:

```
/findgroup "Head Administrator" Guest
/findgroup 62 18
```

Names must be complete, and names with spaces need quotes. An unquoted number is read as a group ID, a quoted one as a name. `/findgroup help` lists all commands.

## Connect alarm

![Connect Alarm window](imgs/alarm.png)

In *Find Users by Group*, click **Set as connect alarm…**, or **Connect alarm settings…** when nothing is ticked. Tick the groups someone must be in, pick a WAV file or keep the default sound, switch the alarm on and click **Save**. The window also shows who online right now would match.

When a matching user connects, you hear the sound and get a clickable name in that server's tab. This works for every server you are connected to. The alarm reacts to people connecting, not to channel changes.

*Plugins → Connect Alarm: Toggle* switches it on and off. Chat commands:

```
/findgroup alarm set "Head Administrator" Guest
/findgroup alarm on | off | status | clear
```

Alarms are stored by server name. Servers with the same name share one alarm, and renaming a server resets it.

## Meeting scheduler

![Meeting Scheduler window](imgs/scheduler.png)

Open *Plugins → Meeting Scheduler…*, or right-click a channel and choose **Add meeting here…**. You must be connected to the server to add a meeting.

Each meeting has a channel, a start time in a time zone of your choice (daylight saving is handled) and a repeat: once, or every N days, weeks (on chosen weekdays) or months. At the start time:

- **connected to that server:** you are moved into the channel;
- **not connected:** the plugin connects you to the server, straight into the channel.

You can have it move you right away, or warn you 1–60 minutes before. The warning stays on top, counts down and offers **Move now** and **Don't move me**. Closing it keeps the automatic move.

<img src="imgs/meeting-dialog.png" alt="Meeting dialog" width="49%"> <img src="imgs/warning.png" alt="Warning pop-up" width="49%">

In the list you can switch meetings on and off, edit them, or click **Join now** to go there immediately.

- TeamSpeak must be running. A meeting is still carried out up to 5 minutes late, for example after the PC wakes up. After that it is skipped.
- **Server and channel passwords are saved unencrypted** in `%APPDATA%\TS3Client\groupfinder_meetings.ini`. Do not share that file.
- Use one TeamSpeak window at a time for editing meetings. Two running clients overwrite each other's changes.

## Hotkeys

None are set by default. Add them in *Options → Hotkeys → Add → Plugins → Group Finder Plugin*:

| Hotkey | What it does |
|---|---|
| Open Find Users by Group | Opens the group search window |
| Open meeting scheduler | Opens the meeting list |
| Join next meeting now | Moves or connects you to the next upcoming meeting |
| Cancel pending meeting move | Skips meetings that start within 10 minutes or are being warned about, this time only |
| Toggle connect alarm | Same as `/findgroup alarm on` / `off` |
| List online users matching alarm criteria | Runs `/findgroup` with your alarm groups |

## Building

Windows x64 only, with MSVC and Qt 5.15.2, driven from WSL: `scripts/build.sh package`. Setup, architecture and testing are described in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## License

[MIT](LICENSE), except for the TeamSpeak SDK files. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

This is an unofficial plugin, not affiliated with or endorsed by TeamSpeak Systems GmbH. TeamSpeak is a trademark of its owner.
