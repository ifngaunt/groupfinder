# Group Finder for TeamSpeak 3

A TeamSpeak 3 client plugin that finds online users by their server groups, alerts you when such a user connects, and moves you into your meeting channels on time. Made by PhysicsGaunt.

<img src="imgs/finder.png" alt="Find Users window: groups on the left, matching online users on the right" width="47%"> <img src="imgs/scheduler.png" alt="Meeting list with server, channel, repeat and next start" width="52%">

## Features

- **[Find users by group](#find-users-by-group):** tick server groups and see who is online in all of them, or in any of them, and in which channel. Double-click a person to join their channel.
- **[Connect alarm](#connect-alarm):** a sound and a chat message when someone in your chosen groups connects. Each server has its own alarm.
- **[Meeting scheduler](#meeting-scheduler):** moves you into a channel at a set time, once or on a repeating schedule, with an optional warning first. If you are not on the server, it connects you.
- **[Hotkeys](#hotkeys)** for all of it, and `/findgroup` commands in the chat.

## Install

You need the 64-bit TeamSpeak 3 client for Windows, version 3.6.0 or newer.

1. Download the `.ts3_plugin` file from the [latest release](https://github.com/ifngaunt/groupfinder/releases/latest).
2. Close TeamSpeak and double-click the file.
3. Start TeamSpeak and enable **Group Finder Plugin** in *Tools → Options → Addons → Plugins*.

After that, the plugin's windows are in the menu *Plugins → Group Finder Plugin*:

![The plugin's menu in TeamSpeak](imgs/menu.png)

## Find users by group

Open *Plugins → Group Finder Plugin → Find Users by Group…*, pick a server and tick groups. The list shows everyone who is online in **all** ticked groups, or in **any** of them if you choose that above the groups. It also shows their channel and refreshes every 3 seconds. The filter box finds groups by name or ID. Groups with the same name count as one.

TeamSpeak only reports people in channels you are subscribed to. Others are missing from the list and do not trigger the alarm; the windows remind you of that. Subscribe to all channels to see everyone.

- **Double-click** a person to join their channel. **Right-click** for *Join channel*, *Show in chat* and *Copy name*.
- **Show in chat** prints the list as clickable names, so you can message or move people from there.
- **Set as connect alarm…** opens the alarm settings with the ticked groups and your choice of all or any filled in.

You can also type it in a chat tab, with group names or IDs:

```
/findgroup "Head Administrator" Guest
/findgroup 62 18
/findgroup any "Head Administrator" Guest
```

Without `any`, people must be in all of the groups. Names must be complete, upper and lower case do not matter, and names with spaces need quotes. An unquoted number is read as a group ID, a quoted one as a name. A group that is itself called any, all, alarm or help needs quotes too. `/findgroup help` lists all commands.

Some servers do not let you list their groups. The window then says so, and group IDs still work in the chat: `/findgroup 62`. If the list just did not arrive, click **Try again**.

## Connect alarm

![Connect Alarm window](imgs/alarm.png)

In *Find Users by Group*, click **Set as connect alarm…**, or **Connect alarm settings…** when nothing is ticked. Tick the groups, choose whether someone must be in all or any of them, pick a WAV file or keep the default sound, switch the alarm on and click **Save**. The window also shows who online right now would match.

When a matching user connects, you hear the sound and get a clickable name in that server's tab. This works for every server you are connected to, up to 32 at the same time. The alarm reacts to people connecting, not to channel changes. If your WAV file is missing, the default sound is played.

If a group of your alarm is renamed or deleted on the server, the plugin tells you in that server's tab when you connect. Choose the groups again then.

*Plugins → Group Finder Plugin → Connect Alarm: Toggle* switches the alarm of the current server tab on and off. You must be connected and have chosen groups first. Chat commands:

```
/findgroup alarm set "Head Administrator" Guest
/findgroup alarm set any "Head Administrator" Guest
/findgroup alarm on | off | status | clear
```

`alarm set` also switches the alarm on, and `alarm clear` removes the groups and switches it off.

Every server has its own alarm, which stays when the server changes its name. If a server is open in two tabs, both use the same alarm. Alarms from version 1.4.3 and older are taken over the first time you connect.

## Meeting scheduler

You enter a meeting once, and the plugin puts you into its channel when it starts.

### Plan a meeting

1. Connect to the server where the meeting takes place.
2. Right-click the meeting's channel and choose **Add meeting here…**. You can also open *Plugins → Group Finder Plugin → Meeting Scheduler…* and click **Add…**, which starts with the channel you are in.
3. Set the date, time and time zone as announced, and how often the meeting repeats.
4. Choose whether you want a warning before you are moved.
5. Check the line at the bottom, which shows the next start in your own time, and click **Save**.

This example moves you into the channel *Briefing* every Friday at 22:00 Berlin time:

<img src="imgs/meeting-dialog.png" alt="Meeting dialog with the sections Where, When and At start" width="440">

| Field | What it is for |
|---|---|
| Name | Shown in the meeting list and in the warning. The suggested name follows the channel you pick until you type your own. |
| Server, Channel | Already filled in. You can pick any server you are connected to and any of its channels. If you pick another server, the channel you are in there is selected. |
| Channel password | Only needed if the channel has one. It is filled in if TeamSpeak already knows it, and it follows the channel you pick until you type one yourself. |
| Nickname | Your name on the server if the plugin has to connect you. It follows the server you pick until you type one yourself. |
| Starts, Time zone | Enter the first date and the time as announced, and pick the time zone they were announced in, for example 18:30 and *America/New_York*. The plugin converts them to your time and handles daylight saving. |
| Repeat | Once, daily, weekly or monthly, and every how many days, weeks or months. For weekly meetings, tick the weekdays as announced, even if it is already the next day where you live. The weekday of the start date is ticked automatically until you pick days yourself. For monthly meetings, choose the day number (*on day 7*) or the weekday (*on the first Monday*, *on the last Monday*); the choices come from the start date. A meeting on day 29, 30 or 31 takes place on the last day of shorter months. |
| At start | Move you automatically, or warn you 1–60 minutes before. |
| Enabled | Untick it to save the meeting without running it. |

### When the meeting starts

- **You are on that server:** you are moved into the channel.
- **You are not on that server:** the plugin connects you with your default TeamSpeak identity, straight into the channel. If you are on another server, this opens in a new tab and you stay connected there.
- **The connection fails:** a line starting with `[Meetings]` tells you why, and you hear a sound. This can take half a minute if the server's address is not found, for example without a network. If the server cannot be reached or the connection is lost, the plugin tries up to two more times, about a minute apart. If you are connected to the server again before that, for example because you connected yourself, you are moved right away, up to 5 minutes after the start. The plugin does not try again after a wrong password, a ban or a full server, or if you cancel.

If you chose a warning, a sound plays and a small window counts down to the start:

<img src="imgs/warning.png" alt="Warning with a countdown and the buttons Don't move me and Move now" width="300">

**Move now** takes you there immediately, and **Don't move me** skips this date only. If you ignore or close the window, you are moved when the countdown ends. The window does not take the keyboard, so you can go on typing.

### Change or pause meetings

*Meeting Scheduler…* lists all your meetings with their next start in your own time:

![Meeting list with the buttons Add, Edit, Remove, Skip next, Join now and Close](imgs/scheduler.png)

- Untick **On** to pause a meeting, and tick it again to resume.
- Double-click a meeting to edit it. If you change the date of a weekly meeting, check the ticked weekdays: a single day that matches the date moves with it. To delete it, select it and click **Remove**.
- **Skip next** leaves out only the next date of the selected meeting. The list then says, for example, *skips Fri 1 Jan, next Fri 8 Jan*, and **Undo skip** takes it back. The skip is kept when you restart TeamSpeak or rename the meeting. It is forgotten when you change the meeting so that it no longer starts at that time.
- **Join now** takes you to the selected meeting's channel immediately. In the last 10 minutes before the start, the list then shows *joined early* and you are not moved again at the start, unless you change the time or the channel of the meeting or switch it off and on.
- A one-time meeting that has taken place stays in the list as *over* until you remove it.

### Good to know

- TeamSpeak must already be running when the meeting starts. If you open it later, you are not moved, but the hotkey *Join next meeting now* still takes you to a meeting that began up to 30 minutes ago. If it was running while the PC was asleep, the meeting is still carried out up to 5 minutes late.
- If you were not moved, look for lines starting with `[Meetings]` in the tab you are looking at. They tell you, for example, that the server could not be reached, that the channel was not found, that the server refused the move, or that your meetings could not be read or saved. A meeting that was skipped because it was too late leaves no message.
- If a tab is still connecting to the meeting's server when the meeting starts, the plugin opens a second tab for it.
- **Server and channel passwords are saved unencrypted** in `%APPDATA%\TS3Client\groupfinder_meetings.ini`. Do not share that file.
- If a server gets a new address, port, name or password, connect to it once yourself. The plugin then updates all meetings on that server.
- Edit meetings in one TeamSpeak window at a time. Two running clients overwrite each other's changes.
- The plugin's **Settings** button in *Tools → Options → Addons → Plugins* opens the meeting list.

## Hotkeys

None are set by default. Add them in *Tools → Options → Hotkeys → Add → Plugins → Group Finder Plugin*:

| Hotkey | What it does |
|---|---|
| Open Find Users by Group | Opens the group search window |
| Open meeting scheduler | Opens the meeting list |
| Join next meeting now | Moves or connects you to a meeting that began up to 30 minutes ago, unless you skipped it or are already in its channel. Otherwise to the next upcoming one |
| Cancel pending meeting move | Skips meetings that start within 10 minutes or are being warned about, this date only, and stops further attempts to connect or move you |
| Toggle connect alarm | Same as `/findgroup alarm on` / `off` |
| List online users matching alarm criteria | Runs `/findgroup` with your alarm groups |

## Building

Windows x64 only, with MSVC and Qt 5.15.2, driven from WSL: `scripts/build.sh package`. Setup, architecture and testing are described in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## License

[MIT](LICENSE), except for the TeamSpeak SDK files. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

This is an unofficial plugin, not affiliated with or endorsed by TeamSpeak Systems GmbH. TeamSpeak is a trademark of its owner.
