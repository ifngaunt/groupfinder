#pragma once
// A scheduled meeting and its on-disk store. Pure logic on QtCore only (tests/test_meeting.cpp).
#include <QString>
#include <QStringList>
#include <QVector>

#include "meetings/schedule.h"

namespace gf {

enum class Action { MoveAtStart = 0, WarnThenMove = 1 };

struct Meeting {
    QString  id;              // QUuid without braces; also the INI group name
    QString  name;
    bool     enabled = true;
    // Server: matched by uid when connected; host/port/password used to open a new tab.
    QString  serverName, serverUid, host;
    quint16  port = 9987;
    QString  serverPassword, nickname;
    // Channel: resolved by path first (survives ID changes), then by id.
    quint64  channelId = 0;
    QString  channelPath, channelPassword;
    Schedule schedule;
    Action   action      = Action::MoveAtStart;
    int      warnMinutes = 2;
    QDateTime skippedUtc;  // the one start the user does not want to be moved for; invalid = none
};

// "Ops/Briefing" -> {"Ops", "Briefing"}; "\/" is an escaped slash inside a channel name.
QStringList splitChannelPath(const QString& path);
// Last path segment, or "#<channelId>" when the path is empty.
QString channelDisplayName(const Meeting& m);
QString suggestedName(const Meeting& m);  // "Meeting in <channel>"
// The server `uid` is connected as given: if it is the meeting's, take over what is new, but never forget its password.
// Returns true if that changed the meeting.
bool renewServer(Meeting& m, const QString& uid, const QString& name, const QString& host, quint16 port, const QString& password);

class MeetingStore {
public:
    explicit MeetingStore(QString iniPath);
    // `ok` becomes false if the file is there but cannot be read right now. Its meetings must not be overwritten then.
    QVector<Meeting> load(bool* ok = nullptr) const;
    bool save(const QVector<Meeting>& meetings) const;  // replaces the file's contents; false if it cannot be written
    // Changes meetings in the file and leaves the rest of it alone. `change` gets each of them and returns true if it
    // has changed it; if it never does, nothing is written. Returns false if the file cannot be read or written.
    template <class Change>
    bool update(Change change) const
    {
        bool ok = false, changed = false;
        QVector<Meeting> meetings = load(&ok);
        for (Meeting& m : meetings)
            changed = change(m) || changed;
        return changed ? save(meetings) : ok;
    }

private:
    QString m_path;
};

} // namespace gf
