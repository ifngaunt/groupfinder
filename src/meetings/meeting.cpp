#include "meetings/meeting.h"

#include <QFile>
#include <QSettings>
#include <algorithm>

namespace gf {

QStringList splitChannelPath(const QString& path)
{
    QStringList parts;
    QString cur;
    for (int i = 0; i < path.size(); ++i) {
        const QChar c = path.at(i);
        if (c == QLatin1Char('\\') && i + 1 < path.size() && path.at(i + 1) == QLatin1Char('/')) {
            cur += QLatin1Char('/');
            ++i;
        } else if (c == QLatin1Char('/')) {
            if (!cur.isEmpty())
                parts << cur;
            cur.clear();
        } else {
            cur += c;
        }
    }
    if (!cur.isEmpty())
        parts << cur;
    return parts;
}

QString channelDisplayName(const Meeting& m)
{
    const QStringList parts = splitChannelPath(m.channelPath);
    return parts.isEmpty() ? QString::fromUtf8("#%1").arg(m.channelId) : parts.last();
}

QString suggestedName(const Meeting& m) { return QString::fromUtf8("Meeting in %1").arg(channelDisplayName(m)); }

bool renewServer(Meeting& m, const QString& uid, const QString& name, const QString& host, quint16 port, const QString& password)
{
    if (uid.isEmpty() || uid != m.serverUid || name.isEmpty() || host.isEmpty())  // empty = TeamSpeak could not say
        return false;
    const QString pw = password.isEmpty() ? m.serverPassword : password;
    if (name == m.serverName && host == m.host && port == m.port && pw == m.serverPassword)
        return false;
    m.serverName     = name;
    m.host           = host;
    m.port           = port;
    m.serverPassword = pw;
    return true;
}

MeetingStore::MeetingStore(QString iniPath) : m_path(std::move(iniPath)) {}

QVector<Meeting> MeetingStore::load(bool* ok) const
{
    QVector<Meeting> out;
    // QSettings takes a file that it cannot open for an empty one, and remembers that. Our handle keeps it readable.
    QFile file(m_path);
    const bool readable = file.open(QIODevice::ReadOnly);
    if (ok)
        *ok = readable || !file.exists();
    if (!readable)
        return out;

    QSettings ini(m_path, QSettings::IniFormat);
    ini.setIniCodec("UTF-8");
    for (const QString& group : ini.childGroups()) {
        ini.beginGroup(group);
        Meeting m;
        m.id              = group;
        m.name            = ini.value(QString::fromUtf8("name")).toString();
        m.enabled         = ini.value(QString::fromUtf8("enabled"), true).toBool();
        m.serverName      = ini.value(QString::fromUtf8("serverName")).toString();
        m.serverUid       = ini.value(QString::fromUtf8("serverUid")).toString();
        m.host            = ini.value(QString::fromUtf8("host")).toString();
        const uint port   = ini.value(QString::fromUtf8("port"), 9987).toUInt();
        m.port            = (port >= 1 && port <= 65535) ? quint16(port) : quint16(9987);
        m.serverPassword  = ini.value(QString::fromUtf8("serverPassword")).toString();
        m.nickname        = ini.value(QString::fromUtf8("nickname")).toString();
        m.channelId       = ini.value(QString::fromUtf8("channelId")).toULongLong();
        m.channelPath     = ini.value(QString::fromUtf8("channelPath")).toString();
        m.channelPassword = ini.value(QString::fromUtf8("channelPassword")).toString();

        Schedule& s  = m.schedule;
        s.startDate  = QDate::fromString(ini.value(QString::fromUtf8("startDate")).toString(), Qt::ISODate);
        const QString t = ini.value(QString::fromUtf8("time")).toString();
        s.time       = QTime::fromString(t, QString::fromUtf8("HH:mm:ss"));
        if (!s.time.isValid())
            s.time = QTime::fromString(t, QString::fromUtf8("HH:mm"));
        s.timeZoneId = ini.value(QString::fromUtf8("timeZone")).toString().toUtf8();
        const int r  = ini.value(QString::fromUtf8("repeat"), 0).toInt();
        s.repeat     = (r >= 0 && r <= 3) ? Repeat(r) : Repeat::Once;
        s.interval   = std::max(1, ini.value(QString::fromUtf8("interval"), 1).toInt());
        s.weekdays   = quint8(ini.value(QString::fromUtf8("weekdays"), 0).toUInt() & 0x7F);
        const int on = ini.value(QString::fromUtf8("monthlyOn"), 0).toInt();
        s.monthlyOn  = (on >= 0 && on <= 2) ? MonthlyOn(on) : MonthlyOn::Day;

        const int a   = ini.value(QString::fromUtf8("action"), 0).toInt();
        m.action      = a == 1 ? Action::WarnThenMove : Action::MoveAtStart;
        const int w   = ini.value(QString::fromUtf8("warnMinutes"), 2).toInt();
        m.warnMinutes = (w >= 1 && w <= 120) ? w : 2;
        m.skippedUtc  = QDateTime::fromString(ini.value(QString::fromUtf8("skippedStart")).toString(), Qt::ISODate).toUTC();
        ini.endGroup();
        out << m;
    }
    return out;
}

bool MeetingStore::save(const QVector<Meeting>& meetings) const
{
    QSettings ini(m_path, QSettings::IniFormat);
    ini.setIniCodec("UTF-8");
    ini.clear();
    // No QStringLiteral anywhere in src/: its data lives inside this DLL, but Qt keeps some strings after the
    // plugin unloads (this key in the QSettings cache, the last drawn list item in the style).
    ini.setValue(QString::fromUtf8("formatVersion"), 1);
    for (const Meeting& m : meetings) {
        ini.beginGroup(m.id);
        ini.setValue(QString::fromUtf8("name"), m.name);
        ini.setValue(QString::fromUtf8("enabled"), m.enabled);
        ini.setValue(QString::fromUtf8("serverName"), m.serverName);
        ini.setValue(QString::fromUtf8("serverUid"), m.serverUid);
        ini.setValue(QString::fromUtf8("host"), m.host);
        ini.setValue(QString::fromUtf8("port"), uint(m.port));
        ini.setValue(QString::fromUtf8("serverPassword"), m.serverPassword);
        ini.setValue(QString::fromUtf8("nickname"), m.nickname);
        ini.setValue(QString::fromUtf8("channelId"), m.channelId);
        ini.setValue(QString::fromUtf8("channelPath"), m.channelPath);
        ini.setValue(QString::fromUtf8("channelPassword"), m.channelPassword);
        ini.setValue(QString::fromUtf8("startDate"), m.schedule.startDate.toString(Qt::ISODate));
        ini.setValue(QString::fromUtf8("time"), m.schedule.time.toString(QString::fromUtf8("HH:mm:ss")));
        ini.setValue(QString::fromUtf8("timeZone"), QString::fromUtf8(m.schedule.timeZoneId));
        ini.setValue(QString::fromUtf8("repeat"), int(m.schedule.repeat));
        ini.setValue(QString::fromUtf8("interval"), m.schedule.interval);
        ini.setValue(QString::fromUtf8("weekdays"), uint(m.schedule.weekdays));
        ini.setValue(QString::fromUtf8("monthlyOn"), int(m.schedule.monthlyOn));
        ini.setValue(QString::fromUtf8("action"), int(m.action));
        ini.setValue(QString::fromUtf8("warnMinutes"), m.warnMinutes);
        if (m.skippedUtc.isValid())
            ini.setValue(QString::fromUtf8("skippedStart"), m.skippedUtc.toString(Qt::ISODate));
        ini.endGroup();
    }
    ini.sync();
    return ini.status() == QSettings::NoError;
}

} // namespace gf
