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

MeetingStore::MeetingStore(QString iniPath) : m_path(std::move(iniPath)) {}

QVector<Meeting> MeetingStore::load() const
{
    QVector<Meeting> out;
    if (!QFile::exists(m_path))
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

        const int a   = ini.value(QString::fromUtf8("action"), 0).toInt();
        m.action      = a == 1 ? Action::WarnThenMove : Action::MoveAtStart;
        const int w   = ini.value(QString::fromUtf8("warnMinutes"), 2).toInt();
        m.warnMinutes = (w >= 1 && w <= 120) ? w : 2;
        ini.endGroup();
        out << m;
    }
    return out;
}

void MeetingStore::save(const QVector<Meeting>& meetings) const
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
        ini.setValue(QString::fromUtf8("action"), int(m.action));
        ini.setValue(QString::fromUtf8("warnMinutes"), m.warnMinutes);
        ini.endGroup();
    }
    ini.sync();
}

} // namespace gf
