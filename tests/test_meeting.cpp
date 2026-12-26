#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

#include "meetings/meeting.h"
#include "tests.h"

using gf::Action;
using gf::Meeting;
using gf::MeetingStore;
using gf::Repeat;

namespace {
Meeting fullMeeting()
{
    Meeting m;
    m.id                   = QStringLiteral("0b6c7a8e-1111-2222-3333-444455556666");
    m.name                 = QStringLiteral("Böse Öps — ✓");
    m.enabled              = false;
    m.serverName           = QStringLiteral("Arma Community");
    m.serverUid            = QStringLiteral("abc+/=UID");
    m.host                 = QStringLiteral("ts.example.com");
    m.port                 = 10011;
    m.serverPassword       = QStringLiteral("s3rv=pw;");
    m.nickname             = QStringLiteral("PhysicsGaunt");
    m.channelId            = 4242;
    m.channelPath          = QStringLiteral("Ops/Briefing");
    m.channelPassword      = QStringLiteral("chan pw");
    m.schedule.startDate   = QDate(2026, 11, 17);
    m.schedule.time        = QTime(20, 30);
    m.schedule.timeZoneId  = "America/New_York";
    m.schedule.repeat      = Repeat::Monthly;
    m.schedule.interval    = 3;
    m.schedule.weekdays    = 0x2A;
    m.action               = Action::WarnThenMove;
    m.warnMinutes          = 5;
    m.schedule.monthlyOn   = gf::MonthlyOn::LastWeekday;
    m.skippedUtc           = QDateTime(QDate(2027, 2, 24), QTime(1, 30), Qt::UTC);
    return m;
}

void compareMeetings(const Meeting& a, const Meeting& b)
{
    QCOMPARE(a.id, b.id);
    QCOMPARE(a.name, b.name);
    QCOMPARE(a.enabled, b.enabled);
    QCOMPARE(a.serverName, b.serverName);
    QCOMPARE(a.serverUid, b.serverUid);
    QCOMPARE(a.host, b.host);
    QCOMPARE(a.port, b.port);
    QCOMPARE(a.serverPassword, b.serverPassword);
    QCOMPARE(a.nickname, b.nickname);
    QCOMPARE(a.channelId, b.channelId);
    QCOMPARE(a.channelPath, b.channelPath);
    QCOMPARE(a.channelPassword, b.channelPassword);
    QCOMPARE(a.schedule.startDate, b.schedule.startDate);
    QCOMPARE(a.schedule.time, b.schedule.time);
    QCOMPARE(a.schedule.timeZoneId, b.schedule.timeZoneId);
    QCOMPARE(int(a.schedule.repeat), int(b.schedule.repeat));
    QCOMPARE(a.schedule.interval, b.schedule.interval);
    QCOMPARE(a.schedule.weekdays, b.schedule.weekdays);
    QCOMPARE(int(a.action), int(b.action));
    QCOMPARE(a.warnMinutes, b.warnMinutes);
    QCOMPARE(int(a.schedule.monthlyOn), int(b.schedule.monthlyOn));
    QCOMPARE(a.skippedUtc, b.skippedUtc);
}
} // namespace

class TestMeeting : public QObject {
    Q_OBJECT
private slots:
    void store_roundTrip()
    {
        QTemporaryDir dir;
        MeetingStore store(dir.filePath(QStringLiteral("m.ini")));
        const Meeting m = fullMeeting();
        store.save({m});
        const auto loaded = MeetingStore(dir.filePath(QStringLiteral("m.ini"))).load();
        QCOMPARE(loaded.size(), 1);
        compareMeetings(loaded.first(), m);
    }
    void store_missingFile()
    {
        QTemporaryDir dir;
        bool ok = false;
        QVERIFY(MeetingStore(dir.filePath(QStringLiteral("nope.ini"))).load(&ok).isEmpty());
        QVERIFY(ok);
    }
    void store_tellsIfItFails()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(QStringLiteral("m.ini"));
        const MeetingStore store(path);
        auto rename = [](Meeting& m) { m.name = QStringLiteral("Other"); return true; };
        QVERIFY(store.save({fullMeeting()}));
        QVERIFY(store.update(rename));
        QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::ReadUser));
        QVERIFY(!MeetingStore(path).update(rename));
        QVERIFY(!MeetingStore(path).save({}));
        QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::ReadUser | QFile::WriteOwner | QFile::WriteUser));
        QVERIFY(QFile::remove(path) && QDir().mkdir(path));  // there, but it cannot be opened
        bool ok = true;
        QVERIFY(store.load(&ok).isEmpty());
        QVERIFY(!ok);
        QVERIFY(!store.update(rename));
    }
    void store_saveRemovesDeleted()
    {
        QTemporaryDir dir;
        MeetingStore store(dir.filePath(QStringLiteral("m.ini")));
        Meeting a = fullMeeting(), b = fullMeeting();
        a.id = QStringLiteral("a");
        b.id = QStringLiteral("b");
        store.save({a, b});
        store.save({b});
        const auto loaded = store.load();
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first().id, QStringLiteral("b"));
    }
    void store_updateLeavesTheRest()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(QStringLiteral("m.ini"));
        const MeetingStore store(path);
        const Meeting a = fullMeeting();
        Meeting b = a;
        b.id = QStringLiteral("b");
        store.save({a, b});
        store.update([](Meeting& m) {
            if (m.id != QLatin1String("b"))
                return false;
            m.host = QStringLiteral("new.example.com");
            return true;
        });
        b.host = QStringLiteral("new.example.com");
        const auto loaded = store.load();
        QCOMPARE(loaded.size(), 2);
        for (const Meeting& m : loaded)
            compareMeetings(m, m.id == b.id ? b : a);
        // Nothing changed: not written, and no file made.
        QFile f(path);
        QVERIFY(f.open(QIODevice::Append));
        f.write("; note\n");
        f.close();
        store.update([](Meeting&) { return false; });
        QVERIFY(f.open(QIODevice::ReadOnly));
        QVERIFY(f.readAll().endsWith("; note\n"));
        const QString none = dir.filePath(QStringLiteral("none.ini"));
        MeetingStore(none).update([](Meeting&) { return true; });
        QVERIFY(!QFile::exists(none));
    }
    void store_loadToleratesGarbage()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(QStringLiteral("m.ini"));
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("[abc]\nname=X\ntimeZone=Bogus/Zone\nrepeat=99\n");
        f.close();
        const auto loaded = MeetingStore(path).load();
        QCOMPARE(loaded.size(), 1);
        const Meeting& m = loaded.first();
        QCOMPARE(m.id, QStringLiteral("abc"));
        QCOMPARE(m.name, QStringLiteral("X"));
        QCOMPARE(int(m.schedule.repeat), int(Repeat::Once));
        QCOMPARE(m.port, quint16(9987));
        QCOMPARE(m.warnMinutes, 2);
        QCOMPARE(m.enabled, true);
        QCOMPARE(int(m.action), int(Action::MoveAtStart));
        QCOMPARE(int(m.schedule.monthlyOn), int(gf::MonthlyOn::Day));  // files of older versions have neither key
        QVERIFY(!m.skippedUtc.isValid());
    }
    void store_loadToleratesGarbageInNewKeys()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(QStringLiteral("m.ini"));
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("[abc]\nmonthlyOn=7\nskippedStart=soon\n[def]\nmonthlyOn=1\nskippedStart=2027-01-01T19:00:00Z\n");
        f.close();
        const auto loaded = MeetingStore(path).load();
        QCOMPARE(loaded.size(), 2);
        QCOMPARE(int(loaded[0].schedule.monthlyOn), int(gf::MonthlyOn::Day));
        QVERIFY(!loaded[0].skippedUtc.isValid());
        QCOMPARE(int(loaded[1].schedule.monthlyOn), int(gf::MonthlyOn::Weekday));
        QCOMPARE(loaded[1].skippedUtc, QDateTime(QDate(2027, 1, 1), QTime(19, 0), Qt::UTC));
    }
    void renewServer_cases()
    {
        const Meeting m = fullMeeting();
        Meeting same = m;  // as connected now, but without a password: TeamSpeak does not always know it
        QVERIFY(!gf::renewServer(same, m.serverUid, m.serverName, m.host, m.port, QString()));
        compareMeetings(same, m);
        Meeting other = m;
        QVERIFY(!gf::renewServer(other, QStringLiteral("other"), QStringLiteral("N"), QStringLiteral("h"), 1, QStringLiteral("p")));
        compareMeetings(other, m);
        Meeting unknown = m;  // TeamSpeak could not say how it is connected
        QVERIFY(!gf::renewServer(unknown, m.serverUid, m.serverName, QString(), 0, QString()));
        QVERIFY(!gf::renewServer(unknown, m.serverUid, QString(), QStringLiteral("new.example.com"), m.port, QString()));
        compareMeetings(unknown, m);
        Meeting noUid = m;
        noUid.serverUid.clear();
        QVERIFY(!gf::renewServer(noUid, QString(), QStringLiteral("N"), QStringLiteral("h"), 1, QStringLiteral("p")));
        Meeting renewed = m;
        QVERIFY(gf::renewServer(renewed, m.serverUid, QStringLiteral("New name"), QStringLiteral("new.example.com"), 9988, QStringLiteral("new pw")));
        Meeting expected = m;
        expected.serverName     = QStringLiteral("New name");
        expected.host           = QStringLiteral("new.example.com");
        expected.port           = 9988;
        expected.serverPassword = QStringLiteral("new pw");
        compareMeetings(renewed, expected);
        QVERIFY(!gf::renewServer(renewed, m.serverUid, QStringLiteral("New name"), QStringLiteral("new.example.com"), 9988, QStringLiteral("new pw")));
        for (int i = 0; i < 4; ++i) {  // each of them alone
            Meeting one = m;
            QVERIFY(gf::renewServer(one, m.serverUid, i == 0 ? QStringLiteral("x") : m.serverName, i == 1 ? QStringLiteral("x") : m.host,
                                    i == 2 ? quint16(1) : m.port, i == 3 ? QStringLiteral("x") : m.serverPassword));
        }
    }
    void store_keepsSeconds()
    {
        QTemporaryDir dir;
        MeetingStore store(dir.filePath(QStringLiteral("m.ini")));
        Meeting m = fullMeeting();
        m.schedule.time = QTime(20, 30, 15);
        store.save({m});
        QCOMPARE(store.load().first().schedule.time, QTime(20, 30, 15));
    }
    void store_readsMinutesOnlyTime()
    {
        QTemporaryDir dir;
        const QString path = dir.filePath(QStringLiteral("m.ini"));
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("[abc]\ntime=20:30\n");
        f.close();
        QCOMPARE(MeetingStore(path).load().first().schedule.time, QTime(20, 30));
    }
    void splitPath_cases()
    {
        QCOMPARE(gf::splitChannelPath(QStringLiteral("Ops/Briefing")), (QStringList{"Ops", "Briefing"}));
        QCOMPARE(gf::splitChannelPath(QStringLiteral("A\\/B/C")), (QStringList{"A/B", "C"}));
        QCOMPARE(gf::splitChannelPath(QString()), QStringList());
    }
    void displayName_cases()
    {
        Meeting m;
        m.channelPath = QStringLiteral("Ops/Briefing");
        QCOMPARE(gf::channelDisplayName(m), QStringLiteral("Briefing"));
        QCOMPARE(gf::suggestedName(m), QStringLiteral("Meeting in Briefing"));
        m.channelPath.clear();
        m.channelId = 12;
        QCOMPARE(gf::channelDisplayName(m), QStringLiteral("#12"));
    }
};

QObject* createTestMeeting() { return new TestMeeting; }

#include "test_meeting.moc"
