#include <QtTest>

#include "meetings/schedule.h"
#include "tests.h"

using gf::MonthlyOn;
using gf::Repeat;
using gf::Schedule;

namespace {
constexpr quint8 Mon = 0x01, Tue = 0x02, Thu = 0x08;

// The next starts after `after`, as dates with time in UTC.
QStringList starts(const Schedule& s, const char* after, int n)
{
    QStringList out;
    QDateTime t = QDateTime::fromString(QString::fromLatin1(after), Qt::ISODate);
    for (int i = 0; i < n; ++i) {
        t = gf::nextOccurrence(s, t);
        out << t.toString(QStringLiteral("yyyy-MM-dd HH:mm"));
    }
    return out;
}

Schedule onWeekday(Schedule s, MonthlyOn on = MonthlyOn::Weekday)
{
    s.monthlyOn = on;
    return s;
}

QDateTime U(const char* iso) { return QDateTime::fromString(QString::fromLatin1(iso), Qt::ISODate); }

Schedule S(const char* date, const char* time, const char* zone, Repeat repeat, int interval = 1, quint8 days = 0)
{
    Schedule s;
    s.startDate  = QDate::fromString(QString::fromLatin1(date), Qt::ISODate);
    s.time       = QTime::fromString(QString::fromLatin1(time), QStringLiteral("HH:mm"));
    s.timeZoneId = zone;
    s.repeat     = repeat;
    s.interval   = interval;
    s.weekdays   = days;
    return s;
}
} // namespace

class TestSchedule : public QObject {
    Q_OBJECT
private slots:
    void once_beforeStart()
    {
        auto s = S("2026-11-25", "20:00", "Europe/Berlin", Repeat::Once);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-20T00:00:00Z")), U("2026-11-25T19:00:00Z"));
    }
    void once_afterItPassed()
    {
        auto s = S("2026-11-25", "20:00", "Europe/Berlin", Repeat::Once);
        QVERIFY(!gf::nextOccurrence(s, U("2026-11-26T00:00:00Z")).isValid());
    }
    void weekly_nextTickedDay()
    {
        auto s = S("2026-11-17", "20:00", "Europe/Berlin", Repeat::Weekly, 1, Tue | Thu);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-19T12:00:00Z")), U("2026-11-19T19:00:00Z"));
    }
    void weekly_strictlyAfter()
    {
        auto s = S("2026-11-17", "20:00", "Europe/Berlin", Repeat::Weekly, 1, Tue | Thu);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-19T19:00:00Z")), U("2026-11-24T19:00:00Z"));
    }
    void weekly_everyTwoWeeks()
    {
        auto s = S("2026-11-17", "20:00", "Europe/Berlin", Repeat::Weekly, 2, Tue);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-18T00:00:00Z")), U("2026-12-01T19:00:00Z"));
    }
    void weekly_notBeforeStart()
    {
        auto s = S("2026-12-01", "20:00", "Europe/Berlin", Repeat::Weekly, 1, Tue);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-19T00:00:00Z")), U("2026-12-01T19:00:00Z"));
    }
    void dst_keepsWallClock()
    {
        // EU summer time starts 2027-03-28: 20:00 Berlin is 19:00Z before, 18:00Z after.
        auto s     = S("2027-03-23", "20:00", "Europe/Berlin", Repeat::Weekly, 1, Tue);
        auto first = gf::nextOccurrence(s, U("2027-03-23T00:00:00Z"));
        QCOMPARE(first, U("2027-03-23T19:00:00Z"));
        QCOMPARE(gf::nextOccurrence(s, first), U("2027-03-30T18:00:00Z"));
    }
    void dstGap_shiftsForward()
    {
        // 02:30 does not exist on 2027-03-28 in Berlin; expect 03:30 CEST = 01:30Z.
        auto s = S("2027-03-27", "02:30", "Europe/Berlin", Repeat::Daily);
        QCOMPARE(gf::nextOccurrence(s, U("2027-03-27T12:00:00Z")), U("2027-03-28T01:30:00Z"));
    }
    void daily_everyThreeDays()
    {
        auto s = S("2026-11-19", "09:00", "UTC", Repeat::Daily, 3);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-20T00:00:00Z")), U("2026-11-22T09:00:00Z"));
    }
    void monthly_clampsLastDay()
    {
        auto s = S("2027-01-31", "12:00", "UTC", Repeat::Monthly);
        QCOMPARE(gf::nextOccurrence(s, U("2027-02-01T00:00:00Z")), U("2027-02-28T12:00:00Z"));
    }
    void monthly_interval()
    {
        auto s = S("2026-11-05", "12:00", "UTC", Repeat::Monthly, 3);
        QCOMPARE(gf::nextOccurrence(s, U("2026-11-06T00:00:00Z")), U("2027-02-05T12:00:00Z"));
    }
    void monthly_dayStaysTheDefault()
    {
        QCOMPARE(int(Schedule().monthlyOn), int(MonthlyOn::Day));
        auto s = S("2026-12-31", "12:00", "UTC", Repeat::Monthly);
        QCOMPARE(starts(s, "2026-12-01T00:00:00Z", 4), (QStringList{"2026-12-31 12:00", "2027-01-31 12:00", "2027-02-28 12:00", "2027-03-31 12:00"}));
    }
    void monthly_firstWeekday()
    {
        // 2026-12-07 is the first Monday; the year changes, and the first Monday can be day 1 to 7.
        auto s = onWeekday(S("2026-12-07", "20:00", "UTC", Repeat::Monthly));
        QCOMPARE(starts(s, "2026-12-01T00:00:00Z", 7), (QStringList{"2026-12-07 20:00", "2027-01-04 20:00", "2027-02-01 20:00", "2027-03-01 20:00",
                                                                    "2027-04-05 20:00", "2027-05-03 20:00", "2027-06-07 20:00"}));
        QCOMPARE(starts(s, "2026-12-07T20:00:00Z", 1), QStringList{"2027-01-04 20:00"});  // strictly after
    }
    void monthly_sameWeekOfTheMonth_data()
    {
        QTest::addColumn<QString>("start");
        QTest::addColumn<QString>("february");
        QTest::newRow("first Friday, day 1") << "2027-01-01" << "2027-02-05 12:00";
        QTest::newRow("first Thursday, day 7") << "2027-01-07" << "2027-02-04 12:00";
        QTest::newRow("second Friday, day 8") << "2027-01-08" << "2027-02-12 12:00";
        QTest::newRow("third Thursday, day 21") << "2027-01-21" << "2027-02-18 12:00";
        QTest::newRow("fourth Friday, day 22") << "2027-01-22" << "2027-02-26 12:00";
        QTest::newRow("fourth Thursday, day 28") << "2027-01-28" << "2027-02-25 12:00";
    }
    void monthly_sameWeekOfTheMonth()
    {
        QFETCH(QString, start);
        QFETCH(QString, february);
        auto s = onWeekday(S(start.toLatin1().constData(), "12:00", "UTC", Repeat::Monthly));
        QCOMPARE(starts(s, "2027-01-31T00:00:00Z", 1), QStringList{february});
    }
    void monthly_lastWeekday()
    {
        // The last Sunday is the fourth one in some months and the fifth one in others.
        auto s = onWeekday(S("2026-12-27", "12:00", "UTC", Repeat::Monthly), MonthlyOn::LastWeekday);
        QCOMPARE(starts(s, "2026-12-01T00:00:00Z", 5), (QStringList{"2026-12-27 12:00", "2027-01-31 12:00", "2027-02-28 12:00", "2027-03-28 12:00", "2027-04-25 12:00"}));
    }
    void monthly_lastWeekdayInALeapYear()
    {
        auto s = onWeekday(S("2028-01-25", "12:00", "UTC", Repeat::Monthly), MonthlyOn::LastWeekday);  // Tuesday
        QCOMPARE(starts(s, "2028-01-26T00:00:00Z", 2), (QStringList{"2028-02-29 12:00", "2028-03-28 12:00"}));
    }
    void monthly_fifthWeekdayMeansLast()
    {
        // Never offered, but the file can be edited by hand: no month may be left out.
        auto s = onWeekday(S("2027-01-29", "12:00", "UTC", Repeat::Monthly));  // fifth Friday
        QCOMPARE(starts(s, "2027-01-01T00:00:00Z", 3), (QStringList{"2027-01-29 12:00", "2027-02-26 12:00", "2027-03-26 12:00"}));
        QCOMPARE(gf::describeRepeat(s), QStringLiteral("Monthly on the last Friday"));
    }
    void monthly_weekdayInterval()
    {
        auto s = onWeekday(S("2026-11-05", "12:00", "UTC", Repeat::Monthly, 3));  // first Thursday
        QCOMPARE(starts(s, "2026-11-06T00:00:00Z", 3), (QStringList{"2027-02-04 12:00", "2027-05-06 12:00", "2027-08-05 12:00"}));
        s = onWeekday(S("2026-12-28", "12:00", "UTC", Repeat::Monthly, 12), MonthlyOn::LastWeekday);  // last Monday, once a year
        QCOMPARE(starts(s, "2026-12-29T00:00:00Z", 2), (QStringList{"2027-12-27 12:00", "2028-12-25 12:00"}));
    }
    void monthly_weekdayNotBeforeStart()
    {
        auto s = onWeekday(S("2027-03-01", "12:00", "UTC", Repeat::Monthly));
        QCOMPARE(starts(s, "2026-11-19T00:00:00Z", 1), QStringList{"2027-03-01 12:00"});
    }
    void monthly_weekdayInItsZone()
    {
        // The first Friday counts in New York, where it is still Friday when Saturday has begun in UTC.
        auto s = onWeekday(S("2027-03-05", "20:00", "America/New_York", Repeat::Monthly));
        QCOMPARE(starts(s, "2027-03-01T00:00:00Z", 3), (QStringList{"2027-03-06 01:00", "2027-04-03 00:00", "2027-05-08 00:00"}));  // summer time from 14 March
        s = onWeekday(S("2027-01-31", "02:30", "Europe/Berlin", Repeat::Monthly), MonthlyOn::LastWeekday);  // last Sunday
        QCOMPARE(starts(s, "2027-03-01T00:00:00Z", 2), (QStringList{"2027-03-28 01:30", "2027-04-25 00:30"}));  // 02:30 is skipped on 28 March
    }
    void monthlyChoices_cases()
    {
        auto choices = [](const char* iso) {
            const QDate d = QDate::fromString(QString::fromLatin1(iso), Qt::ISODate);
            QStringList out;
            for (MonthlyOn on : gf::monthlyChoices(d))
                out << gf::describeMonthlyOn(d, on);
            return out;
        };
        QCOMPARE(choices("2026-12-07"), (QStringList{"on day 7", "on the first Monday"}));
        QCOMPARE(choices("2026-12-08"), (QStringList{"on day 8", "on the second Tuesday"}));
        QCOMPARE(choices("2026-12-16"), (QStringList{"on day 16", "on the third Wednesday"}));
        QCOMPARE(choices("2026-12-24"), (QStringList{"on day 24", "on the fourth Thursday"}));
        QCOMPARE(choices("2026-12-25"), (QStringList{"on day 25", "on the fourth Friday", "on the last Friday"}));
        QCOMPARE(choices("2026-12-28"), (QStringList{"on day 28", "on the fourth Monday", "on the last Monday"}));
        QCOMPARE(choices("2026-12-29"), (QStringList{"on day 29", "on the last Tuesday"}));
        QCOMPARE(choices("2027-02-21"), (QStringList{"on day 21", "on the third Sunday"}));
        QCOMPARE(choices("2027-02-22"), (QStringList{"on day 22", "on the fourth Monday", "on the last Monday"}));
        QCOMPARE(choices("2028-02-22"), (QStringList{"on day 22", "on the fourth Tuesday"}));
        QCOMPARE(choices("2028-02-29"), (QStringList{"on day 29", "on the last Tuesday"}));
    }
    void startedWithin_cases()
    {
        auto s = S("2026-11-17", "20:00", "Europe/Berlin", Repeat::Weekly, 1, Tue | Thu);
        const QDateTime start = U("2026-11-19T19:00:00Z");
        QCOMPARE(gf::startedWithin(s, start, 1800), start);
        QCOMPARE(gf::startedWithin(s, start.addSecs(180), 1800), start);
        QCOMPARE(gf::startedWithin(s, start.addSecs(1800), 1800), start);
        QVERIFY(!gf::startedWithin(s, start.addSecs(1801), 1800).isValid());
        QVERIFY(!gf::startedWithin(s, start.addSecs(-1), 1800).isValid());
        auto once = S("2026-11-19", "20:00", "Europe/Berlin", Repeat::Once);
        QCOMPARE(gf::startedWithin(once, start.addSecs(180), 1800), start);
        QVERIFY(!gf::startedWithin(once, start.addDays(7), 1800).isValid());
        QVERIFY(!gf::startedWithin(S("2026-11-19", "20:00", "Europe/Berlin", Repeat::Weekly), start, 1800).isValid());  // no weekday
    }
    void unknownZone_usesSystem()
    {
        auto s = S("2026-11-19", "12:00", "Not/AZone", Repeat::Daily);
        QVERIFY(gf::nextOccurrence(s, U("2026-11-19T00:00:00Z")).isValid());
        QCOMPARE(gf::scheduleZone(s), QTimeZone::systemTimeZone());
    }
    void isValid_rules()
    {
        QVERIFY(gf::isValid(S("2026-11-17", "20:00", "UTC", Repeat::Weekly, 1, Tue)));
        QVERIFY(!gf::isValid(S("2026-11-17", "20:00", "UTC", Repeat::Weekly, 1, 0)));
        QVERIFY(!gf::isValid(S("2026-11-17", "20:00", "UTC", Repeat::Daily, 0)));
        QVERIFY(!gf::isValid(S("bad", "20:00", "UTC", Repeat::Once)));
    }
    void describe_cases()
    {
        QCOMPARE(gf::describeRepeat(S("2026-11-17", "20:00", "UTC", Repeat::Once)), QStringLiteral("Once"));
        QCOMPARE(gf::describeRepeat(S("2026-11-17", "20:00", "UTC", Repeat::Daily)), QStringLiteral("Daily"));
        QCOMPARE(gf::describeRepeat(S("2026-11-17", "20:00", "UTC", Repeat::Daily, 2)), QStringLiteral("Every 2 days"));
        QCOMPARE(gf::describeRepeat(S("2026-11-17", "20:00", "UTC", Repeat::Weekly, 1, Tue | Thu)), QStringLiteral("Weekly on Tue, Thu"));
        QCOMPARE(gf::describeRepeat(S("2026-11-17", "20:00", "UTC", Repeat::Weekly, 2, Tue)), QStringLiteral("Every 2 weeks on Tue"));
        QCOMPARE(gf::describeRepeat(S("2027-01-31", "20:00", "UTC", Repeat::Monthly)), QStringLiteral("Monthly on day 31"));
        QCOMPARE(gf::describeRepeat(S("2026-11-05", "20:00", "UTC", Repeat::Monthly, 3)), QStringLiteral("Every 3 months on day 5"));
        QCOMPARE(gf::describeRepeat(onWeekday(S("2026-12-07", "20:00", "UTC", Repeat::Monthly))), QStringLiteral("Monthly on the first Monday"));
        QCOMPARE(gf::describeRepeat(onWeekday(S("2026-12-27", "20:00", "UTC", Repeat::Monthly, 3), MonthlyOn::LastWeekday)), QStringLiteral("Every 3 months on the last Sunday"));
        QCOMPARE(gf::describeRepeat(onWeekday(S("2026-12-07", "20:00", "UTC", Repeat::Daily))), QStringLiteral("Daily"));
        Q_UNUSED(Mon);
    }
};

QObject* createTestSchedule() { return new TestSchedule; }

#include "test_schedule.moc"
