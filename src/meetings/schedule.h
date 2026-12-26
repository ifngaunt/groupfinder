#pragma once
// When a meeting happens. Pure logic on QtCore only (unit-tested in tests/test_schedule.cpp).
#include <QByteArray>
#include <QDate>
#include <QDateTime>
#include <QString>
#include <QTime>
#include <QTimeZone>
#include <QVector>

namespace gf {

enum class Repeat { Once = 0, Daily = 1, Weekly = 2, Monthly = 3 };
// Monthly: "on day 7", "on the first Monday" or "on the last Monday"; which day and weekday is up to the start date.
enum class MonthlyOn { Day = 0, Weekday = 1, LastWeekday = 2 };

struct Schedule {
    QDate      startDate;      // first possible day, in the schedule's zone
    QTime      time;           // wall-clock time in the schedule's zone
    QByteArray timeZoneId;     // IANA id; empty or unknown = system zone
    Repeat     repeat   = Repeat::Weekly;
    int        interval = 1;   // every N days / weeks / months
    quint8     weekdays = 0;   // Weekly only: bit (dayOfWeek - 1), Mon = 0x01 ... Sun = 0x40
    MonthlyOn  monthlyOn = MonthlyOn::Day;  // Monthly only
};

QTimeZone scheduleZone(const Schedule& s);
bool      isValid(const Schedule& s);
// First occurrence strictly after `after`, in UTC. Invalid QDateTime if there is none.
QDateTime nextOccurrence(const Schedule& s, const QDateTime& after);
// The occurrence that began at most `secs` seconds ago (less than a day), in UTC. Invalid if there is none.
QDateTime startedWithin(const Schedule& s, const QDateTime& now, qint64 secs);
// "Once", "Daily", "Every 2 days", "Weekly on Tue, Thu", "Every 3 months on day 5", "Monthly on the first Monday", ...
QString   describeRepeat(const Schedule& s);
// What Monthly can mean for a start date, and its text ("on the first Monday"). A fifth weekday is only the last one.
QVector<MonthlyOn> monthlyChoices(const QDate& date);
QString   describeMonthlyOn(const QDate& date, MonthlyOn on);

} // namespace gf
