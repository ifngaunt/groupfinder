#include <QtTest>

#include "meetings/retry.h"
#include "teamspeak/public_errors.h"
#include "teamspeak/public_errors_rare.h"
#include "tests.h"

using gf::Retry;
using gf::RetryAction;

namespace {
const QDateTime S = QDateTime::fromString(QStringLiteral("2026-11-24T19:00:00Z"), Qt::ISODate);

Retry after(int retries, qint64 failedSecs, unsigned int error = ERROR_connection_lost) { return gf::nextRetry(S, retries, error, S.addSecs(failedSecs)); }
int act(const Retry& r, qint64 secs, bool connected = false) { return int(gf::decideRetry(r, connected, S.addSecs(secs))); }
} // namespace

class TestRetry : public QObject {
    Q_OBJECT
private slots:
    void temporaryErrors_data()
    {
        QTest::addColumn<uint>("error");
        QTest::addColumn<bool>("temporary");
        QTest::newRow("no answer") << uint(ERROR_failed_connection_initialisation) << true;
        QTest::newRow("name not resolved") << uint(ERROR_could_not_resolve_hostname) << true;
        QTest::newRow("connection lost") << uint(ERROR_connection_lost) << true;
        QTest::newRow("server offline") << uint(ERROR_server_invalid_id) << true;
        QTest::newRow("server stopping") << uint(ERROR_server_is_shutting_down) << true;
        QTest::newRow("cancelled by the user") << uint(ERROR_ok) << false;
        QTest::newRow("server password") << uint(ERROR_server_invalid_password) << false;
        QTest::newRow("banned") << uint(ERROR_connect_failed_banned) << false;
        QTest::newRow("banned for flooding") << uint(ERROR_ban_flooding) << false;
        QTest::newRow("full") << uint(ERROR_server_maxclients_reached) << false;
        QTest::newRow("identity") << uint(ERROR_client_could_not_validate_identity) << false;
        QTest::newRow("unknown") << 0xffffu << false;
    }
    void temporaryErrors()
    {
        QFETCH(uint, error);
        QFETCH(bool, temporary);
        QCOMPARE(gf::isTemporaryConnectError(error), temporary);
        QCOMPARE(after(0, 5, error).atUtc.isValid(), temporary);
        if (temporary)
            QVERIFY(!gf::connectErrorText(error).isEmpty());
    }
    void texts()
    {
        QCOMPARE(gf::connectErrorText(ERROR_server_invalid_password), QStringLiteral("the server password is wrong"));
        QCOMPARE(gf::connectErrorText(ERROR_connect_failed_banned), QStringLiteral("you are banned from this server"));
        QCOMPARE(gf::connectErrorText(ERROR_server_maxclients_reached), QStringLiteral("the server is full"));
        QVERIFY(gf::connectErrorText(0xffff).isEmpty());
    }
    void aMinuteAfterTheFailure()
    {
        const Retry r = after(0, 20);
        QCOMPARE(r.atUtc, S.addSecs(80));
        QCOMPARE(r.startUtc, S);
        QCOMPARE(r.count, 1);
    }
    void atMostTwice()
    {
        QCOMPARE(after(1, 100).count, 2);
        QVERIFY(!after(2, 180).atUtc.isValid());
    }
    void neverLaterThanFiveMinutes()
    {
        QVERIFY(after(0, 239).atUtc.isValid());
        QVERIFY(!after(0, 240).atUtc.isValid());  // the attempt itself may come a tick later
    }
    void beforeTheStart_none() { QVERIFY(!after(0, -30).atUtc.isValid()); }  // the start is still to come
    void withoutStart_none() { QVERIFY(!gf::nextRetry(QDateTime(), 0, ERROR_connection_lost, S).atUtc.isValid()); }
    void waitsThenConnects()
    {
        const Retry r = after(0, 0);
        QCOMPARE(act(r, 59), int(RetryAction::Wait));
        QCOMPARE(act(r, 60), int(RetryAction::Execute));
        QCOMPARE(act(r, 300), int(RetryAction::Execute));
    }
    void slept_giveUp() { QCOMPARE(act(after(0, 0), 301), int(RetryAction::GiveUp)); }
    void connectedMeanwhile_atOnce()
    {
        QCOMPARE(act(after(0, 0), 10, true), int(RetryAction::Execute));
        QCOMPARE(act(after(0, 0), 60, true), int(RetryAction::Execute));
        QCOMPARE(act(after(0, 0), 301, true), int(RetryAction::GiveUp));
    }
};

QObject* createTestRetry() { return new TestRetry; }

#include "test_retry.moc"
