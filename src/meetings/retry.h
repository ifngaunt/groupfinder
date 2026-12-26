#pragma once
// After a failed connection: what to tell the user, and whether and when a meeting's start is tried again.
// Pure logic (tests/test_retry.cpp); MeetingController applies the result.
#include <QDateTime>
#include <QString>

namespace gf {

constexpr int    kMaxRetries     = 2;   // automatic attempts after the one at the start
constexpr qint64 kRetryDelaySecs = 60;

// `error` is the number from ts3plugin_onConnectStatusChangeEvent (teamspeak/public_errors*.h).
bool    isTemporaryConnectError(unsigned int error);  // can go away by itself
QString connectErrorText(unsigned int error);         // "the server is full"; empty = no wording of our own

// A start that waits for its next attempt.
struct Retry {
    QDateTime startUtc;   // the start it is for
    QDateTime atUtc;      // when to try again; invalid = never
    int       count = 0;  // which automatic attempt that will be
};

// The connection for the start at `startUtc` failed at `nowUtc`, after `retries` automatic attempts.
Retry nextRetry(const QDateTime& startUtc, int retries, unsigned int error, const QDateTime& nowUtc);

enum class RetryAction {
    Wait,
    Execute,  // connect again, or move the user if he is connected to the server by now
    GiveUp,   // too late, e.g. the PC slept
};
RetryAction decideRetry(const Retry& r, bool connected, const QDateTime& nowUtc);

} // namespace gf
