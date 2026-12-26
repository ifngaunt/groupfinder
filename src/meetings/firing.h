#pragma once
// What the scheduler should do for one meeting occurrence at a given moment. Pure logic
// (tests/test_firing.cpp); MeetingController applies the result.
#include <QDateTime>

#include "meetings/meeting.h"

namespace gf {

struct Occurrence {
    QDateTime startUtc;
    bool      warned = false;  // warning pop-up already shown
    bool      done   = false;  // already executed early ("Move now" / "Join now")
};

enum class FireAction {
    None,         // nothing to do yet
    ShowWarning,  // open the countdown pop-up
    Execute,      // move / connect now, then advance
    Advance,      // occurrence is over (done, skipped or missed): compute the next one
};

constexpr qint64 kMissedGraceSecs = 300;   // execute up to 5 min late (e.g. PC woke from sleep)
constexpr qint64 kJustBegunSecs   = 1800;  // "Join next" prefers a meeting that began up to 30 min ago

bool isSkipped(const Meeting& m, const QDateTime& startUtc);
// Forgets a skip whose start is no longer in the schedule or over. It is over once "Join next" ignores that start too.
void dropOldSkip(Meeting& m, const QDateTime& nowUtc);

FireAction decide(const Meeting& m, const Occurrence& occ, const QDateTime& nowUtc);

} // namespace gf
