#include "meetings/firing.h"

namespace gf {

bool isSkipped(const Meeting& m, const QDateTime& startUtc) { return startUtc.isValid() && m.skippedUtc == startUtc; }

void dropOldSkip(Meeting& m, const QDateTime& nowUtc)
{
    if (m.skippedUtc.isValid() && (m.skippedUtc.secsTo(nowUtc) > kJustBegunSecs ||
                                   nextOccurrence(m.schedule, m.skippedUtc.addSecs(-1)) != m.skippedUtc))
        m.skippedUtc = QDateTime();
}

FireAction decide(const Meeting& m, const Occurrence& occ, const QDateTime& nowUtc)
{
    if (!m.enabled || !occ.startUtc.isValid())
        return FireAction::None;

    if (nowUtc >= occ.startUtc) {
        if (occ.done || isSkipped(m, occ.startUtc))
            return FireAction::Advance;
        if (occ.startUtc.secsTo(nowUtc) > kMissedGraceSecs)
            return FireAction::Advance;
        return FireAction::Execute;
    }

    if (m.action == Action::WarnThenMove && !occ.warned && !occ.done && !isSkipped(m, occ.startUtc) &&
        nowUtc >= occ.startUtc.addSecs(-qint64(m.warnMinutes) * 60))
        return FireAction::ShowWarning;
    return FireAction::None;
}

} // namespace gf
