#include "meetings/meetingcontroller.h"

#include <QApplication>
#include <QLocale>
#include <QMessageBox>
#include <QMutexLocker>
#include <QTimeZone>
#include <QUuid>

#include "meetings/meetingdialog.h"
#include "meetings/schedulerwindow.h"
#include "common/guipost.h"
#include "common/ts3api.h"
#include "meetings/warnpopup.h"
#include "teamspeak/public_definitions.h"
#include "teamspeak/public_errors.h"

namespace gf {

namespace {
constexpr qint64 kCancelWindowSecs = 600;
constexpr qint64 kSilentSecs       = 30;  // so long a new tab may stay disconnected; looking up an address can take a while
const QString    kTag              = QString::fromUtf8("[Meetings] ");
const QString    kAtStart          = QString::fromUtf8(" It will be tried again at the start.");
const QString    kUnread           = QString::fromUtf8("The meetings cannot be read right now, another program may be using the file.");

bool inItsChannel(const Meeting& m)
{
    const quint64 schid = ts3::findServer(m.serverUid, m.host, m.port);
    const quint64 chan  = schid ? ts3::resolveChannel(schid, m.channelPath, m.channelId) : 0;
    return chan && ts3::ownChannel(schid) == chan;
}

bool sameServer(const Meeting& a, const Meeting& b)
{
    return (!a.serverUid.isEmpty() && a.serverUid == b.serverUid) ||
           (!a.host.isEmpty() && a.host.compare(b.host, Qt::CaseInsensitive) == 0 && a.port == b.port);
}

bool sameChannel(const Meeting& a, const Meeting& b)
{
    return sameServer(a, b) && (a.channelPath == b.channelPath || (a.channelId && a.channelId == b.channelId));
}

bool isOnItsServer(const Meeting& m, const ts3::ServerTab& tab)
{
    Meeting there;
    there.serverUid = tab.uid;
    there.host      = tab.host;
    there.port      = tab.port;
    return sameServer(m, there);
}

bool tabIsConnecting(quint64 tab)
{
    const int status = ts3::tabStatus(tab);
    return status > STATUS_DISCONNECTED && status < STATUS_CONNECTION_ESTABLISHED;
}
} // namespace

MeetingController::MeetingController(QString iniPath, QString soundPath, QObject* parent)
    : QObject(parent), m_iniPath(std::move(iniPath)), m_soundPath(std::move(soundPath))
{
    m_timer.setInterval(1000);
    connect(&m_timer, &QTimer::timeout, this, &MeetingController::tick);
}

MeetingController::~MeetingController()
{
    m_timer.stop();
    // Includes windows closed with WA_DeleteOnClose whose deferred delete hasn't run yet: after
    // ts3plugin_shutdown the DLL is unloaded, so nothing of ours may be left for the event loop.
    m_windows.deleteAll();
}

void MeetingController::start()
{
    m_unreadSince = QDateTime::currentDateTimeUtc();
    if (!load())
        ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("The meetings could not be read, another program may be using the file. "
                                                                  "Trying again until it works, nothing is saved before that. File: %1").arg(m_iniPath));
    m_timer.start();
    emit meetingsChanged();
}

// Returns false if the file cannot be read right now. Nothing is saved before that has worked: the list in memory lacks
// the meetings in the file.
bool MeetingController::load()
{
    bool ok = false;
    const QVector<Meeting> added  = m_meetings;  // by the user while the file could not be read
    const QVector<Meeting> stored = MeetingStore(m_iniPath).load(&ok);
    if (!ok)
        return false;
    const QDateTime since = m_unreadSince;
    m_unreadSince = QDateTime();
    m_meetings    = stored + added;
    for (const Meeting& m : stored)
        recompute(m.id, since);  // no catch-up for occurrences before plugin start
    for (const ts3::ServerTab& tab : ts3::connectedServers())  // connected before the plugin was switched on
        renewServer(tab);
    if (!added.isEmpty())
        save();
    return true;
}

const Meeting* MeetingController::find(const QString& id) const
{
    for (const Meeting& m : m_meetings)
        if (m.id == id)
            return &m;
    return nullptr;
}

void MeetingController::recompute(const QString& id, const QDateTime& afterUtc)
{
    for (Meeting& m : m_meetings)
        if (m.id == id) {
            dropOldSkip(m, afterUtc);
            m_occ[id] = Occurrence{nextOccurrence(m.schedule, afterUtc)};
        }
}

void MeetingController::save() { checkSaved(!m_unreadSince.isValid() && MeetingStore(m_iniPath).save(m_meetings)); }

void MeetingController::checkSaved(bool ok)
{
    if (!ok && !m_unreadSince.isValid())  // he knows that already, and load() saves them later
        ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("Could not save the meetings, changes will be lost when TeamSpeak is closed. File: %1").arg(m_iniPath));
}

// Not the whole list: another running client may have changed it, and a skip should not undo that.
void MeetingController::saveSkips(const QStringList& ids)
{
    checkSaved(MeetingStore(m_iniPath).update([&](Meeting& stored) {
        const Meeting* m = ids.contains(stored.id) ? find(stored.id) : nullptr;
        if (m)
            stored.skippedUtc = m->skippedUtc;
        return m != nullptr;
    }));
}

void MeetingController::upsertMeeting(const Meeting& m)
{
    const Occurrence old      = m_occ.value(m.id);
    const QWidget*   popup    = m_popups.value(m.id);
    const bool       answered = attemptStart(m.id) != old.startUtc;  // an early move that may still fail does not count
    bool replaced = false, keepJoined = false, keepWarned = false;
    for (Meeting& existing : m_meetings)
        if (existing.id == m.id) {
            const bool on = existing.enabled && m.enabled;
            keepJoined = on && old.done && answered && sameChannel(existing, m);
            keepWarned = on && old.warned && existing.action == m.action && existing.warnMinutes == m.warnMinutes &&
                         !(popup && popup->isVisible());  // an open one is shown again, with the changes
            existing = m;
            replaced = true;
        }
    if (!replaced)
        m_meetings << m;
    stopRetrying(m.id);
    recompute(m.id, QDateTime::currentDateTimeUtc());
    Occurrence& occ = m_occ[m.id];
    if (occ.startUtc == old.startUtc) {  // the user has already joined, or closed the warning, for this start
        occ.done   = keepJoined;
        occ.warned = keepWarned && keepJoined == old.done;
    }
    if (!occ.warned)
        closeWarning(m.id);
    save();
    emit meetingsChanged();
}

void MeetingController::removeMeeting(const QString& id)
{
    m_meetings.erase(std::remove_if(m_meetings.begin(), m_meetings.end(), [&](const Meeting& m) { return m.id == id; }),
                     m_meetings.end());
    m_occ.remove(id);
    closeWarning(id);
    stopRetrying(id);
    save();
    emit meetingsChanged();
}

void MeetingController::tick()
{
    if (m_unreadSince.isValid() && load()) {
        ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("The meetings have been read now."));
        emit meetingsChanged();
    }
    const QDateTime now = QDateTime::currentDateTimeUtc();
    const QVector<Meeting> snapshot = m_meetings;  // execute() must not see the list change under it
    bool startsPassed = false;
    for (const Meeting& m : snapshot) {
        Occurrence& occ = m_occ[m.id];
        switch (decide(m, occ, now)) {
            case FireAction::None:
                break;
            case FireAction::ShowWarning:
                if (isConnecting(m.id))
                    break;  // joining early right now: the warning is only needed if that fails
                occ.warned = true;
                showWarning(m);
                break;
            case FireAction::Execute: {
                const QDateTime start = occ.startUtc;
                closeWarning(m.id);
                execute(m, start);
                recompute(m.id, start);
                startsPassed = true;
                break;
            }
            case FireAction::Advance: {
                const QDateTime start = occ.startUtc;
                closeWarning(m.id);
                recompute(m.id, start);
                startsPassed = true;
                break;
            }
        }
    }
    if (startsPassed)
        emit meetingsChanged();  // the list goes on to the next start
    noteArrivals();
    endSilentAttempts(now);
    retryFailedStarts(now);
}

// A move has worked once we are in the channel, also if the server's "ok" never reaches us. Such a request is no longer
// pending, but its return code stays known in case the answer comes late.
void MeetingController::noteArrivals()
{
    QHash<quint64, quint64> own;  // tab -> our channel; read without the lock, as the answers arrive on TS3's thread
    {
        QMutexLocker lock(&m_rcMutex);
        for (const MoveRequest& r : m_returnCodes)
            if (!r.arrived)
                own.insert(r.schid, 0);
    }
    for (auto it = own.begin(); it != own.end(); ++it)
        it.value() = ts3::ownChannel(it.key());
    QMutexLocker lock(&m_rcMutex);
    for (MoveRequest& r : m_returnCodes)
        if (own.contains(r.schid) && own.value(r.schid) == r.channelId)
            r.arrived = true;
}

// TeamSpeak may not tell us that an address was not found: the new tab just stays disconnected. The attempt has failed
// then. If the address is found later after all, retryFailedStarts() waits for that tab.
void MeetingController::endSilentAttempts(const QDateTime& nowUtc)
{
    QHash<quint64, unsigned int> silent;  // tab -> reason
    for (auto it = m_pendingConnect.begin(); it != m_pendingConnect.end(); ++it) {
        const int status = ts3::tabStatus(it.key());
        if (status > STATUS_DISCONNECTED)
            it->activeUtc = nowUtc;
        else if (it->activeUtc.secsTo(nowUtc) >= kSilentSecs)
            silent.insert(it.key(), status < 0 ? ERROR_ok : ERROR_could_not_resolve_hostname);  // no such tab: the user has closed it
    }
    for (auto it = silent.begin(); it != silent.end(); ++it)
        onConnectStatus(it.key(), STATUS_DISCONNECTED, it.value());
}

void MeetingController::retryFailedStarts(const QDateTime& nowUtc)
{
    const auto waiting = m_retries;  // execute() may change the lists
    const QVector<Meeting> snapshot = m_meetings;
    for (const Meeting& m : snapshot) {  // in this order, like the starts: the user ends up in the channel of the last one
        const auto it = waiting.find(m.id);
        if (it == waiting.end())
            continue;
        const bool        connected = ts3::findServer(m.serverUid, m.host, m.port) != 0;
        const RetryAction action    = decideRetry(it->retry, connected, nowUtc);
        if (action == RetryAction::Wait)
            continue;
        if (action == RetryAction::Execute && !connected && tabIsConnecting(it->failedTab) && !m_pendingConnect.contains(it->failedTab))
            continue;  // that tab is connecting again by itself: don't open another one
        m_retries.remove(m.id);
        if (action == RetryAction::Execute)
            execute(m, it->retry.startUtc, it->retry.count);
    }
}

bool MeetingController::isConnecting(const QString& id) const
{
    for (const Attempt& a : m_pendingConnect)
        if (a.id == id)
            return true;
    return false;
}

bool MeetingController::isMoving(const QString& id) const
{
    QMutexLocker lock(&m_rcMutex);
    for (const MoveRequest& r : m_returnCodes)
        if (r.id == id && !r.arrived)
            return true;
    return false;
}

QDateTime MeetingController::attemptStart(const QString& id) const
{
    for (const Attempt& a : m_pendingConnect)
        if (a.id == id && a.startUtc.isValid())
            return a.startUtc;
    QMutexLocker lock(&m_rcMutex);
    for (const MoveRequest& r : m_returnCodes)
        if (r.id == id && r.startUtc.isValid() && !r.arrived)
            return r.startUtc;
    return m_retries.value(id).retry.startUtc;
}

void MeetingController::stopRetrying(const QString& id)
{
    m_retries.remove(id);
    for (Attempt& a : m_pendingConnect)
        if (a.id == id)
            a.startUtc = QDateTime();
    QMutexLocker lock(&m_rcMutex);
    for (MoveRequest& r : m_returnCodes)
        if (r.id == id)
            r.startUtc = QDateTime();
}

void MeetingController::setSkipped(Meeting& m, bool skip)
{
    Occurrence& occ = m_occ[m.id];
    m.skippedUtc    = skip ? occ.startUtc : QDateTime();
    occ.warned      = false;  // undone while the warning is due: show it (again)
    occ.done        = false;  // an early move that the server has not answered yet does not count any more
    if (!skip)
        return;
    closeWarning(m.id);
    for (Attempt& a : m_pendingConnect)  // an early connection that fails is not tried again for this start
        if (a.id == m.id && a.startUtc == occ.startUtc)
            a.startUtc = QDateTime();
}

void MeetingController::skipNext(const QString& id, bool skip)
{
    for (Meeting& m : m_meetings)
        if (m.id == id && m_occ.value(id).startUtc.isValid()) {
            setSkipped(m, skip);
            saveSkips({id});
            emit meetingsChanged();
            return;
        }
}

// The server of this tab is connected: its meetings follow if its address, password or name has changed.
void MeetingController::renewServer(const ts3::ServerTab& tab)
{
    if (auto* dlg = qobject_cast<MeetingDialog*>(m_dialog.data()))
        dlg->renewServer(tab);  // or saving it would bring the old data back
    auto renew = [&](Meeting& m) { return gf::renewServer(m, tab.uid, tab.name, tab.host, tab.port, tab.password); };
    bool changed = false;
    for (Meeting& m : m_meetings)
        changed = renew(m) || changed;
    if (!changed)
        return;
    checkSaved(MeetingStore(m_iniPath).update(renew));  // not the whole list, see saveSkips()
    emit meetingsChanged();
}

// An attempt for this start has put the user into the channel, or not. Early success replaces the start; after a
// failure it still counts. Returns true if it is still to come then.
bool MeetingController::setJoined(const QString& id, const QDateTime& startUtc, bool joined)
{
    const auto occ = m_occ.find(id);
    if (!startUtc.isValid() || occ == m_occ.end() || occ->startUtc != startUtc)
        return false;  // no start meant, or it is over or was changed
    occ->done = joined;
    if (joined)
        closeWarning(id);
    else
        occ->warned = false;  // the warning belongs to the start: show it (again)
    const Meeting* m = find(id);
    const bool ahead = !joined && m && !isSkipped(*m, startUtc) && QDateTime::currentDateTimeUtc() < startUtc;
    emit meetingsChanged();
    return ahead;
}

void MeetingController::executeNow(const QString& id)
{
    const Meeting* m = find(id);
    if (!m)
        return;
    const Meeting   copy     = *m;
    const QDateTime start    = m_occ.value(id).startUtc;
    const bool      imminent = copy.enabled && start.isValid() &&
                          (m_popups.contains(id) || QDateTime::currentDateTimeUtc().secsTo(start) <= kCancelWindowSecs);
    closeWarning(id);  // comes back if this fails
    execute(copy, imminent ? start : QDateTime());
}

void MeetingController::joinNextNow()
{
    const QDateTime now  = QDateTime::currentDateTimeUtc();
    const Meeting*  best = nullptr;
    QDateTime       bestStart;
    for (const Meeting& m : m_meetings) {  // the one that has begun last, unless the user has skipped it
        const QDateTime s = startedWithin(m.schedule, now, kJustBegunSecs);
        if (m.enabled && s.isValid() && !isSkipped(m, s) && (!best || s > bestStart || (s == bestStart && inItsChannel(m)))) {
            best      = &m;
            bestStart = s;
        }
    }
    if (best && inItsChannel(*best))
        best = nullptr;  // he is there: go on to the next one, not back to one that began before it
    const bool begun = best != nullptr;
    if (!begun)
        for (const Meeting& m : m_meetings) {
            QDateTime s = m_occ.value(m.id).startUtc;
            if (isSkipped(m, s))
                s = nextOccurrence(m.schedule, s);
            if (m.enabled && s.isValid() && (!best || s < bestStart)) {
                best      = &m;
                bestStart = s;
            }
        }
    if (!best) {
        ts3::print(ts3::currentServer(), kTag + (unread() ? kUnread : QString::fromUtf8("No upcoming meetings.")));
        return;
    }
    const QDateTime local = bestStart.toLocalTime();
    if (local.date() != now.toLocalTime().date())
        ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("'%1' %2 on %3.").arg(best->name, begun ? QString::fromUtf8("began") : QString::fromUtf8("starts"),
                                                                                        QLocale::system().toString(local, QString::fromUtf8("ddd d MMM, HH:mm"))));
    executeNow(best->id);
}

void MeetingController::cancelPending()
{
    const QDateTime now = QDateTime::currentDateTimeUtc();
    QStringList skipped, connecting, changedIds;
    for (Meeting& m : m_meetings) {
        const Occurrence occ     = m_occ.value(m.id);
        const bool       waiting = m_retries.contains(m.id) || isMoving(m.id);  // a move without an answer may be lost
        const bool       busy    = isConnecting(m.id);
        const QDateTime  tried   = attemptStart(m.id);
        const bool       ahead   = m.enabled && occ.startUtc.isValid() && !isSkipped(m, occ.startUtc) &&
                           (tried == occ.startUtc || (!occ.done && (m_popups.contains(m.id) || now.secsTo(occ.startUtc) <= kCancelWindowSecs)));
        if (ahead) {
            setSkipped(m, true);
            changedIds << m.id;
        } else if (tried.isValid() && !isSkipped(m, occ.startUtc)) {
            m.skippedUtc = tried;  // has usually begun already, but "Join next" must not go there either
            changedIds << m.id;
        }
        stopRetrying(m.id);
        if (busy)
            connecting << m.name;
        else if (ahead || waiting)
            skipped << m.name;
    }
    if (!changedIds.isEmpty())
        saveSkips(changedIds);
    const QString comma = QString::fromUtf8(", ");
    const quint64 cur   = ts3::currentServer();
    if (!skipped.isEmpty())
        ts3::print(cur, kTag + QString::fromUtf8("Not moving you for: %1 (this time only).").arg(skipped.join(comma)));
    if (!connecting.isEmpty())
        ts3::print(cur, kTag + QString::fromUtf8("Already connecting for: %1. If that fails, it is not tried again.").arg(connecting.join(comma)));
    if (skipped.isEmpty() && connecting.isEmpty())
        ts3::print(cur, kTag + (unread() ? kUnread : QString::fromUtf8("No meeting move is pending.")));
    emit meetingsChanged();
}

void MeetingController::execute(const Meeting& m, const QDateTime& startUtc, int retries)
{
    if (const quint64 schid = ts3::findServer(m.serverUid, m.host, m.port)) {
        moveInto(schid, m, startUtc, false);
        return;
    }
    const quint64 cur     = ts3::currentServer();
    const QString already = kTag + QString::fromUtf8("Already connecting to %1 for '%2'.").arg(m.serverName, m.name);
    for (Attempt& a : m_pendingConnect)
        if (a.id == m.id) {
            if (startUtc.isValid()) {  // if it fails, it has failed for this start
                a.startUtc = startUtc;
                a.retries  = retries;
            }
            ts3::print(cur, already);
            return;
        }
    const Attempt attempt{m.id, startUtc, retries, false, QDateTime::currentDateTimeUtc()};
    for (auto it = m_pendingConnect.begin(); it != m_pendingConnect.end(); ++it)
        if (const Meeting* other = find(it->id); other && sameServer(*other, m)) {  // e.g. it starts at the same time
            const quint64 tab = it.key();
            m_pendingConnect.insert(tab, attempt);
            ts3::print(cur, already);
            return;
        }
    ts3::print(cur, kTag + QString::fromUtf8("Connecting to %1 (%2:%3) for '%4'…").arg(m.serverName, m.host).arg(m.port).arg(m.name));
    // TeamSpeak would use the current tab again, although a connection is being made there: for another meeting, or by the user.
    const bool   keepCurrent = m_pendingConnect.contains(cur) || tabIsConnecting(cur);
    unsigned int error       = ERROR_ok;
    if (const quint64 schid = ts3::connectNewTab(m, keepCurrent, &error))
        m_pendingConnect.insert(schid, attempt);
    else
        connectFailed(0, attempt, error);
}

void MeetingController::connectFailed(quint64 schid, const Attempt& a, unsigned int error)
{
    const Meeting* m = find(a.id);
    if (!m)
        return;  // removed in the meantime
    const bool cancelled = error == ERROR_ok;  // disconnected without an error: by the user
    const bool ahead     = setJoined(a.id, a.startUtc, false);
    const Retry next     = nextRetry(a.startUtc, a.retries, error, QDateTime::currentDateTimeUtc());
    if (!isTemporaryConnectError(error))
        stopRetrying(a.id);  // also an attempt planned before, e.g. if "Join now" failed in between
    else if (next.atUtc.isValid())
        m_retries[a.id] = WaitingRetry{next, schid};

    QString text;
    if (cancelled) {
        text = QString::fromUtf8("The connection to %1 for '%2' was cancelled.").arg(m->serverName, m->name);
    } else {
        QString reason = connectErrorText(error);
        if (reason.isEmpty())
            reason = ts3::errorText(error);
        text = (a.moving ? QString::fromUtf8("Could not move you to %1 for '%2': %3.").arg(channelDisplayName(*m), m->name, reason)
                         : QString::fromUtf8("Could not connect to %1 for '%2': %3.").arg(m->serverName, m->name, reason));
    }
    if (ahead)
        text += kAtStart;
    else if (m_retries.contains(a.id))
        text += QString::fromUtf8(" Trying again in about a minute.");
    else if (isTemporaryConnectError(error))
        text += QString::fromUtf8(" Use Join now to try again.");

    const quint64 cur = ts3::currentServer();
    ts3::print(cur, kTag + text);
    if (schid && schid != cur && ts3::tabStatus(schid) >= 0)  // the user may have closed it
        ts3::print(schid, kTag + text);
    if (!cancelled) {
        const quint64 tab = ts3::connectedTab();  // the failed one may have no sound output
        ts3::playSound(tab ? tab : cur, m_soundPath);
    }
}

// The result of a move, in the meeting's tab and in the one the user is looking at.
void MeetingController::report(quint64 schid, const QString& serverName, const QString& text)
{
    ts3::print(schid, kTag + text);
    const quint64 cur = ts3::currentServer();
    if (cur != schid)
        ts3::print(cur, kTag + serverName + QString::fromUtf8(": ") + text);
}

void MeetingController::moveInto(quint64 schid, const Meeting& m, const QDateTime& startUtc, bool afterConnect)
{
    m_retries.remove(m.id);  // this is the planned attempt, even if the user has made it with "Join now"
    for (auto it = m_pendingConnect.begin(); it != m_pendingConnect.end();) {  // nor does one in another tab matter now
        if (it->id == m.id)
            it = m_pendingConnect.erase(it);
        else
            ++it;
    }
    const QString chanName = channelDisplayName(m);
    const quint64 chan     = ts3::resolveChannel(schid, m.channelPath, m.channelId);
    if (!chan) {
        const bool ahead = setJoined(m.id, startUtc, false);
        report(schid, m.serverName, QString::fromUtf8("Channel '%1' for '%2' not found on this server.").arg(m.channelPath, m.name) + (ahead ? kAtStart : QString()));
        return;
    }
    if (ts3::ownChannel(schid) == chan) {
        setJoined(m.id, startUtc, true);
        report(schid, m.serverName, (afterConnect ? QString::fromUtf8("Joined %1 for '%2'.") : QString::fromUtf8("You're already in %1 for '%2'."))
                                        .arg(chanName, m.name));
        return;
    }
    QByteArray rc;
    if (!ts3::moveSelf(schid, chan, m.channelPassword, &rc)) {
        const bool ahead = setJoined(m.id, startUtc, false);
        report(schid, m.serverName, QString::fromUtf8("Could not move you to %1.").arg(chanName) + (ahead ? kAtStart : QString()));
        return;
    }
    if (!rc.isEmpty()) {
        QMutexLocker lock(&m_rcMutex);
        m_returnCodes.insert(rc, MoveRequest{m.id, m.serverName, chanName, startUtc, schid, chan});
    }
    setJoined(m.id, startUtc, true);  // taken back if the server refuses
    report(schid, m.serverName, QString::fromUtf8("Moving you to %1 for '%2'.").arg(chanName, m.name));
}

void MeetingController::onConnectStatus(quint64 schid, int status, unsigned int error)
{
    if (status != STATUS_DISCONNECTED && status != STATUS_CONNECTION_ESTABLISHED)
        return;
    const auto tab = ts3::serverTab(schid);
    if (status == STATUS_CONNECTION_ESTABLISHED) {
        if (!tab)
            return;  // lost again already: the next event says so
        renewServer(*tab);
    }
    QList<Attempt> attempts = m_pendingConnect.values(schid);
    m_pendingConnect.remove(schid);
    std::reverse(attempts.begin(), attempts.end());  // the oldest first: the user ends up in the channel of the last one
    if (status == STATUS_DISCONNECTED)
        attempts << takeLostMoves(schid);
    for (const Attempt& a : attempts) {
        if (status == STATUS_DISCONNECTED) {
            connectFailed(schid, a, error);
        } else if (const Meeting* m = find(a.id)) {
            const Meeting copy = *m;
            if (!isOnItsServer(copy, *tab))
                connectFailed(schid, a, ERROR_ok);  // the user has connected this tab to another server
            else if (!a.startUtc.isValid() || a.startUtc.secsTo(QDateTime::currentDateTimeUtc()) <= kMissedGraceSecs)
                moveInto(schid, copy, a.startUtc, true);
        }
    }
}

// Moves that this tab's server has not answered: the connection was dead already, e.g. after sleep, and TeamSpeak did
// not know. They have failed then, like a connection. One attempt per meeting, however often the user has tried.
QList<MeetingController::Attempt> MeetingController::takeLostMoves(quint64 schid)
{
    QHash<QString, Attempt> lost;
    QMutexLocker lock(&m_rcMutex);
    for (auto it = m_returnCodes.begin(); it != m_returnCodes.end();) {
        if (it->schid != schid) {
            ++it;
            continue;
        }
        if (!it->arrived && (!lost.contains(it->id) || it->startUtc.isValid()))  // the one for a start can be tried again
            lost[it->id] = Attempt{it->id, it->startUtc, 0, true, QDateTime()};
        it = m_returnCodes.erase(it);
    }
    QList<Attempt> inOrder;  // of the list, not of the hash
    for (const Meeting& m : m_meetings)
        if (lost.contains(m.id))
            inOrder << lost.value(m.id);
    return inOrder;
}

bool MeetingController::onServerError(quint64 schid, const QString& message, unsigned int error, const QByteArray& returnCode)
{
    MoveRequest move;
    {
        QMutexLocker lock(&m_rcMutex);
        if (returnCode.isEmpty() || !m_returnCodes.contains(returnCode))
            return false;
        move = m_returnCodes.take(returnCode);
    }
    if (error != ERROR_ok)
        postTo(this, [schid, move, message](MeetingController* c) {
            const bool ahead = c->setJoined(move.id, move.startUtc, false);
            c->report(schid, move.serverName, QString::fromUtf8("Could not move you to %1: %2").arg(move.channelName, message) + (ahead ? QString::fromUtf8(".") + kAtStart : QString()));
        });
    return true;
}

void MeetingController::openScheduler()
{
    QWidget* parent = gf::dialogParent();
    if (!m_window) {
        auto* w = new SchedulerWindow(this, parent);
        m_windows.own(w);
        m_window = w;
    } else if (QApplication::activeModalWidget() && parent != m_window->parentWidget()) {
        m_window->setParent(parent, m_window->windowFlags());  // already open, but now behind a modal dialog
    }
    showInFront(m_window);
}

Meeting MeetingController::newMeetingFor(quint64 schid, quint64 channelId) const
{
    Meeting m;
    m.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (const auto t = ts3::serverTab(schid)) {
        m.serverName     = t->name;
        m.serverUid      = t->uid;
        m.host           = t->host;
        m.port           = t->port;
        m.serverPassword = t->password;
        m.nickname       = t->nickname;
    }
    m.channelId = channelId;
    for (const auto& c : ts3::channels(schid))
        if (c.id == channelId)
            m.channelPath = c.path;
    m.channelPassword = ts3::channelPassword(schid, channelId);
    m.name            = suggestedName(m);

    QDateTime nextHour = QDateTime::currentDateTime().addSecs(3600);  // default: next full hour, weekly
    nextHour.setTime(QTime(nextHour.time().hour(), 0));
    m.schedule.startDate  = nextHour.date();
    m.schedule.time       = nextHour.time();
    m.schedule.timeZoneId = QTimeZone::systemTimeZoneId();
    m.schedule.repeat     = Repeat::Weekly;
    m.schedule.weekdays   = quint8(1u << (nextHour.date().dayOfWeek() - 1));
    return m;
}

void MeetingController::openMeetingDialog(const Meeting& m, bool isNew)
{
    if (m_dialog) {  // one editor at a time
        m_dialog->raise();
        m_dialog->activateWindow();
        return;
    }
    QWidget* parent = (m_window && m_window->isVisible()) ? m_window.data() : gf::dialogParent();
    auto* dlg = new MeetingDialog(m, isNew, parent);
    m_windows.own(dlg);
    m_dialog = dlg;
    connect(this, &MeetingController::meetingsChanged, dlg, [this, dlg, id = m.id] {
        if (const Meeting* now = find(id))
            dlg->setSkipped(now->skippedUtc);  // may be skipped, or not any more, while the dialog is open
    });
    connect(dlg, &QDialog::accepted, this, [this, dlg] { upsertMeeting(dlg->result()); });
    dlg->open();
}

void MeetingController::addMeetingForChannel(quint64 schid, quint64 channelId)
{
    openMeetingDialog(newMeetingFor(schid, channelId), true);
}

void MeetingController::addMeetingFromCurrentTab()
{
    const quint64 schid = ts3::connectedTab();
    if (!schid) {
        auto* box = new QMessageBox(QMessageBox::Information, QString::fromUtf8("Add meeting"),
                                    QString::fromUtf8("Connect to the meeting's server first — then right-click a channel and choose "
                                                      "<b>Add meeting here…</b>, or click <b>Add…</b> again."),
                                    QMessageBox::Ok, m_window ? m_window.data() : gf::dialogParent());
        box->setAttribute(Qt::WA_DeleteOnClose);
        m_windows.own(box);
        box->open();
        return;
    }
    openMeetingDialog(newMeetingFor(schid, ts3::ownChannel(schid)), true);
}

void MeetingController::editMeeting(const QString& id)
{
    if (const Meeting* m = find(id))
        openMeetingDialog(*m, false);
}

void MeetingController::showWarning(const Meeting& m)
{
    const QString id = m.id;
    auto* popup = new WarnPopup(m, m_occ.value(id).startUtc);  // no parent: must show even if TS3 is minimized
    m_windows.own(popup);
    m_popups[id] = popup;
    connect(popup, &WarnPopup::moveNowClicked, this, [this, id] { executeNow(id); });
    connect(popup, &WarnPopup::dontMoveClicked, this, [this, id] {
        skipNext(id, true);
        if (const Meeting* mm = find(id))
            ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("Not moving you for '%1' this time.").arg(mm->name));
    });
    popup->show();
    QApplication::alert(popup);  // flash its taskbar entry; only works once the window is on the screen
    const quint64 schid = ts3::findServer(m.serverUid, m.host, m.port);
    ts3::playSound(schid ? schid : ts3::currentServer(), m_soundPath);
}

void MeetingController::closeWarning(const QString& id)
{
    // close() + WA_DeleteOnClose defers the delete: safe even when called from the pop-up's own button.
    if (QPointer<QWidget> p = m_popups.take(id))
        p->close();
}

} // namespace gf
