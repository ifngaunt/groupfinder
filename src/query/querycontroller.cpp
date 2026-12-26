#include "query/querycontroller.h"

#include <QMutexLocker>
#include <QTimer>
#include <QWidget>

#include "common/guipost.h"
#include "gf_alarm.h"
#include "gf_query.h"
#include "query/alarmwindow.h"
#include "query/finderwindow.h"
#include "teamspeak/public_definitions.h"
#include "teamspeak/public_errors.h"

namespace gf {

namespace {
constexpr int kPatienceMs = 10000;  // for the group list
const QString kTag        = QString::fromUtf8("[Find Users] ");
} // namespace

QueryController::QueryController(QObject* parent) : QObject(parent) {}

QueryController::~QueryController() { m_windows.deleteAll(); }

void QueryController::onGroup(quint64 schid, quint64 groupId, const QString& name)
{
    m_incoming[schid].append({groupId, name});
}

void QueryController::onGroupsDone(quint64 schid)
{
    stopWaiting(schid);
    m_groups[schid] = mergeGroupsByName(m_incoming.take(schid));
    emit groupsChanged(schid);
}

void QueryController::onGroupsRequested(quint64 schid)
{
    stopWaiting(schid);
    // A timer of our own: one of QTimer::singleShot() would wake up after the plugin was unloaded.
    QTimer*& timer = m_waiting[schid];
    if (!timer) {
        timer = new QTimer(this);
        timer->setSingleShot(true);
        connect(timer, &QTimer::timeout, this, [schid] { gf_groups_late(schid); });
    }
    timer->start(kPatienceMs);
    emit groupsChanged(schid);
}

void QueryController::onGroupsFailed(quint64 schid, int problem)
{
    stopWaiting(schid);
    m_problem.insert(schid, problem);
    emit groupsChanged(schid);
}

void QueryController::stopWaiting(quint64 schid)
{
    if (QTimer* timer = m_waiting.value(schid))
        timer->stop();
    m_problem.remove(schid);
}

void QueryController::onConnectStatus(quint64 schid, int status)
{
    if (status == STATUS_DISCONNECTED || status == STATUS_CONNECTING) {
        // A (re)connected tab may be a different server: forget the old list. The new one can come before the
        // connection is complete; plugin.c also requests it on STATUS_CONNECTION_ESTABLISHED, and its events reach us too.
        m_groups.remove(schid);
        m_incoming.remove(schid);
    }
    if (status == STATUS_DISCONNECTED || status == STATUS_CONNECTION_ESTABLISHED) {
        stopWaiting(schid);
        emit serversChanged();
        emit groupsChanged(schid);
    }
}

void QueryController::ensureGroups(quint64 schid)
{
    if (!m_problem.contains(schid))
        askGroups(schid);
}

void QueryController::askGroups(quint64 schid)
{
    if (schid && !hasGroups(schid))
        gf_groups_request(schid);
}

QString QueryController::noGroupsText(quint64 schid) const
{
    switch (groupsProblem(schid)) {
        case GF_LIST_REFUSED:
            return QString::fromUtf8(GF_LIST_REFUSED_TEXT " Group IDs work in the chat: /findgroup 62 or /findgroup alarm set 62");
        case GF_LIST_LATE:
            return QString::fromUtf8(GF_LIST_LATE_TEXT);
        default:
            return QString::fromUtf8("Loading groups…");
    }
}

QVector<OnlineMatch> QueryController::matching(quint64 schid, const QVector<GroupInfo>& required, bool any) const
{
    QVector<OnlineMatch> out;
    if (required.isEmpty())
        return out;
    QVector<QVector<quint64>> ids;
    for (const GroupInfo& g : required)
        ids << g.ids;
    QHash<quint64, QString> channelNames;
    for (const ts3::ClientEntry& c : ts3::clients(schid)) {
        if (!clientMatches(parseGroupCsv(c.groupsCsv), ids, any))
            continue;
        if (!channelNames.contains(c.channelId))
            channelNames.insert(c.channelId, ts3::channelName(schid, c.channelId));
        out << OnlineMatch{c, channelNames.value(c.channelId)};
    }
    std::sort(out.begin(), out.end(), [](const OnlineMatch& a, const OnlineMatch& b) {
        return a.client.nickname.compare(b.client.nickname, Qt::CaseInsensitive) < 0;
    });
    return out;
}

// In the server's tab and in the one the user is looking at, like the results of meetings.
void QueryController::report(quint64 schid, const QString& serverName, const QString& text)
{
    ts3::print(schid, kTag + text);
    const quint64 cur = ts3::currentServer();
    if (cur != schid)
        ts3::print(cur, kTag + serverName + QString::fromUtf8(": ") + text);
}

void QueryController::joinUser(quint64 schid, const ts3::ClientEntry& person)
{
    const auto tab = ts3::serverTab(schid);
    if (!tab) {
        ts3::print(ts3::currentServer(), kTag + QString::fromUtf8("You are not connected to this server any more."));
        return;
    }
    const quint64 channel = ts3::channelOf(schid, person);
    if (!channel) {
        report(schid, tab->name, (ts3::hasUnsubscribedChannels(schid) ? QString::fromUtf8("%1 is not online any more, or is in a channel you are not subscribed to.")
                                                                      : QString::fromUtf8("%1 is not online any more.")).arg(person.nickname));
        return;
    }
    const QString name = ts3::channelName(schid, channel);
    if (channel == ts3::ownChannel(schid)) {
        report(schid, tab->name, QString::fromUtf8("You are already in %1.").arg(name));
        return;
    }
    QByteArray rc;
    if (!ts3::moveSelf(schid, channel, ts3::channelPassword(schid, channel), &rc)) {
        report(schid, tab->name, QString::fromUtf8("Could not move you to %1.").arg(name));
        return;
    }
    if (!rc.isEmpty()) {
        QMutexLocker lock(&m_rcMutex);
        m_returnCodes.insert(rc, MoveRequest{tab->name, name});
    }
    report(schid, tab->name, QString::fromUtf8("Moving you to %1.").arg(name));
}

bool QueryController::onServerError(quint64 schid, const QString& message, unsigned int error, const QByteArray& returnCode)
{
    MoveRequest move;
    {
        QMutexLocker lock(&m_rcMutex);
        if (!m_returnCodes.contains(returnCode))
            return false;
        move = m_returnCodes.take(returnCode);
    }
    if (error != ERROR_ok)
        postTo(this, [schid, move, message](QueryController* c) {
            c->report(schid, move.serverName, QString::fromUtf8("Could not move you to %1: %2").arg(move.channelName, message));
        });
    return true;
}

void QueryController::openFinder()
{
    if (!m_finder) {
        auto* w = new FinderWindow(this, dialogParent());
        m_windows.own(w);
        m_finder = w;
    }
    m_finder->showServer(ts3::currentServer());
    askGroups(m_finder->schid());  // the last answer may be out of date
    showInFront(m_finder);
}

void QueryController::openAlarm(quint64 schid, const QVector<GroupInfo>* preset, bool any)
{
    if (!m_alarm || !m_alarm->isVisible()) {  // an open window is used again: it may hold unsaved changes
        // Not a child of Find Users: closing that window must not take this one (and its edits) with it.
        auto* w = new AlarmWindow(this, dialogParent());
        m_windows.own(w);
        m_alarm = w;
    }
    m_alarm->showServer(schid ? schid : ts3::currentServer(), preset, any);
    askGroups(m_alarm->schid());
    showInFront(m_alarm);
}

} // namespace gf
