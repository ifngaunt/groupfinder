#pragma once
// Owns the Find Users and Connect Alarm windows and each server's group list (built from TS3's
// server-group-list events). Lives on Qt's GUI thread; src/query/gf_query.cpp queues calls onto it.
#include <QHash>
#include <QMutex>
#include <QObject>
#include <QPointer>
#include <QVector>

#include "common/ts3api.h"
#include "common/windowutil.h"
#include "query/groupquery.h"

class QTimer;

namespace gf {

class AlarmWindow;
class FinderWindow;

struct OnlineMatch {
    ts3::ClientEntry client;
    QString          channel;
};

class QueryController : public QObject {
    Q_OBJECT
public:
    explicit QueryController(QObject* parent = nullptr);
    ~QueryController() override;

    // From TS3 (via the bridge): group list events and connection changes.
    void onGroup(quint64 schid, quint64 groupId, const QString& name);
    void onGroupsDone(quint64 schid);
    void onGroupsRequested(quint64 schid);
    void onGroupsFailed(quint64 schid, int problem);
    void onConnectStatus(quint64 schid, int status);
    // Called on the TS3 callback thread; true if returnCode belongs to one of our moves.
    bool onServerError(quint64 schid, const QString& message, unsigned int error, const QByteArray& returnCode);

    bool               hasGroups(quint64 schid) const { return m_groups.contains(schid); }
    QVector<GroupInfo> groups(quint64 schid) const { return m_groups.value(schid); }
    int                groupsProblem(quint64 schid) const { return m_problem.value(schid); }  // GF_LIST_*, 0 = none known
    QString            noGroupsText(quint64 schid) const;  // what to show instead of the list
    void               ensureGroups(quint64 schid);  // asks for the list if we don't have it and know no reason why
    void               askGroups(quint64 schid);     // asks again, whatever happened before
    // Online users who are in every one of `required`, or with `any` in one of them (each GroupInfo = any of its IDs).
    QVector<OnlineMatch> matching(quint64 schid, const QVector<GroupInfo>& required, bool any) const;

    // Moves the user into that person's channel; the result is printed in the server's tab.
    void joinUser(quint64 schid, const ts3::ClientEntry& person);

    void openFinder();  // on the server of TS3's current tab, also if the window is already open
    void openAlarm(quint64 schid, const QVector<GroupInfo>* preset = nullptr, bool any = false);

signals:
    void serversChanged();  // a tab was connected or disconnected
    void groupsChanged(quint64 schid);

private:
    struct MoveRequest {
        QString serverName, channelName;
    };
    void stopWaiting(quint64 schid);
    void report(quint64 schid, const QString& serverName, const QString& text);

    QHash<quint64, QVector<QPair<quint64, QString>>> m_incoming;
    QHash<quint64, QVector<GroupInfo>>               m_groups;
    QHash<quint64, QTimer*>                          m_waiting;  // running while a requested list is due
    QHash<quint64, int>                              m_problem;
    QMutex                                           m_rcMutex;
    QHash<QByteArray, MoveRequest>                   m_returnCodes;
    QPointer<FinderWindow>                           m_finder;
    QPointer<AlarmWindow>                            m_alarm;
    WindowOwner                                      m_windows;
};

} // namespace gf
