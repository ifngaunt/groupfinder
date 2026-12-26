#pragma once
// Owns the meeting list, the 1-second scheduler tick, all windows and every TS3 action the
// scheduler takes. Lives on Qt's GUI thread; gf_meetings.cpp queues calls onto it.
#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QList>
#include <QMultiHash>
#include <QMutex>
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <QVector>

#include "common/ts3api.h"
#include "common/windowutil.h"
#include "meetings/firing.h"
#include "meetings/meeting.h"
#include "meetings/retry.h"

class QWidget;

namespace gf {

class MeetingController : public QObject {
    Q_OBJECT
public:
    MeetingController(QString iniPath, QString soundPath, QObject* parent = nullptr);
    ~MeetingController() override;  // closes every window this controller opened

    void start();  // load meetings, compute next occurrences, start the tick

    const QVector<Meeting>& meetings() const { return m_meetings; }
    bool unread() const { return m_unreadSince.isValid(); }  // the file could not be read yet: meetings() lacks what is in it
    Occurrence occurrence(const QString& id) const { return m_occ.value(id); }  // the next start
    void upsertMeeting(const Meeting& m);
    void removeMeeting(const QString& id);

    void executeNow(const QString& id);  // move/connect right away (doesn't change the schedule)
    void joinNextNow();                   // hotkey: the meeting that has just begun, else the enabled one starting soonest
    void cancelPending();                 // hotkey: skip occurrences being warned about or starting within 10 min, stop retrying
    void skipNext(const QString& id, bool skip);  // the next start; saved with the meeting

    void openScheduler();
    void addMeetingForChannel(quint64 schid, quint64 channelId);  // right-click channel -> pre-filled dialog
    void addMeetingFromCurrentTab();                               // "Add…" button: current tab + own channel
    void editMeeting(const QString& id);

    void onConnectStatus(quint64 schid, int status, unsigned int error);
    // Thread-safe: called from TS3's callback thread.
    bool onServerError(quint64 schid, const QString& message, unsigned int error, const QByteArray& returnCode);

signals:
    void meetingsChanged();

private:
    struct Attempt {  // a connection being made for a meeting
        QString   id;
        QDateTime startUtc;     // the start it is for, early or on time; invalid = none
        int       retries = 0;  // automatic attempts for that start so far
        bool      moving  = false;  // there was a connection, but it was lost before the server answered the move
        QDateTime activeUtc;        // when the tab was last seen connecting, or was opened
    };
    struct MoveRequest {  // a move the server has not answered yet
        QString   id, serverName, channelName;
        QDateTime startUtc;  // as above
        quint64   schid = 0, channelId = 0;
        bool      arrived = false;  // we are in the channel, whatever the answer
    };
    struct WaitingRetry {
        Retry   retry;
        quint64 failedTab = 0;
    };

    void tick();
    void noteArrivals();
    void endSilentAttempts(const QDateTime& nowUtc);
    void retryFailedStarts(const QDateTime& nowUtc);
    void execute(const Meeting& m, const QDateTime& startUtc, int retries = 0);
    void connectFailed(quint64 schid, const Attempt& a, unsigned int error);
    QList<Attempt> takeLostMoves(quint64 schid);
    void moveInto(quint64 schid, const Meeting& m, const QDateTime& startUtc, bool afterConnect);
    bool setJoined(const QString& id, const QDateTime& startUtc, bool joined);
    bool isConnecting(const QString& id) const;
    bool isMoving(const QString& id) const;  // the server has not answered yet
    QDateTime attemptStart(const QString& id) const;  // the start being connected or moved for, now or in a new attempt; invalid = none
    void stopRetrying(const QString& id);  // the user decided otherwise, or it cannot work
    void setSkipped(Meeting& m, bool skip);  // the next start; the caller saves
    void renewServer(const ts3::ServerTab& tab);
    void report(quint64 schid, const QString& serverName, const QString& text);
    void recompute(const QString& id, const QDateTime& afterUtc);
    bool load();
    void save();
    void checkSaved(bool ok);  // tells the user if his changes did not reach the file
    void saveSkips(const QStringList& ids);
    void showWarning(const Meeting& m);
    void closeWarning(const QString& id);
    void openMeetingDialog(const Meeting& m, bool isNew);
    Meeting newMeetingFor(quint64 schid, quint64 channelId) const;
    const Meeting* find(const QString& id) const;

    QString                            m_iniPath, m_soundPath;
    QVector<Meeting>                   m_meetings;
    QDateTime                          m_unreadSince;     // the file could not be read yet; invalid = it has been
    QHash<QString, Occurrence>         m_occ;             // meeting id -> next occurrence state
    QTimer                             m_timer{this};
    QMultiHash<quint64, Attempt>       m_pendingConnect;  // new connection handler -> what it is for
    QHash<QString, WaitingRetry>       m_retries;         // meeting id -> next attempt after a failed connection
    mutable QMutex                     m_rcMutex;
    QHash<QByteArray, MoveRequest>     m_returnCodes;
    QPointer<QWidget>                  m_window;
    QPointer<QWidget>                  m_dialog;
    QHash<QString, QPointer<QWidget>>  m_popups;          // meeting id -> warning pop-up
    WindowOwner                        m_windows;         // every window we create
};

} // namespace gf
