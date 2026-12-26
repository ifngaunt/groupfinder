#pragma once
// Add / edit one meeting: where (server, channel), when (date, time, zone, repeat), what happens at start.
#include <QDialog>
#include <QVector>

#include "meetings/meeting.h"
#include "common/ts3api.h"

class QCheckBox;
class QComboBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QSpinBox;
class QTimeEdit;

namespace gf {

class MeetingDialog : public QDialog {
    Q_OBJECT
public:
    MeetingDialog(const Meeting& initial, bool isNew, QWidget* parent = nullptr);
    Meeting result() const;
    void    renewServer(const ts3::ServerTab& t);  // it has been connected while the dialog is open
    void    setSkipped(const QDateTime& startUtc);

private:
    void fillServers();
    void onServerChanged();
    bool isInitialServer(const ts3::ServerTab& t) const;
    void onChannelChanged();
    void onRepeatChanged();
    void onDateChanged();
    void fillMonthly();
    quint8 tickedDays() const;
    bool onlyDateDayTicked() const;
    void updatePreview();
    Schedule currentSchedule() const;

    Meeting                m_initial;
    QVector<ts3::ServerTab> m_tabs;
    int           m_storedRow = -1;  // row of m_initial's channel, -1 if another server is picked
    QString       m_filledName, m_filledPw, m_filledNickname;  // last text put in for the user; anything else is his own
    QLineEdit*    m_name      = nullptr;
    QComboBox*    m_server    = nullptr;
    QComboBox*    m_channel   = nullptr;
    QLineEdit*    m_channelPw = nullptr;
    QLineEdit*    m_nickname  = nullptr;
    QDateEdit*    m_date      = nullptr;
    QTimeEdit*    m_time      = nullptr;
    QComboBox*    m_zone      = nullptr;
    QComboBox*    m_repeat    = nullptr;
    QSpinBox*     m_interval  = nullptr;
    QLabel*       m_unit      = nullptr;
    QComboBox*    m_monthly   = nullptr;
    MonthlyOn     m_monthlyOn = MonthlyOn::Day;  // the kind the user chose, also while the date does not have it
    QWidget*      m_everyRow  = nullptr;
    QWidget*      m_daysRow   = nullptr;
    QCheckBox*    m_days[7]   = {};
    bool          m_dayFollowsDate = false;  // until the user picks other days
    QRadioButton* m_moveRadio = nullptr;
    QRadioButton* m_warnRadio = nullptr;
    QSpinBox*     m_warn      = nullptr;
    QCheckBox*    m_enabled   = nullptr;
    QLabel*       m_preview   = nullptr;
    QPushButton*  m_save      = nullptr;
};

} // namespace gf
