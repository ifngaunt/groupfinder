#include "meetings/meetingdialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QTimeEdit>
#include <QTimeZone>
#include <QVBoxLayout>
#include <algorithm>

namespace gf {

namespace {
constexpr int kPathRole = Qt::UserRole + 1;

// "Europe/Berlin (UTC+01:00)" for every zone Qt knows; built once per session.
const QVector<QPair<QByteArray, QString>>& zoneList()
{
    static QVector<QPair<QByteArray, QString>> zones;
    if (zones.isEmpty()) {
        const QDateTime now = QDateTime::currentDateTimeUtc();
        QList<QByteArray> ids = QTimeZone::availableTimeZoneIds();
        std::sort(ids.begin(), ids.end());
        for (const QByteArray& id : ids) {
            const int off = QTimeZone(id).offsetFromUtc(now);
            const QString sign = off < 0 ? QString::fromUtf8("-") : QString::fromUtf8("+");
            zones.append({id, QString::fromUtf8("%1  (UTC%2%3:%4)")
                                  .arg(QString::fromUtf8(id), sign)
                                  .arg(qAbs(off) / 3600, 2, 10, QLatin1Char('0'))
                                  .arg((qAbs(off) % 3600) / 60, 2, 10, QLatin1Char('0'))});
        }
    }
    return zones;
}

QString relative(qint64 secs)
{
    if (secs < 90)
        return QString::fromUtf8("in %1 s").arg(secs);
    if (secs < 90 * 60)
        return QString::fromUtf8("in %1 min").arg(secs / 60);
    if (secs < 36 * 3600)
        return QString::fromUtf8("in %1 h").arg((secs + 1800) / 3600);
    return QString::fromUtf8("in %1 days").arg((secs + 43200) / 86400);
}

// Fills a field that belongs to the picked server or channel, unless the user has changed it.
void prefill(QLineEdit* edit, QString& filled, const QString& text)
{
    if (edit->text() != filled)
        return;
    edit->setText(text);
    filled = edit->text();
}
} // namespace

MeetingDialog::MeetingDialog(const Meeting& initial, bool isNew, QWidget* parent) : QDialog(parent), m_initial(initial)
{
    setObjectName(QString::fromUtf8("gfMeetingDialog"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(isNew ? QString::fromUtf8("Add meeting") : QString::fromUtf8("Edit meeting"));

    // ---- Where
    m_name = new QLineEdit(initial.name, this);
    m_name->setObjectName(QString::fromUtf8("gfNameEdit"));
    m_name->setPlaceholderText(QString::fromUtf8("e.g. Weekly op"));
    m_server = new QComboBox(this);
    m_server->setObjectName(QString::fromUtf8("gfServerCombo"));
    m_channel = new QComboBox(this);
    m_channel->setObjectName(QString::fromUtf8("gfChannelCombo"));
    m_channel->setMinimumContentsLength(28);
    m_channelPw = new QLineEdit(initial.channelPassword, this);
    m_channelPw->setObjectName(QString::fromUtf8("gfChannelPwEdit"));
    m_channelPw->setEchoMode(QLineEdit::Password);
    m_channelPw->setPlaceholderText(QString::fromUtf8("only if the channel has one"));
    m_nickname = new QLineEdit(initial.nickname, this);
    m_nickname->setObjectName(QString::fromUtf8("gfNicknameEdit"));
    m_nickname->setPlaceholderText(QString::fromUtf8("used when a new connection is opened"));

    auto* where = new QGroupBox(QString::fromUtf8("Where"), this);
    auto* whereForm = new QFormLayout(where);
    whereForm->addRow(QString::fromUtf8("Name"), m_name);
    whereForm->addRow(QString::fromUtf8("Server"), m_server);
    whereForm->addRow(QString::fromUtf8("Channel"), m_channel);
    whereForm->addRow(QString::fromUtf8("Channel password"), m_channelPw);
    whereForm->addRow(QString::fromUtf8("Nickname"), m_nickname);

    // ---- When
    const Schedule& s = initial.schedule;
    m_date = new QDateEdit(s.startDate.isValid() ? s.startDate : QDate::currentDate(), this);
    m_date->setObjectName(QString::fromUtf8("gfDateEdit"));
    m_date->setCalendarPopup(true);
    m_date->setDisplayFormat(QString::fromUtf8("ddd dd MMM yyyy"));
    m_time = new QTimeEdit(s.time.isValid() ? s.time : QTime(20, 0), this);
    m_time->setObjectName(QString::fromUtf8("gfTimeEdit"));
    m_time->setDisplayFormat(QString::fromUtf8("HH:mm"));
    m_zone = new QComboBox(this);
    m_zone->setObjectName(QString::fromUtf8("gfZoneCombo"));
    for (const auto& z : zoneList())
        m_zone->addItem(z.second, z.first);
    // Show the zone the meeting actually runs in: unknown ids run on the system zone (see scheduleZone),
    // valid ids Qt didn't list are added. Never fall back to the first list entry.
    const QByteArray zoneId = scheduleZone(s).id();
    int zoneIndex = m_zone->findData(zoneId);
    if (zoneIndex < 0) {
        m_zone->insertItem(0, QString::fromUtf8(zoneId), zoneId);
        zoneIndex = 0;
    }
    m_zone->setCurrentIndex(zoneIndex);

    m_repeat = new QComboBox(this);
    m_repeat->setObjectName(QString::fromUtf8("gfRepeatCombo"));
    m_repeat->addItem(QString::fromUtf8("Once"), int(Repeat::Once));
    m_repeat->addItem(QString::fromUtf8("Daily"), int(Repeat::Daily));
    m_repeat->addItem(QString::fromUtf8("Weekly"), int(Repeat::Weekly));
    m_repeat->addItem(QString::fromUtf8("Monthly"), int(Repeat::Monthly));
    m_repeat->setCurrentIndex(m_repeat->findData(int(s.repeat)));

    m_interval = new QSpinBox(this);
    m_interval->setObjectName(QString::fromUtf8("gfIntervalSpin"));
    m_interval->setRange(1, 52);
    m_interval->setValue(std::max(1, s.interval));
    m_unit = new QLabel(this);
    m_monthly = new QComboBox(this);
    m_monthly->setObjectName(QString::fromUtf8("gfMonthlyCombo"));
    m_monthly->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    m_monthlyOn = s.monthlyOn;
    fillMonthly();
    m_everyRow = new QWidget(this);
    auto* everyLayout = new QHBoxLayout(m_everyRow);
    everyLayout->setContentsMargins(0, 0, 0, 0);
    everyLayout->addWidget(new QLabel(QString::fromUtf8("every"), m_everyRow));
    everyLayout->addWidget(m_interval);
    everyLayout->addWidget(m_unit);
    everyLayout->addWidget(m_monthly);
    everyLayout->addStretch(1);

    m_daysRow = new QWidget(this);
    auto* daysLayout = new QHBoxLayout(m_daysRow);
    daysLayout->setContentsMargins(0, 0, 0, 0);
    // A single day stored with a meeting that isn't weekly is the prefilled one, which was never shown: ignore it.
    const bool ignoreDays = s.repeat != Repeat::Weekly && !(s.weekdays & (s.weekdays - 1));
    for (int i = 0; i < 7; ++i) {
        m_days[i] = new QCheckBox(QLocale::system().dayName(i + 1, QLocale::ShortFormat), m_daysRow);
        m_days[i]->setObjectName(QString::fromUtf8("gfDay%1").arg(i + 1));
        m_days[i]->setChecked(!ignoreDays && (s.weekdays & (1u << i)));
        daysLayout->addWidget(m_days[i]);
    }
    daysLayout->addStretch(1);
    m_dayFollowsDate = onlyDateDayTicked();

    auto* dateTime = new QHBoxLayout;
    dateTime->addWidget(m_date, 1);
    dateTime->addWidget(m_time);
    auto* repeatRow = new QHBoxLayout;
    repeatRow->addWidget(m_repeat);
    repeatRow->addWidget(m_everyRow, 1);

    auto* when = new QGroupBox(QString::fromUtf8("When"), this);
    auto* whenForm = new QFormLayout(when);
    whenForm->addRow(QString::fromUtf8("Starts"), dateTime);
    whenForm->addRow(QString::fromUtf8("Time zone"), m_zone);
    whenForm->addRow(QString::fromUtf8("Repeat"), repeatRow);
    whenForm->addRow(QString(), m_daysRow);

    // ---- At start
    m_moveRadio = new QRadioButton(QString::fromUtf8("Move me into the channel automatically"), this);
    m_moveRadio->setObjectName(QString::fromUtf8("gfMoveRadio"));
    m_warnRadio = new QRadioButton(QString::fromUtf8("Warn me first, then move me unless I cancel"), this);
    m_warnRadio->setObjectName(QString::fromUtf8("gfWarnRadio"));
    m_warn = new QSpinBox(this);
    m_warn->setObjectName(QString::fromUtf8("gfWarnSpin"));
    m_warn->setRange(1, 60);
    m_warn->setValue(initial.warnMinutes);
    m_warn->setSuffix(QString::fromUtf8(" min before"));
    (initial.action == Action::WarnThenMove ? m_warnRadio : m_moveRadio)->setChecked(true);
    auto* warnRow = new QHBoxLayout;
    warnRow->addWidget(m_warnRadio);
    warnRow->addWidget(m_warn);
    warnRow->addStretch(1);
    m_enabled = new QCheckBox(QString::fromUtf8("Enabled"), this);
    m_enabled->setObjectName(QString::fromUtf8("gfEnabledCheck"));
    m_enabled->setChecked(initial.enabled);

    auto* atStart = new QGroupBox(QString::fromUtf8("At start"), this);
    auto* atStartLayout = new QVBoxLayout(atStart);
    atStartLayout->addWidget(m_moveRadio);
    atStartLayout->addLayout(warnRow);
    atStartLayout->addWidget(m_enabled);

    // ---- Preview + buttons
    m_preview = new QLabel(this);
    m_preview->setObjectName(QString::fromUtf8("gfPreviewLabel"));
    m_preview->setWordWrap(true);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    m_save = buttons->button(QDialogButtonBox::Save);
    m_save->setObjectName(QString::fromUtf8("gfSaveButton"));
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    auto* layout = new QVBoxLayout(this);
    layout->addWidget(where);
    layout->addWidget(when);
    layout->addWidget(atStart);
    layout->addWidget(m_preview);
    layout->addWidget(buttons);

    // ---- Behaviour
    connect(m_server, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MeetingDialog::onServerChanged);
    connect(m_channel, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MeetingDialog::onChannelChanged);
    connect(m_repeat, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MeetingDialog::onRepeatChanged);
    connect(m_name, &QLineEdit::textChanged, this, &MeetingDialog::updatePreview);
    connect(m_date, &QDateEdit::dateChanged, this, &MeetingDialog::onDateChanged);
    connect(m_time, &QTimeEdit::timeChanged, this, &MeetingDialog::updatePreview);
    connect(m_zone, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MeetingDialog::updatePreview);
    connect(m_interval, QOverload<int>::of(&QSpinBox::valueChanged), this, &MeetingDialog::onRepeatChanged);
    connect(m_monthly, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this] {
        m_monthlyOn = MonthlyOn(m_monthly->currentData().toInt());
        updatePreview();
    });
    for (QCheckBox* d : m_days) {
        connect(d, &QCheckBox::toggled, this, &MeetingDialog::updatePreview);
        connect(d, &QCheckBox::toggled, this, [this] { m_dayFollowsDate = onlyDateDayTicked(); });
    }
    connect(m_warnRadio, &QRadioButton::toggled, m_warn, &QWidget::setEnabled);
    connect(m_enabled, &QCheckBox::toggled, this, &MeetingDialog::updatePreview);
    m_warn->setEnabled(m_warnRadio->isChecked());

    m_filledName     = suggestedName(initial);
    m_filledPw       = initial.channelPassword;
    m_filledNickname = initial.nickname;
    fillServers();
    onRepeatChanged();
    m_name->setFocus();
    m_name->selectAll();
}

bool MeetingDialog::isInitialServer(const ts3::ServerTab& t) const
{
    return !m_initial.serverUid.isEmpty() ? t.uid == m_initial.serverUid
                                          : (t.host.compare(m_initial.host, Qt::CaseInsensitive) == 0 && t.port == m_initial.port);
}

void MeetingDialog::fillServers()
{
    m_tabs = ts3::connectedServers();
    QSignalBlocker block(m_server);
    m_server->clear();
    int select = -1;
    for (int i = 0; i < m_tabs.size(); ++i) {
        const auto& t = m_tabs[i];
        m_server->addItem(QString::fromUtf8("%1  (%2:%3)").arg(t.name, t.host).arg(t.port), i);
        if (isInitialServer(t) && select < 0)
            select = i;
    }
    if (select < 0 && (!m_initial.serverUid.isEmpty() || !m_initial.host.isEmpty())) {
        m_server->insertItem(0, QString::fromUtf8("%1  (%2:%3) — not connected").arg(m_initial.serverName, m_initial.host).arg(m_initial.port), -1);
        select = 0;
    }
    m_server->setCurrentIndex(std::max(0, select));
    block.unblock();
    onServerChanged();
}

void MeetingDialog::onServerChanged()
{
    QSignalBlocker block(m_channel);
    m_channel->clear();
    m_storedRow = -1;
    const int tab = m_server->currentData().toInt();
    QString nickname = m_initial.nickname;
    if (m_server->currentIndex() < 0) {
        // nothing connected and nothing saved
    } else if (tab < 0) {  // saved server that isn't connected: keep the stored channel
        m_channel->addItem(m_initial.channelPath.isEmpty() ? channelDisplayName(m_initial) : m_initial.channelPath,
                           QVariant::fromValue<qulonglong>(m_initial.channelId));
        m_channel->setItemData(0, m_initial.channelPath, kPathRole);
        m_storedRow = 0;
    } else {
        const bool    initial = isInitialServer(m_tabs[tab]);  // channel ids and paths mean nothing on another server
        const quint64 schid = m_tabs[tab].schid;
        const quint64 own   = ts3::ownChannel(schid);
        int byId = -1, byPath = -1, byOwn = -1;
        for (const auto& c : ts3::channels(schid)) {
            m_channel->addItem(QString(c.depth * 4, QLatin1Char(' ')) + c.name, QVariant::fromValue<qulonglong>(c.id));
            const int row = m_channel->count() - 1;
            m_channel->setItemData(row, c.path, kPathRole);
            if (initial && c.id == m_initial.channelId)
                byId = row;
            if (initial && !m_initial.channelPath.isEmpty() && c.path == m_initial.channelPath)
                byPath = row;
            if (c.id == own)
                byOwn = row;
        }
        const bool stored = m_initial.channelId || !m_initial.channelPath.isEmpty();
        if (byPath < 0 && byId < 0 && stored && initial) {
            // The meeting's channel is gone: keep it until the user picks another one.
            m_channel->insertItem(0, QString::fromUtf8("%1 — not found").arg(m_initial.channelPath.isEmpty() ? channelDisplayName(m_initial) : m_initial.channelPath),
                                  QVariant::fromValue<qulonglong>(m_initial.channelId));
            m_channel->setItemData(0, m_initial.channelPath, kPathRole);
            byPath = 0;
        }
        m_storedRow = byPath >= 0 ? byPath : byId;
        m_channel->setCurrentIndex(m_storedRow >= 0 ? m_storedRow : byOwn >= 0 ? byOwn : 0);
        if (!initial || nickname.isEmpty())
            nickname = m_tabs[tab].nickname;
    }
    block.unblock();
    if (m_nickname->text().isEmpty())
        m_filledNickname.clear();  // an empty field is filled again
    prefill(m_nickname, m_filledNickname, nickname);
    onChannelChanged();
}

void MeetingDialog::onChannelChanged()
{
    const int tab = m_server->currentData().toInt();
    const int row = m_channel->currentIndex();
    QString password;
    if (row >= 0 && row == m_storedRow)
        password = m_initial.channelPassword;
    if (row >= 0 && password.isEmpty() && tab >= 0 && tab < m_tabs.size())
        password = ts3::channelPassword(m_tabs[tab].schid, m_channel->currentData().toULongLong());
    if (m_channelPw->text().isEmpty())
        m_filledPw.clear();  // an empty field is filled again
    prefill(m_channelPw, m_filledPw, password);
    prefill(m_name, m_filledName, suggestedName(result()));
    updatePreview();
}

void MeetingDialog::onRepeatChanged()
{
    const auto r = Repeat(m_repeat->currentData().toInt());
    const bool plural = m_interval->value() > 1;
    m_everyRow->setVisible(r != Repeat::Once);
    m_daysRow->setVisible(r == Repeat::Weekly);
    m_monthly->setVisible(r == Repeat::Monthly);
    m_unit->setText(r == Repeat::Daily ? (plural ? QString::fromUtf8("days") : QString::fromUtf8("day"))
                    : r == Repeat::Weekly ? (plural ? QString::fromUtf8("weeks") : QString::fromUtf8("week"))
                                          : (plural ? QString::fromUtf8("months") : QString::fromUtf8("month")));
    if (r == Repeat::Weekly && !tickedDays())
        m_days[m_date->date().dayOfWeek() - 1]->setChecked(true);
    updatePreview();
}

void MeetingDialog::onDateChanged()
{
    if (m_dayFollowsDate)
        for (int i = 0; i < 7; ++i) {
            QSignalBlocker block(m_days[i]);  // not a choice by the user
            m_days[i]->setChecked(i == m_date->date().dayOfWeek() - 1);
        }
    fillMonthly();
    updatePreview();
}

// Offers what fits the picked date. The user's choice stays the same kind and follows the date.
void MeetingDialog::fillMonthly()
{
    const QDate date = m_date->date();
    QSignalBlocker block(m_monthly);  // not a choice by the user
    m_monthly->clear();
    for (MonthlyOn on : monthlyChoices(date))
        m_monthly->addItem(describeMonthlyOn(date, on), int(on));
    const int same = m_monthly->findData(int(m_monthlyOn));
    m_monthly->setCurrentIndex(same >= 0 ? same : 1);  // the other weekday: the fifth Friday is only the last one, day 23 only the fourth
}

quint8 MeetingDialog::tickedDays() const
{
    quint8 days = 0;
    for (int i = 0; i < 7; ++i)
        if (m_days[i]->isChecked())
            days |= quint8(1u << i);
    return days;
}

bool MeetingDialog::onlyDateDayTicked() const { return tickedDays() == quint8(1u << (m_date->date().dayOfWeek() - 1)); }

Schedule MeetingDialog::currentSchedule() const
{
    Schedule s;
    s.startDate  = m_date->date();
    s.time       = m_time->time();
    s.timeZoneId = m_zone->currentData().toByteArray();
    s.repeat     = Repeat(m_repeat->currentData().toInt());
    s.interval   = m_interval->value();
    s.weekdays   = tickedDays();
    s.monthlyOn  = MonthlyOn(m_monthly->currentData().toInt());
    return s;
}

void MeetingDialog::updatePreview()
{
    const Schedule s = currentSchedule();
    QString text;
    bool ok = isValid(s);
    if (!ok) {
        text = s.repeat == Repeat::Weekly ? QString::fromUtf8("Pick at least one weekday.") : QString::fromUtf8("The date or time is incomplete.");
    } else {
        const QDateTime now  = QDateTime::currentDateTimeUtc();
        QDateTime       next = nextOccurrence(s, now);
        QString         skips;
        if (next.isValid() && next == m_initial.skippedUtc) {  // saving keeps the skip
            skips = QString::fromUtf8("%1 is skipped").arg(QLocale::system().toString(next.toLocalTime(), QString::fromUtf8("ddd d MMM")));
            next  = nextOccurrence(s, next);
        }
        if (!next.isValid()) {
            text = (skips.isEmpty() ? QString::fromUtf8("This date is in the past") : skips) + QString::fromUtf8(" — the meeting will not run.");
        } else {
            const QDateTime local = next.toLocalTime();
            text = QString::fromUtf8("Next: <b>%1</b> your time (%2)")
                       .arg(QLocale::system().toString(local, QString::fromUtf8("dddd d MMM yyyy, HH:mm")), relative(now.secsTo(next)));
            if (scheduleZone(s) != QTimeZone::systemTimeZone())
                text += QString::fromUtf8(" — %1 in %2").arg(next.toTimeZone(scheduleZone(s)).toString(QString::fromUtf8("HH:mm")),
                                                             QString::fromUtf8(s.timeZoneId));
            if (!skips.isEmpty())
                text += QString::fromUtf8("<br>%1.").arg(skips);
        }
    }
    if (!m_enabled->isChecked())
        text += QString::fromUtf8("<br><i>Disabled — it won't run until you enable it.</i>");
    m_preview->setText(text);

    const bool haveChannel = m_channel->currentIndex() >= 0;
    m_save->setEnabled(ok && haveChannel && !m_name->text().trimmed().isEmpty());
}

void MeetingDialog::renewServer(const ts3::ServerTab& t)
{
    if (t.uid.isEmpty() || t.host.isEmpty())
        return;
    gf::renewServer(m_initial, t.uid, t.name, t.host, t.port, t.password);
    for (ts3::ServerTab& tab : m_tabs)
        if (tab.uid == t.uid) {
            const QString password = t.password.isEmpty() ? tab.password : t.password;
            tab          = t;
            tab.password = password;
        }
}

void MeetingDialog::setSkipped(const QDateTime& startUtc)
{
    m_initial.skippedUtc = startUtc;
    updatePreview();
}

Meeting MeetingDialog::result() const
{
    Meeting m = m_initial;
    m.name    = m_name->text().trimmed();
    const int tab = m_server->currentData().toInt();
    if (tab >= 0 && tab < m_tabs.size()) {
        const auto& t   = m_tabs[tab];
        const bool same = t.uid == m_initial.serverUid;
        m.serverName     = t.name;
        m.serverUid      = t.uid;
        m.host           = t.host;
        m.port           = t.port;
        m.serverPassword = !t.password.isEmpty() ? t.password : same ? m_initial.serverPassword : QString();
    }
    if (m_channel->currentIndex() >= 0) {
        m.channelId   = m_channel->currentData().toULongLong();
        m.channelPath = m_channel->currentData(kPathRole).toString();
    }
    m.channelPassword = m_channelPw->text();
    m.nickname        = m_nickname->text().trimmed();
    m.schedule        = currentSchedule();
    m.action          = m_warnRadio->isChecked() ? Action::WarnThenMove : Action::MoveAtStart;
    m.warnMinutes     = m_warn->value();
    m.enabled         = m_enabled->isChecked();
    return m;
}

} // namespace gf
