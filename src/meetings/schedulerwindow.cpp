#include "meetings/schedulerwindow.h"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QTimeZone>
#include <QVBoxLayout>

#include "meetings/meetingcontroller.h"

namespace gf {

namespace {
enum Column { ColOn, ColName, ColServer, ColChannel, ColRepeats, ColNext, ColCount };

QString dateText(const QDateTime& utc, const char* format) { return QLocale::system().toString(utc.toLocalTime(), QString::fromUtf8(format)); }

QString nextText(const Meeting& m, const Occurrence& next)
{
    if (!m.enabled)
        return QString::fromUtf8("off");
    if (!next.startUtc.isValid())
        return m.schedule.repeat == Repeat::Once && isValid(m.schedule) ? QString::fromUtf8("over") : QString::fromUtf8("—");
    const QString skips = QString::fromUtf8("skips ") + dateText(m.skippedUtc, "ddd d MMM");
    if (isSkipped(m, next.startUtc) && !next.done) {
        const QDateTime after = nextOccurrence(m.schedule, next.startUtc);
        return after.isValid() ? skips + QString::fromUtf8(", next ") + dateText(after, "ddd d MMM") : skips;
    }
    const qint64 secs = QDateTime::currentDateTimeUtc().secsTo(next.startUtc);
    const QString in  = next.done          ? QString::fromUtf8("joined early")
                        : secs < 3600      ? QString::fromUtf8("in %1 min").arg(std::max<qint64>(1, secs / 60))
                        : secs < 36 * 3600 ? QString::fromUtf8("in %1 h").arg((secs + 1800) / 3600)
                                           : QString::fromUtf8("in %1 d").arg((secs + 43200) / 86400);
    const QString text = QString::fromUtf8("%1  ·  %2").arg(dateText(next.startUtc, "ddd d MMM, HH:mm"), in);
    return m.skippedUtc.isValid() && m.skippedUtc > next.startUtc ? text + QString::fromUtf8(", ") + skips : text;  // a later one
}

QString repeatText(const Meeting& m)
{
    QString t = describeRepeat(m.schedule) + QString::fromUtf8(" at ") + m.schedule.time.toString(QString::fromUtf8("HH:mm"));
    if (scheduleZone(m.schedule) != QTimeZone::systemTimeZone())
        t += QString::fromUtf8(" (%1)").arg(QString::fromUtf8(m.schedule.timeZoneId));
    if (m.action == Action::WarnThenMove)
        t += QString::fromUtf8(", warn %1 min").arg(m.warnMinutes);
    return t;
}
} // namespace

SchedulerWindow::SchedulerWindow(MeetingController* controller, QWidget* parent) : QDialog(parent), m_c(controller)
{
    setObjectName(QString::fromUtf8("gfSchedulerWindow"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(QString::fromUtf8("Group Finder — Meetings"));
    setWindowFlag(Qt::WindowContextHelpButtonHint, false);
    resize(1100, 400);

    auto* intro = new QLabel(QString::fromUtf8("At each meeting's start you are moved into its channel — or connected to its server in a new tab. "
                                               "Next start is shown in your local time."),
                             this);
    intro->setWordWrap(true);

    m_unread = new QLabel(QString::fromUtf8("<b>Your meetings cannot be read right now, another program may be using the file.</b> "
                                            "They appear here as soon as it works."),
                          this);
    m_unread->setObjectName(QString::fromUtf8("gfUnreadLabel"));
    m_unread->setWordWrap(true);

    m_table = new QTableWidget(0, ColCount, this);
    m_table->setObjectName(QString::fromUtf8("gfMeetingTable"));
    m_table->setHorizontalHeaderLabels({QString::fromUtf8("On"), QString::fromUtf8("Meeting"), QString::fromUtf8("Server"),
                                        QString::fromUtf8("Channel"), QString::fromUtf8("Repeats"), QString::fromUtf8("Next start")});
    m_table->verticalHeader()->hide();
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setShowGrid(false);
    m_table->setWordWrap(false);
    auto* header = m_table->horizontalHeader();
    header->setSectionResizeMode(QHeaderView::ResizeToContents);
    header->setSectionResizeMode(ColName, QHeaderView::Stretch);
    header->setHighlightSections(false);

    m_empty = new QLabel(QString::fromUtf8("No meetings yet. Right-click a channel and choose <b>Add meeting here…</b>, or click <b>Add…</b>."), this);
    m_empty->setObjectName(QString::fromUtf8("gfEmptyLabel"));
    m_empty->setAlignment(Qt::AlignCenter);
    m_empty->setWordWrap(true);

    auto* add = new QPushButton(QString::fromUtf8("Add…"), this);
    m_edit    = new QPushButton(QString::fromUtf8("Edit…"), this);
    m_remove  = new QPushButton(QString::fromUtf8("Remove"), this);
    m_skip    = new QPushButton(QString::fromUtf8("Skip next"), this);
    m_join    = new QPushButton(QString::fromUtf8("Join now"), this);
    auto* close = new QPushButton(QString::fromUtf8("Close"), this);
    add->setObjectName(QString::fromUtf8("gfAddButton"));
    close->setObjectName(QString::fromUtf8("gfCloseButton"));
    m_edit->setObjectName(QString::fromUtf8("gfEditButton"));
    m_remove->setObjectName(QString::fromUtf8("gfRemoveButton"));
    m_skip->setObjectName(QString::fromUtf8("gfSkipButton"));
    m_join->setObjectName(QString::fromUtf8("gfJoinNowButton"));
    m_join->setToolTip(QString::fromUtf8("Move to (or connect to) this meeting's channel right now"));

    auto* buttons = new QHBoxLayout;
    buttons->addWidget(add);
    buttons->addWidget(m_edit);
    buttons->addWidget(m_remove);
    buttons->addWidget(m_skip);
    buttons->addStretch(1);
    buttons->addWidget(m_join);
    buttons->addWidget(close);

    auto* layout = new QVBoxLayout(this);
    layout->addWidget(intro);
    layout->addWidget(m_unread);
    layout->addWidget(m_table, 1);
    layout->addWidget(m_empty, 1);
    layout->addLayout(buttons);

    connect(add, &QPushButton::clicked, m_c, &MeetingController::addMeetingFromCurrentTab);
    connect(m_edit, &QPushButton::clicked, this, [this] { m_c->editMeeting(selectedId()); });
    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this] { m_c->editMeeting(selectedId()); });
    connect(m_remove, &QPushButton::clicked, this, &SchedulerWindow::confirmRemove);
    connect(m_skip, &QPushButton::clicked, this, [this] {
        const QString id = selectedId();
        for (const Meeting& m : m_c->meetings())
            if (m.id == id) {
                m_c->skipNext(id, !isSkipped(m, m_c->occurrence(id).startUtc));
                return;
            }
    });
    connect(m_join, &QPushButton::clicked, this, [this] { m_c->executeNow(selectedId()); });
    connect(close, &QPushButton::clicked, this, &QDialog::close);
    connect(m_table, &QTableWidget::itemSelectionChanged, this, &SchedulerWindow::updateButtons);
    connect(m_table, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (item->column() != ColOn)
            return;
        for (Meeting m : m_c->meetings())
            if (m.id == item->data(Qt::UserRole).toString() && m.enabled != (item->checkState() == Qt::Checked)) {
                m.enabled = item->checkState() == Qt::Checked;
                m_c->upsertMeeting(m);
                return;
            }
    });
    connect(m_c, &MeetingController::meetingsChanged, this, &SchedulerWindow::refresh);

    auto* clock = new QTimer(this);  // keeps "in N min" current
    clock->start(30 * 1000);
    connect(clock, &QTimer::timeout, this, &SchedulerWindow::refresh);

    refresh();
}

void SchedulerWindow::refresh()
{
    const QString keep = selectedId();
    QSignalBlocker block(m_table);
    const auto& meetings = m_c->meetings();
    m_table->setRowCount(meetings.size());
    for (int row = 0; row < meetings.size(); ++row) {
        const Meeting& m = meetings[row];
        auto* on = new QTableWidgetItem;
        on->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        on->setCheckState(m.enabled ? Qt::Checked : Qt::Unchecked);
        on->setData(Qt::UserRole, m.id);
        m_table->setItem(row, ColOn, on);
        const QStringList cells{m.name, m.serverName, channelDisplayName(m), repeatText(m), nextText(m, m_c->occurrence(m.id))};
        for (int col = ColName; col < ColCount; ++col) {
            auto* item = new QTableWidgetItem(cells[col - ColName]);
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
            const QString full = col == ColChannel ? m.channelPath : item->text();  // it may be cut off
            // Names come from the server. A tooltip has no plain-text mode: <img> in a name would load a file.
            item->setToolTip(QString::fromUtf8("<span>%1</span>").arg(full.toHtmlEscaped()));
            if (!m.enabled)
                item->setForeground(palette().brush(QPalette::Disabled, QPalette::Text));
            m_table->setItem(row, col, item);
        }
        if (m.id == keep)
            m_table->selectRow(row);
    }
    const bool unread = m_c->unread();  // the list then only has what the user has added since
    m_unread->setVisible(unread);
    m_table->setVisible(unread || !meetings.isEmpty());
    m_empty->setVisible(!unread && meetings.isEmpty());
    block.unblock();
    updateButtons();
}

QString SchedulerWindow::selectedId() const
{
    const auto rows = m_table->selectionModel() ? m_table->selectionModel()->selectedRows() : QModelIndexList();
    if (rows.isEmpty())
        return QString();
    const QTableWidgetItem* on = m_table->item(rows.first().row(), ColOn);
    return on ? on->data(Qt::UserRole).toString() : QString();
}

void SchedulerWindow::updateButtons()
{
    const bool has = !selectedId().isEmpty();
    m_edit->setEnabled(has);
    m_remove->setEnabled(has);
    m_join->setEnabled(has);
    bool canSkip = false, skipped = false;
    for (const Meeting& m : m_c->meetings())
        if (m.id == selectedId()) {
            const Occurrence next = m_c->occurrence(m.id);
            canSkip = m.enabled && next.startUtc.isValid() && !next.done;
            skipped = canSkip && isSkipped(m, next.startUtc);
        }
    m_skip->setEnabled(canSkip);
    m_skip->setText(skipped ? QString::fromUtf8("Undo skip") : QString::fromUtf8("Skip next"));
    m_skip->setToolTip(skipped ? QString::fromUtf8("Take part in the skipped date after all") : QString::fromUtf8("Leave out this meeting's next date only"));
}

void SchedulerWindow::confirmRemove()
{
    const QString id = selectedId();
    QString name;
    for (const Meeting& m : m_c->meetings())
        if (m.id == id)
            name = m.name;
    if (id.isEmpty())
        return;
    auto* box = new QMessageBox(QMessageBox::Question, QString::fromUtf8("Remove meeting"),
                                QString::fromUtf8("Remove \"%1\"?").arg(name), QMessageBox::Yes | QMessageBox::No, this);
    box->setTextFormat(Qt::PlainText);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setAttribute(Qt::WA_QuitOnClose, false);
    connect(box, &QMessageBox::finished, this, [this, id](int result) {
        if (result == QMessageBox::Yes)
            m_c->removeMeeting(id);
    });
    box->open();
}

} // namespace gf
