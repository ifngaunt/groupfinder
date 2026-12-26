#include "query/finderwindow.h"

#include <QClipboard>
#include <QContextMenuEvent>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMenu>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include "gf_query.h"
#include "query/groupchecklist.h"
#include "query/serverbox.h"

namespace gf {

namespace {
void printPerson(quint64 schid, const OnlineMatch& m)
{
    ts3::print(schid, QString::fromUtf8("[URL=client://%1/%2]%3[/URL]  —  %4")
                          .arg(m.client.clid)
                          .arg(m.client.uid, m.client.nickname, m.channel));
}
} // namespace

FinderWindow::FinderWindow(QueryController* controller, QWidget* parent) : QDialog(parent), m_c(controller)
{
    setObjectName(QString::fromUtf8("gfFinderWindow"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(QString::fromUtf8("Group Finder — Find Users"));
    setWindowFlag(Qt::WindowContextHelpButtonHint, false);
    setWindowFlag(Qt::WindowMaximizeButtonHint, true);
    resize(820, 480);

    m_server = new ServerBox(QString::fromUtf8("gfFinderServerCombo"), this);
    m_groups = new GroupChecklist(QString::fromUtf8("gfGroup"), QString::fromUtf8("<b>Users in</b>"), this);

    m_results = new QTableWidget(0, 2, this);
    m_results->setObjectName(QString::fromUtf8("gfResultTable"));
    m_results->setHorizontalHeaderLabels({QString::fromUtf8("Online user"), QString::fromUtf8("Channel")});
    m_results->verticalHeader()->hide();
    m_results->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_results->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_results->setSelectionMode(QAbstractItemView::SingleSelection);
    m_results->setAlternatingRowColors(true);
    m_results->setShowGrid(false);
    m_results->setSortingEnabled(false);
    m_results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_count = new QLabel(this);
    m_count->setObjectName(QString::fromUtf8("gfResultCount"));
    m_count->setWordWrap(true);  // many ticked groups must not widen the window
    m_note = new QLabel(QString::fromUtf8("<i>" GF_UNSUBSCRIBED_NOTE "</i>"), this);
    m_note->setObjectName(QString::fromUtf8("gfFinderNote"));
    m_note->setWordWrap(true);
    auto* hint = new QLabel(QString::fromUtf8("<i>Double-click to join a channel, right-click for more.</i>"), this);
    hint->setWordWrap(true);
    auto* resultsBox = new QWidget(this);
    auto* resultsLayout = new QVBoxLayout(resultsBox);
    resultsLayout->setContentsMargins(0, 0, 0, 0);
    resultsLayout->addWidget(m_count);
    resultsLayout->addWidget(m_results, 1);
    resultsLayout->addWidget(hint);
    resultsLayout->addWidget(m_note);

    auto* split = new QSplitter(Qt::Horizontal, this);
    split->addWidget(m_groups);
    split->addWidget(resultsBox);
    split->setStretchFactor(0, 2);
    split->setStretchFactor(1, 3);
    split->setChildrenCollapsible(false);

    m_chat    = new QPushButton(QString::fromUtf8("Show in chat"), this);
    m_toAlarm = new QPushButton(QString::fromUtf8("Set as connect alarm…"), this);
    auto* close = new QPushButton(QString::fromUtf8("Close"), this);
    m_chat->setObjectName(QString::fromUtf8("gfShowInChatButton"));
    m_toAlarm->setObjectName(QString::fromUtf8("gfUseAsAlarmButton"));
    m_chat->setToolTip(QString::fromUtf8("Print the results as clickable names in this server's chat tab"));
    // With groups ticked: make them this server's alarm. With none ticked: open the saved alarm as it is.
    auto* buttons = new QHBoxLayout;
    buttons->addWidget(m_chat);
    buttons->addWidget(m_toAlarm);
    buttons->addStretch(1);
    buttons->addWidget(close);

    auto* top = new QFormLayout;
    top->addRow(QString::fromUtf8("Server"), m_server);
    auto* layout = new QVBoxLayout(this);
    layout->addLayout(top);
    layout->addWidget(split, 1);
    layout->addLayout(buttons);

    connect(m_server, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &FinderWindow::onServerChanged);
    connect(m_c, &QueryController::serversChanged, this, [this] { showServer(0); });
    connect(m_groups, &GroupChecklist::tickedChanged, this, &FinderWindow::refreshResults);
    connect(m_groups, &GroupChecklist::retry, this, [this] { m_c->askGroups(m_server->schid()); });
    connect(m_results, &QTableWidget::cellDoubleClicked, this, [this] {
        // The selected person, not the row: since the first click somebody else may have moved into it.
        const int row = selectedRow();
        if (row >= 0)
            m_c->joinUser(m_server->schid(), m_shown[row].client);
    });
    connect(m_c, &QueryController::groupsChanged, this, [this](quint64 schid) {
        if (schid == m_server->schid())
            refillGroups();
    });
    connect(m_chat, &QPushButton::clicked, this, &FinderWindow::showInChat);
    connect(m_toAlarm, &QPushButton::clicked, this, [this] {
        const QVector<GroupInfo> ticked = m_groups->tickedGroups();
        m_c->openAlarm(m_server->schid(), ticked.isEmpty() ? nullptr : &ticked, m_groups->any());
    });
    connect(close, &QPushButton::clicked, this, &QDialog::close);

    auto* live = new QTimer(this);  // people join, leave and move around
    live->start(3000);
    connect(live, &QTimer::timeout, this, &FinderWindow::refreshResults);

    onServerChanged();
}

void FinderWindow::showServer(quint64 schid)
{
    if (m_server->refresh(schid))
        onServerChanged();
}

quint64 FinderWindow::schid() const { return m_server->schid(); }

int FinderWindow::selectedRow() const
{
    const auto rows = m_results->selectionModel()->selectedRows();
    return rows.isEmpty() ? -1 : rows.first().row();
}

void FinderWindow::contextMenuEvent(QContextMenuEvent* e)
{
    QWidget* view = m_results->viewport();
    QPoint pos    = view->mapFromGlobal(e->globalPos());
    int row       = -1;
    if (e->reason() != QContextMenuEvent::Keyboard) {
        if (view->rect().contains(pos))
            row = m_results->rowAt(pos.y());
    } else if (m_results->hasFocus()) {  // its position is just the middle of the list
        row = selectedRow();
        pos = m_results->visualItemRect(m_results->item(row, 0)).center();
    }
    if (row < 0)
        return;
    const quint64     schid  = m_server->schid();
    const OnlineMatch person = m_shown[row];  // a copy: the rows change while the menu is open
    auto* menu = new QMenu(this);             // so it is gone when the plugin is unloaded
    menu->setObjectName(QString::fromUtf8("gfResultMenu"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    menu->addAction(QString::fromUtf8("Join channel"), this, [this, schid, person] { m_c->joinUser(schid, person.client); });
    menu->addAction(QString::fromUtf8("Show in chat"), this, [schid, person] { printPerson(schid, person); });
    menu->addAction(QString::fromUtf8("Copy name"), this, [person] { QGuiApplication::clipboard()->setText(person.client.nickname); });
    menu->popup(view->mapToGlobal(pos));  // not exec(): that would block TeamSpeak
}

void FinderWindow::onServerChanged()
{
    m_c->ensureGroups(m_server->schid());
    refillGroups();
    refreshResults();
}

void FinderWindow::refillGroups()
{
    const quint64 schid = m_server->schid();
    if (!schid)
        m_groups->showMessage(m_server->problem());
    else if (m_c->hasGroups(schid))
        m_groups->setGroups(m_c->groups(schid));
    else
        m_groups->showMessage(m_c->noGroupsText(schid), m_c->groupsProblem(schid) == GF_LIST_LATE);
}

void FinderWindow::refreshResults()
{
    const QVector<GroupInfo> ticked = m_groups->tickedGroups();
    const quint64 schid = m_server->schid();
    const auto matches = m_c->matching(schid, ticked, m_groups->any());
    const ts3::ClientEntry selected = m_shown.value(selectedRow()).client;  // stays selected in whatever row he is now
    int select = -1;
    m_shown = matches;
    m_results->setRowCount(matches.size());
    for (int row = 0; row < matches.size(); ++row) {
        m_results->setItem(row, 0, new QTableWidgetItem(matches[row].client.nickname));
        m_results->setItem(row, 1, new QTableWidgetItem(matches[row].channel));
        if (selected.clid && matches[row].client.clid == selected.clid && matches[row].client.uid == selected.uid)
            select = row;
    }
    m_results->setAutoScroll(false);  // the user may have scrolled away
    m_results->setCurrentCell(select, select < 0 ? -1 : qMax(0, m_results->currentColumn()));
    m_results->setAutoScroll(true);
    if (ticked.isEmpty())
        m_count->setText(QString::fromUtf8("Tick one or more groups on the left."));
    else
        m_count->setText(QString::fromUtf8("<b>%1</b> online user%2 in %3")
                             .arg(matches.size())
                             .arg(matches.size() == 1 ? QString() : QString::fromUtf8("s"))
                             .arg(describeGroups(m_groups->tickedNames(), m_groups->any()).toHtmlEscaped()));
    m_note->setVisible(schid && ts3::hasUnsubscribedChannels(schid));
    m_chat->setEnabled(!matches.isEmpty());
    m_toAlarm->setEnabled(schid != 0);
    m_toAlarm->setText(ticked.isEmpty() ? QString::fromUtf8("Connect alarm settings…") : QString::fromUtf8("Set as connect alarm…"));
    m_toAlarm->setToolTip(ticked.isEmpty() ? QString::fromUtf8("View or change this server's connect alarm")
                                           : QString::fromUtf8("Play a sound whenever someone in %1 connects to this server")
                                                 .arg(m_groups->any() ? QString::fromUtf8("any of the ticked groups") : QString::fromUtf8("all of the ticked groups")));
}

void FinderWindow::showInChat()
{
    const quint64 schid = m_server->schid();
    const auto matches  = m_c->matching(schid, m_groups->tickedGroups(), m_groups->any());
    ts3::print(schid, QString::fromUtf8("Found %1 user(s) in %2:")
                          .arg(matches.size())
                          .arg(describeGroups(m_groups->tickedNames(), m_groups->any())));
    for (const OnlineMatch& m : matches)
        printPerson(schid, m);
}

} // namespace gf
