#include "query/alarmwindow.h"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <cstring>

#include "gf_alarm.h"
#include "gf_query.h"
#include "query/groupchecklist.h"
#include "query/querycontroller.h"
#include "query/serverbox.h"

namespace gf {

namespace {
constexpr int kMaxNames = 10;  // in the preview; more would leave no room for the groups
} // namespace

AlarmWindow::AlarmWindow(QueryController* controller, QWidget* parent) : QDialog(parent), m_c(controller)
{
    setObjectName(QString::fromUtf8("gfAlarmWindow"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(QString::fromUtf8("Group Finder — Connect Alarm"));
    setWindowFlag(Qt::WindowContextHelpButtonHint, false);
    resize(560, 560);

    m_server = new ServerBox(QString::fromUtf8("gfAlarmServerCombo"), this);
    m_enabled = new QCheckBox(QString::fromUtf8("Alarm enabled on this server"), this);
    m_enabled->setObjectName(QString::fromUtf8("gfAlarmEnabled"));

    m_groups = new GroupChecklist(QString::fromUtf8("gfAlarmGroup"), QString::fromUtf8("<b>Alert when someone connects who is in</b>"), this);
    m_unknown = new QLabel(this);
    m_unknown->setWordWrap(true);
    m_unknown->hide();

    m_sound = new QLineEdit(this);
    m_sound->setObjectName(QString::fromUtf8("gfAlarmSoundEdit"));
    m_sound->setPlaceholderText(QString::fromUtf8("default sound"));
    m_sound->setClearButtonEnabled(true);
    auto* browse = new QPushButton(QString::fromUtf8("Browse…"), this);
    auto* test   = new QPushButton(QString::fromUtf8("Test"), this);
    test->setObjectName(QString::fromUtf8("gfAlarmTestButton"));
    m_soundNote = new QLabel(this);
    m_soundNote->setObjectName(QString::fromUtf8("gfAlarmSoundNote"));
    auto* soundRow = new QHBoxLayout;
    soundRow->addWidget(m_sound, 1);
    soundRow->addWidget(browse);
    soundRow->addWidget(test);

    m_preview = new QLabel(this);
    m_preview->setObjectName(QString::fromUtf8("gfAlarmPreview"));
    m_preview->setTextFormat(Qt::RichText);  // names in it are escaped, also when there is no tag in the text
    m_preview->setWordWrap(true);
    m_note = new QLabel(QString::fromUtf8("<i>" GF_UNSUBSCRIBED_NOTE "</i>"), this);
    m_note->setObjectName(QString::fromUtf8("gfAlarmNote"));
    m_note->setWordWrap(true);
    m_saveNote = new QLabel(QString::fromUtf8("<b>Too many groups or too long a sound path to save.</b>"), this);
    m_saveNote->setObjectName(QString::fromUtf8("gfAlarmSaveNote"));
    m_saveNote->setWordWrap(true);
    m_saveNote->hide();

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    m_save = buttons->button(QDialogButtonBox::Save);
    m_save->setObjectName(QString::fromUtf8("gfAlarmSaveButton"));

    auto* form = new QFormLayout;
    form->addRow(QString::fromUtf8("Server"), m_server);
    form->addRow(QString(), m_enabled);
    form->addRow(QString::fromUtf8("Sound"), soundRow);
    form->addRow(QString(), m_soundNote);

    auto* layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(m_groups, 1);
    layout->addWidget(m_unknown);
    layout->addWidget(m_preview);
    layout->addWidget(m_note);
    layout->addWidget(m_saveNote);
    layout->addWidget(buttons);

    connect(m_server, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &AlarmWindow::loadServer);
    connect(m_groups, &GroupChecklist::tickedChanged, this, [this] {
        // Without the list only all/any can be changed. With it that belongs to the ticked groups.
        onEdited(m_groups->hasGroups() ? Any | Groups : Any);
    });
    connect(m_groups, &GroupChecklist::retry, this, [this] { m_c->askGroups(m_server->schid()); });
    connect(m_enabled, &QCheckBox::toggled, this, [this] { onEdited(Enabled); });
    connect(m_c, &QueryController::serversChanged, this, [this] {
        if (m_server->refresh(0, unsavedServers()))
            loadServer();
    });
    connect(m_c, &QueryController::groupsChanged, this, [this](quint64 changed) {
        if (changed == m_server->schid() && !followSaved())
            applyGroups();
    });
    connect(browse, &QPushButton::clicked, this, &AlarmWindow::browseSound);
    connect(test, &QPushButton::clicked, this, &AlarmWindow::testSound);
    connect(m_sound, &QLineEdit::textChanged, this, [this] {
        m_soundNote->clear();
        onEdited(Sound);
    });
    connect(buttons, &QDialogButtonBox::accepted, this, &AlarmWindow::save);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);

    auto* live = new QTimer(this);
    live->start(3000);
    connect(live, &QTimer::timeout, this, [this] {
        if (!followSaved())
            updatePreview();
    });
}

void AlarmWindow::showServer(quint64 schid, const QVector<GroupInfo>* preset, bool any)
{
    m_server->refresh(schid, unsavedServers());
    if (preset && m_server->schid() == schid) {
        Draft& d  = currentDraft();
        d.edited |= Enabled | Any | Groups;
        d.enabled = true;
        d.any     = any;
        d.query   = buildQuery(*preset);
    }
    loadServer();
}

quint64 AlarmWindow::schid() const { return m_server->schid(); }

void AlarmWindow::keyPressEvent(QKeyEvent* e)
{
    if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
        e->accept();  // saving takes an explicit click on Save
        return;
    }
    QDialog::keyPressEvent(e);
}

AlarmWindow::Draft& AlarmWindow::currentDraft()
{
    Draft& d = m_drafts[m_server->serverId()];
    if (m_server->schid()) {
        GfAlarmConfig cfg;
        gf_alarm_get(m_server->schid(), &cfg);
        if (!(d.edited & Enabled))
            d.enabled = cfg.enabled != 0;
        if (!(d.edited & Any))
            d.any = cfg.any != 0;
        if (!(d.edited & Groups))
            d.query = QString::fromUtf8(cfg.query);
        if (!(d.edited & Sound))
            d.sound = QDir::toNativeSeparators(QString::fromUtf8(cfg.sound));
    }
    return d;
}

QStringList AlarmWindow::unsavedServers() const
{
    QStringList ids;
    for (auto it = m_drafts.begin(); it != m_drafts.end(); ++it)
        if (it->edited)
            ids << it.key();
    return ids;
}

void AlarmWindow::onEdited(int settings)
{
    if (m_loading)
        return;
    Draft& d  = m_drafts[m_server->serverId()];
    d.edited |= settings;
    if (settings & Enabled)
        d.enabled = m_enabled->isChecked();
    if (settings & Any)
        d.any = m_groups->any();
    if (settings & Groups)
        d.query = buildQuery(m_groups->tickedGroups());
    if (settings & Sound)
        d.sound = m_sound->text();
    m_saveNote->hide();
    updatePreview();
}

void AlarmWindow::loadServer()
{
    const Draft d = currentDraft();
    m_loading = true;
    m_enabled->setChecked(d.enabled);
    m_groups->setAny(d.any);
    m_sound->setText(d.sound);
    m_loading = false;
    m_soundNote->clear();
    m_saveNote->hide();
    m_c->ensureGroups(m_server->schid());
    applyGroups();
}

bool AlarmWindow::followSaved()
{
    const Draft shown = m_drafts.value(m_server->serverId());
    const Draft now   = currentDraft();
    if (now.enabled == shown.enabled && now.any == shown.any && now.query == shown.query && now.sound == shown.sound)
        return false;
    loadServer();
    return true;
}

void AlarmWindow::applyGroups()
{
    const quint64 schid = m_server->schid();
    if (!m_c->hasGroups(schid)) {
        const int problem = m_c->groupsProblem(schid);
        m_groups->showMessage(schid ? m_c->noGroupsText(schid) : m_server->problem(), problem == GF_LIST_LATE);
        m_unknown->hide();
        m_save->setEnabled(problem);  // without the list the alarm can still be switched, its groups are kept
        updatePreview();
        return;
    }
    QVector<GroupInfo> groups = m_c->groups(schid);
    QStringList unresolved;
    QStringList names;
    for (int idx : resolveQuery(m_drafts.value(m_server->serverId()).query, groups, &unresolved))
        names << groups[idx].name;
    sortByName(groups);  // the query may have added entries of its own
    m_loading = true;
    m_groups->setGroups(groups);
    m_groups->setTickedNames(names);
    m_loading = false;
    m_unknown->setVisible(!unresolved.isEmpty());
    m_unknown->setText(QString::fromUtf8("<i>Not on this server any more, will be removed when you save:</i> %1")
                           .arg(unresolved.join(QString::fromUtf8(", ")).toHtmlEscaped()));
    m_save->setEnabled(true);
    updatePreview();
}

void AlarmWindow::updatePreview()
{
    const quint64 schid = m_server->schid();
    const QVector<GroupInfo> ticked = m_groups->tickedGroups();
    m_note->setVisible(schid && ts3::hasUnsubscribedChannels(schid));
    const Draft draft  = m_drafts.value(m_server->serverId());
    const bool unsaved = draft.edited;
    GfAlarmConfig saved;
    if (schid && !gf_alarm_get(schid, &saved)) {
        m_preview->setText(QString::fromUtf8("<b>The saved alarm cannot be read right now, another program may be using its file.</b> "
                                             "Nothing can be saved until it has been read."));
        return;
    }
    if (!schid) {
        m_preview->setText(unsaved ? QString::fromUtf8("<i>Your changes for this server are not saved yet. Connect to it again to save them, or press Cancel to drop them.</i>") : QString());
        return;
    }
    if (!m_c->hasGroups(schid)) {
        const QString what = draft.edited & Groups ? QString::fromUtf8("<i>Groups you ticked before, not saved yet:</i> ")
                                                   : QString::fromUtf8("<i>The groups of the alarm stay as they are:</i> ");
        m_preview->setText(m_c->groupsProblem(schid) && !draft.query.isEmpty() ? what + draft.query.toHtmlEscaped() : QString());
        return;
    }
    const QVector<OnlineMatch> matches = m_c->matching(schid, ticked, m_groups->any());
    QStringList names;
    for (const OnlineMatch& m : matches.mid(0, kMaxNames))
        names << m.client.nickname.toHtmlEscaped();
    QString text;  // the hints first: if there is not enough room, the end is cut off
    if (!ticked.isEmpty() && !m_enabled->isChecked())
        text += QString::fromUtf8("<i>The alarm is off — tick “Alarm enabled” to use it.</i><br>");
    if (unsaved)
        text += QString::fromUtf8("<i>Not saved yet.</i><br>");
    text += ticked.isEmpty() ? QString::fromUtf8("No groups ticked — the alarm won't fire.")
          : names.isEmpty()  ? QString::fromUtf8("Nobody online right now matches.")
                             : QString::fromUtf8("Online right now and matching (%1): %2").arg(matches.size()).arg(names.join(QString::fromUtf8(", ")));
    if (matches.size() > names.size())
        text += QString::fromUtf8(" and %1 more").arg(matches.size() - names.size());
    m_preview->setText(text);
}

void AlarmWindow::save()
{
    const quint64 schid = m_server->schid();
    if (!schid)
        return;
    GfAlarmConfig saved;
    if (!gf_alarm_get(schid, &saved)) {
        updatePreview();  // says why
        return;
    }
    followSaved();  // only what was changed here replaces the saved alarm
    const Draft draft = m_drafts.value(m_server->serverId());
    // Groups that were not changed here stay as they were set, e.g. as IDs: their names may not fit into an alarm.
    const bool sameGroups  = !(draft.edited & Groups) && m_unknown->isHidden();
    const QByteArray query = (m_c->hasGroups(schid) && !sameGroups ? buildQuery(m_groups->tickedGroups()) : draft.query).toUtf8();
    const QByteArray sound = QDir::fromNativeSeparators(m_sound->text().trimmed()).toUtf8();
    GfAlarmConfig cfg{};
    if (query.size() >= int(sizeof(cfg.query)) || sound.size() >= int(sizeof(cfg.sound))) {
        m_saveNote->show();
        return;
    }
    if (!sound.isEmpty() && !QFileInfo(QString::fromUtf8(sound)).isFile()) {
        m_soundNote->setText(QString::fromUtf8("<b>File not found, nothing saved.</b> Choose another one, or clear the field for the default sound."));
        return;
    }
    cfg.enabled = m_enabled->isChecked() ? 1 : 0;
    cfg.any     = m_groups->any() ? 1 : 0;
    memcpy(cfg.query, query.constData(), size_t(query.size()) + 1);
    memcpy(cfg.sound, sound.constData(), size_t(sound.size()) + 1);
    gf_alarm_set(schid, &cfg);  // saves to this server's file and prints the new status in its tab
    m_drafts.remove(m_server->serverId());
    for (int i = 0; i < m_server->count(); ++i)
        if (m_drafts.value(m_server->itemData(i).toString()).edited) {
            m_server->setCurrentIndex(i);  // changes for another server are not saved yet: closing would drop them
            return;
        }
    close();
}

void AlarmWindow::browseSound()
{
    const QString current = m_sound->text().trimmed();
    const QString dir     = current.isEmpty() ? QFileInfo(QString::fromUtf8(gf_alarm_default_sound())).absolutePath()
                                              : QFileInfo(current).absolutePath();
    auto* dlg = new QFileDialog(this, QString::fromUtf8("Choose alarm sound"), dir, QString::fromUtf8("WAV sounds (*.wav)"));
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setFileMode(QFileDialog::ExistingFile);
    connect(dlg, &QFileDialog::fileSelected, this, [this](const QString& file) { m_sound->setText(QDir::toNativeSeparators(file)); });
    dlg->open();  // non-blocking
}

void AlarmWindow::testSound()
{
    const quint64 schid = m_server->schid();
    const QByteArray path = QDir::fromNativeSeparators(m_sound->text().trimmed()).toUtf8();
    if (!schid)
        return;
    const int played = gf_alarm_play(schid, path.constData());
    m_soundNote->setText(played > 0 ? QString()
                         : played  ? QString::fromUtf8("<i>TeamSpeak cannot play this file.</i>")
                                   : QString::fromUtf8("<i>File not found.</i>"));
}

} // namespace gf
