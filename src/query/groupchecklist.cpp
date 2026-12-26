#include "query/groupchecklist.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

namespace gf {

namespace {
constexpr int kIndexRole = Qt::UserRole;
constexpr int kNameRole  = Qt::UserRole + 1;

QString idsText(const GroupInfo& g)
{
    QStringList ids;
    for (quint64 id : g.ids)
        ids << QString::number(id);
    return ids.join(QString::fromUtf8(", "));
}
} // namespace

GroupChecklist::GroupChecklist(const QString& objectPrefix, const QString& caption, QWidget* parent) : QWidget(parent)
{
    m_match = new QComboBox(this);
    m_match->setObjectName(objectPrefix + QString::fromUtf8("Match"));
    m_match->addItem(QString::fromUtf8("all of the ticked groups"));
    m_match->addItem(QString::fromUtf8("any of the ticked groups"));
    auto* matchRow = new QHBoxLayout;
    matchRow->addWidget(new QLabel(caption, this));
    matchRow->addWidget(m_match);
    matchRow->addStretch(1);
    m_filter = new QLineEdit(this);
    m_filter->setObjectName(objectPrefix + QString::fromUtf8("Filter"));
    m_filter->setPlaceholderText(QString::fromUtf8("Filter groups…"));
    m_filter->setClearButtonEnabled(true);
    m_list = new QListWidget(this);
    m_list->setObjectName(objectPrefix + QString::fromUtf8("List"));
    m_list->setUniformItemSizes(true);
    m_retry = new QPushButton(QString::fromUtf8("Try again"), this);
    m_retry->setObjectName(objectPrefix + QString::fromUtf8("Retry"));
    m_retry->setAutoDefault(false);  // else it takes the Enter key from the window's own buttons, even while hidden
    m_retry->hide();

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addLayout(matchRow);
    layout->addWidget(m_filter);
    layout->addWidget(m_list, 1);
    layout->addWidget(m_retry);

    connect(m_match, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &GroupChecklist::tickedChanged);
    connect(m_retry, &QPushButton::clicked, this, &GroupChecklist::retry);
    connect(m_filter, &QLineEdit::textChanged, this, &GroupChecklist::applyFilter);
    connect(m_list, &QListWidget::itemChanged, this, [this](QListWidgetItem* item) {
        if (item->data(kNameRole).isValid())
            emit tickedChanged();
    });
}

void GroupChecklist::setGroups(const QVector<GroupInfo>& groups)
{
    const QStringList before = tickedNames();
    const QStringList keep   = m_groups.isEmpty() ? m_kept : before;
    {
        QSignalBlocker block(m_list);
        m_groups = groups;
        m_retry->hide();
        m_list->clear();
        m_list->setWordWrap(false);
        for (int i = 0; i < groups.size(); ++i) {
            auto* item = new QListWidgetItem(QString::fromUtf8("%1    (%2)").arg(groups[i].name, idsText(groups[i])), m_list);
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable);
            item->setCheckState(keep.contains(groups[i].name) ? Qt::Checked : Qt::Unchecked);
            item->setData(kIndexRole, i);
            item->setData(kNameRole, groups[i].name);
            item->setToolTip(groups[i].ids.size() > 1 ? QString::fromUtf8("Several server groups share this name — any of them counts")
                                                      : QString());
        }
    }
    applyFilter();
    if (before != tickedNames())
        emit tickedChanged();
}

void GroupChecklist::showMessage(const QString& text, bool retry)
{
    QSignalBlocker block(m_list);
    if (!m_groups.isEmpty())
        m_kept = tickedNames();
    m_groups.clear();
    m_retry->setVisible(retry);
    m_list->clear();
    m_list->setWordWrap(true);
    auto* item = new QListWidgetItem(text, m_list);
    item->setFlags(Qt::NoItemFlags);
}

void GroupChecklist::setTickedNames(const QStringList& names)
{
    {
        QSignalBlocker block(m_list);
        for (int i = 0; i < m_list->count(); ++i) {
            QListWidgetItem* item = m_list->item(i);
            if (item->data(kNameRole).isValid())
                item->setCheckState(names.contains(item->data(kNameRole).toString()) ? Qt::Checked : Qt::Unchecked);
        }
    }
    emit tickedChanged();
}

void GroupChecklist::setAny(bool any) { m_match->setCurrentIndex(any ? 1 : 0); }

bool GroupChecklist::any() const { return m_match->currentIndex() == 1; }

QStringList GroupChecklist::tickedNames() const
{
    QStringList out;
    for (int i = 0; i < m_list->count(); ++i) {
        const QListWidgetItem* item = m_list->item(i);
        if (item->data(kNameRole).isValid() && item->checkState() == Qt::Checked)
            out << item->data(kNameRole).toString();
    }
    return out;
}

QVector<GroupInfo> GroupChecklist::tickedGroups() const
{
    QVector<GroupInfo> out;
    for (int i = 0; i < m_list->count(); ++i) {
        const QListWidgetItem* item = m_list->item(i);
        if (item->data(kNameRole).isValid() && item->checkState() == Qt::Checked)
            out << m_groups.value(item->data(kIndexRole).toInt());
    }
    return out;
}

void GroupChecklist::applyFilter()
{
    const QString f = m_filter->text().trimmed();
    for (int i = 0; i < m_list->count(); ++i) {
        QListWidgetItem* item = m_list->item(i);
        item->setHidden(!f.isEmpty() && !item->text().contains(f, Qt::CaseInsensitive) && item->checkState() != Qt::Checked);
    }
}

} // namespace gf
