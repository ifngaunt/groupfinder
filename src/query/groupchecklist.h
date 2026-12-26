#pragma once
// Filterable tick-list of a server's groups (one row per group name) with the choice whether users must be in all
// ticked groups or in any of them. Used by both query windows.
#include <QStringList>
#include <QWidget>

#include "query/groupquery.h"

class QComboBox;
class QLineEdit;
class QListWidget;
class QPushButton;

namespace gf {

class GroupChecklist : public QWidget {
    Q_OBJECT
public:
    // `caption` (rich text) stands before the choice "all / any of the ticked groups".
    // Child objectNames: <prefix>List, <prefix>Filter, <prefix>Match and <prefix>Retry (the test harness finds them by name).
    GroupChecklist(const QString& objectPrefix, const QString& caption, QWidget* parent = nullptr);

    void setGroups(const QVector<GroupInfo>& groups);  // keeps ticks by name, also those from before a message
    void showMessage(const QString& text, bool retry = false);  // e.g. "Loading groups…" instead of the list
    void setTickedNames(const QStringList& names);
    void setAny(bool any);
    bool any() const;  // one of the ticked groups is enough
    QStringList        tickedNames() const;
    QVector<GroupInfo> tickedGroups() const;
    bool               hasGroups() const { return !m_groups.isEmpty(); }

signals:
    void tickedChanged();  // the ticks, or the choice between all and any
    void retry();          // "Try again", shown with a message

private:
    void applyFilter();

    QComboBox*         m_match  = nullptr;
    QLineEdit*         m_filter = nullptr;
    QListWidget*       m_list   = nullptr;
    QPushButton*       m_retry  = nullptr;
    QVector<GroupInfo> m_groups;
    QStringList        m_kept;  // ticks at the time a message replaced the list
};

} // namespace gf
