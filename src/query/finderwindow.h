#pragma once
// "Find Users by Group": tick server groups, see who is online in all (or any) of them (live).
#include <QDialog>
#include <QVector>

#include "query/querycontroller.h"

class QLabel;
class QPushButton;
class QTableWidget;

namespace gf {

class GroupChecklist;
class ServerBox;

class FinderWindow : public QDialog {
    Q_OBJECT
public:
    FinderWindow(QueryController* controller, QWidget* parent = nullptr);

    void showServer(quint64 schid);  // stays on the selected server if that tab is not connected
    quint64 schid() const;           // the server shown; 0 = none, or it is not connected

protected:
    void contextMenuEvent(QContextMenuEvent* e) override;  // for a person in the results

private:
    void    onServerChanged();
    void    refillGroups();
    void    refreshResults();
    void    showInChat();
    int     selectedRow() const;  // -1 = nobody

    QueryController* m_c;
    ServerBox*       m_server  = nullptr;
    GroupChecklist*  m_groups  = nullptr;
    QTableWidget*    m_results = nullptr;
    QVector<OnlineMatch> m_shown;  // who is in the rows of m_results
    QLabel*          m_count   = nullptr;
    QLabel*          m_note    = nullptr;  // users may be hidden in channels that are not subscribed
    QPushButton*     m_chat    = nullptr;
    QPushButton*     m_toAlarm = nullptr;
};

} // namespace gf
