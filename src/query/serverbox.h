#pragma once
// The "Server" box of both query windows: every connected server tab, kept up to date while the window is open.
#include <QComboBox>
#include <QString>
#include <QStringList>
#include <QVector>

namespace gf {

class ServerBox : public QComboBox {
public:
    ServerBox(const QString& objectName, QWidget* parent);

    quint64 schid() const;     // the selected server's tab; 0 = none, or it is not connected
    QString serverId() const;  // the selected server's unique ID, also while it is not connected
    QString problem() const;   // why there is no connected server to show; empty if there is one

    // Reads the connected tabs again and selects tab `show` if it is connected. Otherwise the selected server stays
    // selected, even without a connection, so a reconnect brings it back. Servers whose ID is in `keep` stay in the box
    // as well. Emits no signal; returns whether the window has to show another tab now.
    bool refresh(quint64 show = 0, const QStringList& keep = {});

private:
    struct Tab {
        quint64 schid = 0;
        QString id, name;
        bool    connected = false;
    };
    Tab selected() const { return m_tabs.value(currentIndex()); }

    QVector<Tab> m_tabs;  // one per item
};

} // namespace gf
