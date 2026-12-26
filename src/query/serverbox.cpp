#include "query/serverbox.h"

#include <QSignalBlocker>

#include "common/ts3api.h"

namespace gf {

ServerBox::ServerBox(const QString& objectName, QWidget* parent) : QComboBox(parent) { setObjectName(objectName); }

quint64 ServerBox::schid() const
{
    const Tab t = selected();
    return t.connected ? t.schid : 0;
}

QString ServerBox::serverId() const { return selected().id; }

QString ServerBox::problem() const
{
    if (currentIndex() < 0)
        return QString::fromUtf8("Connect to a server first.");
    return schid() ? QString() : QString::fromUtf8("Not connected to this server any more.");
}

bool ServerBox::refresh(quint64 show, const QStringList& keep)
{
    const Tab old = selected();
    QVector<Tab> tabs;
    for (const ts3::ServerTab& t : ts3::connectedServers())
        tabs << Tab{t.schid, t.uid.isEmpty() ? t.name : t.uid, t.name, true};
    auto find = [&tabs](auto matches) {
        for (int i = 0; i < tabs.size(); ++i)
            if (matches(tabs[i]))
                return i;
        return -1;
    };

    int select = find([&](const Tab& t) { return t.schid == show; });
    if (currentIndex() < 0) {
        if (select < 0 && !tabs.isEmpty())
            select = qMax(0, find([](const Tab& t) { return t.schid == ts3::currentServer(); }));
    } else if (select < 0) {
        select = find([&](const Tab& t) { return t.schid == old.schid && t.id == old.id; });
        if (select < 0)
            select = find([&](const Tab& t) { return t.id == old.id; });  // connected again in another tab
        if (select < 0)
            select = find([&](const Tab& t) { return t.schid == old.schid; });  // the tab is on another server now
        if (select < 0) {
            select = tabs.size();
            tabs << Tab{old.schid, old.id, old.name, false};
        }
    }

    for (const Tab& t : m_tabs)  // without a tab of their own: that one may be on another server by now
        if (keep.contains(t.id) && find([&](const Tab& listed) { return listed.id == t.id; }) < 0)
            tabs << Tab{0, t.id, t.name, false};

    QSignalBlocker block(this);
    clear();
    for (const Tab& t : tabs)
        addItem(t.connected ? t.name : QString::fromUtf8("%1 (not connected)").arg(t.name), t.id);
    setCurrentIndex(select);
    m_tabs = tabs;
    const Tab now = selected();
    return now.schid != old.schid || now.id != old.id || now.connected != old.connected;
}

} // namespace gf
