#include "common/windowutil.h"

#include <QApplication>
#include <QWidget>
#include <windows.h>
#include <algorithm>

#include "common/ts3api.h"

namespace gf {

namespace {
const char kOwned[] = "gfOwned";  // property of every window in a WindowOwner

// One of the plugin's windows, or a dialog that belongs to one, e.g. a question of the meeting list.
bool isOurs(const QWidget* w)
{
    for (; w; w = w->parentWidget())
        if (w->property(kOwned).toBool())
            return true;
    return false;
}

void bringUp(QWidget* w)
{
    w->show();
    // Windows hides a window together with its minimized owner. Qt still takes it for visible, so show() does nothing.
    // Not hide() and show(): a maximized window would lose its normal size.
    for (const QWidget* owner = w->parentWidget(); owner; owner = owner->parentWidget())
        if (owner->isMinimized())
            ShowWindow(HWND(w->winId()), SW_SHOWNA);
    w->raise();
    w->activateWindow();
}
} // namespace

QWidget* dialogParent()
{
    QWidget* parent = QApplication::activeModalWidget();
    while (isOurs(parent))
        parent = parent->parentWidget();
    return parent ? parent : ts3::mainWindow();
}

void showInFront(QWidget* w)
{
    bringUp(w);
    QWidget* modal = QApplication::activeModalWidget();
    if (isOurs(modal) && !modal->testAttribute(Qt::WA_DontShowOnScreen))  // that is Windows' own file dialog
        bringUp(modal);
}

void WindowOwner::own(QWidget* w)
{
    w->setProperty(kOwned, true);
    w->setAttribute(Qt::WA_QuitOnClose, false);
    m_windows.erase(std::remove_if(m_windows.begin(), m_windows.end(), [](const QPointer<QWidget>& p) { return p.isNull(); }),
                    m_windows.end());
    m_windows << w;
}

void WindowOwner::deleteAll()
{
    const auto windows = m_windows;
    m_windows.clear();
    for (const QPointer<QWidget>& w : windows)
        delete w.data();
}

} // namespace gf
