#include "meetings/warnpopup.h"

#include <QApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace gf {

WarnPopup::WarnPopup(const Meeting& m, const QDateTime& startUtc, QWidget* parent)
    : QDialog(parent, Qt::Dialog | Qt::WindowStaysOnTopHint | Qt::WindowTitleHint | Qt::WindowCloseButtonHint),
      m_startUtc(startUtc)
{
    setObjectName(QString::fromUtf8("gfWarnPopup"));
    setAttribute(Qt::WA_DeleteOnClose);
    setAttribute(Qt::WA_ShowWithoutActivating);  // the user may be typing in TeamSpeak
    setWindowTitle(QString::fromUtf8("Meeting starting soon"));

    auto* title = new QLabel(m.name, this);
    title->setTextFormat(Qt::PlainText);  // a name with < or & is shown as it is
    QFont tf = title->font();
    tf.setPointSizeF(tf.pointSizeF() * 1.35);
    tf.setBold(true);
    title->setFont(tf);

    m_countdown = new QLabel(this);
    m_countdown->setObjectName(QString::fromUtf8("gfCountdownLabel"));
    QFont cf = m_countdown->font();
    cf.setPointSizeF(cf.pointSizeF() * 2.0);
    m_countdown->setFont(cf);

    auto* where = new QLabel(QString::fromUtf8("Channel <b>%1</b> &middot; %2")
                                 .arg(channelDisplayName(m).toHtmlEscaped(), m.serverName.toHtmlEscaped()),
                             this);
    auto* hint = new QLabel(QString::fromUtf8("You will be moved automatically when the countdown ends."), this);
    hint->setWordWrap(true);

    auto* dontMove = new QPushButton(QString::fromUtf8("Don't move me"), this);  // first for the Tab key too
    auto* moveNow  = new QPushButton(QString::fromUtf8("Move now"), this);
    moveNow->setObjectName(QString::fromUtf8("gfMoveNowButton"));
    dontMove->setObjectName(QString::fromUtf8("gfDontMoveButton"));
    // No default button, and the first click into the window focuses none: a stray Enter or space must not move the user.
    moveNow->setAutoDefault(false);
    dontMove->setAutoDefault(false);
    setFocus();
    connect(moveNow, &QPushButton::clicked, this, [this] { emit moveNowClicked(); });
    connect(dontMove, &QPushButton::clicked, this, [this] { emit dontMoveClicked(); });

    auto* buttons = new QHBoxLayout;
    buttons->addStretch(1);
    buttons->addWidget(dontMove);
    buttons->addWidget(moveNow);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(20, 16, 20, 16);
    layout->setSpacing(6);
    layout->addWidget(title);
    layout->addWidget(new QLabel(QString::fromUtf8("starts in"), this));
    layout->addWidget(m_countdown);
    layout->addWidget(where);
    layout->addSpacing(6);
    layout->addWidget(hint);
    layout->addSpacing(8);
    layout->addLayout(buttons);
    setMinimumWidth(340);

    m_timer = new QTimer(this);
    m_timer->setInterval(250);
    connect(m_timer, &QTimer::timeout, this, &WarnPopup::updateCountdown);
    m_timer->start();
    updateCountdown();
}

// TeamSpeak's Options and other application-modal dialogs block every window that does not belong to them. The user must
// be able to refuse the move all the same, so the warning belongs to such a dialog while it is open.
bool WarnPopup::event(QEvent* e)
{
    if (e->type() == QEvent::WindowBlocked)  // later: Qt is still telling its other windows
        QMetaObject::invokeMethod(this, &WarnPopup::joinModalDialog, Qt::QueuedConnection);
    return QDialog::event(e);
}

void WarnPopup::joinModalDialog()
{
    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (!dialog || dialog == parentWidget() || !isVisible())
        return;
    moveTo(dialog);
    connect(dialog, &QDialog::finished, this, [this] {  // before it is deleted, and the warning with it
        if (isVisible())
            moveTo(nullptr);
    });
}

void WarnPopup::moveTo(QWidget* parent)
{
    const QPoint at = pos();
    if (parentWidget())
        parentWidget()->disconnect(this);
    setParent(parent, windowFlags());
    move(at);
    show();
}

void WarnPopup::keyPressEvent(QKeyEvent* e)
{
    if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
        e->accept();
        if (auto* button = qobject_cast<QPushButton*>(focusWidget()))  // the user went there with the Tab key
            button->click();
        return;
    }
    QDialog::keyPressEvent(e);
}

void WarnPopup::updateCountdown()
{
    const qint64 secs = QDateTime::currentDateTimeUtc().secsTo(m_startUtc);
    m_countdown->setText(secs > 0 ? QString::fromUtf8("%1:%2").arg(secs / 60).arg(secs % 60, 2, 10, QLatin1Char('0'))
                                  : QString::fromUtf8("now"));
}

} // namespace gf
