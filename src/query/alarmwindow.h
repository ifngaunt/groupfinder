#pragma once
// "Connect Alarm Settings": per server — on/off, which groups, which sound; live preview of who matches.
#include <QDialog>
#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>

#include "query/groupquery.h"

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;

namespace gf {

class GroupChecklist;
class QueryController;
class ServerBox;

class AlarmWindow : public QDialog {
    Q_OBJECT
public:
    AlarmWindow(QueryController* controller, QWidget* parent = nullptr);

    // `preset` and `any` (from Find Users → "Set as connect alarm…") replace the stored groups and enable the alarm.
    void showServer(quint64 schid, const QVector<GroupInfo>* preset, bool any);
    quint64 schid() const;  // the server shown; 0 = none, or it is not connected

protected:
    void keyPressEvent(QKeyEvent* e) override;  // Enter (e.g. in the filter) must not mean "Save"

private:
    enum Setting { Enabled = 1, Any = 2, Groups = 4, Sound = 8 };
    // The settings shown for one server (see GfAlarmConfig). Unsaved changes stay here while the window is open, so
    // a new group list, a reconnect or a look at another server does not drop them.
    struct Draft {
        int     edited  = 0;  // the Settings the user has changed here; the others follow the saved alarm
        bool    enabled = false;
        bool    any     = false;
        QString query, sound;
    };
    Draft& currentDraft();  // the selected server's, with the saved alarm as it is now
    QStringList unsavedServers() const;
    void   onEdited(int settings);  // the user changed these: note them in the draft
    void   loadServer();   // show the selected server's draft
    bool   followSaved();  // show what a command has changed in the saved alarm; false if nothing
    void   applyGroups();  // (re)tick groups once the server's group list is known
    void   updatePreview();
    void   save();
    void   browseSound();
    void   testSound();

    QueryController*      m_c;
    QHash<QString, Draft> m_drafts;  // by ServerBox::serverId()
    bool                  m_loading   = false;  // the widgets are being filled, that is not an edit
    ServerBox*            m_server    = nullptr;
    QCheckBox*            m_enabled   = nullptr;
    GroupChecklist*       m_groups    = nullptr;
    QLabel*               m_unknown   = nullptr;
    QLineEdit*            m_sound     = nullptr;
    QLabel*               m_soundNote = nullptr;
    QLabel*               m_preview   = nullptr;
    QLabel*               m_note      = nullptr;  // users may be hidden in channels that are not subscribed
    QLabel*               m_saveNote  = nullptr;  // why Save did nothing, until the next change
    QPushButton*          m_save      = nullptr;
};

} // namespace gf
