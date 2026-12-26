// Loads the real groupfinder.dll into a fake TeamSpeak client and drives it.
//
//   gf_harness.exe <groupfinder.dll> <mode> <outdir>
//
// Modes: see HARNESS_MODES_ALL in scripts/build.sh. Prints "HARNESS OK <mode>" on success,
// "HARNESS FAIL: ..." otherwise (exit 1). Everything is also written to <outdir>/harness-<mode>.log.
// Only the TS3 functions the plugin is expected to call are faked; any other call hits a null
// pointer and crashes the harness loudly.
#include <QAbstractButton>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDateEdit>
#include <QDialog>
#include <QSettings>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPushButton>
#include <QTableWidget>
#include <QTextDocument>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QFile>
#include <QHash>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLocale>
#include <QPointer>
#include <QSpinBox>
#include <QTimeEdit>
#include <QTemporaryDir>
#include <QTimeZone>
#include <QThread>
#include <QTimer>
#include <QWidget>
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "matchcases.h"
#include "meetings/meeting.h"
#include "teamspeak/public_definitions.h"
#include "teamspeak/public_errors.h"
#include "teamspeak/public_errors_rare.h"
#include "teamspeak/public_rare_definitions.h"
#include "ts3_functions.h"

namespace {

// ------------------------------------------------------------------ logging / checks
QFile g_log;
bool  g_failOnThreadWarning = false;
bool  g_lastWindowClosed    = false;  // closing one of our windows must never look like "app's last window closed"

void logLine(const QString& s)
{
    const QByteArray b = s.toUtf8() + "\n";
    fwrite(b.constData(), 1, size_t(b.size()), stdout);
    fflush(stdout);
    if (g_log.isOpen()) {
        g_log.write(b);
        g_log.flush();
    }
}

[[noreturn]] void fail(const QString& why)
{
    logLine(QStringLiteral("HARNESS FAIL: ") + why);
    _exit(1);  // don't run destructors that may call into a half-unloaded plugin
}

#define CHECK(cond, msg)                                                                   \
    do {                                                                                   \
        if (!(cond))                                                                       \
            fail(QStringLiteral("%1 [%2:%3]").arg(QString(msg)).arg(__FILE__).arg(__LINE__)); \
    } while (0)

void qtMessages(QtMsgType type, const QMessageLogContext&, const QString& msg)
{
    logLine(QStringLiteral("[qt:%1] %2").arg(int(type)).arg(msg));
    if (g_failOnThreadWarning && msg.contains(QLatin1String("thread"), Qt::CaseInsensitive))
        fail(QStringLiteral("Qt thread warning: ") + msg);
    if (type == QtFatalMsg)
        fail(QStringLiteral("Qt fatal: ") + msg);
}

void pump(int ms)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        QThread::msleep(5);
    }
}

// Pump events until cond() holds (or timeoutMs passes) — robust against slow first-time work such as
// Qt loading the font database when the first window is drawn.
template <class Cond>
bool waitFor(Cond cond, int timeoutMs = 5000)
{
    QElapsedTimer t;
    t.start();
    while (!cond()) {
        if (t.elapsed() > timeoutMs)
            return false;
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        QThread::msleep(5);
    }
    return true;
}

QWidget* findVisible(const QString& objectName)
{
    for (QWidget* w : QApplication::topLevelWidgets())
        if (w->isVisible() && w->objectName() == objectName)
            return w;
    return nullptr;
}

// ------------------------------------------------------------------ fake TeamSpeak world
struct FakeServer {
    uint64         schid;
    int            status;
    QString        name, uid, host;
    unsigned short port;
    uint64         selfChannel;
};
struct FakeChannel {
    uint64  id, parent, order;
    QString name;
};
struct Move {
    uint64  schid;
    anyID   clid;
    uint64  channel;
    QString password;
};
struct Print {
    uint64  schid;
    QString text;
};
struct Connect {
    int     tab;
    QString label, address, password, nickname, channel, channelPassword;
    uint64  schid;
};

const anyID              kSelf = 5;
const QVector<FakeChannel> kChannels = {
    {10, 0, 0, QStringLiteral("Lobby")},
    {11, 0, 10, QStringLiteral("Ops")},
    {12, 11, 0, QStringLiteral("Briefing")},
    {13, 0, 11, QStringLiteral("AFK")},
};
struct FakeClient {
    anyID   clid;
    QString nick, uid, groups;
    uint64  channel;
};
const QVector<FakeClient> kClients = {
    {5, QStringLiteral("Dave"), QStringLiteral("daveUID="), QStringLiteral("6"), 10},
    {7, QStringLiteral("Alice"), QStringLiteral("aliceUID="), QStringLiteral("6,62"), 12},
    {8, QStringLiteral("Bob"), QStringLiteral("bobUID="), QStringLiteral("62"), 13},
    {9, QStringLiteral("Carol"), QStringLiteral("carolUID="), QStringLiteral("10"), 10},
};
FakeClient g_extraClient{};  // one more user for a single mode (clid 0 = none)
QVector<FakeClient>  g_crowd;   // many more
QHash<anyID, uint64> g_wentTo;  // users who are in another channel now
QVector<anyID>       g_left;    // users who are not online any more
const QVector<QPair<uint64, QString>> kGroups = {
    {6, QStringLiteral("Guest")}, {62, QStringLiteral("Head Administrator")}, {9, QStringLiteral("Admin")}, {10, QStringLiteral("Admin")}};
const FakeClient* client(anyID clid)
{
    if (g_left.contains(clid))
        return nullptr;
    if (g_extraClient.clid && g_extraClient.clid == clid)
        return &g_extraClient;
    for (const auto* all : {&kClients, static_cast<const QVector<FakeClient>*>(&g_crowd)})
        for (const auto& c : *all)
            if (c.clid == clid)
                return &c;
    return nullptr;
}
// Plugin callbacks the fake client calls back into asynchronously (set while a plugin is loaded).
void (*g_onGroup)(uint64, uint64, const char*, int, int, int) = nullptr;
void (*g_onGroupsDone)(uint64)                                = nullptr;
int  groupListRequests                                        = 0;
enum class ListAnswer { Send, NoRight, Busy, Silent };  // what a server does when asked for its groups
QHash<uint64, ListAnswer> g_listAnswer;                 // schid -> answer, otherwise Send
QVector<QPair<uint64, QString>> g_extraGroups;  // extra server groups for a single mode
QVector<QPair<uint64, QString>> g_templateGroups;  // group templates (type 0), which nobody can be a member of
QString lastSound;
QString         g_unplayable;    // a sound file that TeamSpeak refuses to play (empty = plays everything)
QVector<uint64> g_unsubscribed;  // channels the user is not subscribed to

QVector<FakeServer> servers;
QVector<Move>       moves;
QVector<Connect>    connects;
QStringList         prints;
QVector<Print>      tabPrints;          // the same lines with the tab they went to
uint64              lastSoundTab = 0;
QHash<uint64, QVector<FakeChannel>>    g_channelsOf;     // schid -> its own channels, instead of kChannels
QHash<QPair<uint64, uint64>, QString>  g_knownPasswords;  // schid, channel -> what the client remembers
QHash<uint64, QString>                 g_nicknames;       // schid -> own nickname, instead of "Dave"
QHash<uint64, QString>                 g_serverPasswords;  // schid -> the server password TeamSpeak connected with
bool                                   g_refuseMoves = false;
unsigned int                           g_refusal     = ERROR_channel_invalid_password;  // why
bool                                   g_deadLine    = false;  // moves are sent, but never reach the server
bool                                   g_noAnswer    = false;  // moves work, but the client does not pass on the server's "ok"
bool                                   g_newTabInFront = false;  // the user looks at the tab that guiConnect has opened
bool                                   g_silentLookup  = false;  // the address is not found: the tab stays disconnected, no event says so
QHash<QString, QString>                g_uidAt;                  // address -> unique ID of the server there, otherwise UID1
int  (*g_onError)(uint64, const char*, unsigned int, const char*, const char*) = nullptr;
int  (*g_onPermissionError)(uint64, const char*, unsigned int, const char*, unsigned int) = nullptr;
std::atomic<int> g_handledErrors{0}, g_unhandledErrors{0};  // answers with one of our return codes: kept from the chat or not
int                 sounds = 0, returnCodes = 0;
uint64              currentSchid = 1;
QByteArray          configDir;

FakeServer* server(uint64 schid)
{
    for (auto& s : servers)
        if (s.schid == schid)
            return &s;
    return nullptr;
}
bool connected(uint64 schid)
{
    const FakeServer* s = server(schid);
    return s && s->status == STATUS_CONNECTION_ESTABLISHED;
}
const QVector<FakeChannel>& channelsOf(uint64 schid)
{
    const auto own = g_channelsOf.constFind(schid);
    return own != g_channelsOf.constEnd() ? *own : kChannels;
}
const FakeChannel* channel(uint64 schid, uint64 id)
{
    for (const auto& c : channelsOf(schid))
        if (c.id == id)
            return &c;
    return nullptr;
}
char* dup(const QString& s)
{
    const QByteArray b = s.toUtf8();
    char* p = static_cast<char*>(malloc(size_t(b.size()) + 1));
    memcpy(p, b.constData(), size_t(b.size()) + 1);
    return p;
}
void copyOut(char* dst, size_t max, const QString& s)
{
    if (!dst || !max)
        return;
    const QByteArray b = s.toUtf8();
    strncpy(dst, b.constData(), max - 1);
    dst[max - 1] = '\0';
}
QString pathOf(uint64 schid, uint64 id)
{
    QStringList parts;
    for (const FakeChannel* c = channel(schid, id); c; c = c->parent ? channel(schid, c->parent) : nullptr)
        parts.prepend(c->name);
    return parts.join(QLatin1Char('/'));
}

unsigned int f_freeMemory(void* p) { free(p); return ERROR_ok; }
unsigned int f_logMessage(const char* m, enum LogLevel, const char*, uint64) { logLine(QStringLiteral("[ts3log] ") + QString::fromUtf8(m)); return ERROR_ok; }
void         f_getConfigPath(char* path, size_t maxLen) { copyOut(path, maxLen, QString::fromUtf8(configDir)); }
unsigned int f_getServerConnectionHandlerList(uint64** r)
{
    *r = static_cast<uint64*>(malloc(sizeof(uint64) * size_t(servers.size() + 1)));
    for (int i = 0; i < servers.size(); ++i)
        (*r)[i] = servers[i].schid;
    (*r)[servers.size()] = 0;
    return ERROR_ok;
}
unsigned int f_getConnectionStatus(uint64 schid, int* r)
{
    const FakeServer* s = server(schid);
    *r = s ? s->status : STATUS_DISCONNECTED;
    return s ? ERROR_ok : 1u;
}
unsigned int f_getServerVariableAsString(uint64 schid, size_t flag, char** r)
{
    const FakeServer* s = server(schid);
    if (!s || s->status < STATUS_CONNECTED)  // known before the connection is complete
        return ERROR_not_connected;
    *r = dup(flag == VIRTUALSERVER_NAME ? s->name : flag == VIRTUALSERVER_UNIQUE_IDENTIFIER ? s->uid : QString());
    return ERROR_ok;
}
unsigned int f_requestServerVariables(uint64) { return ERROR_ok; }
unsigned int f_getServerConnectInfo(uint64 schid, char* host, unsigned short* port, char* password, size_t maxLen)
{
    if (!connected(schid))
        return 1;
    copyOut(host, maxLen, server(schid)->host);
    *port = server(schid)->port;
    copyOut(password, maxLen, g_serverPasswords.value(schid));
    return 0;
}
unsigned int f_getClientSelfVariableAsString(uint64 schid, size_t flag, char** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    *r = dup(flag == CLIENT_NICKNAME ? g_nicknames.value(schid, QStringLiteral("Dave")) : QString());
    return ERROR_ok;
}
unsigned int f_getClientID(uint64 schid, anyID* r)
{
    *r = kSelf;
    return connected(schid) ? ERROR_ok : ERROR_not_connected;
}
unsigned int f_getChannelOfClient(uint64 schid, anyID clid, uint64* r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    if (clid == kSelf) {
        *r = server(schid)->selfChannel;
        return ERROR_ok;
    }
    const FakeClient* c = client(clid);
    if (!c)
        return ERROR_not_connected;
    *r = g_wentTo.value(clid, c->channel);
    return ERROR_ok;
}
// The server's answer to a request with a return code. A missing right has its own event.
void answerRequest(uint64 schid, const QByteArray& code, unsigned int error, const char* text)
{
    int handled = 0;
    if (error == ERROR_permissions_client_insufficient)
        handled = g_onPermissionError ? g_onPermissionError(schid, text, error, code.constData(), 1) : 0;
    else if (g_onError)
        handled = g_onError(schid, text, error, code.constData(), "");
    ++(handled ? g_handledErrors : g_unhandledErrors);
}
unsigned int f_getChannelList(uint64 schid, uint64** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    const auto& all = channelsOf(schid);
    *r = static_cast<uint64*>(malloc(sizeof(uint64) * size_t(all.size() + 1)));
    for (int i = 0; i < all.size(); ++i)
        (*r)[i] = all[i].id;
    (*r)[all.size()] = 0;
    return ERROR_ok;
}
unsigned int f_getChannelVariableAsString(uint64 schid, uint64 id, size_t flag, char** r)
{
    const FakeChannel* c = channel(schid, id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = dup(flag == CHANNEL_NAME ? c->name : QString());
    return ERROR_ok;
}
unsigned int f_getChannelVariableAsUInt64(uint64 schid, uint64 id, size_t flag, uint64* r)
{
    const FakeChannel* c = channel(schid, id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = flag == CHANNEL_ORDER ? c->order : 0;
    return ERROR_ok;
}
unsigned int f_getChannelVariableAsInt(uint64 schid, uint64 id, size_t flag, int* r)
{
    if (!connected(schid) || !channel(schid, id))
        return ERROR_channel_invalid_id;
    *r = flag == CHANNEL_FLAG_ARE_SUBSCRIBED && !g_unsubscribed.contains(id) ? 1 : 0;
    return ERROR_ok;
}
unsigned int f_getParentChannelOfChannel(uint64 schid, uint64 id, uint64* r)
{
    const FakeChannel* c = channel(schid, id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = c->parent;
    return ERROR_ok;
}
unsigned int f_getChannelConnectInfo(uint64 schid, uint64 id, char* path, char* password, size_t maxLen)
{
    if (!connected(schid) || !channel(schid, id))
        return 1;
    copyOut(path, maxLen, pathOf(schid, id));
    copyOut(password, maxLen, g_knownPasswords.value({schid, id}));
    return 0;
}
unsigned int f_getChannelIDFromChannelNames(uint64 schid, char** names, uint64* r)
{
    *r = 0;
    if (!connected(schid))
        return ERROR_not_connected;
    uint64 parent = 0;
    // Like the real client (verified from a TS3 crash dump): the array ends at an EMPTY STRING and every
    // entry is dereferenced until then — a NULL terminator crashes TeamSpeak with an access violation.
    for (int i = 0; names[i][0] != '\0'; ++i) {
        uint64 found = 0;
        for (const auto& c : channelsOf(schid))
            if (c.parent == parent && c.name == QString::fromUtf8(names[i]))
                found = c.id;
        if (!found)
            return ERROR_channel_invalid_id;
        parent = found;
    }
    *r = parent;
    return ERROR_ok;
}
unsigned int f_requestClientMove(uint64 schid, anyID clid, uint64 ch, const char* pw, const char* rc)
{
    moves << Move{schid, clid, ch, QString::fromUtf8(pw ? pw : "")};
    logLine(QStringLiteral("[ts3] move schid=%1 clid=%2 channel=%3").arg(schid).arg(clid).arg(ch));
    if (g_deadLine)
        return ERROR_ok;
    if (g_noAnswer) {
        if (FakeServer* s = server(schid))
            s->selfChannel = ch;
        return ERROR_ok;
    }
    // The server's answer arrives later, on another thread, also if all is well.
    std::thread([schid, code = QByteArray(rc), error = g_refuseMoves ? g_refusal : ERROR_ok] {
        QThread::msleep(10);
        answerRequest(schid, code, error, error == ERROR_ok ? "ok" : error == ERROR_channel_invalid_password ? "invalid channel password" : "insufficient client permissions");
    }).detach();
    if (FakeServer* s = g_refuseMoves ? nullptr : server(schid))
        s->selfChannel = ch;
    return ERROR_ok;
}
void f_createReturnCode(const char*, char* rc, size_t maxLen) { copyOut(rc, maxLen, QStringLiteral("rc%1").arg(++returnCodes)); }
unsigned int f_guiConnect(enum PluginConnectTab tab, const char* label, const char* address, const char* spw, const char* nick,
                          const char* chan, const char* cpw, const char*, const char*, const char*, const char*, const char*,
                          const char*, const char*, uint64* sch)
{
    uint64 id = 1;
    for (const auto& s : servers)
        id = std::max(id, s.schid + 1);
    // As the name of the constant says: the current tab is used again if it is not connected.
    if (tab == PLUGIN_CONNECT_TAB_NEW_IF_CURRENT_CONNECTED && server(currentSchid) && !connected(currentSchid))
        id = currentSchid;
    else
        servers << FakeServer{id};
    const QString addr = QString::fromUtf8(address), host = addr.section(QLatin1Char(':'), 0, 0);
    *server(id) = {id, g_silentLookup ? STATUS_DISCONNECTED : STATUS_CONNECTING, QString::fromUtf8(label), g_uidAt.value(host, QStringLiteral("UID1")), host,
                   static_cast<unsigned short>(addr.section(QLatin1Char(':'), 1).toUInt()), 10};
    if (g_newTabInFront)
        currentSchid = id;
    connects << Connect{int(tab), QString::fromUtf8(label), addr, QString::fromUtf8(spw), QString::fromUtf8(nick),
                        QString::fromUtf8(chan), QString::fromUtf8(cpw), id};
    *sch = id;
    logLine(QStringLiteral("[ts3] guiConnect %1 channel=%2 -> schid %3").arg(addr, QString::fromUtf8(chan)).arg(id));
    return ERROR_ok;
}
uint64 f_getCurrentServerConnectionHandlerID() { return currentSchid; }
void   f_printMessage(uint64 schid, const char* m, enum PluginMessageTarget)
{
    prints << QString::fromUtf8(m);
    tabPrints << Print{schid, prints.last()};
    logLine(QStringLiteral("[ts3 tab %1] %2").arg(schid).arg(QString::fromUtf8(m)));
}
void f_printMessageToCurrentTab(const char* m)
{
    prints << QString::fromUtf8(m);
    tabPrints << Print{currentSchid, prints.last()};
    logLine(QStringLiteral("[ts3 current tab] ") + QString::fromUtf8(m));
}
unsigned int f_playWaveFile(uint64 schid, const char* path)
{
    if (!g_unplayable.isEmpty() && QDir::fromNativeSeparators(QString::fromUtf8(path)) == g_unplayable)
        return ERROR_sound_invalid_wave;
    ++sounds;
    lastSoundTab = schid;
    lastSound = QString::fromUtf8(path);
    logLine(QStringLiteral("[ts3] playWaveFile ") + QString::fromUtf8(path));
    return ERROR_ok;
}
void sendGroupList(uint64 schid)
{
    for (const auto& g : g_templateGroups)
        g_onGroup(schid, g.first, g.second.toUtf8().constData(), 0, 0, 1);
    for (const auto& g : kGroups + g_extraGroups)
        g_onGroup(schid, g.first, g.second.toUtf8().constData(), 1, 0, 1);
    g_onGroupsDone(schid);
}
unsigned int f_requestServerGroupList(uint64 schid, const char* returnCode)
{
    ++groupListRequests;
    const ListAnswer answer = g_listAnswer.value(schid);
    if (answer == ListAnswer::NoRight || answer == ListAnswer::Busy)
        std::thread([schid, answer, code = QByteArray(returnCode)] {
            QThread::msleep(10);
            if (answer == ListAnswer::NoRight)
                answerRequest(schid, code, ERROR_permissions_client_insufficient, "insufficient client permissions");
            else
                answerRequest(schid, code, ERROR_client_is_flooding, "client is flooding");
        }).detach();
    if (answer != ListAnswer::Send)
        return ERROR_ok;
    // Like TS3: the list arrives later, one onServerGroupListEvent per group, then ...FinishedEvent.
    // May be called from any thread (e.g. a connect callback), so schedule the reply on the main thread.
    QMetaObject::invokeMethod(qApp, [schid, code = QByteArray(returnCode)] {
        QTimer::singleShot(10, [schid, code] {
            if (!g_onGroup || !g_onGroupsDone || !connected(schid))
                return;
            sendGroupList(schid);
            if (!code.isEmpty())
                answerRequest(schid, code, ERROR_ok, "ok");
        });
    }, Qt::QueuedConnection);
    return ERROR_ok;
}
unsigned int f_getClientList(uint64 schid, anyID** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    *r = static_cast<anyID*>(malloc(sizeof(anyID) * size_t(kClients.size() + g_crowd.size() + 2)));
    int n = 0;
    for (const auto& c : kClients + g_crowd + QVector<FakeClient>{g_extraClient})  // clid 0 ends the list
        if (!g_left.contains(c.clid))
            (*r)[n++] = c.clid;
    (*r)[n] = 0;
    return ERROR_ok;
}
unsigned int f_getClientVariableAsString(uint64, anyID clid, size_t flag, char** r)
{
    const FakeClient* c = client(clid);
    if (!c)
        return ERROR_not_connected;
    *r = dup(flag == CLIENT_SERVERGROUPS ? c->groups : flag == CLIENT_NICKNAME ? c->nick : c->uid);
    return ERROR_ok;
}

unsigned int f_getErrorMessage(unsigned int code, char** r)
{
    *r = dup(QStringLiteral("client text for error %1").arg(code));
    return ERROR_ok;
}

TS3Functions fakeFunctions()
{
    TS3Functions f{};
    f.freeMemory                    = f_freeMemory;
    f.logMessage                    = f_logMessage;
    f.getErrorMessage               = f_getErrorMessage;
    f.getConfigPath                 = f_getConfigPath;
    f.getServerConnectionHandlerList = f_getServerConnectionHandlerList;
    f.getConnectionStatus           = f_getConnectionStatus;
    f.getServerVariableAsString     = f_getServerVariableAsString;
    f.requestServerVariables        = f_requestServerVariables;
    f.getServerConnectInfo          = f_getServerConnectInfo;
    f.getClientSelfVariableAsString = f_getClientSelfVariableAsString;
    f.getClientID                   = f_getClientID;
    f.getChannelOfClient            = f_getChannelOfClient;
    f.getChannelList                = f_getChannelList;
    f.getChannelVariableAsString    = f_getChannelVariableAsString;
    f.getChannelVariableAsUInt64    = f_getChannelVariableAsUInt64;
    f.getChannelVariableAsInt       = f_getChannelVariableAsInt;
    f.getParentChannelOfChannel     = f_getParentChannelOfChannel;
    f.getChannelConnectInfo         = f_getChannelConnectInfo;
    f.getChannelIDFromChannelNames  = f_getChannelIDFromChannelNames;
    f.requestClientMove             = f_requestClientMove;
    f.createReturnCode              = f_createReturnCode;
    f.guiConnect                    = f_guiConnect;
    f.getCurrentServerConnectionHandlerID = f_getCurrentServerConnectionHandlerID;
    f.printMessage                  = f_printMessage;
    f.printMessageToCurrentTab      = f_printMessageToCurrentTab;
    f.playWaveFile                  = f_playWaveFile;
    f.requestServerGroupList        = f_requestServerGroupList;
    f.getClientList                 = f_getClientList;
    f.getClientVariableAsString     = f_getClientVariableAsString;
    return f;
}

// ------------------------------------------------------------------ plugin loader
using SetFns       = void (*)(const struct TS3Functions);
using IntFn        = int (*)();
using VoidFn       = void (*)();
using RegId        = void (*)(const char*);
using InitMenus    = void (*)(struct PluginMenuItem***, char**);
using InitHotkeys  = void (*)(struct PluginHotkey***);
using FreeMem      = void (*)(void*);
using ProcCmd      = int (*)(uint64, const char*);
using Configure    = void (*)(void*, void*);
using OnHotkey     = void (*)(const char*);
using OnMenu       = void (*)(uint64, enum PluginMenuType, int, uint64);
using OnConnect    = void (*)(uint64, int, unsigned int);

struct Plugin {
    HMODULE h = nullptr;

    template <class T>
    T sym(const char* name, bool required = true)
    {
        auto p = reinterpret_cast<T>(GetProcAddress(h, name));
        if (!p && required)
            fail(QStringLiteral("missing export %1").arg(QString::fromLatin1(name)));
        return p;
    }
    void load(const QString& dll)
    {
        h = LoadLibraryW(reinterpret_cast<const wchar_t*>(dll.utf16()));
        CHECK(h, QStringLiteral("LoadLibrary failed, error %1").arg(GetLastError()));
        sym<SetFns>("ts3plugin_setFunctionPointers")(fakeFunctions());
        CHECK(sym<IntFn>("ts3plugin_init")() == 0, "ts3plugin_init failed");
        g_onGroup      = sym<void (*)(uint64, uint64, const char*, int, int, int)>("ts3plugin_onServerGroupListEvent");
        g_onGroupsDone = sym<void (*)(uint64)>("ts3plugin_onServerGroupListFinishedEvent");
        g_onError      = sym<int (*)(uint64, const char*, unsigned int, const char*, const char*)>("ts3plugin_onServerErrorEvent");
        g_onPermissionError = sym<int (*)(uint64, const char*, unsigned int, const char*, unsigned int)>("ts3plugin_onServerPermissionErrorEvent", false);
        sym<RegId>("ts3plugin_registerPluginID")("harness.plugin.id");
        pump(300);
    }
    void hotkey(const char* keyword) { sym<OnHotkey>("ts3plugin_onHotkeyEvent")(keyword); }
    void unload()
    {
        g_onGroup      = nullptr;
        g_onGroupsDone = nullptr;
        g_onError      = nullptr;
        g_onPermissionError = nullptr;
        sym<VoidFn>("ts3plugin_shutdown")();
        pump(50);
        for (QWidget* w : QApplication::allWidgets())
            CHECK(!w->objectName().startsWith(QLatin1String("gf")), "widget survived shutdown: " + w->objectName());
        FreeLibrary(h);
        h = nullptr;
        // The unload checks are only meaningful if the DLL is really gone from the process.
        CHECK(!GetModuleHandleW(L"groupfinder.dll"), "groupfinder.dll still mapped after FreeLibrary (something pinned it)");
        pump(100);
    }
};

void resetWorld()
{
    servers = {{1, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Test Server"), QStringLiteral("UID1"), QStringLiteral("ts.example.com"), 9987, 10}};
    moves.clear();
    connects.clear();
    prints.clear();
    tabPrints.clear();
    g_channelsOf.clear();
    g_knownPasswords.clear();
    g_nicknames.clear();
    g_serverPasswords.clear();
    g_refuseMoves     = false;
    g_refusal         = ERROR_channel_invalid_password;
    g_deadLine        = false;
    g_noAnswer        = false;
    g_newTabInFront   = false;
    g_silentLookup    = false;
    g_uidAt.clear();
    g_handledErrors   = 0;
    g_unhandledErrors = 0;
    g_listAnswer.clear();
    g_wentTo.clear();
    g_left.clear();
    lastSoundTab      = 0;
    sounds            = 0;
    lastSound.clear();
    groupListRequests = 0;
    g_extraGroups.clear();
    g_templateGroups.clear();
    g_extraClient     = FakeClient{};
    g_crowd.clear();
    g_unplayable.clear();
    g_unsubscribed.clear();
    currentSchid      = 1;
}

QString iniPath() { return QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("groupfinder_meetings.ini")); }

gf::Meeting fixture(const QString& id, const QString& name, const QString& path, quint64 channelId)
{
    gf::Meeting m;
    m.id                  = id;
    m.name                = name;
    m.serverName          = QStringLiteral("Test Server");
    m.serverUid           = QStringLiteral("UID1");
    m.host                = QStringLiteral("ts.example.com");
    m.port                = 9987;
    m.nickname            = QStringLiteral("Gaunt");
    m.channelId           = channelId;
    m.channelPath         = path;
    m.schedule.startDate  = QDate(2020, 1, 1);
    m.schedule.time       = QDateTime::currentDateTimeUtc().addSecs(12 * 3600).time();  // far from "now"
    m.schedule.timeZoneId = "UTC";
    m.schedule.repeat     = gf::Repeat::Daily;
    return m;
}

void grab(QWidget* w, const QString& out, const QString& name)
{
    CHECK(w, "nothing to grab: " + name);
    const QString file = QDir(out).filePath(name + QStringLiteral(".png"));
    CHECK(w->grab().save(file), "could not save " + file);
    logLine(QStringLiteral("screenshot: ") + file);
}

template <class T>
T* child(QWidget* top, const char* name)
{
    T* c = top ? top->findChild<T*>(QString::fromLatin1(name)) : nullptr;
    CHECK(c, QStringLiteral("missing widget %1").arg(QString::fromLatin1(name)));
    return c;
}

// ------------------------------------------------------------------ modes
void modeLifecycle(const QString& dll)
{
    resetWorld();
    Plugin p;
    p.load(dll);

    struct PluginMenuItem** items = nullptr;
    char* icon = nullptr;
    p.sym<InitMenus>("ts3plugin_initMenus")(&items, &icon);
    auto freeMem = p.sym<FreeMem>("ts3plugin_freeMemory");
    int nMenus = 0;
    for (; items && items[nMenus]; ++nMenus)
        freeMem(items[nMenus]);
    freeMem(items);
    if (icon)
        freeMem(icon);
    logLine(QStringLiteral("menus: %1").arg(nMenus));

    int nHotkeys = -1;
    if (auto initHotkeys = p.sym<InitHotkeys>("ts3plugin_initHotkeys", false)) {
        struct PluginHotkey** hk = nullptr;
        initHotkeys(&hk);
        for (nHotkeys = 0; hk && hk[nHotkeys]; ++nHotkeys) {
            logLine(QStringLiteral("hotkey: %1 = %2").arg(QString::fromUtf8(hk[nHotkeys]->keyword), QString::fromUtf8(hk[nHotkeys]->description)));
            freeMem(hk[nHotkeys]);
        }
        freeMem(hk);
    }
    logLine(QStringLiteral("hotkeys: %1").arg(nHotkeys));
    CHECK(nMenus == 4, QStringLiteral("expected 4 menu items, got %1").arg(nMenus));
    CHECK(nHotkeys == 6, QStringLiteral("expected 6 hotkeys, got %1").arg(nHotkeys));

    prints.clear();
    p.hotkey("gf_alarm_toggle");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("No groups chosen")), "gf_alarm_toggle without groups gave no hint");
    prints.clear();
    p.hotkey("gf_find_alarm");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("No groups chosen")), "gf_find_alarm without groups gave no hint");

    CHECK(p.sym<ProcCmd>("ts3plugin_processCommand")(1, "help") == 0, "processCommand(help) not handled");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Usage: /findgroup")), "help text not printed");
    prints.clear();
    CHECK(p.sym<ProcCmd>("ts3plugin_processCommand")(1, "") == 0, "processCommand without arguments not handled");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Usage: /findgroup")), "bare /findgroup printed no usage");

    p.sym<Configure>("ts3plugin_configure")(nullptr, nullptr);
    pump(500);
    QWidget* scheduler = findVisible(QStringLiteral("gfSchedulerWindow"));
    CHECK(scheduler, "scheduler window not shown by ts3plugin_configure");
    for (const QLabel* l : scheduler->findChildren<QLabel*>())  // the column Repeats is in the meeting's own time zone
        CHECK(!l->text().contains(QLatin1String("local time")) || l->text().contains(QLatin1String("Next start is shown in your local time")), "not every time is local: " + l->text());
    p.unload();
}

void modeExecute(const QString& dll)
{
    const gf::Meeting op   = fixture(QStringLiteral("op"), QStringLiteral("Op"), QStringLiteral("Ops/Briefing"), 12);
    const gf::Meeting gone = fixture(QStringLiteral("gone"), QStringLiteral("Gone"), QStringLiteral("Nope"), 999);

    // A: connected to the meeting's server -> move self into the channel.
    resetWorld();
    gf::MeetingStore(iniPath()).save({op});
    {
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(300);
        CHECK(moves.size() == 1, QStringLiteral("A: expected 1 move, got %1").arg(moves.size()));
        CHECK(moves[0].schid == 1 && moves[0].clid == kSelf && moves[0].channel == 12, "A: wrong move target");
        CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("[Meetings]")), "A: no [Meetings] message");
        p.unload();
    }

    // B: channel no longer exists -> message, no move.
    resetWorld();
    gf::MeetingStore(iniPath()).save({gone});
    {
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(300);
        CHECK(moves.isEmpty(), "B: moved although the channel does not exist");
        CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("not found")), "B: no 'not found' message");
        p.unload();
    }

    // C: not connected to that server -> new tab via guiConnect, then verify channel after connect.
    resetWorld();
    servers[0].status = STATUS_DISCONNECTED;
    gf::MeetingStore(iniPath()).save({op});
    {
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(300);
        CHECK(connects.size() == 1, QStringLiteral("C: expected 1 guiConnect, got %1").arg(connects.size()));
        const Connect c = connects[0];
        CHECK(c.tab == PLUGIN_CONNECT_TAB_NEW_IF_CURRENT_CONNECTED, "C: wrong tab mode");
        CHECK(c.address == QLatin1String("ts.example.com:9987"), "C: wrong address " + c.address);
        CHECK(c.channel == QLatin1String("Ops/Briefing"), "C: wrong channel " + c.channel);
        CHECK(c.nickname == QLatin1String("Gaunt"), "C: wrong nickname " + c.nickname);
        server(c.schid)->status = STATUS_CONNECTION_ESTABLISHED;  // TS3 put us in Lobby (10)
        p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(c.schid, STATUS_CONNECTION_ESTABLISHED, 0);
        pump(300);
        CHECK(moves.size() == 1 && moves[0].schid == c.schid && moves[0].channel == 12, "C: no move after connecting");
        p.unload();
    }

    // D: "Join next" pressed twice while the connection is still being made -> only one new tab.
    resetWorld();
    servers[0].status = STATUS_DISCONNECTED;
    gf::MeetingStore(iniPath()).save({op});
    {
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(200);
        p.hotkey("gf_join_next");
        pump(300);
        CHECK(connects.size() == 1, QStringLiteral("D: expected 1 guiConnect, got %1").arg(connects.size()));
        p.unload();
    }
}

gf::Meeting startingIn(const QString& id, int secs)
{
    gf::Meeting m       = fixture(id, id, QStringLiteral("Ops/Briefing"), 12);
    m.schedule.time     = QDateTime::currentDateTimeUtc().addSecs(secs).time();
    m.action            = gf::Action::WarnThenMove;
    m.warnMinutes       = 2;
    return m;
}

void modeScreenshots(const QString& dll, const QString& out)
{
    resetWorld();
    gf::Meeting op = fixture(QStringLiteral("op"), QStringLiteral("Weekly op"), QStringLiteral("Ops/Briefing"), 12);
    op.schedule.repeat     = gf::Repeat::Weekly;
    op.schedule.weekdays   = 0x02 | 0x08;
    op.schedule.time       = QTime(20, 0);
    op.schedule.timeZoneId = "Europe/Berlin";
    gf::Meeting standup = fixture(QStringLiteral("standup"), QStringLiteral("Stand-up"), QStringLiteral("Lobby"), 10);
    standup.action              = gf::Action::WarnThenMove;
    standup.enabled             = false;
    standup.schedule.time       = QTime(9, 30);
    standup.schedule.timeZoneId = "Europe/Berlin";
    gf::MeetingStore(iniPath()).save({op, standup});

    Plugin p;
    p.load(dll);
    auto onMenu = p.sym<OnMenu>("ts3plugin_onMenuItemEvent");
    onMenu(1, PLUGIN_MENU_TYPE_GLOBAL, 1003, 0);
    pump(400);
    QWidget* win = findVisible(QStringLiteral("gfSchedulerWindow"));
    CHECK(win, "scheduler not opened by Plugins menu item 1003");
    auto* table = child<QTableWidget>(win, "gfMeetingTable");
    CHECK(table->rowCount() == 2, QStringLiteral("expected 2 rows, got %1").arg(table->rowCount()));

    onMenu(1, PLUGIN_MENU_TYPE_CHANNEL, 1004, 12);
    pump(400);
    QWidget* dlg = findVisible(QStringLiteral("gfMeetingDialog"));
    CHECK(dlg, "meeting dialog not opened by channel menu item 1004");
    CHECK(child<QComboBox>(dlg, "gfChannelCombo")->currentData().toULongLong() == 12, "channel 12 not preselected");
    CHECK(child<QComboBox>(dlg, "gfServerCombo")->currentText().contains(QLatin1String("Test Server")), "server not preselected");
    child<QLineEdit>(dlg, "gfNameEdit")->setText(QStringLiteral("Raid night"));
    auto* zone = child<QComboBox>(dlg, "gfZoneCombo");  // not the zone of the machine that takes the screenshot
    zone->setCurrentIndex(zone->findData(QByteArray("Europe/Berlin")));
    pump(100);
    grab(dlg, out, QStringLiteral("meeting-dialog"));

    child<QPushButton>(dlg, "gfSaveButton")->click();
    pump(300);
    CHECK(!findVisible(QStringLiteral("gfMeetingDialog")), "dialog still open after Save");
    CHECK(table->rowCount() == 3, "new meeting not listed");
    bool found = false;
    for (const gf::Meeting& m : gf::MeetingStore(iniPath()).load())
        if (m.name == QLatin1String("Raid night")) {
            found = true;
            CHECK(m.channelId == 12 && m.channelPath == QLatin1String("Ops/Briefing"), "saved meeting has wrong channel");
            CHECK(m.serverUid == QLatin1String("UID1") && m.host == QLatin1String("ts.example.com") && m.port == 9987, "saved meeting has wrong server");
            CHECK(gf::isValid(m.schedule), "saved meeting has an invalid schedule");
        }
    CHECK(found, "new meeting not saved to the INI");
    grab(win, out, QStringLiteral("scheduler"));
    p.unload();

    // The warning pop-up, with most of its countdown left.
    resetWorld();
    gf::Meeting soon = startingIn(QStringLiteral("soon"), 107);
    soon.name        = QStringLiteral("Weekly op");
    gf::MeetingStore(iniPath()).save({soon});
    Plugin w;
    w.load(dll);
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfWarnPopup")) != nullptr; }), "warning pop-up not shown");
    pump(100);
    grab(findVisible(QStringLiteral("gfWarnPopup")), out, QStringLiteral("warn-popup"));
    w.unload();
}

void modeWarn(const QString& dll)
{
    // 1: countdown runs out -> moved automatically, pop-up closes.
    resetWorld();
    gf::MeetingStore(iniPath()).save({startingIn(QStringLiteral("Auto"), 4)});
    {
        Plugin p;
        p.load(dll);
        pump(1500);
        QWidget* pop = findVisible(QStringLiteral("gfWarnPopup"));
        CHECK(pop, "warning pop-up not shown");
        CHECK(sounds >= 1, "no sound played with the warning");
        CHECK(moves.isEmpty(), "moved before the start time");
        pump(4500);
        CHECK(moves.size() == 1 && moves[0].channel == 12, QStringLiteral("1: expected 1 move at start, got %1").arg(moves.size()));
        CHECK(!findVisible(QStringLiteral("gfWarnPopup")), "1: pop-up still open after start");
        p.unload();
    }
    // 2: "Don't move me" -> pop-up closes, no move at start.
    resetWorld();
    gf::MeetingStore(iniPath()).save({startingIn(QStringLiteral("Skip"), 4)});
    {
        Plugin p;
        p.load(dll);
        pump(1500);
        child<QPushButton>(findVisible(QStringLiteral("gfWarnPopup")), "gfDontMoveButton")->click();
        pump(300);
        CHECK(!findVisible(QStringLiteral("gfWarnPopup")), "2: pop-up not closed by Don't move me");
        pump(4500);
        CHECK(moves.isEmpty(), "2: moved although cancelled");
        p.unload();
    }
    // 3: "Move now" -> moved immediately, not again at start.
    resetWorld();
    gf::MeetingStore(iniPath()).save({startingIn(QStringLiteral("Now"), 4)});
    {
        Plugin p;
        p.load(dll);
        pump(1500);
        child<QPushButton>(findVisible(QStringLiteral("gfWarnPopup")), "gfMoveNowButton")->click();
        pump(300);
        CHECK(moves.size() == 1, "3: Move now did not move");
        pump(4500);
        CHECK(moves.size() == 1, QStringLiteral("3: moved %1 times").arg(moves.size()));
        p.unload();
    }
    // 4: "Join next" hotkey shortly before a move-at-start meeting -> not moved again at start,
    //    even after the user wandered off to another channel.
    resetWorld();
    gf::Meeting early = startingIn(QStringLiteral("Early"), 4);
    early.action      = gf::Action::MoveAtStart;
    gf::MeetingStore(iniPath()).save({early});
    {
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(300);
        CHECK(moves.size() == 1, "4: join next did not move");
        server(1)->selfChannel = 13;  // user goes to AFK
        pump(4500);
        CHECK(moves.size() == 1, QStringLiteral("4: moved again at start after joining early (%1 moves)").arg(moves.size()));
        p.unload();
    }
}

void modeThread(const QString& dll)
{
    // TS3 may call hotkey/menu/connect/error callbacks from non-GUI threads.
    g_failOnThreadWarning = true;
    resetWorld();
    gf::MeetingStore(iniPath()).save({fixture(QStringLiteral("op"), QStringLiteral("Op"), QStringLiteral("Ops/Briefing"), 12)});
    Plugin p;
    p.load(dll);
    auto onMenu    = p.sym<OnMenu>("ts3plugin_onMenuItemEvent");
    auto onConnect = p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent");
    auto onError   = p.sym<int (*)(uint64, const char*, unsigned int, const char*, const char*)>("ts3plugin_onServerErrorEvent");
    int errorResult = -1;
    std::thread worker([&] {
        p.hotkey("gf_open_meetings");
        p.hotkey("gf_open_finder");
        p.hotkey("gf_alarm_toggle");
        onMenu(1, PLUGIN_MENU_TYPE_CHANNEL, 1004, 12);
        onConnect(1, STATUS_DISCONNECTED, 0);
        onConnect(1, STATUS_CONNECTION_ESTABLISHED, 0);
        errorResult = onError(1, "some error", 1, "not-ours", "");
    });
    worker.join();
    pump(600);
    CHECK(findVisible(QStringLiteral("gfSchedulerWindow")), "scheduler not shown after hotkey from worker thread");
    CHECK(findVisible(QStringLiteral("gfMeetingDialog")), "dialog not shown after channel menu from worker thread");
    CHECK(findVisible(QStringLiteral("gfFinderWindow")), "Find Users not shown after hotkey from worker thread");
    CHECK(errorResult == 0, "foreign return code claimed by the plugin");
    p.unload();
}

void modeEdit(const QString& dll)
{
    // Edit + save an existing meeting through the UI, unload, then touch the same INI from the host.
    resetWorld();
    gf::Meeting m          = fixture(QStringLiteral("bogus"), QStringLiteral("Bogus zone"), QStringLiteral("Ops/Briefing"), 12);
    m.schedule.timeZoneId  = "Bogus/Zone";  // hand-edited / unknown zone: runs on the system zone
    gf::MeetingStore(iniPath()).save({m});
    {
        Plugin p;
        p.load(dll);
        p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_GLOBAL, 1003, 0);
        pump(400);
        QWidget* win = findVisible(QStringLiteral("gfSchedulerWindow"));
        CHECK(win, "scheduler not shown");
        child<QTableWidget>(win, "gfMeetingTable")->selectRow(0);
        child<QPushButton>(win, "gfEditButton")->click();
        pump(400);
        QWidget* dlg = findVisible(QStringLiteral("gfMeetingDialog"));
        CHECK(dlg, "edit dialog not shown");
        const QByteArray shown = child<QComboBox>(dlg, "gfZoneCombo")->currentData().toByteArray();
        CHECK(shown == QTimeZone::systemTimeZoneId(),
              QStringLiteral("unknown zone shown as %1 instead of the system zone %2").arg(QString::fromUtf8(shown), QString::fromUtf8(QTimeZone::systemTimeZoneId())));
        child<QPushButton>(dlg, "gfSaveButton")->click();
        pump(300);
        child<QPushButton>(win, "gfCloseButton")->click();
        pump(300);
        p.unload();
    }
    // The plugin's QSettings writes must not leave pointers into the unloaded DLL in Qt's settings cache.
    QSettings ini(iniPath(), QSettings::IniFormat);
    const QStringList keys = ini.allKeys();
    logLine(QStringLiteral("keys after unload: %1").arg(keys.size()));
    const auto saved = gf::MeetingStore(iniPath()).load();
    CHECK(saved.size() == 1, "meeting lost after edit");
    CHECK(gf::scheduleZone(saved[0].schedule) == QTimeZone::systemTimeZone(), "saving without touching the zone changed it");

    // The meeting's channel no longer exists on the connected server: editing must keep it, not pick another one.
    resetWorld();
    gf::MeetingStore(iniPath()).save({fixture(QStringLiteral("gone"), QStringLiteral("Raid"), QStringLiteral("Ops/Raid room"), 999)});
    {
        Plugin p;
        p.load(dll);
        p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_GLOBAL, 1003, 0);
        pump(400);
        QWidget* win = findVisible(QStringLiteral("gfSchedulerWindow"));
        CHECK(win, "scheduler not shown");
        auto edit = [win]() {
            child<QTableWidget>(win, "gfMeetingTable")->selectRow(0);
            child<QPushButton>(win, "gfEditButton")->click();
            pump(300);
            QWidget* dlg = findVisible(QStringLiteral("gfMeetingDialog"));
            CHECK(dlg, "edit dialog not shown");
            return dlg;
        };
        QWidget* dlg = edit();
        const QString shown = child<QComboBox>(dlg, "gfChannelCombo")->currentText();
        child<QPushButton>(dlg, "gfSaveButton")->click();
        pump(300);
        auto after = gf::MeetingStore(iniPath()).load();
        CHECK(after.size() == 1 && after[0].channelPath == QLatin1String("Ops/Raid room") && after[0].channelId == 999,
              QStringLiteral("editing changed the missing channel to %1 (%2)").arg(after.value(0).channelPath).arg(after.value(0).channelId));
        CHECK(shown.contains(QLatin1String("Ops/Raid room")) && shown.contains(QLatin1String("not found")), "missing channel not marked: " + shown);

        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);  // the first dialog, as TS3's event loop would
        dlg = edit();                                                         // another channel can still be picked
        auto* channels = child<QComboBox>(dlg, "gfChannelCombo");
        CHECK(channels->count() == kChannels.size() + 1, QStringLiteral("expected the stored channel and %1 others").arg(kChannels.size()));
        channels->setCurrentIndex(channels->findData(QVariant::fromValue<qulonglong>(12)));
        child<QPushButton>(dlg, "gfSaveButton")->click();
        pump(300);
        after = gf::MeetingStore(iniPath()).load();
        CHECK(after.size() == 1 && after[0].channelPath == QLatin1String("Ops/Briefing") && after[0].channelId == 12, "newly picked channel not saved");
        p.unload();
    }
}

// ---- weekday: the ticked weekday of a weekly meeting follows its date until the user picks days
int tickedDays(QWidget* dlg)
{
    int days = 0;
    for (int i = 0; i < 7; ++i)
        if (child<QCheckBox>(dlg, QByteArray("gfDay" + QByteArray::number(i + 1)).constData())->isChecked())
            days |= 1 << i;
    return days;
}

int dayBit(const QDate& d) { return 1 << (d.dayOfWeek() - 1); }

void clickDay(QWidget* dlg, int dayOfWeek)
{
    child<QCheckBox>(dlg, QByteArray("gfDay" + QByteArray::number(dayOfWeek)).constData())->click();
}

// Like the arrow keys of the date field: every day in between is set too.
void stepDate(QWidget* dlg, int days)
{
    auto* date = child<QDateEdit>(dlg, "gfDateEdit");
    for (int i = 0; i < qAbs(days); ++i)
        date->setDate(date->date().addDays(days > 0 ? 1 : -1));
}

void modeWeekday(const QString& dll)
{
    const QDate monday(2030, 1, 7);
    resetWorld();
    gf::Meeting single = fixture(QStringLiteral("a-single"), QStringLiteral("Single"), QStringLiteral("Lobby"), 10);
    single.schedule.repeat    = gf::Repeat::Weekly;
    single.schedule.startDate = monday;
    single.schedule.weekdays  = quint8(dayBit(monday));
    gf::Meeting several = single;
    several.id                = QStringLiteral("b-several");
    several.schedule.weekdays = 0x01 | 0x04;  // Mon, Wed
    gf::Meeting other = single;
    other.id                  = QStringLiteral("c-other");
    other.schedule.weekdays   = 0x10;  // starts on a Monday, runs on Fridays
    gf::Meeting once = single;  // as saved up to 1.4.2: "Once", with the never shown weekday of the day it was created
    once.id                   = QStringLiteral("d-once");
    once.schedule.repeat      = gf::Repeat::Once;
    once.schedule.weekdays    = 0x08;
    gf::Meeting onceSeveral = once;  // was weekly on two days before
    onceSeveral.id                = QStringLiteral("e-once-several");
    onceSeveral.schedule.weekdays = 0x02 | 0x08;
    gf::MeetingStore(iniPath()).save({single, several, other, once, onceSeveral});

    Plugin p;
    p.load(dll);
    auto onMenu = p.sym<OnMenu>("ts3plugin_onMenuItemEvent");
    auto shown  = []() {
        pump(300);
        QWidget* dlg = findVisible(QStringLiteral("gfMeetingDialog"));
        CHECK(dlg, "meeting dialog not shown");
        return dlg;
    };
    auto closeDialog = [](QWidget* dlg, const char* button) {
        if (button)
            child<QPushButton>(dlg, button)->click();
        else
            static_cast<QDialog*>(dlg)->reject();
        pump(300);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);  // as TS3's event loop would
    };
    auto add  = [&]() { onMenu(1, PLUGIN_MENU_TYPE_CHANNEL, 1004, 12); return shown(); };
    auto expect = [](QWidget* dlg, int days, const char* what) {
        CHECK(tickedDays(dlg) == days, QStringLiteral("%1: ticked days are %2, expected %3").arg(QString::fromLatin1(what)).arg(tickedDays(dlg)).arg(days));
    };

    // A new meeting: picking another date moves the prefilled weekday, and that is what gets saved.
    QWidget* dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);  // two dates: one of them is not today's weekday
    expect(dlg, 0x01, "new meeting, date set to a Monday");
    const QString mondayPreview = child<QLabel>(dlg, "gfPreviewLabel")->text();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday.addDays(4));
    expect(dlg, 0x10, "new meeting, date set to a Friday");
    CHECK(child<QLabel>(dlg, "gfPreviewLabel")->text() != mondayPreview, "preview not updated after another date");
    child<QLineEdit>(dlg, "gfNameEdit")->setText(QStringLiteral("Friday meeting"));
    closeDialog(dlg, "gfSaveButton");
    int saved = 0;
    for (const gf::Meeting& m : gf::MeetingStore(iniPath()).load())
        if (m.name == QLatin1String("Friday meeting"))
            saved = m.schedule.weekdays;
    CHECK(saved == 0x10, QStringLiteral("saved weekdays are %1 instead of Friday only").arg(saved));

    // Also while the weekday row is hidden.
    dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);
    auto* repeat = child<QComboBox>(dlg, "gfRepeatCombo");
    repeat->setCurrentIndex(repeat->findText(QStringLiteral("Once")));
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday.addDays(2));
    repeat->setCurrentIndex(repeat->findText(QStringLiteral("Weekly")));
    expect(dlg, 0x04, "date set to a Wednesday while the meeting ran once");
    closeDialog(dlg, nullptr);

    // Days picked by the user stay, even when the date passes over them.
    dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);
    clickDay(dlg, 3);
    stepDate(dlg, 8);
    expect(dlg, 0x01 | 0x04, "Monday and Wednesday picked, then another date");
    closeDialog(dlg, nullptr);
    dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);
    clickDay(dlg, 5);
    clickDay(dlg, 1);
    stepDate(dlg, 7);
    expect(dlg, 0x10, "only Friday picked, then the date stepped over a Friday");
    closeDialog(dlg, nullptr);

    dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);
    child<QCheckBox>(dlg, "gfDay3")->toggle();  // like a screen reader: toggled, but no clicked signal
    stepDate(dlg, 8);
    expect(dlg, 0x01 | 0x04, "Wednesday picked without a click, then another date");
    closeDialog(dlg, nullptr);

    // Only the date's weekday is left, or was ticked by choosing "Weekly": it follows again.
    dlg = add();
    child<QDateEdit>(dlg, "gfDateEdit")->setDate(monday);
    clickDay(dlg, 3);
    clickDay(dlg, 3);
    stepDate(dlg, 1);
    expect(dlg, 0x02, "Wednesday ticked and unticked, then another date");
    clickDay(dlg, 2);
    expect(dlg, 0, "no day ticked");
    auto chooseRepeat = [](QWidget* d, const char* text) {
        auto* box = child<QComboBox>(d, "gfRepeatCombo");
        box->setCurrentIndex(box->findText(QString::fromLatin1(text)));
    };
    chooseRepeat(dlg, "Once");
    chooseRepeat(dlg, "Weekly");
    expect(dlg, 0x02, "no day ticked, then Weekly chosen");
    stepDate(dlg, 1);
    expect(dlg, 0x04, "day ticked by choosing Weekly, then another date");
    closeDialog(dlg, nullptr);

    // Saved meetings: same rule.
    onMenu(1, PLUGIN_MENU_TYPE_GLOBAL, 1003, 0);
    pump(400);
    QWidget* win = findVisible(QStringLiteral("gfSchedulerWindow"));
    CHECK(win, "scheduler not shown");
    auto edit = [&](const QString& id) {
        auto* table = child<QTableWidget>(win, "gfMeetingTable");
        for (int row = 0; row < table->rowCount(); ++row)
            if (table->item(row, 0)->data(Qt::UserRole).toString() == id)
                table->selectRow(row);
        child<QPushButton>(win, "gfEditButton")->click();
        return shown();
    };
    dlg = edit(single.id);
    expect(dlg, 0x01, "saved Monday meeting, opened");
    stepDate(dlg, 1);
    expect(dlg, 0x02, "saved Monday meeting moved to a Tuesday");
    closeDialog(dlg, nullptr);
    dlg = edit(several.id);
    stepDate(dlg, 8);
    expect(dlg, 0x01 | 0x04, "saved Monday and Wednesday meeting, then another date");
    closeDialog(dlg, nullptr);
    dlg = edit(other.id);
    stepDate(dlg, 7);
    expect(dlg, 0x10, "saved Friday meeting, then the date stepped over a Friday");
    closeDialog(dlg, nullptr);
    dlg = edit(once.id);
    chooseRepeat(dlg, "Weekly");
    expect(dlg, 0x01, "saved one-time meeting on a Monday, switched to Weekly");
    stepDate(dlg, 1);
    expect(dlg, 0x02, "the same, then another date");
    closeDialog(dlg, nullptr);
    dlg = edit(onceSeveral.id);
    chooseRepeat(dlg, "Weekly");
    expect(dlg, 0x02 | 0x08, "one-time meeting that used to run on two days, switched to Weekly");
    closeDialog(dlg, nullptr);

    child<QPushButton>(win, "gfCloseButton")->click();
    pump(300);
    p.unload();
}

void modeModal(const QString& dll)
{
    // TS3 opens ts3plugin_configure from its (modal) Options dialog: the scheduler must not open blocked behind it.
    resetWorld();
    Plugin p;
    p.load(dll);
    {
        QDialog options;
        options.setObjectName(QStringLiteral("harnessOptions"));
        options.setAttribute(Qt::WA_QuitOnClose, false);
        options.setWindowModality(Qt::ApplicationModal);
        options.show();
        pump(100);
        p.sym<Configure>("ts3plugin_configure")(nullptr, &options);
        pump(400);
        QWidget* win = findVisible(QStringLiteral("gfSchedulerWindow"));
        CHECK(win, "scheduler not shown from configure");
        bool insideModal = false;
        for (QWidget* w = win; w; w = w->parentWidget())
            insideModal |= (w == &options);
        CHECK(insideModal, "scheduler opened outside the modal Options dialog (it would be unclickable)");
        options.hide();
    }
    pump(100);
    p.unload();
}

void modeAlarm(const QString& dll)
{
    // Alarm settings are per server: an alarm set on one tab must not fire for joins on another.
    resetWorld();
    servers << FakeServer{2, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Other Server"), QStringLiteral("UID2"), QStringLiteral("other.example.com"), 9987, 10};
    Plugin p;
    p.load(dll);
    auto onConnect = p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent");
    auto cmd       = p.sym<ProcCmd>("ts3plugin_processCommand");
    auto onMove    = p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent");
    prints.clear();
    onConnect(1, STATUS_CONNECTION_ESTABLISHED, 0);
    onConnect(2, STATUS_CONNECTION_ESTABLISHED, 0);
    pump(100);
    pump(200);  // both servers' group lists arrive (server 2 connected last)
    CHECK(prints.isEmpty(), "connecting printed something although no alarm is set up: " + prints.join(QLatin1Char('|')));
    cmd(1, "alarm set \"Head Administrator\"");  // by name: needs server 1's group list, not server 2's
    cmd(1, "alarm on");

    onMove(2, 7, 0, 10, ENTER_VISIBILITY, "");  // Alice (groups 6,62) joins server 2
    CHECK(sounds == 0, "server 1's alarm fired for a join on server 2");
    onMove(1, 7, 0, 10, ENTER_VISIBILITY, "");  // ... and server 1
    CHECK(sounds == 1, QStringLiteral("alarm did not fire on its own server (%1 sounds)").arg(sounds));
    onMove(1, 9, 0, 10, ENTER_VISIBILITY, "");  // Carol (group 10) doesn't match
    CHECK(sounds == 1, "alarm fired for a non-matching user");
    prints.clear();
    cmd(1, "\"Head Administrator\"");  // /findgroup by name on the tab that connected first
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Found 2 user(s)")), "/findgroup by name failed on server 1: " + prints.join(QLatin1Char('|')));

    // Server 2 gets its own alarm with a custom sound (file written by an older/other session).
    const QString wav = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("custom.wav"));
    QFile(wav).open(QIODevice::WriteOnly);
    {
        QFile f(QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("Other Server_alarm.cfg")));
        CHECK(f.open(QIODevice::WriteOnly), "cannot write alarm cfg");
        f.write(QStringLiteral("enabled=1\nquery=62\nsound=%1\n").arg(QDir::toNativeSeparators(wav)).toUtf8());
    }
    prints.clear();
    onConnect(2, STATUS_CONNECTION_ESTABLISHED, 0);  // reconnect reloads that server's settings
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("[Alarm] ENABLED  query: 62")), "no alarm status on connect: " + prints.join(QLatin1Char('|')));
    onMove(2, 8, 0, 10, ENTER_VISIBILITY, "");      // Bob (62) joins server 2
    CHECK(sounds == 2, "server 2's own alarm did not fire");
    CHECK(QDir::fromNativeSeparators(lastSound) == QDir::fromNativeSeparators(wav), "custom alarm sound not used: " + lastSound);
    // server 1 still uses its own settings (default sound)
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 3 && lastSound.endsWith(QLatin1String("default.wav")), "server 1 lost its alarm or sound: " + lastSound);
    p.unload();
}

QListWidgetItem* groupItem(QListWidget* list, const QString& name)
{
    for (int i = 0; i < list->count(); ++i)
        if (list->item(i)->data(Qt::UserRole + 1).toString() == name)
            return list->item(i);
    fail("group not listed: " + name);
}

QStringList ticked(QListWidget* list)
{
    QStringList out;
    for (int i = 0; i < list->count(); ++i)
        if (list->item(i)->checkState() == Qt::Checked)
            out << list->item(i)->data(Qt::UserRole + 1).toString();
    return out;
}

void modeQuery(const QString& dll, const QString& out)
{
    resetWorld();
    servers[0].status = STATUS_DISCONNECTED;
    Plugin p;
    p.load(dll);
    servers[0].status = STATUS_CONNECTION_ESTABLISHED;  // no connect event: nobody has asked for the group list yet
    CHECK(groupListRequests == 0, "group list requested for a tab that is not connected");
    auto onMenu = p.sym<OnMenu>("ts3plugin_onMenuItemEvent");
    auto cmd    = p.sym<ProcCmd>("ts3plugin_processCommand");
    auto onMove = p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent");

    // --- Find Users window
    onMenu(1, PLUGIN_MENU_TYPE_GLOBAL, 1005, 0);
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfFinderWindow")) != nullptr; }), "Find Users window not opened by Plugins menu item 1005");
    QWidget* finder = findVisible(QStringLiteral("gfFinderWindow"));
    CHECK(groupListRequests >= 1, "window did not request the server's group list");
    auto* groups = child<QListWidget>(finder, "gfGroupList");
    waitFor([groups] { return groups->count() == 3; });
    CHECK(groups->count() == 3, QStringLiteral("expected 3 groups (Admin, Guest, Head Administrator), got %1").arg(groups->count()));
    auto* results = child<QTableWidget>(finder, "gfResultTable");

    groupItem(groups, QStringLiteral("Head Administrator"))->setCheckState(Qt::Checked);
    pump(200);
    CHECK(results->rowCount() == 2, QStringLiteral("Head Administrator: expected Alice+Bob, got %1 rows").arg(results->rowCount()));
    grab(finder, out, QStringLiteral("finder"));
    groupItem(groups, QStringLiteral("Guest"))->setCheckState(Qt::Checked);
    pump(200);
    CHECK(results->rowCount() == 1 && results->item(0, 0)->text() == QLatin1String("Alice"), "Head Administrator + Guest: expected only Alice");

    prints.clear();
    child<QPushButton>(finder, "gfShowInChatButton")->click();
    pump(100);
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("[URL=client://7/aliceUID=]Alice[/URL]")), "Show in chat did not print a clickable Alice");

    // --- Set as connect alarm -> alarm window prefilled with the ticked groups
    child<QPushButton>(finder, "gfUseAsAlarmButton")->click();
    waitFor([] { return findVisible(QStringLiteral("gfAlarmWindow")) != nullptr; });
    QWidget* alarm = findVisible(QStringLiteral("gfAlarmWindow"));
    CHECK(alarm, "alarm window not opened from the finder");
    finder->close();  // closing Find Users must not take the alarm window (and its edits) with it
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);  // as TS3's event loop would
    pump(200);
    CHECK(findVisible(QStringLiteral("gfAlarmWindow")), "closing Find Users closed the alarm window");
    alarm = findVisible(QStringLiteral("gfAlarmWindow"));
    {
        auto* filter = child<QLineEdit>(alarm, "gfAlarmGroupFilter");
        filter->setFocus();
        filter->setText(QStringLiteral("Gue"));
        QKeyEvent press(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
        QCoreApplication::sendEvent(filter, &press);
        pump(200);
        CHECK(findVisible(QStringLiteral("gfAlarmWindow")), "Enter in the group filter saved and closed the alarm window");
        filter->clear();
    }
    auto* alarmGroups = child<QListWidget>(alarm, "gfAlarmGroupList");
    CHECK(ticked(alarmGroups) == (QStringList{"Guest", "Head Administrator"}), "alarm window not prefilled: " + ticked(alarmGroups).join(','));
    CHECK(child<QCheckBox>(alarm, "gfAlarmEnabled")->isChecked(), "alarm not enabled by 'Set as connect alarm'");
    grab(alarm, out, QStringLiteral("alarm-window"));  // before the sound is set: its path contains the user's folder
    const QString wav = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("ding.wav"));
    QFile(wav).open(QIODevice::WriteOnly);
    child<QLineEdit>(alarm, "gfAlarmSoundEdit")->setText(QDir::toNativeSeparators(wav));
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(300);
    CHECK(!findVisible(QStringLiteral("gfAlarmWindow")), "alarm window still open after Save");

    prints.clear();
    cmd(1, "alarm status");
    const QString status = prints.join(QLatin1Char('\n'));
    CHECK(status.contains(QLatin1String("ENABLED")) && status.contains(QLatin1String("Head Administrator")) && status.contains(QLatin1String("Guest")),
          "alarm not saved: " + status);
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");  // Bob: Head Administrator only -> no
    CHECK(sounds == 0, "alarm fired for Bob (not a Guest)");
    onMove(1, 7, 0, 10, ENTER_VISIBILITY, "");  // Alice: both -> alarm with the chosen sound
    CHECK(sounds == 1 && QDir::fromNativeSeparators(lastSound) == QDir::fromNativeSeparators(wav), "alarm did not play the chosen sound: " + lastSound);

    // --- With nothing ticked, Find Users opens the saved alarm as it is (the only way in: no menu entry)
    onMenu(1, PLUGIN_MENU_TYPE_GLOBAL, 1005, 0);
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfFinderWindow")) != nullptr; }), "Find Users not reopened");
    finder = findVisible(QStringLiteral("gfFinderWindow"));
    groups = child<QListWidget>(finder, "gfGroupList");
    waitFor([groups] { return groups->count() == 3; });
    for (int i = 0; i < groups->count(); ++i)
        groups->item(i)->setCheckState(Qt::Unchecked);
    pump(100);
    auto* toAlarm = child<QPushButton>(finder, "gfUseAsAlarmButton");
    CHECK(toAlarm->isEnabled(), "alarm button disabled with nothing ticked — saved alarm unreachable");
    toAlarm->click();
    waitFor([] { return findVisible(QStringLiteral("gfAlarmWindow")) != nullptr; });
    alarm = findVisible(QStringLiteral("gfAlarmWindow"));
    CHECK(alarm, "alarm window not opened from Find Users with nothing ticked");
    CHECK(ticked(child<QListWidget>(alarm, "gfAlarmGroupList")) == (QStringList{"Guest", "Head Administrator"}), "saved alarm groups not shown");
    p.unload();
}

// The alarm file of a server: named after its unique ID, in hex because IDs contain '/' and differ in case.
QString alarmPathOf(const QString& uid)
{
    return QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("groupfinder_alarm_%1.cfg").arg(QString::fromLatin1(uid.toUtf8().toHex())));
}

QString alarmPath(const QString& serverName)
{
    for (const FakeServer& s : servers)
        if (s.name == serverName)
            return alarmPathOf(s.uid);
    fail("no server called " + serverName);
}

// Up to 1.4.3
QString oldAlarmPath(const QString& serverName) { return QDir(QString::fromUtf8(configDir)).filePath(serverName + QStringLiteral("_alarm.cfg")); }

QByteArray readFile(const QString& path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly | QIODevice::Text) ? f.readAll() : QByteArray();
}

void writeFile(const QString& path, const QByteArray& text)
{
    QFile f(path);
    CHECK(f.open(QIODevice::WriteOnly | QIODevice::Text), "cannot write " + path);
    f.write(text);
}

QByteArray readAlarm(const QString& serverName) { return readFile(alarmPath(serverName)); }
void writeAlarm(const QString& serverName, const QByteArray& text) { writeFile(alarmPath(serverName), text); }

void modeLimits(const QString& dll)
{
    // Long group names and long /findgroup input must never terminate TeamSpeak (no sprintf_s/strcpy_s aborts).
    resetWorld();
    const QString longName(120, QLatin1Char('L'));
    g_extraGroups = {{77, longName}, {78, QString(200, QLatin1Char('X'))}};  // 200 > the plugin's 128-byte name slot
    Plugin p;
    p.load(dll);
    auto cmd = p.sym<ProcCmd>("ts3plugin_processCommand");
    p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(1, STATUS_CONNECTION_ESTABLISHED, 0);
    waitFor([] { return false; }, 300);  // group list arrives (incl. the 200-char name)
    prints.clear();
    cmd(1, "77 77 77 77 77");  // header with five 120-char names
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Found")), "no /findgroup output for long group names");
    prints.clear();
    const QByteArray longToken(300, 'Z');
    cmd(1, longToken.constData());  // unknown 300-char name
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("No matching")), "no message for a long unknown token");
    cmd(1, "alarm set 77 77 77 77 77");
    cmd(1, "alarm on");
    p.hotkey("gf_find_alarm");  // runs the long alarm criteria as /findgroup
    pump(100);

    // More groups than an alarm can hold: refused, and the alarm stays as it is. None is left out silently.
    QByteArray many = "alarm set any";
    for (int i = 0; i < 40; ++i)
        many += " \"A long group name " + QByteArray::number(i) + "\"";
    const QByteArray before = readAlarm(QStringLiteral("Test Server"));
    prints.clear();
    cmd(1, many.constData());
    CHECK(prints.size() == 1 && prints[0].contains(QLatin1String("Too many groups")), "alarm for more groups than fit: " + prints.join(QLatin1Char('|')));
    CHECK(!before.isEmpty() && readAlarm(QStringLiteral("Test Server")) == before, "refused alarm changed the saved one");
    prints.clear();
    cmd(1, "alarm status");
    CHECK(prints.value(0).contains(QLatin1String("query: 77 77 77 77 77")), "refused alarm changed the current one: " + prints.join(QLatin1Char('|')));
    QByteArray ids = "any";
    for (int i = 0; i < 300; ++i)
        ids += " 1";
    prints.clear();
    cmd(1, (ids + " 62").constData());
    CHECK(prints.size() == 1 && prints[0].contains(QLatin1String("Too many groups")), "/findgroup leaves out groups without a word: " + prints.join(QLatin1Char('|')));

    // A server with more groups than the plugin could hold up to 1.4.3 (256).
    for (int id = 1000; id < 1600; ++id)
        g_extraGroups << qMakePair(uint64(id), QStringLiteral("Rank %1").arg(id));
    g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("1599"), 10};
    p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(1, STATUS_CONNECTION_ESTABLISHED, 0);
    pump(300);
    prints.clear();
    cmd(1, "alarm set \"Rank 1599\"");
    sounds = 0;
    p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent")(1, 20, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 1, "alarm for the last of 600 groups did not fire: " + prints.join(QLatin1Char('|')));
    p.unload();
}

void modeUnicode(const QString& dll)
{
    // Plugin installed under a non-ASCII path (e.g. a Windows user "Jörg") and a non-ASCII custom sound.
    resetWorld();
    QTemporaryDir root;
    const QString dir = QDir(root.path()).filePath(QStringLiteral("Jörg ø"));
    CHECK(QDir().mkpath(dir + QStringLiteral("/groupfinder/sound")), "cannot create unicode dir");
    const QString srcDir = QFileInfo(dll).absolutePath();
    CHECK(QFile::copy(dll, dir + QStringLiteral("/groupfinder.dll")), "cannot copy DLL");
    CHECK(QFile::copy(srcDir + QStringLiteral("/groupfinder/sound/default.wav"), dir + QStringLiteral("/groupfinder/sound/default.wav")),
          "cannot copy default.wav");
    {
        Plugin p;
        p.load(dir + QStringLiteral("/groupfinder.dll"));
        auto cmd    = p.sym<ProcCmd>("ts3plugin_processCommand");
        auto onMove = p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent");
        cmd(1, "alarm set 62");
        cmd(1, "alarm on");
        onMove(1, 7, 0, 10, ENTER_VISIBILITY, "");  // default sound from the plugin's own (non-ASCII) folder
        CHECK(sounds == 1, "no alarm sound with the plugin in a non-ASCII folder: " + prints.join(QLatin1Char('|')));
        CHECK(QFile::exists(lastSound), "default sound path is not valid UTF-8 / does not exist: " + lastSound);
        p.unload();
    }
    // A custom sound with a non-ASCII file name, as saved by the alarm window (UTF-8 in the cfg file).
    resetWorld();
    const QString wav = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("dïng.wav"));
    QFile(wav).open(QIODevice::WriteOnly);
    writeAlarm(QStringLiteral("Test Server"), QStringLiteral("enabled=1\nquery=62\nsound=%1\n").arg(wav).toUtf8());
    {
        Plugin p;
        p.load(dll);
        p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(1, STATUS_CONNECTION_ESTABLISHED, 0);
        pump(100);
        p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent")(1, 7, 0, 10, ENTER_VISIBILITY, "");
        CHECK(sounds == 1 && QDir::fromNativeSeparators(lastSound) == QDir::fromNativeSeparators(wav),
              "non-ASCII custom sound not played: " + lastSound + " | " + prints.join(QLatin1Char('|')));
        p.unload();
    }

    // Alarm settings survive a restart with a non-ASCII TS3 config folder.
    const QByteArray asciiDir = configDir;
    auto run = [&dll](const QStringList& commands) {  // one client session; returns what it printed
        prints.clear();
        Plugin p;
        p.load(dll);
        for (const QString& c : commands)
            p.sym<ProcCmd>("ts3plugin_processCommand")(1, c.toUtf8().constData());
        p.unload();
        return prints.join(QLatin1Char('|'));
    };
    resetWorld();
    const QString profile = dir + QStringLiteral("/TS3Client");
    CHECK(QDir().mkpath(profile), "cannot create the config dir");
    configDir = QDir::toNativeSeparators(profile).toUtf8();
    run({QStringLiteral("alarm set 62"), QStringLiteral("alarm on")});
    CHECK(QFile::exists(alarmPath(QStringLiteral("Test Server"))), "alarm not saved in a non-ASCII config folder");
    QString status = run({QStringLiteral("alarm status")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 62")), "alarm lost after a restart: " + status);

    // Up to 1.4.1 the file name of a server with a non-ASCII name was read in the ANSI code page: still loaded,
    // and saved under the right name from then on.
    configDir       = asciiDir;
    servers[0].name = QStringLiteral("Jörgs Server");
    {
        servers[0].uid = QStringLiteral("UID_JOERG");  // the first server has its new file already
        FILE* f = fopen((asciiDir + "/" + servers[0].name.toUtf8() + "_alarm.cfg").constData(), "w");
        CHECK(f, "cannot write the old alarm cfg");
        fputs("enabled=1\nquery=13\nsound=\n", f);
        fclose(f);
    }
    status = run({QStringLiteral("alarm status"), QStringLiteral("alarm set 62")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 13")), "alarm file of an older version not loaded: " + status);
    CHECK(readAlarm(servers[0].name).startsWith("enabled=1\nquery=62\n"), "alarm not saved under the server's unique ID");
    status = run({QStringLiteral("alarm status")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 62")), "old alarm file used instead of the new one: " + status);

    // 1.4.2 and 1.4.3 saved it under the right name: loaded as well, also from a non-ASCII folder.
    configDir      = QDir::toNativeSeparators(profile).toUtf8();
    servers[0].uid = QStringLiteral("UID_JOERG2");
    writeFile(oldAlarmPath(servers[0].name), "enabled=1\nquery=14\nsound=\n");
    status = run({QStringLiteral("alarm status")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 14")), "alarm file of 1.4.3 in a non-ASCII folder not loaded: " + status);
    CHECK(readAlarm(servers[0].name).startsWith("enabled=1\nquery=14\n"), "... or not saved under the unique ID");

    // Settings that cannot be written are reported.
    configDir = QDir::toNativeSeparators(dir + QStringLiteral("/missing")).toUtf8();
    status    = run({QStringLiteral("alarm set 62")});
    CHECK(status.contains(QLatin1String("Could not save")), "no message when the alarm file cannot be written: " + status);
    configDir = asciiDir;
}

void modeNumeric(const QString& dll)
{
    // A group whose NAME is a number that is another group's ID ("62" is the ID of Head Administrator).
    resetWorld();
    g_extraGroups = {{99, QStringLiteral("62")}};
    Plugin p;
    p.load(dll);
    auto cmd    = p.sym<ProcCmd>("ts3plugin_processCommand");
    auto onMove = p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent");
    p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(1, STATUS_CONNECTION_ESTABLISHED, 0);
    pump(200);
    auto find = [&cmd](const char* args) {
        prints.clear();
        cmd(1, args);
        return prints.value(0);
    };
    auto openAlarm = [&p](const QString& tick) {
        p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_GLOBAL, 1005, 0);
        waitFor([] { return findVisible(QStringLiteral("gfFinderWindow")) != nullptr; });
        QWidget* finder = findVisible(QStringLiteral("gfFinderWindow"));
        auto* groups    = child<QListWidget>(finder, "gfGroupList");
        waitFor([groups] { return groups->count() == 4; });
        for (int i = 0; i < groups->count(); ++i)
            groups->item(i)->setCheckState(Qt::Unchecked);
        if (!tick.isEmpty())
            groupItem(groups, tick)->setCheckState(Qt::Checked);
        pump(100);
        child<QPushButton>(finder, "gfUseAsAlarmButton")->click();
        waitFor([] { return findVisible(QStringLiteral("gfAlarmWindow")) != nullptr; });
        finder->close();
        pump(100);
        return findVisible(QStringLiteral("gfAlarmWindow"));
    };

    // Set from the window: only members of the ticked group (99) match, not those of the group with ID 62.
    child<QPushButton>(openAlarm(QStringLiteral("62")), "gfAlarmSaveButton")->click();
    pump(200);
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");  // Bob: group 62 only
    CHECK(sounds == 0, "alarm for the group named \"62\" fired for a user of the group with ID 62");
    g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("99"), 10};
    onMove(1, 20, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 1, "alarm for the group named \"62\" did not fire for its member");
    QWidget* alarm = openAlarm(QString());
    CHECK(ticked(child<QListWidget>(alarm, "gfAlarmGroupList")) == QStringList{"62"},
          "saved alarm shown with the wrong groups: " + ticked(child<QListWidget>(alarm, "gfAlarmGroupList")).join(','));
    alarm->close();

    // Chat command: quoted = name first (ID if there is no such name), unquoted = ID.
    CHECK(find("\"62\"").contains(QLatin1String("Found 1 user(s) in group \"62\" (id 99)")), "quoted number not read as a name: " + prints.value(0));
    CHECK(find("62").contains(QLatin1String("Found 2 user(s) in group \"Head Administrator\" (id 62)")), "unquoted number not read as an ID: " + prints.value(0));
    CHECK(find("\"6\"").contains(QLatin1String("Found 2 user(s) in group \"Guest\" (id 6)")), "quoted number without such a name not read as an ID: " + prints.value(0));
    sounds = 0;
    cmd(1, "alarm set \"62\"");
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 0, "alarm set \"62\" fired for a user of the group with ID 62");
    cmd(1, "alarm set 62");
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 1, "alarm set 62 did not fire for a user of the group with ID 62");
    p.unload();
}

void modeMidSession(const QString& dll)
{
    // Plugin enabled while two tabs are already connected and one is not: no connect event arrives.
    resetWorld();
    servers << FakeServer{2, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Other Server"), QStringLiteral("UID2"), QStringLiteral("other.example.com"), 9987, 10}
            << FakeServer{3, STATUS_DISCONNECTED, QStringLiteral("Third Server"), QStringLiteral("UID3"), QStringLiteral("third.example.com"), 9987, 10};
    for (const char* name : {"Test Server", "Third Server"}) {
        QFile f(QDir(QString::fromUtf8(configDir)).filePath(QString::fromLatin1(name) + QStringLiteral("_alarm.cfg")));
        CHECK(f.open(QIODevice::WriteOnly), "cannot write alarm cfg");
        f.write("enabled=1\nquery=\"Head Administrator\"\nsound=\n");
    }
    Plugin p;
    p.load(dll);
    auto cmd    = p.sym<ProcCmd>("ts3plugin_processCommand");
    auto onMove = p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent");
    CHECK(groupListRequests == 2, QStringLiteral("expected a group list request for each of the 2 connected tabs, got %1").arg(groupListRequests));
    onMove(1, 8, 0, 10, ENTER_VISIBILITY, "");  // Bob: Head Administrator
    CHECK(sounds == 1, "saved alarm by group name silent after enabling the plugin mid-session");
    for (uint64 schid : {1, 2}) {
        prints.clear();
        cmd(schid, "\"Head Administrator\"");
        CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Found 2 user(s)")), "/findgroup by name failed: " + prints.join(QLatin1Char('|')));
    }

    // A tab whose list was never requested: a join asks for it once, and so does /findgroup.
    server(3)->status = STATUS_CONNECTION_ESTABLISHED;
    onMove(3, 8, 0, 10, ENTER_VISIBILITY, "");
    onMove(3, 7, 0, 10, ENTER_VISIBILITY, "");
    CHECK(groupListRequests == 3, QStringLiteral("expected 1 request from 2 joins without a group list, got %1").arg(groupListRequests - 2));
    pump(200);
    onMove(3, 8, 0, 10, ENTER_VISIBILITY, "");
    CHECK(sounds == 2, "alarm still silent after the group list arrived");
    servers << FakeServer{4, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Fourth Server"), QStringLiteral("UID4"), QStringLiteral("fourth.example.com"), 9987, 10};
    prints.clear();
    cmd(4, "\"Head Administrator\"");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("not ready yet")), "no 'not ready' message: " + prints.join(QLatin1Char('|')));
    pump(200);
    prints.clear();
    cmd(4, "\"Head Administrator\"");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Found 2 user(s)")), "/findgroup still not ready on the second try: " + prints.join(QLatin1Char('|')));
    p.unload();
}

// ------------------------------------------------------------------ helpers of the alarm and Find Users modes
QString printed() { return prints.join(QLatin1Char('\n')); }

QString printedIn(uint64 tab)
{
    QStringList lines;
    for (const Print& p : tabPrints)
        if (p.schid == tab)
            lines << p.text;
    return lines.join(QLatin1Char('\n'));
}

void clearPrints()
{
    prints.clear();
    tabPrints.clear();
    sounds       = 0;
    lastSoundTab = 0;
}

int printedLines(const QString& a, const QString& b = QString())  // printed messages that contain both texts
{
    int n = 0;
    for (const QString& line : prints)
        n += line.contains(a) && line.contains(b);
    return n;
}

void command(Plugin& p, uint64 schid, const QString& args) { p.sym<ProcCmd>("ts3plugin_processCommand")(schid, args.toUtf8().constData()); }

void join(Plugin& p, uint64 schid, anyID clid)
{
    p.sym<void (*)(uint64, anyID, uint64, uint64, int, const char*)>("ts3plugin_onClientMoveEvent")(schid, clid, 0, 10, ENTER_VISIBILITY, "");
}

// Like TS3: the tab changes its state, then the plugin is told. After a connect the group list arrives.
void setStatus(Plugin& p, uint64 schid, int status)
{
    server(schid)->status = status;
    p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(schid, status, 0);
    pump(100);
}

FakeServer otherServer(int status = STATUS_CONNECTION_ESTABLISHED)
{
    return {2, status, QStringLiteral("Other Server"), QStringLiteral("UID2"), QStringLiteral("other.example.com"), 9987, 10};
}

void openFinderMenu(Plugin& p)
{
    p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(currentSchid, PLUGIN_MENU_TYPE_GLOBAL, 1005, 0);
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfFinderWindow")) != nullptr; }), "Find Users not opened");
    pump(100);
}

QWidget* finderWindow() { return findVisible(QStringLiteral("gfFinderWindow")); }
QWidget* alarmWindow() { return findVisible(QStringLiteral("gfAlarmWindow")); }

QWidget* clickToAlarm()  // the button in Find Users that opens the alarm window
{
    child<QPushButton>(finderWindow(), "gfUseAsAlarmButton")->click();
    CHECK(waitFor([] { return alarmWindow() != nullptr; }), "alarm window not opened");
    pump(100);
    return alarmWindow();
}

void tick(QWidget* window, const char* list, const QStringList& names)
{
    auto* l = child<QListWidget>(window, list);
    for (int i = 0; i < l->count(); ++i)
        l->item(i)->setCheckState(names.contains(l->item(i)->data(Qt::UserRole + 1).toString()) ? Qt::Checked : Qt::Unchecked);
    pump(50);
}

QStringList serverNames(QWidget* window, const char* combo)
{
    auto* box = child<QComboBox>(window, combo);
    QStringList out;
    for (int i = 0; i < box->count(); ++i)
        out << box->itemText(i);
    return out;
}

QStringList resultNames()
{
    auto* t = child<QTableWidget>(finderWindow(), "gfResultTable");
    QStringList out;
    for (int i = 0; i < t->rowCount(); ++i)
        out << t->item(i, 0)->text();
    return out;
}

void modeMatch(const QString& dll)
{
    // "All of these groups" and "any of these groups" for /findgroup and the alarm: same table as the unit test of
    // the windows' matcher.
    resetWorld();
    g_extraGroups = matchGroups().mid(4);  // the first four are in kGroups
    Plugin p;
    p.load(dll);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    for (const MatchCase& c : kMatchCases) {
        g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QString::fromUtf8(c.client), 10};
        for (bool any : {false, true}) {
            const QString query = (any ? QStringLiteral("any ") : QStringLiteral("all ")) + QString::fromUtf8(c.query);
            const bool expected = any ? c.any : c.all;
            const QString what  = QStringLiteral("%1 for a user in %2").arg(query, QString::fromUtf8(c.client));
            command(p, 1, QStringLiteral("alarm set ") + query);
            command(p, 1, QStringLiteral("alarm on"));
            sounds = 0;
            join(p, 1, 20);
            CHECK((sounds == 1) == expected, QStringLiteral("alarm set %1: %2 sounds").arg(what).arg(sounds));
            prints.clear();
            command(p, 1, query);
            CHECK(printed().contains(QLatin1String("client://20/")) == expected, QStringLiteral("/findgroup %1: %2").arg(what, printed()));
        }
    }

    // Without a keyword all groups are required, as before. Only an unquoted first word is a keyword.
    g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("70"), 10};
    auto finds = [&p](const char* args) {
        prints.clear();
        command(p, 1, QString::fromUtf8(args));
        return printed();
    };
    CHECK(!finds("Guest 70").contains(QLatin1String("client://20/")), "/findgroup without a keyword does not require all groups");
    CHECK(finds("\"any\"").contains(QLatin1String("(id 70)")), "/findgroup \"any\" is not the group of that name: " + printed());
    CHECK(finds("ANY Guest \"any\"").contains(QLatin1String("client://20/")), "keyword not recognized in capitals: " + printed());
    CHECK(finds("Guest any").contains(QLatin1String("(id 70)")), "a later word any is not read as a group name: " + printed());
    CHECK(!finds("any").contains(QLatin1String("Found")), "/findgroup any without groups searched for something: " + printed());

    // The answers say which one applies.
    CHECK(finds("any Guest Admin").contains(QLatin1String("in any of the groups")), "result does not say any: " + printed());
    CHECK(finds("Guest Admin").contains(QLatin1String("in all of the groups")), "result does not say all: " + printed());
    CHECK(finds("alarm set any Guest \"any\"").contains(QLatin1String("query: Guest \"any\"  match: any group")), "status does not say any: " + printed());
    CHECK(readAlarm(QStringLiteral("Test Server")).contains("match=any\n"), "choice not saved: " + readAlarm(QStringLiteral("Test Server")));
    CHECK(finds("alarm set any").contains(QLatin1String("No groups")) && readAlarm(QStringLiteral("Test Server")).contains("query=Guest \"any\"\n"),
          "alarm set any without groups changed the alarm: " + printed());
    p.hotkey("gf_find_alarm");
    CHECK(printed().contains(QLatin1String("client://20/")), "hotkey does not list users in any of the alarm's groups: " + printed());
    CHECK(finds("alarm set Guest \"any\"").contains(QLatin1String("query: Guest \"any\"  match: all groups")), "status does not say all: " + printed());

    // Saved per server and read again on connect.
    servers << otherServer(STATUS_DISCONNECTED);
    writeAlarm(QStringLiteral("Test Server"), "enabled=1\nquery=\"Guest\" \"Head Administrator\"\nsound=\nmatch=any\n");
    writeAlarm(QStringLiteral("Other Server"), "enabled=1\nquery=\"Guest\" \"Head Administrator\"\nsound=\n");  // up to 1.4.3
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);
    sounds = 0;
    join(p, 1, 8);  // Bob: Head Administrator only
    CHECK(sounds == 1, "saved any alarm silent after a reconnect");
    join(p, 2, 8);
    CHECK(sounds == 1, "alarm file without the new key no longer requires all groups");
    join(p, 2, 7);  // Alice: both
    CHECK(sounds == 2, "alarm file without the new key does not work");

    // A saved alarm for a group that is called like the keyword, written before the keyword existed.
    writeAlarm(QStringLiteral("Test Server"), "enabled=1\nquery=any 6\nsound=\n");
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    sounds = 0;
    join(p, 1, 5);  // Dave: Guest only
    CHECK(sounds == 0, "old alarm file: group name \"any\" read as the keyword");
    prints.clear();
    p.hotkey("gf_find_alarm");
    CHECK(printed().contains(QLatin1String("(id 70)")) && !printed().contains(QLatin1String("client://5/")),
          "hotkey reads the alarm's group \"any\" as the keyword: " + printed());

    // As many groups as fit into an alarm: none of them is ignored.
    QStringList many;
    for (int id = 200; id < 300; ++id) {
        g_extraGroups << qMakePair(uint64(id), QStringLiteral("Raid %1").arg(id));
        many << QString::number(id);
    }
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    g_extraClient.groups = QStringLiteral("299");
    command(p, 1, QStringLiteral("alarm set any ") + many.join(QLatin1Char(' ')));
    command(p, 1, QStringLiteral("alarm on"));
    sounds = 0;
    join(p, 1, 20);
    CHECK(sounds == 1, "alarm ignores the last of 100 groups");
    CHECK(finds(("any " + many.join(QLatin1Char(' '))).toUtf8().constData()).contains(QLatin1String("client://20/")), "/findgroup ignores the last of 100 groups");
    g_extraClient.groups = QStringLiteral("200");
    command(p, 1, QStringLiteral("alarm set ") + many.join(QLatin1Char(' ')));
    sounds = 0;
    join(p, 1, 20);
    CHECK(sounds == 0, "alarm for all of 100 groups fired for a user in one of them");
    p.unload();
}

void modeMatchWindows(const QString& dll, const QString& out)
{
    // The same choice in both windows, carried over by "Set as connect alarm…" and saved with the alarm.
    resetWorld();
    Plugin p;
    p.load(dll);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    openFinderMenu(p);
    tick(finderWindow(), "gfGroupList", {QStringLiteral("Admin"), QStringLiteral("Head Administrator")});
    CHECK(resultNames().isEmpty(), "nobody is Admin and Head Administrator, but listed: " + resultNames().join(','));
    auto* match = child<QComboBox>(finderWindow(), "gfGroupMatch");
    CHECK(match->count() == 2 && match->currentIndex() == 0, "Find Users does not start with all of the ticked groups");
    match->setCurrentIndex(1);
    pump(50);
    CHECK(resultNames() == (QStringList{"Alice", "Bob", "Carol"}), "any of the ticked groups lists " + resultNames().join(','));
    CHECK(child<QLabel>(finderWindow(), "gfResultCount")->text().contains(QLatin1String("any of")), "result line does not say any");
    prints.clear();
    child<QPushButton>(finderWindow(), "gfShowInChatButton")->click();
    CHECK(printed().contains(QLatin1String("any of Admin, Head Administrator")), "Show in chat does not say any: " + printed());
    grab(finderWindow(), out, QStringLiteral("finder-any"));

    QWidget* alarm = clickToAlarm();
    CHECK(child<QComboBox>(alarm, "gfAlarmGroupMatch")->currentIndex() == 1, "choice not carried over to the alarm window");
    CHECK(child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("Alice, Bob, Carol")), "preview does not use the choice");
    grab(alarm, out, QStringLiteral("alarm-any"));
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(printed().contains(QLatin1String("match: any group")), "alarm not saved for any group: " + printed());
    CHECK(readAlarm(QStringLiteral("Test Server")).contains("match=any\n"), "choice not saved");
    sounds = 0;
    join(p, 1, 9);  // Carol: Admin only
    CHECK(sounds == 1, "alarm for any of the groups did not fire");

    tick(finderWindow(), "gfGroupList", {});
    match->setCurrentIndex(0);
    alarm = clickToAlarm();  // the saved alarm, not the choice in Find Users
    auto* alarmMatch = child<QComboBox>(alarm, "gfAlarmGroupMatch");
    CHECK(alarmMatch->currentIndex() == 1, "saved choice not shown");
    alarmMatch->setCurrentIndex(0);
    pump(50);
    CHECK(child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("Nobody")), "preview not updated by the choice");
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(readAlarm(QStringLiteral("Test Server")).contains("match=all\n"), "all groups not saved");
    sounds = 0;
    join(p, 1, 9);
    CHECK(sounds == 0, "alarm for all groups fired for a user in one of them");

    // An alarm for the ID of one of the two groups called Admin: the window shows and keeps exactly that one.
    command(p, 1, QStringLiteral("alarm set 9"));
    alarm = clickToAlarm();
    auto* groups = child<QListWidget>(alarm, "gfAlarmGroupList");
    CHECK(ticked(groups) == QStringList{"Admin, only ID 9"}, "group ID 9 shown as " + ticked(groups).join(';'));
    CHECK(child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("Nobody")), "Carol is in group 10, but: " + child<QLabel>(alarm, "gfAlarmPreview")->text());
    grab(alarm, out, QStringLiteral("alarm-one-id"));
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(readAlarm(QStringLiteral("Test Server")).contains("query=9\n"), "Save turned the ID into both groups: " + readAlarm(QStringLiteral("Test Server")));
    alarm  = clickToAlarm();
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Admin")});  // both, if the user wants that
    CHECK(child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("Carol")), "both groups ticked, but Carol does not match");
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(readAlarm(QStringLiteral("Test Server")).contains("query=\"Admin\"\n"), "both groups not saved by name");
    p.unload();
}

void modeMissing(const QString& dll)
{
    // An alarm for a group that the server does not have (renamed, deleted, mistyped) says so.
    resetWorld();
    writeAlarm(QStringLiteral("Test Server"), "enabled=1\nquery=\"Officer\" \"Guest\" 999\nsound=\n");
    Plugin p;
    p.load(dll);
    const QString cannot = QStringLiteral("cannot sound"), absent = QStringLiteral("does not exist");
    prints.clear();
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(printedLines(QStringLiteral("\"Officer\" does not exist"), cannot) == 1, "no word about the missing group after connecting: " + printed());
    CHECK(printedLines(QStringLiteral("999 does not exist"), cannot) == 1, "no word about the missing group ID after connecting: " + printed());
    CHECK(printedLines(absent) == 2, "existing group reported as missing: " + printed());
    f_requestServerGroupList(1, nullptr);  // e.g. the Find Users window asks again
    pump(100);
    CHECK(printedLines(absent) == 2, "missing groups reported again with the next group list: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(absent, cannot) == 2, "alarm status does not name the missing groups: " + printed());
    prints.clear();
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(printedLines(absent) == 2, "missing groups not reported on the next connect: " + printed());

    // A group list that arrives while the tab is still connecting: named once all the same, and after the status.
    setStatus(p, 1, STATUS_DISCONNECTED);
    prints.clear();
    for (int status : {STATUS_CONNECTING, STATUS_CONNECTED, STATUS_CONNECTION_ESTABLISHING})
        setStatus(p, 1, status);
    sendGroupList(1);
    pump(100);
    CHECK(prints.isEmpty(), "printed before the connection is there: " + printed());
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(printedLines(absent, cannot) == 2 && prints.value(0).contains(QLatin1String("ENABLED")),
          "group list sent while connecting: missing groups not named exactly once after the status: " + printed());

    // Mistyped in the chat command: named at once.
    auto set = [&p](const char* args) {
        prints.clear();
        command(p, 1, QStringLiteral("alarm set ") + QString::fromUtf8(args));
    };
    set("Oficer");
    CHECK(printedLines(QStringLiteral("\"Oficer\" does not exist"), cannot) == 1, "alarm set takes an unknown name without a word: " + printed());
    set("999");
    CHECK(printedLines(QStringLiteral("999 does not exist"), cannot) == 1, "alarm set takes an unknown ID without a word: " + printed());
    set("guest 62 \"Head Administrator\" \"6\"");  // name in another case, ID, name, ID in quotes
    CHECK(printedLines(absent) == 0, "existing groups reported as missing: " + printed());

    // Any of the groups: a missing one is ignored, the others still work.
    set("any \"Officer\" \"Head Administrator\"");
    CHECK(printedLines(QStringLiteral("\"Officer\" does not exist"), QStringLiteral("ignored")) == 1 && printedLines(cannot) == 0,
          "any: missing group not reported as ignored: " + printed());
    sounds = 0;
    join(p, 1, 8);  // Bob: Head Administrator
    CHECK(sounds == 1, "any: one missing group silences the others");
    prints.clear();
    p.hotkey("gf_find_alarm");
    CHECK(printed().contains(QLatin1String("client://8/")), "any: hotkey lists nobody because of one missing group: " + printed());
    set("any \"Officer\" 999");
    CHECK(printedLines(absent, cannot) == 2, "any: no word that no group is left: " + printed());
    sounds = 0;
    join(p, 1, 8);
    CHECK(sounds == 0, "any: alarm without a remaining group fired");

    // Renamed and deleted while connected: the server sends its list again.
    g_extraGroups = {{80, QStringLiteral("Raid")}, {81, QStringLiteral("Pilot")}};
    f_requestServerGroupList(1, nullptr);
    pump(100);
    set("Raid Pilot");
    CHECK(printedLines(absent) == 0, "new groups reported as missing: " + printed());
    g_extraGroups = {{80, QStringLiteral("Raiders")}, {81, QStringLiteral("Pilot")}};
    prints.clear();
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(printedLines(QStringLiteral("\"Raid\" does not exist"), cannot) == 1 && printedLines(absent) == 1, "renamed group not reported: " + printed());
    set("Raiders Pilot");
    g_extraGroups = {{80, QStringLiteral("Raiders")}};
    prints.clear();
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(printedLines(QStringLiteral("\"Pilot\" does not exist"), cannot) == 1 && printedLines(absent) == 1, "deleted group not reported: " + printed());

    // A default group renamed: the server's template keeps the old name, but nobody can be a member of a template.
    g_templateGroups = {{4, QStringLiteral("Normal")}};
    g_extraGroups    = {{80, QStringLiteral("Normal")}};
    g_extraClient    = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("80"), 10};
    f_requestServerGroupList(1, nullptr);
    pump(100);
    set("Normal");
    CHECK(printedLines(absent) == 0, "group with a template of the same name reported as missing: " + printed());
    sounds = 0;
    join(p, 1, 20);
    CHECK(sounds == 1, "alarm for a group with a template of the same name did not fire");
    g_extraGroups = {{80, QStringLiteral("Member")}};
    prints.clear();
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(printedLines(QStringLiteral("\"Normal\" does not exist"), cannot) == 1, "a template hides that the group was renamed: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(QStringLiteral("\"Normal\" does not exist"), cannot) == 1, "alarm status takes a template for the group: " + printed());
    openFinderMenu(p);
    auto* listed = child<QListWidget>(finderWindow(), "gfGroupList");
    CHECK(waitFor([listed] { return listed->count() == 4; }), QStringLiteral("Find Users lists %1 groups, expected 4 without the template").arg(listed->count()));
    QWidget* alarm = clickToAlarm();
    CHECK(ticked(child<QListWidget>(alarm, "gfAlarmGroupList")).isEmpty(), "alarm window ticks a template");
    bool told = false;
    for (const QLabel* l : alarm->findChildren<QLabel*>())
        told |= l->isVisible() && l->text().contains(QLatin1String("Not on this server any more")) && l->text().contains(QLatin1String("Normal"));
    CHECK(told, "alarm window does not name the renamed group");
    alarm->close();
    finderWindow()->close();
    set("4");
    CHECK(printedLines(QStringLiteral("ID 4 does not exist"), cannot) == 1, "ID of a template taken for a group: " + printed());

    // Switched off: silent on connect, but the status still tells.
    command(p, 1, QStringLiteral("alarm off"));
    prints.clear();
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(printedLines(absent) == 0, "missing group reported on connect although the alarm is off: " + printed());
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(absent, cannot) == 1, "status of an alarm that is off does not name the missing group: " + printed());

    // Set before the group list is there (its request is still under way, or was never sent): told when it arrives.
    servers << otherServer();
    prints.clear();
    command(p, 2, QStringLiteral("alarm set Officer"));
    CHECK(printedLines(absent) == 0, "group reported as missing without a group list: " + printed());
    pump(100);
    CHECK(printedLines(QStringLiteral("\"Officer\" does not exist"), cannot) == 1, "missing group not reported when the list arrived: " + printed());
    p.unload();
}

void modeSwitch(const QString& dll)
{
    // Switching the alarm by menu, hotkey or command never claims something that is not true.
    resetWorld();
    Plugin p;
    p.load(dll);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    const QString hint = QStringLiteral("Plugins > Group Finder Plugin > Find Users by Group"), name = QStringLiteral("Test Server");
    auto toggleByMenu = [&p](uint64 schid) { p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(schid, PLUGIN_MENU_TYPE_GLOBAL, 1001, 0); };

    prints.clear();
    p.hotkey("gf_alarm_toggle");
    CHECK(printedLines(hint) == 1 && !printed().contains(QLatin1String("ENABLED")), "hotkey switched an alarm without groups on: " + printed());
    prints.clear();
    toggleByMenu(1);
    CHECK(printedLines(hint) == 1 && !printed().contains(QLatin1String("ENABLED")), "menu switched an alarm without groups on: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("alarm on"));
    CHECK(printedLines(hint) == 1 && !printed().contains(QLatin1String("ENABLED")), "command switched an alarm without groups on: " + printed());
    CHECK(!readAlarm(name).contains("enabled=1"), "alarm without groups saved as on");

    // Setting groups switches it on, removing them switches it off, and the answers say so.
    prints.clear();
    command(p, 1, QStringLiteral("alarm set 62"));
    CHECK(printed().contains(QLatin1String("[Alarm] ENABLED  query: 62")) && printed().contains(QLatin1String("the alarm is on")), "alarm set did not switch the alarm on: " + printed());
    join(p, 1, 8);
    CHECK(sounds == 1, "no alarm after alarm set");
    prints.clear();
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(QStringLiteral("query: 62"), QStringLiteral("sound: default")) == 1, "status does not name the default sound: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("alarm clear"));
    CHECK(printed().contains(QLatin1String("[Alarm] DISABLED")) && printed().contains(QLatin1String("the alarm is off")), "alarm clear left the alarm on: " + printed());
    CHECK(readAlarm(name).contains("enabled=0\nquery=\n"), "cleared alarm not saved as off: " + readAlarm(name));
    command(p, 1, QStringLiteral("alarm set 62"));
    toggleByMenu(1);
    CHECK(readAlarm(name).contains("enabled=0"), "toggle did not switch the alarm off");
    toggleByMenu(1);
    CHECK(readAlarm(name).contains("enabled=1"), "toggle did not switch the alarm on");

    // Saved as on, but without groups (possible up to 1.4.3): the status does not leave it at ENABLED.
    writeAlarm(name, "enabled=1\nquery=\nsound=\n");
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    prints.clear();
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(hint) == 1, "status of an alarm without groups has no hint: " + printed());

    // A tab without a connection has no alarm to switch.
    servers << otherServer(STATUS_DISCONNECTED);
    writeAlarm(QStringLiteral("Other Server"), "enabled=1\nquery=62\nsound=\n");
    currentSchid = 2;
    for (int i = 0; i < 7; ++i) {
        prints.clear();
        switch (i) {
            case 0: p.hotkey("gf_alarm_toggle"); break;
            case 1: toggleByMenu(2); break;
            case 2: p.hotkey("gf_find_alarm"); break;
            case 3: command(p, 2, QStringLiteral("alarm on")); break;
            case 4: command(p, 2, QStringLiteral("alarm off")); break;
            case 5: command(p, 2, QStringLiteral("alarm set 62")); break;
            case 6: command(p, 2, QStringLiteral("alarm clear")); break;
        }
        CHECK(prints.size() == 1 && printed().contains(QLatin1String("not connected")), QStringLiteral("no clear answer on a tab that is not connected (%1): %2").arg(i).arg(printed()));
        CHECK(!QFile::exists(QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("groupfinder_alarm.cfg"))), "alarm of a tab that is not connected written to a file");
    }
    CHECK(readAlarm(QStringLiteral("Other Server")) == "enabled=1\nquery=62\nsound=\n", "switching on a tab that is not connected changed the server's alarm");

    // Nor is there anybody to find. The server has nothing to do with that and is not asked for its groups.
    const int requests = groupListRequests;
    for (const char* search : {"Guest", "Guest", "62", "any Guest 62"}) {
        prints.clear();
        command(p, 2, QString::fromLatin1(search));
        CHECK(prints.size() == 1 && printed().contains(QLatin1String("not connected")), QStringLiteral("no clear answer to /findgroup %1 on a tab that is not connected: %2").arg(QLatin1String(search), printed()));
    }
    CHECK(groupListRequests == requests, "groups requested for a tab that is not connected");
    prints.clear();
    command(p, 2, QStringLiteral("help"));
    CHECK(printed().contains(QLatin1String("Usage")), "no help without a connection: " + printed());
    p.unload();
}

void modeServers(const QString& dll)
{
    // Both windows follow the server tabs while they are open.
    resetWorld();
    servers[0].status = STATUS_DISCONNECTED;
    servers << otherServer(STATUS_DISCONNECTED);
    Plugin p;
    p.load(dll);
    openFinderMenu(p);
    QWidget* finder = finderWindow();
    auto* box       = child<QComboBox>(finder, "gfFinderServerCombo");
    auto* groups    = child<QListWidget>(finder, "gfGroupList");
    CHECK(groups->count() == 1 && groups->item(0)->text().contains(QLatin1String("Connect to a server first")), "no hint without a connection");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(box->currentText() == QLatin1String("Test Server"), "Find Users does not notice the first connection, server box: " + box->currentText());
    CHECK(groups->count() == 3, "groups of the new connection not listed");
    tick(finder, "gfGroupList", {QStringLiteral("Guest")});
    CHECK(resultNames() == (QStringList{"Alice", "Dave"}), "no results on the new connection: " + resultNames().join(','));

    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);
    CHECK(serverNames(finder, "gfFinderServerCombo") == (QStringList{"Test Server", "Other Server"}), "second connection missing in the server box");
    CHECK(box->currentText() == QLatin1String("Test Server") && ticked(groups) == QStringList{"Guest"}, "second connection changed the selection");

    // Opened again from another tab: the same window shows that tab's server.
    currentSchid = 2;
    openFinderMenu(p);
    CHECK(finderWindow() == finder && box->currentText() == QLatin1String("Other Server"), "menu entry does not show the current tab's server");
    currentSchid = 1;
    p.hotkey("gf_open_finder");
    pump(200);
    CHECK(box->currentText() == QLatin1String("Test Server"), "hotkey does not show the current tab's server");

    // Disconnect: the selected server stays selected, others leave the box.
    tick(finder, "gfGroupList", {QStringLiteral("Guest")});
    setStatus(p, 1, STATUS_DISCONNECTED);
    CHECK(box->currentText().startsWith(QLatin1String("Test Server")) && box->currentText().contains(QLatin1String("not connected")), "server box after a disconnect: " + box->currentText());
    CHECK(groups->count() == 1 && groups->item(0)->text().contains(QLatin1String("Not connected")), "list after a disconnect: " + groups->item(0)->text());
    CHECK(resultNames().isEmpty(), "results of a closed connection still shown");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(box->currentText() == QLatin1String("Test Server") && ticked(groups) == QStringList{"Guest"}, "selection lost by a reconnect: " + ticked(groups).join(','));
    CHECK(resultNames() == (QStringList{"Alice", "Dave"}), "no results after a reconnect: " + resultNames().join(','));

    // The alarm window follows too, and its button brings it to the server shown in Find Users.
    QWidget* alarm = clickToAlarm();
    setStatus(p, 2, STATUS_DISCONNECTED);
    CHECK(serverNames(finder, "gfFinderServerCombo") == QStringList{"Test Server"}, "closed connection still in the server box of Find Users");
    CHECK(serverNames(alarm, "gfAlarmServerCombo") == QStringList{"Test Server"}, "closed connection still in the server box of the alarm window");
    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);
    CHECK(serverNames(alarm, "gfAlarmServerCombo") == (QStringList{"Test Server", "Other Server"}), "new connection missing in the alarm window");

    // The selected server's tab connects to a different server: shown under the right name.
    setStatus(p, 1, STATUS_DISCONNECTED);
    server(1)->name = QStringLiteral("Third Server");
    server(1)->uid  = QStringLiteral("UID3");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    for (const char* name : {"gfFinderServerCombo", "gfAlarmServerCombo"}) {
        QWidget* w = name == QLatin1String("gfFinderServerCombo") ? finder : alarm;
        QStringList expected{"Third Server", "Other Server"};
        if (w == alarm)
            expected << QStringLiteral("Test Server (not connected)");  // its groups from Find Users are not saved yet
        CHECK(serverNames(w, name) == expected && child<QComboBox>(w, name)->currentText() == QLatin1String("Third Server"),
              "tab used for another server, box shows: " + serverNames(w, name).join(','));
    }
    CHECK(child<QPushButton>(alarm, "gfAlarmSaveButton")->isEnabled(), "alarm of the new server cannot be saved");
    alarm->close();

    // Alarm window opened without a connection.
    setStatus(p, 1, STATUS_DISCONNECTED);
    setStatus(p, 2, STATUS_DISCONNECTED);
    CHECK(box->count() == 1 && box->currentText().contains(QLatin1String("not connected")), "server box without any connection: " + serverNames(finder, "gfFinderServerCombo").join(','));
    p.unload();
}

void modeSubscribe(const QString& dll, const QString& out)
{
    // TeamSpeak reports nobody in channels that are not subscribed: say so where it can matter.
    resetWorld();
    g_unsubscribed = {12, 13};
    Plugin p;
    p.load(dll);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    const QString note = QStringLiteral("not subscribed");
    g_extraClient = {};
    auto finds = [&p](const char* args) {
        prints.clear();
        command(p, 1, QString::fromUtf8(args));
        return printedLines(QStringLiteral("not subscribed"));
    };
    CHECK(finds("Guest Admin") == 1, "nobody found, but no word about channels that are not subscribed: " + printed());
    CHECK(finds("Guest") == 0, "note printed although users were found: " + printed());
    openFinderMenu(p);
    auto* finderNote = child<QLabel>(finderWindow(), "gfFinderNote");
    CHECK(finderNote->isVisible() && finderNote->text().contains(note), "no note in Find Users");
    auto* alarmNote = child<QLabel>(clickToAlarm(), "gfAlarmNote");
    CHECK(alarmNote->isVisible() && alarmNote->text().contains(note), "no note in the alarm window");
    grab(finderWindow(), out, QStringLiteral("finder-unsubscribed"));
    grab(alarmWindow(), out, QStringLiteral("alarm-unsubscribed"));

    for (const QVector<uint64>& channels : {QVector<uint64>{}, QVector<uint64>{10}}) {  // all subscribed; only the own channel is not
        g_unsubscribed = channels;
        CHECK(finds("Guest Admin") == 0, "note printed although nobody can be hidden: " + printed());
        CHECK(waitFor([=] { return !finderNote->isVisible() && !alarmNote->isVisible(); }), "note shown although nobody can be hidden");
        g_unsubscribed = {13};
        CHECK(waitFor([=] { return finderNote->isVisible() && alarmNote->isVisible(); }), "note not shown again");
    }
    setStatus(p, 1, STATUS_DISCONNECTED);
    CHECK(!finderNote->isVisible() && !alarmNote->isVisible(), "note shown without a connection");
    p.unload();
}

void modeSound(const QString& dll)
{
    // The user's own sound is gone or cannot be played: the alarm still sounds, and says why.
    resetWorld();
    const QString gone = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("gone.wav"));
    const QString bad  = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("bad.wav"));
    const QString good = QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("good.wav"));
    for (const QString& file : {bad, good})
        QFile(file).open(QIODevice::WriteOnly);
    g_unplayable      = bad;
    const QString name = QStringLiteral("Test Server");
    Plugin p;
    p.load(dll);
    for (const QString& file : {gone, bad}) {
        writeAlarm(name, QStringLiteral("enabled=1\nquery=62\nsound=%1\n").arg(file).toUtf8());
        setStatus(p, 1, STATUS_DISCONNECTED);
        setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
        prints.clear();
        sounds = 0;
        join(p, 1, 8);
        CHECK(sounds == 1 && lastSound.endsWith(QLatin1String("/sound/default.wav")), QStringLiteral("%1: %2 sounds, last %3").arg(file).arg(sounds).arg(lastSound));
        CHECK(printedLines(file, QStringLiteral("default sound")) == 1, "no word about the replaced sound: " + printed());
    }

    // The window tells it before the alarm is needed.
    openFinderMenu(p);
    QWidget* alarm = clickToAlarm();
    auto* edit = child<QLineEdit>(alarm, "gfAlarmSoundEdit");
    auto* save = child<QPushButton>(alarm, "gfAlarmSaveButton");
    auto* test = child<QPushButton>(alarm, "gfAlarmTestButton");
    const QByteArray before = readAlarm(name);
    edit->setText(QDir::toNativeSeparators(gone));
    save->click();
    pump(100);
    CHECK(alarmWindow() == alarm && readAlarm(name) == before, "a sound file that does not exist was saved without a word");
    auto* note = child<QLabel>(alarm, "gfAlarmSoundNote");
    CHECK(note->text().contains(QLatin1String("not found")), "no message about the missing sound file: " + note->text());
    edit->setText(QDir::toNativeSeparators(good));
    CHECK(note->text().isEmpty(), "message not removed for another file");
    test->click();
    CHECK(note->text().isEmpty() && QDir::fromNativeSeparators(lastSound) == good, "Test does not play an existing file");
    edit->setText(QDir::toNativeSeparators(bad));
    test->click();
    CHECK(note->text().contains(QLatin1String("cannot play")), "Test shows nothing for a file that cannot be played");
    edit->setText(QDir::toNativeSeparators(gone));
    test->click();
    CHECK(note->text().contains(QLatin1String("not found")), "Test shows nothing for a missing file");
    edit->clear();  // the default sound
    save->click();
    pump(100);
    CHECK(!alarmWindow() && readAlarm(name).contains("sound=\n"), "alarm with the default sound not saved");
    p.unload();
}

void modeDrafts(const QString& dll)
{
    // Unsaved changes in the alarm window survive group lists, reconnects and a look at another server.
    resetWorld();
    servers << otherServer();
    const QString one = QStringLiteral("Test Server"), two = QStringLiteral("Other Server");
    const QString wav1 = QDir::toNativeSeparators(QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("one.wav")));
    const QString wav2 = QDir::toNativeSeparators(QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("two.wav")));
    for (const QString& file : {wav1, wav2})
        QFile(file).open(QIODevice::WriteOnly);
    writeAlarm(one, "enabled=0\nquery=\"Head Administrator\"\nsound=\n");
    writeAlarm(two, "enabled=0\nquery=\"Admin\"\nsound=" + wav2.toUtf8() + "\n");
    Plugin p;
    p.load(dll);
    openFinderMenu(p);
    QWidget* alarm = clickToAlarm();
    auto* list    = child<QListWidget>(alarm, "gfAlarmGroupList");
    auto* enabled = child<QCheckBox>(alarm, "gfAlarmEnabled");
    auto* sound   = child<QLineEdit>(alarm, "gfAlarmSoundEdit");
    auto* box     = child<QComboBox>(alarm, "gfAlarmServerCombo");
    auto* match   = child<QComboBox>(alarm, "gfAlarmGroupMatch");
    auto shows = [=](const QStringList& groups, bool on, const QString& file, bool any = false) {
        return ticked(list) == groups && enabled->isChecked() == on && sound->text() == file && match->currentIndex() == int(any);
    };
    auto state = [=] { return QStringLiteral("%1 / %2 / %3 / %4").arg(ticked(list).join(',')).arg(enabled->isChecked()).arg(sound->text(), match->currentText()); };
    CHECK(shows({QStringLiteral("Head Administrator")}, false, QString()), "saved alarm not shown: " + state());

    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Guest"), QStringLiteral("Admin")});
    enabled->setChecked(true);
    sound->setText(wav1);
    match->setCurrentIndex(1);
    const QStringList edited{QStringLiteral("Admin"), QStringLiteral("Guest")};
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(shows(edited, true, wav1, true), "changes lost when the group list arrived again: " + state());
    setStatus(p, 1, STATUS_DISCONNECTED);
    CHECK(!child<QPushButton>(alarm, "gfAlarmSaveButton")->isEnabled(), "Save possible without a connection");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(shows(edited, true, wav1, true), "changes lost by a reconnect: " + state());

    // Another server and back.
    box->setCurrentIndex(box->findText(two));
    pump(100);
    CHECK(shows({QStringLiteral("Admin")}, false, wav2), "second server does not show its own saved alarm: " + state());
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Head Administrator")});
    box->setCurrentIndex(box->findText(one));
    pump(100);
    CHECK(shows(edited, true, wav1, true), "changes lost by a look at another server: " + state());
    box->setCurrentIndex(box->findText(two));
    pump(100);
    CHECK(shows({QStringLiteral("Head Administrator")}, false, wav2), "changes for the second server lost: " + state());

    // Save stores the server that is shown, and does not drop the changes for the other one.
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(readAlarm(two).startsWith("enabled=0\nquery=\"Head Administrator\"\nsound=" + QDir::fromNativeSeparators(wav2).toUtf8()), "second server saved wrong: " + readAlarm(two));
    CHECK(readAlarm(one).startsWith("enabled=0\nquery=\"Head Administrator\"\nsound=\n"), "saving one server changed the other: " + readAlarm(one));
    CHECK(alarmWindow() == alarm && box->currentText() == one && shows(edited, true, wav1, true), "unsaved changes for the first server dropped by Save: " + state());

    // The button in Find Users opens the same window: it keeps the changes.
    finderWindow()->raise();
    alarm = clickToAlarm();
    CHECK(shows(edited, true, wav1, true), "changes dropped by opening the window again: " + state());
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(!alarmWindow(), "window still open after everything is saved");
    CHECK(readAlarm(one).startsWith("enabled=1\nquery=\"Admin\" \"Guest\"\nsound=" + QDir::fromNativeSeparators(wav1).toUtf8()), "first server saved wrong: " + readAlarm(one));
    CHECK(readAlarm(one).endsWith("match=any\n") && readAlarm(two).endsWith("match=all\n"), "choice saved wrong: " + readAlarm(one) + readAlarm(two));

    // "Set as connect alarm…": the prepared groups survive too, and only replace the groups.
    tick(finderWindow(), "gfGroupList", {QStringLiteral("Guest")});
    alarm   = clickToAlarm();
    list    = child<QListWidget>(alarm, "gfAlarmGroupList");
    enabled = child<QCheckBox>(alarm, "gfAlarmEnabled");
    sound   = child<QLineEdit>(alarm, "gfAlarmSoundEdit");
    box     = child<QComboBox>(alarm, "gfAlarmServerCombo");
    auto preset = [=] { return ticked(list) == QStringList{"Guest"} && enabled->isChecked() && sound->text() == wav1; };
    CHECK(preset(), "groups from Find Users not prepared: " + ticked(list).join(','));
    box->setCurrentIndex(box->findText(two));
    pump(100);
    box->setCurrentIndex(box->findText(one));
    pump(100);
    CHECK(preset(), "prepared groups lost by a look at another server: " + ticked(list).join(','));

    // The tab connects to a different server: that server's own alarm, not the unsaved changes.
    setStatus(p, 1, STATUS_DISCONNECTED);
    server(1)->name = QStringLiteral("Third Server");
    server(1)->uid  = QStringLiteral("UID3");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(box->currentText() == QLatin1String("Third Server") && ticked(list).isEmpty() && !enabled->isChecked() && sound->text().isEmpty(),
          "another server in the same tab shows the changes of the first: " + box->currentText() + " " + ticked(list).join(','));
    p.unload();
}

void modeServerId(const QString& dll)
{
    // The alarm belongs to the server's unique ID: not to its name, which can change or be used twice.
    const QString before = QStringLiteral("Clan | 12 online"), after = QStringLiteral("Clan | 13 online");
    const QByteArray old = "enabled=1\nquery=\"Head Administrator\"\nsound=\n";  // as written up to 1.4.3
    auto reconnect = [](Plugin& p, uint64 schid) {
        setStatus(p, schid, STATUS_DISCONNECTED);
        prints.clear();
        sounds = 0;
        setStatus(p, schid, STATUS_CONNECTION_ESTABLISHED);
    };
    auto newFiles = [] { return QDir(QString::fromUtf8(configDir)).entryList({QStringLiteral("groupfinder_alarm_*")}).size(); };
    auto rename   = [](uint64 schid, const QString& name, const QString& uid) {
        server(schid)->name = name;
        server(schid)->uid  = uid;
    };

    resetWorld();
    rename(1, before, QStringLiteral("a/B+c/D+e0="));  // '/' cannot be in a file name
    servers << otherServer();
    Plugin p;
    p.load(dll);
    reconnect(p, 1);
    CHECK(newFiles() == 0, "file written for a server without an alarm");
    command(p, 1, QStringLiteral("alarm set 62"));
    rename(1, after, server(1)->uid);
    reconnect(p, 1);
    CHECK(printed().contains(QLatin1String("[Alarm] ENABLED  query: 62")), "alarm lost when the server changed its name: " + printed());
    join(p, 1, 8);
    CHECK(sounds == 1, "alarm silent after the server changed its name");
    CHECK(readFile(alarmPathOf(server(1)->uid)).startsWith("enabled=1\nquery=62\n"), "alarm not stored under the unique ID");

    // Two servers with one name, and IDs that Windows would take for the same file name.
    rename(1, before, QStringLiteral("QWxhcm0="));
    rename(2, before, QStringLiteral("qwXHCM0="));
    reconnect(p, 1);
    reconnect(p, 2);
    command(p, 1, QStringLiteral("alarm set 62"));
    command(p, 2, QStringLiteral("alarm set 10"));
    for (uint64 schid : {1, 2}) {
        reconnect(p, schid);
        CHECK(printed().contains(schid == 1 ? QLatin1String("query: 62") : QLatin1String("query: 10")), QStringLiteral("server %1 has the alarm of the other one: %2").arg(schid).arg(printed()));
    }

    // An alarm from 1.4.3 is taken over once. Its file stays as it is, for people who go back.
    const QString oldFile = oldAlarmPath(QStringLiteral("Old Server"));
    writeFile(oldFile, old);
    rename(1, QStringLiteral("Old Server"), QStringLiteral("UID_OLD"));
    reconnect(p, 1);
    CHECK(printed().contains(QLatin1String("[Alarm] ENABLED  query: \"Head Administrator\"")), "alarm of an older version not loaded: " + printed());
    CHECK(readFile(alarmPathOf(QStringLiteral("UID_OLD"))).startsWith(old), "alarm of an older version not saved under the unique ID");
    rename(1, QStringLiteral("New Name"), QStringLiteral("UID_OLD"));
    reconnect(p, 1);
    join(p, 1, 8);
    CHECK(sounds == 1, "alarm of an older version lost when the server changed its name: " + printed());
    rename(1, QStringLiteral("Old Server"), QStringLiteral("UID_OLD"));
    command(p, 1, QStringLiteral("alarm clear"));
    reconnect(p, 1);
    CHECK(prints.isEmpty(), "removed alarm came back from the old file: " + printed());
    CHECK(readFile(oldFile) == old, "file of the older version changed: " + readFile(oldFile));

    // A second server of that name starts with the same old alarm, as before, but then has its own.
    rename(2, QStringLiteral("Old Server"), QStringLiteral("UID_OLD2"));
    reconnect(p, 2);
    CHECK(printed().contains(QLatin1String("[Alarm] ENABLED")), "second server of the same name did not get the old alarm: " + printed());

    // The file is there but cannot be read right now: neither the old alarm nor a new file takes its place.
    writeFile(alarmPathOf(QStringLiteral("UID_OLD")), "enabled=1\nquery=10\nsound=\nmatch=all\n");
    const HANDLE lock = CreateFileW(reinterpret_cast<const wchar_t*>(alarmPathOf(QStringLiteral("UID_OLD")).utf16()), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(lock != INVALID_HANDLE_VALUE, "cannot lock the file");
    reconnect(p, 1);
    CloseHandle(lock);
    CHECK(!printed().contains(QLatin1String("Head Administrator")), "old alarm used although there is a newer one: " + printed());
    reconnect(p, 1);
    CHECK(printed().contains(QLatin1String("query: 10")), "alarm lost because its file was locked once: " + printed());

    // No unique ID to be had: under the name, as before.
    const int files = newFiles();
    for (const QString& uid : {QString(), QString(300, QLatin1Char('x'))}) {
        rename(1, QStringLiteral("No ID"), uid);
        writeFile(oldAlarmPath(QStringLiteral("No ID")), old);
        reconnect(p, 1);
        CHECK(printed().contains(QLatin1String("[Alarm] ENABLED  query: \"Head Administrator\"")), "alarm of a server without an ID not loaded: " + printed());
        command(p, 1, QStringLiteral("alarm set 62"));
        CHECK(readFile(oldAlarmPath(QStringLiteral("No ID"))).startsWith("enabled=1\nquery=62\n") && newFiles() == files, "alarm of a server without an ID not saved under its name");
    }
    p.unload();
}

void modeGroupList(const QString& dll, const QString& out)
{
    // The server does not send its group list: refused, too busy, or no answer at all.
    const QString refused = QStringLiteral("does not let you list its groups"), late = QStringLiteral("has not sent its list of groups");
    const QString byId = QStringLiteral("/findgroup 62"), wait = QStringLiteral("Try again in a moment");
    const QString byName = QStringLiteral("\"Head Administrator\"");
    auto list    = [](QWidget* w, const char* name) { return child<QListWidget>(w, name); };
    auto message = [&](QWidget* w, const char* name) { return list(w, name)->count() == 1 ? list(w, name)->item(0)->text() : QString(); };

    // The plugin is switched on while server 1 is connected. Both servers have an alarm by name.
    resetWorld();
    servers << otherServer(STATUS_DISCONNECTED);
    for (const char* name : {"Test Server", "Other Server"})
        writeAlarm(QString::fromLatin1(name), "enabled=1\nquery=\"Head Administrator\"\nsound=\n");
    g_listAnswer = {{1, ListAnswer::NoRight}, {2, ListAnswer::Silent}};
    Plugin p;
    p.load(dll);
    CHECK(groupListRequests == 1, "group list not requested for a tab that was already connected");
    CHECK(g_handledErrors == 1 && g_unhandledErrors == 0, "the refused group list is not recognized as our request");
    CHECK(printedLines(refused, QStringLiteral("[Alarm]")) == 1, "nobody says that the alarm by name cannot work: " + printed());
    CHECK(g_onError(1, "text", ERROR_channel_invalid_password, "someone else's", "") == 0, "error of another plugin hidden from the user");
    CHECK(g_onPermissionError(1, "text", ERROR_permissions_client_insufficient, "", 1) == 0, "TeamSpeak's own error hidden from the user");

    QElapsedTimer sinceSilence;
    sinceSilence.start();
    prints.clear();
    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);  // no answer from here on
    CHECK(printedLines(late) == 0, "server 2 called silent too early: " + printed());
    prints.clear();
    command(p, 2, byName);
    CHECK(printedLines(wait) == 1, "list still on its way: " + printed());

    // Refused: the chat commands say so and name the way out. IDs work without the list.
    prints.clear();
    command(p, 1, byName);
    CHECK(printedLines(refused, byId) == 1 && printedLines(wait) == 0, "/findgroup by name with a refused list: " + printed());
    pump(100);
    CHECK(prints.size() == 1, "the same refusal is reported again: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("62"));
    CHECK(printedLines(QStringLiteral("Found 2 user(s)")) == 1, "/findgroup by ID needs the list: " + printed());
    prints.clear();
    command(p, 1, QStringLiteral("alarm status"));
    CHECK(printedLines(refused, QStringLiteral("/findgroup alarm set 62")) == 1, "alarm status does not say why it stays silent: " + printed());
    command(p, 1, QStringLiteral("alarm set 62"));
    join(p, 1, 8);  // Bob: Head Administrator
    CHECK(sounds == 1, "alarm by ID needs the list");
    prints.clear();
    command(p, 1, QStringLiteral("alarm set any \"Guest\" 62"));
    CHECK(printedLines(refused) == 1, "alarm with a name and an ID: no word about the name: " + printed());
    join(p, 1, 8);
    CHECK(sounds == 2, "alarm for any of the groups: the ID does not work because of the name");
    join(p, 1, 9);
    CHECK(sounds == 2, "alarm for any of the groups fired for somebody else");
    command(p, 1, QStringLiteral("alarm set \"Guest\" 62"));
    join(p, 1, 7);
    CHECK(sounds == 2, "alarm for all of the groups fired although one of them cannot be checked");

    // Refused: the windows say so and ask again when they are opened.
    CHECK(waitFor([] { return g_handledErrors == groupListRequests - 1; }), "no answer to the last command");  // all but server 2's
    int requests = groupListRequests;
    openFinderMenu(p);
    CHECK(groupListRequests == requests + 1, "opening Find Users does not ask for the groups again");
    CHECK(waitFor([&] { return message(finderWindow(), "gfGroupList").contains(refused); }), "Find Users with a refused list: " + message(finderWindow(), "gfGroupList"));
    CHECK(message(finderWindow(), "gfGroupList").contains(byId), "Find Users does not mention IDs: " + message(finderWindow(), "gfGroupList"));
    CHECK(!child<QPushButton>(finderWindow(), "gfGroupRetry")->isVisible(), "Try again offered although the server refuses");
    grab(finderWindow(), out, QStringLiteral("finder-refused"));
    QWidget* alarm = clickToAlarm();
    CHECK(groupListRequests == requests + 2, "opening the alarm window does not ask for the groups again");
    CHECK(waitFor([&] { return message(alarm, "gfAlarmGroupList").contains(refused); }), "alarm window with a refused list: " + message(alarm, "gfAlarmGroupList"));
    grab(alarm, out, QStringLiteral("alarm-refused"));
    child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(false);  // can be switched off without the list
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(!alarmWindow() && readAlarm(QStringLiteral("Test Server")).startsWith("enabled=0\nquery=\"Guest\" 62\n"),
          "alarm not switched off, or its groups changed: " + readAlarm(QStringLiteral("Test Server")));
    CHECK(g_unhandledErrors == 0, "TeamSpeak reports our refused requests, too");

    // The server only refused once because it was busy: that can be tried again at once.
    g_listAnswer[1] = ListAnswer::Busy;
    openFinderMenu(p);
    auto* retry = child<QPushButton>(finderWindow(), "gfGroupRetry");
    CHECK(waitFor([=] { return retry->isVisible(); }, 2000) && message(finderWindow(), "gfGroupList").contains(late), "no Try again after an error: " + message(finderWindow(), "gfGroupList"));
    grab(finderWindow(), out, QStringLiteral("finder-late"));
    g_listAnswer[1] = ListAnswer::Send;
    retry->click();
    CHECK(waitFor([&] { return list(finderWindow(), "gfGroupList")->count() == 3; }, 2000) && !retry->isVisible(), "Try again does not bring the list");
    prints.clear();
    command(p, 1, byName);
    CHECK(printedLines(QStringLiteral("Found 2 user(s)")) == 1, "/findgroup by name does not work with the list: " + printed());

    // No answer from server 2: after about 10 seconds the windows offer to try again and the alarm says what is wrong.
    currentSchid = 2;
    prints.clear();
    openFinderMenu(p);
    CHECK(message(finderWindow(), "gfGroupList").contains(QLatin1String("Loading")) && !retry->isVisible(), "still waiting: " + message(finderWindow(), "gfGroupList"));
    alarm = clickToAlarm();
    auto* alarmRetry = child<QPushButton>(alarm, "gfAlarmGroupRetry");
    CHECK(sinceSilence.elapsed() < 9000, "this mode is too slow to test the time");
    CHECK(waitFor([=] { return retry->isVisible() && alarmRetry->isVisible(); }, 12000), "no Try again without an answer");
    CHECK(sinceSilence.elapsed() > 9000 && sinceSilence.elapsed() < 14000, QStringLiteral("Try again after %1 ms").arg(sinceSilence.elapsed()));
    CHECK(message(finderWindow(), "gfGroupList").contains(late) && message(alarm, "gfAlarmGroupList").contains(late), "windows do not say what is missing");
    CHECK(printedLines(late, QStringLiteral("[Alarm]")) == 1, "alarm by name does not say that it cannot work: " + printed());
    prints.clear();
    requests = groupListRequests;
    command(p, 2, byName);
    CHECK(printedLines(late, byId) == 1 && printedLines(wait) == 0, "/findgroup by name without an answer: " + printed());
    CHECK(groupListRequests == requests + 1, "/findgroup does not ask again");
    pump(50);
    CHECK(message(finderWindow(), "gfGroupList").contains(QLatin1String("Loading")) && !retry->isVisible(), "asked again, but the window does not say so");
    join(p, 2, 8);
    join(p, 2, 7);
    CHECK(groupListRequests == requests + 1, "every user who joins sends another request");

    // Disconnected while waiting, connected to a server that answers: everything works.
    setStatus(p, 2, STATUS_DISCONNECTED);
    g_listAnswer[2] = ListAnswer::Send;
    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);
    CHECK(list(finderWindow(), "gfGroupList")->count() == 3 && list(alarm, "gfAlarmGroupList")->count() == 3, "no groups after a reconnect");
    sounds = 0;
    join(p, 2, 8);
    CHECK(sounds == 1, "alarm by name silent after a reconnect");

    // The alarm window of a server that refuses says how to set the groups in the chat. A user who follows that with
    // unsaved changes in the window: Save keeps what the command did, apart from what was changed in the window.
    alarm->close();
    currentSchid = 1;
    command(p, 1, QStringLiteral("alarm clear"));
    auto refuse = [&p] {
        setStatus(p, 1, STATUS_DISCONNECTED);
        g_listAnswer[1] = ListAnswer::NoRight;
        setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    };
    auto openAlarm = [&] {
        openFinderMenu(p);
        alarm = clickToAlarm();
    };
    auto preview = [&] { return child<QLabel>(alarm, "gfAlarmPreview")->text(); };
    auto save    = [&](const QByteArray& expected, const char* what) {
        auto* button = child<QPushButton>(alarm, "gfAlarmSaveButton");
        CHECK(waitFor([=] { return button->isEnabled(); }), "Save not possible without the list");
        button->click();
        pump(50);
        CHECK(readAlarm(QStringLiteral("Test Server")) == expected, QString::fromLatin1(what) + ": " + readAlarm(QStringLiteral("Test Server")));
    };
    openAlarm();
    CHECK(waitFor([&] { return list(alarm, "gfAlarmGroupList")->count() == 3; }), "no groups to tick");
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Guest")});
    refuse();
    command(p, 1, QStringLiteral("alarm set any 62"));
    CHECK(waitFor([&] { return preview().contains(QLatin1String("Guest")) && !preview().contains(QLatin1String("stay as they are")); }), "groups ticked before are not named: " + preview());
    save("enabled=1\nquery=\"Guest\"\nsound=\nmatch=all\n", "groups ticked while there was a list are not saved");

    command(p, 1, QStringLiteral("alarm clear"));
    openAlarm();
    child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(true);
    command(p, 1, QStringLiteral("alarm set any 62 10"));
    CHECK(waitFor([&] { return preview().contains(QLatin1String("62 10")); }), "window does not show the groups of the command: " + preview());
    CHECK(child<QComboBox>(alarm, "gfAlarmGroupMatch")->currentIndex() == 1, "window does not show the all/any of the command");
    save("enabled=1\nquery=62 10\nsound=\nmatch=any\n", "Save undid the groups of the command");
    sounds = 0;
    join(p, 1, 8);
    CHECK(sounds == 1, "alarm set by command silent after Save");

    command(p, 1, QStringLiteral("alarm set 6"));
    command(p, 1, QStringLiteral("alarm off"));
    openAlarm();
    child<QComboBox>(alarm, "gfAlarmGroupMatch")->setCurrentIndex(1);
    command(p, 1, QStringLiteral("alarm set 62"));
    save("enabled=1\nquery=62\nsound=\nmatch=any\n", "Save undid the command, or dropped the user's all/any");

    // An alarm by name, switched on in the window: the chat says that it cannot sound, like after "alarm on".
    command(p, 1, QStringLiteral("alarm set Guest"));
    command(p, 1, QStringLiteral("alarm off"));
    openAlarm();
    child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(true);
    prints.clear();
    save("enabled=1\nquery=Guest\nsound=\nmatch=all\n", "alarm not switched on");
    CHECK(printedLines(refused, QStringLiteral("[Alarm]")) == 1, "nobody says that the alarm switched on in the window cannot work: " + printed());

    // Switched off while an answer is due: nothing of the plugin may wake up later.
    setStatus(p, 1, STATUS_DISCONNECTED);
    g_listAnswer[1] = ListAnswer::Silent;
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    p.unload();
    pump(10500);
}

// Right-click with the mouse, or the menu key of the keyboard; returns the menu if one opened.
QMenu* resultMenu(int row, bool keyboard = false)
{
    auto* t = child<QTableWidget>(finderWindow(), "gfResultTable");
    QWidget* target = keyboard ? static_cast<QWidget*>(t) : t->viewport();
    const QPoint pos = keyboard ? t->rect().center() : row < 0 ? t->viewport()->rect().bottomRight() - QPoint(3, 3) : t->visualItemRect(t->item(row, 0)).center();
    QContextMenuEvent e(keyboard ? QContextMenuEvent::Keyboard : QContextMenuEvent::Mouse, pos, target->mapToGlobal(pos));
    QCoreApplication::sendEvent(target, &e);
    pump(50);
    for (auto* m : finderWindow()->findChildren<QMenu*>(QStringLiteral("gfResultMenu")))
        if (m->isVisible())
            return m;
    return nullptr;
}

void choose(QMenu* menu, const char* text)
{
    CHECK(menu, "no menu");
    QAction* found = nullptr;
    for (QAction* a : menu->actions())
        if (a->text().remove(QLatin1Char('&')) == QLatin1String(text))
            found = a;
    CHECK(found, QStringLiteral("menu has no entry ") + QString::fromLatin1(text));
    menu->setActiveAction(found);
    QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
    QCoreApplication::sendEvent(menu, &enter);
    pump(100);
}

void mouse(QEvent::Type type, const QPoint& pos)
{
    auto* view = child<QTableWidget>(finderWindow(), "gfResultTable")->viewport();
    QMouseEvent e(type, pos, view->mapToGlobal(pos), Qt::LeftButton, type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
    QCoreApplication::sendEvent(view, &e);
}

void modeJoinUser(const QString& dll, const QString& out)
{
    // From a row in Find Users to that person: double-click, or the menu of the right mouse button.
    resetWorld();
    servers << otherServer();
    g_channelsOf[2] = {{40, 0, 0, QStringLiteral("Elsewhere")}};
    g_knownPasswords.insert({1, 13}, QStringLiteral("afkpw"));
    Plugin p;
    p.load(dll);
    openFinderMenu(p);
    tick(finderWindow(), "gfGroupList", {QStringLiteral("Head Administrator")});
    auto* table = child<QTableWidget>(finderWindow(), "gfResultTable");
    auto refresh = [] { tick(finderWindow(), "gfGroupList", {QStringLiteral("Head Administrator")}); child<QComboBox>(finderWindow(), "gfGroupMatch")->setCurrentIndex(1); child<QComboBox>(finderWindow(), "gfGroupMatch")->setCurrentIndex(0); };
    auto rowOfUser = [=](const char* name) { return resultNames().indexOf(QString::fromLatin1(name)); };
    auto spot     = [=](const char* name) { return table->visualItemRect(table->item(rowOfUser(name), 0)).center(); };
    auto selected = [=] { const auto rows = table->selectionModel()->selectedRows(); return rows.size() == 1 ? table->item(rows[0].row(), 0)->text() : QString::number(rows.size()); };
    auto doubleClick = [](const QPoint& at) {
        for (auto type : {QEvent::MouseButtonPress, QEvent::MouseButtonRelease, QEvent::MouseButtonDblClick, QEvent::MouseButtonRelease})
            mouse(type, at);
        pump(50);
    };
    CHECK(resultNames() == (QStringList{"Alice", "Bob"}), "results: " + resultNames().join(','));
    bool told = false;
    for (const QLabel* l : finderWindow()->findChildren<QLabel*>())
        told |= l->isVisible() && l->text().contains(QLatin1String("ouble-click")) && l->text().contains(QLatin1String("ight-click"));
    CHECK(told, "the window does not mention the double-click and the menu");
    grab(finderWindow(), out, QStringLiteral("finder-join"));

    // Double-click: into Bob's channel, with the password TeamSpeak knows.
    clearPrints();
    doubleClick(spot("Bob"));
    CHECK(moves.size() == 1 && moves[0].schid == 1 && moves[0].clid == kSelf && moves[0].channel == 13 && moves[0].password == QLatin1String("afkpw"), "double-click does not join Bob's channel");
    CHECK(printedIn(1).contains(QLatin1String("AFK")), "no word about the move: " + printedIn(1));
    clearPrints();
    doubleClick(spot("Bob"));
    CHECK(moves.size() == 1 && printedIn(1).contains(QLatin1String("already in AFK")), "already in that channel: " + printedIn(1));

    // The selected person stays selected when the list is read again.
    mouse(QEvent::MouseButtonPress, spot("Bob"));
    mouse(QEvent::MouseButtonRelease, spot("Bob"));
    CHECK(selected() == QLatin1String("Bob"), "Bob not selected");
    g_extraClient = {20, QStringLiteral("Aaron"), QStringLiteral("aaronUID="), QStringLiteral("62"), 10};
    CHECK(waitFor([] { return resultNames().size() == 3; }), "list not read again");  // the 3-second timer
    CHECK(selected() == QLatin1String("Bob"), "another person is selected now: " + selected());
    // Between the two clicks the rows change: still the person who was clicked first.
    const QPoint at = spot("Alice");
    mouse(QEvent::MouseButtonPress, at);
    mouse(QEvent::MouseButtonRelease, at);
    g_left = {20};
    refresh();
    CHECK(selected() == QLatin1String("Alice") && spot("Bob") == at, "rows did not move as expected");
    mouse(QEvent::MouseButtonDblClick, at);
    mouse(QEvent::MouseButtonRelease, at);
    pump(50);
    CHECK(moves.size() == 2 && moves[1].channel == 12, "double-click joined the wrong person");
    g_left = {7, 20};
    refresh();
    CHECK(resultNames() == QStringList{"Bob"} && selected() == QLatin1String("0"), "Alice left, but somebody is selected: " + selected());
    g_left.clear();
    g_extraClient = {};
    refresh();

    // The menu, for the person it was opened for, whatever happens to the list meanwhile.
    QMenu* menu = resultMenu(rowOfUser("Bob"));
    CHECK(menu, "right-click opens no menu");
    CHECK(!menu->testAttribute(Qt::WA_QuitOnClose), "closing the menu could quit TeamSpeak when it is in the tray");
    QStringList entries;
    for (QAction* a : menu->actions())
        entries << a->text().remove(QLatin1Char('&'));
    CHECK(entries == (QStringList{"Join channel", "Show in chat", "Copy name"}), "menu entries: " + entries.join(','));
    menu->close();
    CHECK(!resultMenu(-1), "menu opened for nobody");
    menu = resultMenu(rowOfUser("Bob"));
    g_wentTo.insert(8, 11);  // Bob goes to Ops, Aaron comes: Bob's row is another one now
    g_extraClient = {20, QStringLiteral("Aaron"), QStringLiteral("aaronUID="), QStringLiteral("62"), 10};
    refresh();
    choose(menu, "Join channel");
    CHECK(moves.size() == 3 && moves[2].channel == 11 && moves[2].password.isEmpty(), "menu does not join the channel Bob is in now");
    clearPrints();
    menu = resultMenu(rowOfUser("Bob"));
    g_left = {8};
    refresh();
    choose(menu, "Show in chat");
    CHECK(prints.size() == 1 && printedIn(1).contains(QLatin1String("[URL=client://8/bobUID=]Bob[/URL]")), "Show in chat for one person: " + printed());
    g_left.clear();
    refresh();
    menu = resultMenu(rowOfUser("Bob"));
    choose(menu, "Copy name");
    CHECK(QApplication::clipboard()->text() == QLatin1String("Bob"), "name not copied: " + QApplication::clipboard()->text());

    // Gone meanwhile, and his client ID belongs to somebody else already. Or he is only in a channel that TeamSpeak does not show.
    for (const char* uid : {"", "otherUID="})
        for (const bool hidden : {false, true}) {
            g_unsubscribed = hidden ? QVector<uint64>{12} : QVector<uint64>();
            g_left.clear();
            g_extraClient = {21, QStringLiteral("Zed"), QStringLiteral("zedUID="), QStringLiteral("62"), 12};
            refresh();
            menu = resultMenu(rowOfUser("Zed"));
            clearPrints();
            if (*uid)
                g_extraClient.uid = QString::fromLatin1(uid);
            else
                g_left = {21};
            choose(menu, "Join channel");
            const char* said = hidden ? "Zed is not online any more, or is in a channel you are not subscribed to." : "Zed is not online any more.";
            CHECK(moves.size() == 3 && printedIn(1).endsWith(QLatin1String(said)), QStringLiteral("person left, moves %1: ").arg(moves.size()) + printed());
        }
    g_unsubscribed.clear();
    g_left.clear();
    g_extraClient = {};
    refresh();

    // The menu key of the keyboard means the selected person, not whoever is in the middle of the list.
    finderWindow()->activateWindow();
    CHECK(!resultMenu(0, true), "menu key opens the menu although the keyboard is somewhere else");
    table->setFocus();
    CHECK(waitFor([=] { return table->hasFocus(); }), "list cannot get the keyboard");
    table->setCurrentCell(-1, -1);
    CHECK(!resultMenu(0, true), "menu key opens the menu although nobody is selected");
    for (const char* name : {"Alice", "Bob"}) {
        table->setCurrentCell(rowOfUser(name), 0);
        choose(resultMenu(0, true), "Copy name");
        CHECK(QApplication::clipboard()->text() == QLatin1String(name), QStringLiteral("menu key: menu for ") + QApplication::clipboard()->text());
    }

    // Refused: reported in that server's tab, and where the user is looking. TeamSpeak does not report it again.
    currentSchid  = 2;
    g_refuseMoves = true;
    g_unhandledErrors = 0;
    for (unsigned int why : {ERROR_channel_invalid_password, ERROR_permissions_client_insufficient}) {
        g_refusal = why;
        clearPrints();
        const int handled = g_handledErrors;
        doubleClick(spot("Alice"));
        const QString text = why == ERROR_channel_invalid_password ? QStringLiteral("Briefing: invalid channel password") : QStringLiteral("Briefing: insufficient client permissions");
        CHECK(waitFor([&] { return printedIn(1).contains(text); }, 1000), "refused move not reported in its tab: " + printedIn(1));
        CHECK(printedIn(2).contains(text) && printedIn(2).contains(QLatin1String("Test Server")), "refused move not reported in the current tab: " + printedIn(2));
        CHECK(g_handledErrors == handled + 1 && g_unhandledErrors == 0, "refused move not recognized as ours");
    }

    // The connection is gone while the menu is open.
    menu = resultMenu(rowOfUser("Bob"));
    clearPrints();
    const int before = moves.size();
    setStatus(p, 1, STATUS_DISCONNECTED);
    choose(menu, "Join channel");
    CHECK(moves.size() == before && printed().contains(QLatin1String("ot connected")), "no connection any more: " + printed());
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    refresh();
    CHECK(resultMenu(0), "no menu before the end");
    p.unload();  // checks that the open menu is gone, too
}

void modeHelp(const QString& dll)
{
    // /findgroup help is for people who have never seen the plugin.
    resetWorld();
    Plugin p;
    p.load(dll);
    prints.clear();
    command(p, 1, QStringLiteral("help"));
    CHECK(prints.size() == 1, "help printed in several messages");
    const QString help = printed();
    const QStringList lines = help.trimmed().split(QLatin1Char('\n'));
    auto says = [&](const QStringList& parts) {
        for (const QString& line : lines) {
            bool all = true;
            for (const QString& part : parts)
                all = all && line.contains(part, Qt::CaseInsensitive);
            if (all)
                return true;
        }
        fail(QStringLiteral("no line about '%1' in the help: %2").arg(parts.join(QStringLiteral("', '")), help));
    };
    says({"spaces", "quotes"});
    says({"complete", "upper and lower case do not matter"});
    says({"all of", "groups"});
    says({"any", "one of"});
    says({"alarm set", "switches", "on"});
    says({"alarm clear", "removes", "off"});
    says({"alarm on", "alarm off"});
    for (const char* word : {"token", "criteria", "ANDed", "ORed", "may be quoted", "case-insensitive"})
        CHECK(!help.contains(QLatin1String(word)), QStringLiteral("help still says ") + QString::fromLatin1(word));
    for (const char* part : {"Plugins", "Group Finder Plugin", "Find Users by Group", "alarm", "Meeting Scheduler"})
        CHECK(lines.last().contains(QLatin1String(part)), "last line does not name the windows: " + lines.last());
    CHECK(help.toUtf8().size() < 1024, QStringLiteral("help has %1 bytes").arg(help.toUtf8().size()));

    // Groups that are called like a command, in quotes as the help says.
    says({"quotes", "any", "all", "alarm", "help"});
    g_extraGroups = {{80, QStringLiteral("Alarm")}, {81, QStringLiteral("Help")}};
    g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("80,81"), 10};
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    for (const char* search : {"\"Alarm\"", "\"Help\"", "\"Alarm\" \"Help\"", "\"alarm\" status", "\"help\""}) {
        prints.clear();
        command(p, 1, QString::fromLatin1(search));
        const bool status = QLatin1String(search).contains(QLatin1String("status"));  // no such group
        CHECK(printedLines(status ? QStringLiteral("found for \"status\"") : QStringLiteral("Found 1 user(s)")) == 1 && !printed().contains(QLatin1String("Usage")),
              QStringLiteral("/findgroup %1: %2").arg(QString::fromLatin1(search), printed()));
    }
    for (const char* asked : {"alarm", "HELP", "alarm status"}) {
        prints.clear();
        command(p, 1, QString::fromLatin1(asked));
        CHECK(printed().contains(QLatin1String("Usage")) || printed().contains(QLatin1String("[Alarm] DISABLED")), QStringLiteral("/findgroup %1 without quotes: %2").arg(QString::fromLatin1(asked), printed()));
    }

    // What it says about upper and lower case is true for all letters.
    g_extraGroups = {{80, QString::fromUtf8("Ärzte")}, {81, QString::fromUtf8("Команда")}};
    g_extraClient = {20, QStringLiteral("Erin"), QStringLiteral("erinUID="), QStringLiteral("80,81"), 10};
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    for (const char* name : {"ÄRZTE", "ärzte", "команда", "КОМАНДА"}) {
        prints.clear();
        command(p, 1, QString::fromUtf8(name));
        CHECK(printedLines(QStringLiteral("Found 1 user(s)")) == 1, QString::fromUtf8(name) + " not found: " + printed());
    }
    p.unload();
}

void modeUnsaved(const QString& dll)
{
    // Alarm window: what is not saved yet is never dropped without a word, and what is shown is never a mix.
    resetWorld();
    servers << otherServer();
    const QString one = QStringLiteral("Test Server"), two = QStringLiteral("Other Server");
    writeAlarm(one, "enabled=0\nquery=\"Head Administrator\"\nsound=\n");
    Plugin p;
    p.load(dll);
    openFinderMenu(p);
    QWidget* alarm = clickToAlarm();
    auto* list     = child<QListWidget>(alarm, "gfAlarmGroupList");
    auto* match    = child<QComboBox>(alarm, "gfAlarmGroupMatch");
    auto* enabled  = child<QCheckBox>(alarm, "gfAlarmEnabled");
    auto* box      = child<QComboBox>(alarm, "gfAlarmServerCombo");
    auto* save     = child<QPushButton>(alarm, "gfAlarmSaveButton");
    auto* sound    = child<QLineEdit>(alarm, "gfAlarmSoundEdit");

    // The alarm is changed by command while the window shows it unedited: with the next group list, all of it is new.
    command(p, 1, QStringLiteral("alarm set any Admin Guest"));
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(ticked(list) == (QStringList{"Admin", "Guest"}) && match->currentIndex() == 1 && enabled->isChecked(),
          QStringLiteral("window shows a mix of the old and the new alarm: %1 / %2 / %3").arg(ticked(list).join(',')).arg(match->currentText()).arg(enabled->isChecked()));

    // Normally no list comes after a command: the window notices by itself.
    command(p, 1, QStringLiteral("alarm set \"Head Administrator\""));
    CHECK(waitFor([=] { return ticked(list) == QStringList{"Head Administrator"} && match->currentIndex() == 0; }), "window still shows the alarm from before the command: " + ticked(list).join(','));
    CHECK(!child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("Not saved")), "the change of the command is called unsaved");

    // A list that arrives while the user is typing a path does not move the cursor or remove the message.
    sound->setText(QStringLiteral("C:/nowhere.wav"));
    save->click();
    sound->setCursorPosition(3);
    f_requestServerGroupList(1, nullptr);
    pump(100);
    CHECK(sound->cursorPosition() == 3 && child<QLabel>(alarm, "gfAlarmSoundNote")->text().contains(QLatin1String("not found")), "group list disturbs typing");
    sound->clear();

    // Server 1 has changes and loses its connection. Saving server 2 must not close the window over them.
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Guest")});
    box->setCurrentIndex(box->findText(two));
    pump(50);
    setStatus(p, 1, STATUS_DISCONNECTED);
    CHECK(box->currentText() == two, "disconnect of another server changed the selection: " + box->currentText());
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Head Administrator")});
    save->click();
    pump(100);
    CHECK(readAlarm(two).contains("query=\"Head Administrator\"\n"), "server 2 not saved: " + readAlarm(two));
    CHECK(alarmWindow() == alarm, "window closed over the unsaved changes of a server without a connection");
    CHECK(box->currentText().startsWith(one) && box->currentText().contains(QLatin1String("not connected")) && !save->isEnabled(), "server with the changes not shown: " + box->currentText());
    CHECK(child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("not saved")), "no word about the unsaved changes: " + child<QLabel>(alarm, "gfAlarmPreview")->text());
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(box->currentText() == one && ticked(list) == QStringList{"Guest"} && save->isEnabled(), "changes lost after the reconnect: " + ticked(list).join(','));
    save->click();
    pump(100);
    CHECK(!alarmWindow() && readAlarm(one).startsWith("enabled=1\nquery=\"Guest\"\n"), "changes not saved after the reconnect: " + readAlarm(one));

    // Its tab goes to another server instead: the changes wait in the box, and the choice of the user stays.
    alarm = clickToAlarm();
    list  = child<QListWidget>(alarm, "gfAlarmGroupList");
    box   = child<QComboBox>(alarm, "gfAlarmServerCombo");
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Admin")});
    setStatus(p, 1, STATUS_DISCONNECTED);
    server(1)->name = QStringLiteral("Third Server");
    server(1)->uid  = QStringLiteral("UID3");
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    const QString waiting = QStringLiteral("Test Server (not connected)");
    CHECK(serverNames(alarm, "gfAlarmServerCombo") == (QStringList{"Third Server", two, waiting}), "servers in the box: " + serverNames(alarm, "gfAlarmServerCombo").join(','));
    CHECK(box->currentText() == QLatin1String("Third Server"), "tab used for another server, box shows " + box->currentText());
    box->setCurrentIndex(2);
    setStatus(p, 2, STATUS_DISCONNECTED);
    CHECK(box->currentText() == waiting, "box left the server the user chose: " + box->currentText());
    alarm->close();
    pump(50);
    openFinderMenu(p);
    alarm = clickToAlarm();
    CHECK(!serverNames(alarm, "gfAlarmServerCombo").contains(waiting), "dropped changes still in the box of a new window");

    // Save right after a command: it does not bring the old alarm back, only what the user changed in the window counts.
    const QString third = QStringLiteral("Third Server");
    command(p, 1, QStringLiteral("alarm set any Admin Guest"));
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(!alarmWindow() && readAlarm(third) == "enabled=1\nquery=Admin Guest\nsound=\nmatch=any\n", "Save without a change undid the command: " + readAlarm(third));
    alarm = clickToAlarm();
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Head Administrator")});
    command(p, 1, QStringLiteral("alarm set Admin"));
    command(p, 1, QStringLiteral("alarm off"));
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(readAlarm(third) == "enabled=0\nquery=\"Head Administrator\"\nsound=\nmatch=any\n", "Save lost the ticked groups or switched the alarm on again: " + readAlarm(third));
    p.unload();
}

void modeUnload(const QString& dll)
{
    // Qt's style keeps the last item it drew. If the plugin drew it, its text must not live in the unloaded DLL:
    // the next list that the application paints compares against it.
    gf::Meeting off  = fixture(QStringLiteral("off"), QStringLiteral("Off"), QStringLiteral("Lobby"), 10);
    off.enabled      = false;  // "Next start" is a fixed text: "off"
    gf::Meeting done = fixture(QStringLiteral("done"), QStringLiteral("Done"), QStringLiteral("Lobby"), 10);
    done.schedule.repeat = gf::Repeat::Once;  // in the past: "over"
    const struct { const char* what; QVector<gf::Meeting> meetings; int status; int menu; const char* window; } states[] = {
        {"scheduler, last meeting disabled", {off}, STATUS_CONNECTION_ESTABLISHED, 1003, "gfSchedulerWindow"},
        {"scheduler, last meeting over", {done}, STATUS_CONNECTION_ESTABLISHED, 1003, "gfSchedulerWindow"},
        {"Find Users, not connected", {}, STATUS_DISCONNECTED, 1005, "gfFinderWindow"},
    };
    for (const auto& s : states) {
        logLine(QStringLiteral("unload with: ") + QString::fromUtf8(s.what));
        resetWorld();
        servers[0].status = s.status;
        gf::MeetingStore(iniPath()).save(s.meetings);
        Plugin p;
        p.load(dll);
        p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_GLOBAL, s.menu, 0);
        pump(500);
        CHECK(findVisible(QString::fromLatin1(s.window)), "window not shown");
        p.unload();

        QListWidget host;
        host.setAttribute(Qt::WA_QuitOnClose, false);
        host.addItems({QStringLiteral("host item 1"), QStringLiteral("host item 2")});
        host.show();
        pump(200);
        host.grab();
    }
}

// ------------------------------------------------------------------ the meeting dialog's "Where" fields
const FakeServer kOtherServer{2, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Other Server"), QStringLiteral("UID2"), QStringLiteral("other.example.com"), 9987, 30};
// Its channels share an ID (12) and a path ("Lobby") with other channels of server 1.
const QVector<FakeChannel> kOtherChannels = {
    {20, 0, 0, QStringLiteral("Lobby")}, {12, 0, 20, QStringLiteral("Smoking area")}, {30, 0, 12, QStringLiteral("Workshop")}};

QWidget* meetingDialog()
{
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfMeetingDialog")) != nullptr; }), "meeting dialog not shown");
    pump(50);
    return findVisible(QStringLiteral("gfMeetingDialog"));
}

QWidget* addMeeting(Plugin& p, uint64 channelId)
{
    p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_CHANNEL, 1004, channelId);
    return meetingDialog();
}

QWidget* schedulerWindow(Plugin& p)
{
    p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(1, PLUGIN_MENU_TYPE_GLOBAL, 1003, 0);
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfSchedulerWindow")) != nullptr; }), "scheduler not shown");
    pump(50);
    return findVisible(QStringLiteral("gfSchedulerWindow"));
}

int rowOf(QWidget* scheduler, const QString& id)
{
    auto* table = child<QTableWidget>(scheduler, "gfMeetingTable");
    for (int row = 0; row < table->rowCount(); ++row)
        if (table->item(row, 0)->data(Qt::UserRole).toString() == id)
            return row;
    fail(QStringLiteral("meeting %1 not in the list").arg(id));
}

// What the user reads in a label.
QString readText(const QLabel* label)
{
    const Qt::TextFormat format = label->textFormat();
    if (format == Qt::PlainText || (format == Qt::AutoText && !Qt::mightBeRichText(label->text())))
        return label->text();
    QTextDocument doc;
    doc.setHtml(label->text());
    return doc.toPlainText();
}

// What a tooltip shows. Qt guesses its format, as for a label without one.
QString readTip(const QString& tip)
{
    const QLabel label(tip);
    return readText(&label);
}

void pressRowButton(QWidget* scheduler, const QString& id, const char* button)
{
    child<QTableWidget>(scheduler, "gfMeetingTable")->selectRow(rowOf(scheduler, id));
    child<QPushButton>(scheduler, button)->click();
    pump(100);
}

QWidget* editMeeting(QWidget* scheduler, const QString& id)
{
    pressRowButton(scheduler, id, "gfEditButton");
    return meetingDialog();
}

// Closes the dialog; with save = true returns the meeting of that name from the file.
gf::Meeting endDialog(QWidget* dlg, bool save)
{
    const QString name = child<QLineEdit>(dlg, "gfNameEdit")->text();
    if (save)
        child<QPushButton>(dlg, "gfSaveButton")->click();
    else
        static_cast<QDialog*>(dlg)->reject();
    pump(100);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);  // as TS3's event loop would
    if (save)
        for (const gf::Meeting& m : gf::MeetingStore(iniPath()).load())
            if (m.name == name)
                return m;
    return gf::Meeting();
}

void pickChannel(QWidget* dlg, qulonglong id)
{
    auto* box = child<QComboBox>(dlg, "gfChannelCombo");
    const int i = box->findData(QVariant::fromValue(id));
    CHECK(i >= 0, QStringLiteral("channel %1 not offered").arg(id));
    box->setCurrentIndex(i);
}

void pickServer(QWidget* dlg, const char* name)
{
    auto* box = child<QComboBox>(dlg, "gfServerCombo");
    const int i = box->findText(QString::fromLatin1(name), Qt::MatchStartsWith);
    CHECK(i >= 0, "server not offered: " + QString::fromLatin1(name));
    box->setCurrentIndex(i);
}

// Replaces the text of a field key by key, like a user.
void typeInto(QWidget* dlg, const char* field, const QString& text)
{
    auto* edit = child<QLineEdit>(dlg, field);
    edit->selectAll();
    QKeyEvent del(QEvent::KeyPress, Qt::Key_Delete, Qt::NoModifier);
    QCoreApplication::sendEvent(edit, &del);
    for (const QChar c : text) {
        QKeyEvent key(QEvent::KeyPress, 0, Qt::NoModifier, QString(c));
        QCoreApplication::sendEvent(edit, &key);
    }
    CHECK(edit->text() == text, "typing did not work: " + edit->text());
}

void expectField(QWidget* dlg, const char* field, const char* expected, const char* what)
{
    const QString text = child<QLineEdit>(dlg, field)->text();
    CHECK(text == QString::fromUtf8(expected), QStringLiteral("%1: %2 is \"%3\", expected \"%4\"")
                                                   .arg(QString::fromUtf8(what), QString::fromLatin1(field), text, QString::fromUtf8(expected)));
}

void modePassword(const QString& dll)
{
    // The channel password belongs to one channel: it must not stay when another channel or server is picked.
    resetWorld();
    servers << kOtherServer;
    g_channelsOf[2]          = kOtherChannels;
    g_knownPasswords[{1, 12}] = QStringLiteral("brief");
    g_knownPasswords[{1, 13}] = QStringLiteral("afk");
    gf::Meeting own     = fixture(QStringLiteral("own"), QStringLiteral("Own"), QStringLiteral("Ops/Briefing"), 12);
    own.channelPassword = QStringLiteral("saved");
    gf::Meeting away    = own;  // its server is not connected
    away.id = away.name = QStringLiteral("away");
    away.serverName     = QStringLiteral("Away Server");
    away.serverUid      = QStringLiteral("UID9");
    away.host           = QStringLiteral("away.example.com");
    gf::MeetingStore(iniPath()).save({own, away});
    const char* field = "gfChannelPwEdit";

    Plugin p;
    p.load(dll);
    QWidget* dlg = addMeeting(p, 12);
    expectField(dlg, field, "brief", "new meeting");
    pickChannel(dlg, 10);
    expectField(dlg, field, "", "channel without a known password picked");
    pickChannel(dlg, 13);
    expectField(dlg, field, "afk", "channel with a known password picked");
    pickServer(dlg, "Other Server");
    expectField(dlg, field, "", "other server picked");
    child<QLineEdit>(dlg, "gfNameEdit")->setText(QStringLiteral("Elsewhere"));
    CHECK(endDialog(dlg, true).channelPassword.isEmpty(), "password of the first server saved for a channel of the second");

    dlg = addMeeting(p, 12);
    typeInto(dlg, field, QStringLiteral("mine"));
    pickChannel(dlg, 13);
    expectField(dlg, field, "mine", "typed password, then another channel");
    pickServer(dlg, "Other Server");
    expectField(dlg, field, "mine", "typed password, then another server");
    endDialog(dlg, false);

    QWidget* win = schedulerWindow(p);
    dlg = editMeeting(win, own.id);
    expectField(dlg, field, "saved", "saved meeting opened");
    pickChannel(dlg, 13);
    expectField(dlg, field, "afk", "saved meeting, other channel");
    pickChannel(dlg, 12);
    expectField(dlg, field, "saved", "saved meeting, back to its channel");
    pickServer(dlg, "Other Server");
    expectField(dlg, field, "", "saved meeting, other server");
    pickServer(dlg, "Test Server");
    expectField(dlg, field, "saved", "saved meeting, back to its server");
    CHECK(endDialog(dlg, true).channelPassword == QLatin1String("saved"), "saved password lost");

    dlg = editMeeting(win, away.id);
    expectField(dlg, field, "saved", "meeting on a server that is not connected");
    pickServer(dlg, "Test Server");
    expectField(dlg, field, "", "the same, connected server picked");
    pickServer(dlg, "Away Server");
    expectField(dlg, field, "saved", "the same, back to its server");
    endDialog(dlg, false);
    p.unload();
}

void modeName(const QString& dll)
{
    // The suggested name must not keep naming a channel that is no longer picked.
    resetWorld();
    servers << kOtherServer;
    g_channelsOf[2]       = kOtherChannels;
    const gf::Meeting named     = fixture(QStringLiteral("named"), QStringLiteral("Weekly op"), QStringLiteral("Lobby"), 10);
    const gf::Meeting suggested = fixture(QStringLiteral("suggested"), QStringLiteral("Meeting in Lobby"), QStringLiteral("Lobby"), 10);
    gf::MeetingStore(iniPath()).save({named, suggested});
    const char* field = "gfNameEdit";

    Plugin p;
    p.load(dll);
    QWidget* win = schedulerWindow(p);
    child<QPushButton>(win, "gfAddButton")->click();  // the user is in Lobby
    QWidget* dlg = meetingDialog();
    expectField(dlg, field, "Meeting in Lobby", "new meeting");
    pickChannel(dlg, 12);
    expectField(dlg, field, "Meeting in Briefing", "other channel picked");
    pickServer(dlg, "Other Server");
    pickChannel(dlg, 12);
    expectField(dlg, field, "Meeting in Smoking area", "other server and channel picked");
    CHECK(endDialog(dlg, true).channelPath == QLatin1String("Smoking area"), "meeting not saved under the suggested name");

    dlg = addMeeting(p, 12);
    typeInto(dlg, field, QStringLiteral("Raid"));
    pickChannel(dlg, 10);
    expectField(dlg, field, "Raid", "typed name, then another channel");
    endDialog(dlg, false);
    dlg = addMeeting(p, 12);
    typeInto(dlg, field, QString());
    pickChannel(dlg, 10);
    expectField(dlg, field, "", "name cleared, then another channel");
    endDialog(dlg, false);

    dlg = editMeeting(win, named.id);
    pickChannel(dlg, 12);
    expectField(dlg, field, "Weekly op", "saved meeting with its own name, other channel");
    endDialog(dlg, false);
    dlg = editMeeting(win, suggested.id);
    pickChannel(dlg, 12);
    expectField(dlg, field, "Meeting in Briefing", "saved meeting that still has the suggested name, other channel");
    endDialog(dlg, false);
    p.unload();
}

void modeServer(const QString& dll)
{
    // Channel IDs, channel paths and the nickname of one server mean nothing on another one.
    resetWorld();
    servers << kOtherServer;
    g_channelsOf[2] = kOtherChannels;
    g_nicknames     = {{1, QStringLiteral("Dave")}, {2, QStringLiteral("Dave the Smith")}};
    const gf::Meeting saved = fixture(QStringLiteral("saved"), QStringLiteral("Saved"), QStringLiteral("Lobby"), 10);
    gf::MeetingStore(iniPath()).save({saved});
    auto channelIs = [](QWidget* dlg, qulonglong id, const char* what) {
        const qulonglong now = child<QComboBox>(dlg, "gfChannelCombo")->currentData().toULongLong();
        CHECK(now == id, QStringLiteral("%1: channel %2 preselected instead of %3").arg(QString::fromUtf8(what)).arg(now).arg(id));
    };

    Plugin p;
    p.load(dll);
    QWidget* dlg = addMeeting(p, 12);
    pickServer(dlg, "Other Server");
    channelIs(dlg, 30, "channel ID also exists on the other server");
    expectField(dlg, "gfNicknameEdit", "Dave the Smith", "other server picked");
    pickServer(dlg, "Test Server");
    channelIs(dlg, 12, "back to the first server");
    expectField(dlg, "gfNicknameEdit", "Dave", "back to the first server");
    typeInto(dlg, "gfNicknameEdit", QStringLiteral("Smithy"));
    pickServer(dlg, "Other Server");
    expectField(dlg, "gfNicknameEdit", "Smithy", "typed nickname, then another server");
    endDialog(dlg, false);

    dlg = editMeeting(schedulerWindow(p), saved.id);
    channelIs(dlg, 10, "saved meeting opened");
    expectField(dlg, "gfNicknameEdit", "Gaunt", "saved meeting opened");
    pickServer(dlg, "Other Server");
    channelIs(dlg, 30, "channel path also exists on the other server");
    expectField(dlg, "gfNicknameEdit", "Dave the Smith", "saved meeting, other server");
    pickServer(dlg, "Test Server");
    expectField(dlg, "gfNicknameEdit", "Gaunt", "saved meeting, back to its server");
    pickServer(dlg, "Other Server");
    const gf::Meeting after = endDialog(dlg, true);
    CHECK(after.serverUid == QLatin1String("UID2") && after.channelId == 30 && after.channelPath == QLatin1String("Workshop") &&
              after.nickname == QLatin1String("Dave the Smith"),
          "wrong server, channel or nickname saved: " + after.serverUid + ' ' + after.channelPath + ' ' + after.nickname);
    p.unload();
}

// ------------------------------------------------------------------ replacing a Windows function for Qt
// Makes one of the process' Qt DLLs call `replacement` instead of a function it imports from Windows.
void hookImport(const wchar_t* module, const char* function, void* replacement)
{
    auto* base = reinterpret_cast<BYTE*>(GetModuleHandleW(module));
    CHECK(base, QStringLiteral("%1 not loaded").arg(QString::fromWCharArray(module)));
    auto* headers = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    auto* import  = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    int found = 0;
    for (; import->Name; ++import) {
        auto* name = reinterpret_cast<IMAGE_THUNK_DATA*>(base + import->OriginalFirstThunk);
        auto* func = reinterpret_cast<IMAGE_THUNK_DATA*>(base + import->FirstThunk);
        for (; name->u1.AddressOfData; ++name, ++func) {
            if (IMAGE_SNAP_BY_ORDINAL(name->u1.Ordinal) ||
                strcmp(reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + name->u1.AddressOfData)->Name, function) != 0)
                continue;
            DWORD old = 0;
            VirtualProtect(&func->u1.Function, sizeof(func->u1.Function), PAGE_READWRITE, &old);
            func->u1.Function = reinterpret_cast<ULONGLONG>(replacement);
            VirtualProtect(&func->u1.Function, sizeof(func->u1.Function), old, &old);
            ++found;
        }
    }
    CHECK(found, QStringLiteral("%1 does not import %2").arg(QString::fromWCharArray(module), QString::fromLatin1(function)));
}

// Qt reads the time with GetSystemTime. Shifting it lets a mode skip minutes.
qint64 g_clockShiftMs = 0;

void WINAPI shiftedSystemTime(SYSTEMTIME* out)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER t;
    t.LowPart  = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    t.QuadPart += ULONGLONG(g_clockShiftMs * 10000);
    ft.dwLowDateTime  = t.LowPart;
    ft.dwHighDateTime = t.HighPart;
    FileTimeToSystemTime(&ft, out);
}

void hookClock()
{
    hookImport(L"Qt5Core.dll", "GetSystemTime", reinterpret_cast<void*>(&shiftedSystemTime));
    const QDateTime before = QDateTime::currentDateTimeUtc();
    g_clockShiftMs = 3600 * 1000;
    CHECK(before.secsTo(QDateTime::currentDateTimeUtc()) >= 3600, "the clock cannot be moved");
    g_clockShiftMs = 0;
}

void skipTime(int secs)
{
    g_clockShiftMs += qint64(secs) * 1000;
    pump(1200);  // at least one scheduler tick
}

// ------------------------------------------------------------------ connections that fail, early joins
// The user looks at a tab of another server; the meeting's server (UID1) is not connected.
void resetAway()
{
    resetWorld();
    servers = {kOtherServer};
    g_channelsOf[2] = kOtherChannels;
    currentSchid    = 2;
}

gf::Meeting movingIn(const QString& id, int secs)
{
    gf::Meeting m = startingIn(id, secs);
    m.action      = gf::Action::MoveAtStart;
    return m;
}

void status(Plugin& p, uint64 schid, int newStatus, unsigned int error = ERROR_ok)
{
    server(schid)->status = newStatus;
    p.sym<OnConnect>("ts3plugin_onConnectStatusChangeEvent")(schid, newStatus, error);
    pump(100);
}

void expectConnects(int n, const char* what)
{
    CHECK(connects.size() == n, QStringLiteral("%1: %2 connection attempts instead of %3").arg(QString::fromUtf8(what)).arg(connects.size()).arg(n));
}

void expectLine(uint64 tab, const QStringList& parts, const char* what)
{
    for (const QString& line : printedIn(tab).split(QLatin1Char('\n'))) {
        bool all = line.startsWith(QLatin1String("[Meetings] "));
        for (const QString& part : parts)
            all = all && line.contains(part, Qt::CaseInsensitive);
        if (all)
            return;
    }
    fail(QStringLiteral("%1: no line with '%2' in tab %3, only: %4").arg(QString::fromUtf8(what), parts.join(QStringLiteral("', '"))).arg(tab).arg(printedIn(tab)));
}

const QString kAgain = QStringLiteral("Trying again");

// Loads the plugin, lets the meeting "Raid" start and returns the tab that is connecting.
uint64 startRaid(Plugin& p, const QString& dll)
{
    resetAway();
    gf::MeetingStore(iniPath()).save({movingIn(QStringLiteral("Raid"), 2)});
    p.load(dll);
    CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
    status(p, connects[0].schid, STATUS_CONNECTING);
    clearPrints();
    return connects[0].schid;
}

void modeConnect(const QString& dll)
{
    // A connection that fails is explained in the tab the user is looking at.
    hookClock();
    // Errors that stay: a reason in plain words and a sound, but no new attempt.
    const struct { unsigned int error; const char* reason; int sounds; } final[] = {
        {ERROR_server_invalid_password, "password", 1},
        {ERROR_connect_failed_banned, "banned", 1},
        {ERROR_server_maxclients_reached, "full", 1},
        {ERROR_client_hacked, "client text for error 525", 1},  // no wording of our own: TeamSpeak's
        {ERROR_ok, "cancelled", 0},                             // the user stopped it
    };
    for (const auto& f : final) {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, f.error);
        expectLine(2, {"Raid", "Test Server", QString::fromLatin1(f.reason)}, f.reason);
        CHECK(!prints.join('\n').contains(kAgain) && sounds == f.sounds, QStringLiteral("%1: %2 sounds, %3").arg(QString::fromLatin1(f.reason)).arg(sounds).arg(prints.join('|')));
        skipTime(65);
        expectConnects(1, f.reason);
        p.unload();
    }
    // "Join now" by hand, hours before the start: the reason, but no attempts on its own.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(QStringLiteral("Raid"), 6 * 3600)});
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(200);
        expectConnects(1, "join next");
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_failed_connection_initialisation);
        expectLine(2, {"Raid", "Test Server", "did not answer"}, "join next");
        skipTime(65);
        expectConnects(1, "join next failed");
        p.unload();
    }
}

void modeRetry(const QString& dll)
{
    // After a failed connection: tried again only as long as it makes sense and the user wants it.
    hookClock();
    // The server does not answer: said in both tabs, with a sound, and tried twice more about a minute apart.
    {
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        status(p, tab, STATUS_DISCONNECTED, ERROR_failed_connection_initialisation);
        expectLine(2, {"Raid", "Test Server", "did not answer", kAgain}, "first failure");
        expectLine(tab, {"Raid", "Test Server", "did not answer"}, "first failure");
        CHECK(sounds == 1 && lastSoundTab == 2, QStringLiteral("first failure: %1 sounds, the last in tab %2").arg(sounds).arg(lastSoundTab));
        skipTime(50);
        expectConnects(1, "50 s after the first failure");
        skipTime(10);
        expectConnects(2, "a minute after the first failure");
        CHECK(connects[1].tab == PLUGIN_CONNECT_TAB_NEW_IF_CURRENT_CONNECTED && connects[1].channel == QLatin1String("Ops/Briefing"), "second attempt differs from the first");
        clearPrints();
        status(p, connects[1].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectLine(2, {"Raid", "Test Server", "connection was lost", kAgain}, "second failure");
        skipTime(60);
        expectConnects(3, "a minute after the second failure");
        clearPrints();
        status(p, connects[2].schid, STATUS_DISCONNECTED, ERROR_could_not_resolve_hostname);
        expectLine(2, {"Raid", "Test Server", "address"}, "third failure");
        CHECK(!prints.join('\n').contains(kAgain), "announced a third automatic attempt");
        skipTime(65);
        expectConnects(3, "after the third failure");
        p.unload();
    }
    // The second attempt works: moved into the channel, no further attempt.
    {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(60);
        expectConnects(2, "second attempt");
        status(p, connects[1].schid, STATUS_CONNECTION_ESTABLISHED);
        CHECK(moves.size() == 1 && moves[0].schid == connects[1].schid && moves[0].channel == 12, "not moved after the second attempt");
        skipTime(65);
        expectConnects(2, "after joining");
        p.unload();
    }
    // Meanwhile connected to that server, or the tab is connecting again by itself.
    {
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        status(p, tab, STATUS_CONNECTING);
        skipTime(65);
        expectConnects(1, "the failed tab is connecting again");
        status(p, tab, STATUS_CONNECTION_ESTABLISHED);
        skipTime(5);
        CHECK(moves.size() == 1 && moves[0].schid == tab && moves[0].channel == 12, "not moved when the failed tab was connected again");
        status(p, tab, STATUS_DISCONNECTED);
        skipTime(65);
        expectConnects(1, "moved after the tab was connected again");
        p.unload();
    }
    // The user's own tab of that server is back before the next attempt: moved there, even if the failed tab is connecting.
    for (const bool alsoFailedTab : {false, true}) {
        resetAway();
        servers << FakeServer{1, STATUS_DISCONNECTED, QStringLiteral("Test Server"), QStringLiteral("UID1"), QStringLiteral("ts.example.com"), 9987, 10};
        gf::MeetingStore(iniPath()).save({movingIn(QStringLiteral("Raid"), 2)});
        Plugin p;
        p.load(dll);
        CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_could_not_resolve_hostname);
        expectLine(2, {"Raid", kAgain}, "own tab");
        if (alsoFailedTab)
            status(p, connects[0].schid, STATUS_CONNECTING);
        skipTime(20);
        CHECK(moves.isEmpty(), "moved without a connection");
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        skipTime(1);
        CHECK(moves.size() == 1 && moves[0].schid == 1 && moves[0].channel == 12, "not moved although the server is connected again");
        expectLine(1, {"Moving you to Briefing"}, "own tab");
        server(1)->selfChannel = 13;  // he goes elsewhere
        skipTime(120);
        CHECK(moves.size() == 1, "moved again");
        expectConnects(1, "own tab");
        p.unload();
    }
    // More than 5 minutes after the start: no attempt, whether it fails that late or the PC slept.
    {
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        g_clockShiftMs += 270 * 1000;
        status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        CHECK(!prints.join('\n').contains(kAgain), "announced an attempt more than 5 minutes after the start");
        skipTime(65);
        expectConnects(1, "failed 4.5 minutes after the start");
        p.unload();
    }
    {
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(600);
        expectConnects(1, "10 minutes later");
        status(p, tab, STATUS_CONNECTION_ESTABLISHED);
        skipTime(2);
        CHECK(moves.isEmpty(), "moved 10 minutes after the start");
        p.unload();
    }
}

// The user decides otherwise while an attempt is planned (failedYet), or while the connection is still being made.
void modeRetryStopped(const QString& dll, bool failedYet)
{
    CHECK(QGuiApplication::platformName() == QLatin1String("windows"), "needs real windows, not " + QGuiApplication::platformName());
    hookClock();
    for (const char* what : {"cancel", "pause", "edit", "remove"}) {
        const QByteArray label = QByteArray(what) + (failedYet ? " before the second attempt" : " while connecting");
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        if (failedYet)
            status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        QWidget* win = schedulerWindow(p);
        clearPrints();
        if (!strcmp(what, "cancel")) {
            p.hotkey("gf_cancel_move");
            pump(100);
            expectLine(2, {"Raid"}, label.constData());
        } else if (!strcmp(what, "pause")) {
            child<QTableWidget>(win, "gfMeetingTable")->item(0, 0)->setCheckState(Qt::Unchecked);
        } else if (!strcmp(what, "edit")) {
            endDialog(editMeeting(win, QStringLiteral("Raid")), true);
        } else {
            pressRowButton(win, QStringLiteral("Raid"), "gfRemoveButton");
            win->findChild<QMessageBox*>()->button(QMessageBox::Yes)->click();
        }
        pump(100);
        if (!failedYet)
            status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        CHECK(!prints.join('\n').contains(kAgain), QString::fromLatin1(label) + ": announced another attempt");
        skipTime(65);
        expectConnects(1, label.constData());
        p.unload();
    }
}

void modeRetryJoin(const QString& dll)
{
    hookClock();
    // "Join now" by hand before the second attempt: no second tab beside it, and it counts as that attempt.
    {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, ERROR_connection_lost);
        pressRowButton(schedulerWindow(p), QStringLiteral("Raid"), "gfJoinNowButton");
        expectConnects(2, "Join now after the first failure");
        skipTime(60);
        expectConnects(2, "Join now still connecting when the second attempt is due");
        status(p, connects[1].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(60);
        expectConnects(3, "a minute after Join now failed");
        status(p, connects[2].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(60);
        expectConnects(3, "after the last attempt");
        p.unload();
    }
    // The same, but Join now fails for good: the attempt that was already planned is dropped.
    for (const unsigned int error : {uint(ERROR_server_invalid_password), uint(ERROR_connect_failed_banned), uint(ERROR_server_maxclients_reached)}) {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, ERROR_connection_lost);
        pressRowButton(schedulerWindow(p), QStringLiteral("Raid"), "gfJoinNowButton");
        expectConnects(2, "Join now after the first failure");
        clearPrints();
        status(p, connects[1].schid, STATUS_DISCONNECTED, error);
        const QString said = printedIn(2);
        skipTime(65);
        CHECK(!said.contains(kAgain) && connects.size() == 2, QStringLiteral("error 0x%1 after Join now: %2 connection attempts instead of 2, %3").arg(error, 0, 16).arg(connects.size()).arg(said));
        p.unload();
    }
}

void modeJoinOnce(const QString& dll)
{
    // Join now connects before the second attempt: that was the planned attempt, so the user is moved, or refused, only once.
    hookClock();
    const struct { uint64 landsIn; bool refused; int moves, lines; const char* said; } joined[] = {
        {12, false, 0, 1, "Joined Briefing"},
        {10, false, 1, 1, "Moving you to Briefing"},
        {10, true, 1, 2, "invalid channel password"},
    };
    for (const auto& j : joined) {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, ERROR_connection_lost);
        pressRowButton(schedulerWindow(p), QStringLiteral("Raid"), "gfJoinNowButton");
        expectConnects(2, "Join now after the first failure");
        clearPrints();
        g_refuseMoves = j.refused;
        const uint64 tab = connects[1].schid;
        server(tab)->selfChannel = j.landsIn;
        status(p, tab, STATUS_CONNECTION_ESTABLISHED);
        skipTime(2);
        expectLine(tab, {QString::fromLatin1(j.said)}, "Join now has connected");
        CHECK(moves.size() == j.moves && printedIn(tab).count(QLatin1String("[Meetings]")) == j.lines,
              QStringLiteral("Join now has connected: %1 moves instead of %2, %3").arg(moves.size()).arg(j.moves).arg(printedIn(tab)));
        p.hotkey("gf_cancel_move");
        pump(50);
        expectLine(2, {"No meeting move is pending"}, "the server has answered the move");
        p.unload();
    }
}

void modeEarly(const QString& dll)
{
    // Joining early only replaces the start if it works, and the list says what will happen at the start.
    g_failOnThreadWarning = true;
    hookClock();
    const QString id = QStringLiteral("Raid");
    auto next = [&id](QWidget* win) {
        return child<QTableWidget>(win, "gfMeetingTable")->item(rowOf(win, id), 5)->text();
    };
    auto expectNext = [&next](QWidget* win, const char* text, const char* what) {
        CHECK(next(win).contains(QString::fromUtf8(text)), QStringLiteral("%1: \"%2\" in the list instead of \"%3\"").arg(QString::fromUtf8(what), next(win), QString::fromUtf8(text)));
    };
    auto warnings = [] {
        int n = 0;
        for (QWidget* w : QApplication::topLevelWidgets())
            n += w->isVisible() && w->objectName() == QLatin1String("gfWarnPopup");
        return n;
    };

    // Connected, and the server refuses "Join now".
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        g_refuseMoves = true;
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        CHECK(moves.size() == 1, "Join now did not try to move");
        expectNext(win, "in 2 min", "Join now refused");
        expectLine(1, {"Could not move you to Briefing", "again at the start"}, "Join now refused");
        g_refuseMoves = false;
        skipTime(180);
        CHECK(moves.size() == 2 && server(1)->selfChannel == 12, "not moved at the start after Join now was refused");
        p.unload();
    }
    // "Move now" in the warning is refused: the warning comes back and the start still counts.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({startingIn(id, 60)});
        g_refuseMoves = true;
        Plugin p;
        p.load(dll);
        CHECK(waitFor([] { return findVisible(QStringLiteral("gfWarnPopup")) != nullptr; }), "no warning");
        child<QPushButton>(findVisible(QStringLiteral("gfWarnPopup")), "gfMoveNowButton")->click();
        pump(1500);
        CHECK(moves.size() == 1, "Move now did not try to move");
        CHECK(findVisible(QStringLiteral("gfWarnPopup")), "warning not back after Move now was refused");
        g_refuseMoves = false;
        skipTime(60);
        CHECK(moves.size() == 2 && server(1)->selfChannel == 12, "not moved at the start after Move now was refused");
        p.unload();
    }
    // Not connected, and the early connection fails: connected at the start.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        expectConnects(1, "Join now");
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectNext(win, "in 2 min", "early connection failed");
        expectLine(2, {"Raid", "Test Server", "connection was lost", "again at the start"}, "early connection failed");
        skipTime(65);
        expectConnects(1, "a minute after the early connection failed");
        skipTime(120);
        expectConnects(2, "at the start");
        p.unload();
    }
    // The early connection is still being made at the start and fails then: tried again like any start.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(id, 30)});
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(200);
        expectConnects(1, "join next");
        skipTime(35);
        expectConnects(1, "still connecting at the start");
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(65);
        expectConnects(2, "a minute after the early connection failed");
        p.unload();
    }
    // The warning is due while the early connection is being made: it opens only if that fails, and only once.
    for (const bool works : {false, true}) {
        resetAway();
        gf::MeetingStore(iniPath()).save({startingIn(id, 130)});
        Plugin p;
        p.load(dll);
        pressRowButton(schedulerWindow(p), id, "gfJoinNowButton");
        expectConnects(1, "Join now before the warning");
        status(p, connects[0].schid, STATUS_CONNECTING);
        skipTime(15);
        const int before = warnings();
        status(p, connects[0].schid, works ? STATUS_CONNECTION_ESTABLISHED : STATUS_DISCONNECTED, works ? ERROR_ok : ERROR_connection_lost);
        pump(1200);
        CHECK(before == 0 && warnings() == (works ? 0 : 1), QStringLiteral("early connection %1: %2 warnings while connecting, %3 afterwards").arg(works ? QStringLiteral("works") : QStringLiteral("fails")).arg(before).arg(warnings()));
        skipTime(120);
        CHECK(warnings() == 0, "a warning is still open after the start");
        CHECK(moves.size() == (works ? 1 : 0), "wrong number of moves after the start");
        expectConnects(works ? 1 : 2, "after the start");
        p.unload();
    }
    // Cancelled with the hotkey while the early connection is being made.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        p.hotkey("gf_cancel_move");
        pump(100);
        expectNext(win, "skips ", "cancelled while connecting early");
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(185);
        expectConnects(1, "at the start after cancelling");
        p.unload();
    }
    // It worked: "joined early", then the next start again. The same after an early connection.
    for (const bool wasConnected : {true, false}) {
        wasConnected ? resetWorld() : resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        expectNext(win, "in 2 min", "before joining");
        pressRowButton(win, id, "gfJoinNowButton");
        if (!wasConnected)
            status(p, connects[0].schid, STATUS_CONNECTION_ESTABLISHED);
        CHECK(moves.size() == 1, "Join now did not move");
        expectNext(win, "joined early", "after joining");
        CHECK(!next(win).contains(QLatin1String("in 2 min")), "countdown still shown: " + next(win));
        servers.last().selfChannel = 13;
        skipTime(185);
        CHECK(moves.size() == 1, "moved again at the start");
        expectNext(win, "in 24 h", "after the start");
        p.unload();
    }
    // Skipped with the hotkey and in the warning.
    for (const bool warned : {true, false}) {
        resetWorld();
        gf::MeetingStore(iniPath()).save({warned ? startingIn(id, 100) : movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        if (warned) {
            CHECK(waitFor([] { return findVisible(QStringLiteral("gfWarnPopup")) != nullptr; }), "no warning");
            child<QPushButton>(findVisible(QStringLiteral("gfWarnPopup")), "gfDontMoveButton")->click();
        } else {
            p.hotkey("gf_cancel_move");
        }
        pump(200);
        expectNext(win, "skips ", warned ? "Don't move me" : "cancel hotkey");
        skipTime(185);
        CHECK(moves.isEmpty(), "moved although skipped");
        expectNext(win, "in 24 h", "after the skipped start");
        p.unload();
    }
}

// ------------------------------------------------------------------ skipping one date, joining late, renewed servers
QString nextStart(QWidget* scheduler, const QString& id) { return child<QTableWidget>(scheduler, "gfMeetingTable")->item(rowOf(scheduler, id), 5)->text(); }

void expectNextStart(QWidget* scheduler, const QString& id, const QString& text, const char* what)
{
    const QString now = nextStart(scheduler, id);
    CHECK(now == text, QStringLiteral("%1: the list says \"%2\" instead of \"%3\"").arg(QString::fromUtf8(what), now, text));
}

QString dayText(const QDateTime& utc) { return QLocale::system().toString(utc.toLocalTime(), QStringLiteral("ddd d MMM")); }
QString timeText(const QDateTime& utc) { return QLocale::system().toString(utc.toLocalTime(), QStringLiteral("ddd d MMM, HH:mm")); }

gf::Meeting stored(const QString& id)
{
    for (const gf::Meeting& m : gf::MeetingStore(iniPath()).load())
        if (m.id == id)
            return m;
    fail(QStringLiteral("meeting %1 not in the file").arg(id));
}

QDateTime startOf(const QString& id) { return gf::nextOccurrence(stored(id).schedule, QDateTime::currentDateTimeUtc()); }

// Selects the meeting and checks what the button offers for it.
QPushButton* skipButton(QWidget* scheduler, const QString& id, const char* text, bool enabled, const char* what)
{
    child<QTableWidget>(scheduler, "gfMeetingTable")->selectRow(rowOf(scheduler, id));
    auto* button = child<QPushButton>(scheduler, "gfSkipButton");
    CHECK(button->text() == QLatin1String(text) && button->isEnabled() == enabled,
          QStringLiteral("%1: the button says \"%2\" and is %3").arg(QString::fromUtf8(what), button->text(), button->isEnabled() ? QStringLiteral("enabled") : QStringLiteral("disabled")));
    CHECK(button->toolTip().startsWith(QLatin1String("Leave out")) == (button->text() == QLatin1String("Skip next")),
          QStringLiteral("%1: \"%2\" is explained as \"%3\"").arg(QString::fromUtf8(what), button->text(), button->toolTip()));
    return button;
}

void switchMeeting(QWidget* scheduler, const QString& id, bool on)
{
    child<QTableWidget>(scheduler, "gfMeetingTable")->item(rowOf(scheduler, id), 0)->setCheckState(on ? Qt::Checked : Qt::Unchecked);
    pump(50);
}

QWidget* warning()
{
    CHECK(waitFor([] { return findVisible(QStringLiteral("gfWarnPopup")) != nullptr; }), "no warning");
    return findVisible(QStringLiteral("gfWarnPopup"));
}

void modeSkip(const QString& dll, const QString& out)
{
    hookClock();
    const QString id = QStringLiteral("Raid");
    // Skipped in the list: not moved at that start, but at the next one.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        const QDateTime start = startOf(id);
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        CHECK(!child<QPushButton>(win, "gfSkipButton")->isEnabled(), "Skip next can be clicked although no meeting is selected");
        skipButton(win, id, "Skip next", true, "before")->click();
        pump(50);
        skipButton(win, id, "Undo skip", true, "skipped");
        expectNextStart(win, id, QStringLiteral("skips %1, next %2").arg(dayText(start), dayText(start.addDays(1))), "skipped");
        CHECK(stored(id).skippedUtc == start, "skipped start not in the file: " + stored(id).skippedUtc.toString(Qt::ISODate));
        grab(win, out, QStringLiteral("scheduler-skip"));
        skipTime(185);
        CHECK(moves.isEmpty(), "moved although skipped");
        skipButton(win, id, "Skip next", true, "after the skipped start");
        CHECK(nextStart(win, id).startsWith(timeText(start.addDays(1))), "after the skipped start: " + nextStart(win, id));
        skipTime(24 * 3600);
        CHECK(moves.size() == 1, QStringLiteral("a day after the skipped start: %1 moves instead of 1").arg(moves.size()));
        p.unload();
    }
    // It survives a restart, switching off and on, and an edit, but not another time.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 6 * 3600)});
        const QDateTime start = startOf(id);
        const QString   skips = QStringLiteral("skips %1, next %2").arg(dayText(start), dayText(start.addDays(1)));
        {
            Plugin p;
            p.load(dll);
            skipButton(schedulerWindow(p), id, "Skip next", true, "before the restart")->click();
            p.unload();
        }
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        expectNextStart(win, id, skips, "after a restart");
        switchMeeting(win, id, false);
        expectNextStart(win, id, QStringLiteral("off"), "switched off");
        CHECK(!child<QPushButton>(win, "gfSkipButton")->isEnabled(), "Skip next can be clicked for a meeting that is off");
        switchMeeting(win, id, true);
        expectNextStart(win, id, skips, "switched off and on");
        QWidget* dlg = editMeeting(win, id);
        typeInto(dlg, "gfNameEdit", QStringLiteral("Raid 2"));
        endDialog(dlg, true);
        expectNextStart(win, id, skips, "renamed");
        CHECK(stored(id).skippedUtc == start, "skip lost by renaming the meeting");
        dlg = editMeeting(win, id);
        auto* time = child<QTimeEdit>(dlg, "gfTimeEdit");
        time->setTime(time->time().addSecs(3600));
        endDialog(dlg, true);
        CHECK(nextStart(win, id).startsWith(timeText(start.addSecs(3600))), "another time, but the list says " + nextStart(win, id));
        CHECK(!stored(id).skippedUtc.isValid(), "skip of a start that does not exist any more still in the file");
        p.unload();
    }
    // "Don't move me" is the same skip. Undone while the warning would be due, the warning comes back.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({startingIn(id, 100)});
        const QDateTime start = startOf(id);
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        child<QPushButton>(warning(), "gfDontMoveButton")->click();
        pump(1200);
        CHECK(stored(id).skippedUtc == start, "\"Don't move me\" not in the file");
        CHECK(!findVisible(QStringLiteral("gfWarnPopup")), "warning although skipped");
        skipButton(win, id, "Undo skip", true, "after \"Don't move me\"")->click();
        CHECK(!stored(id).skippedUtc.isValid(), "undone, but still in the file");
        warning();
        CHECK(nextStart(win, id).startsWith(timeText(start)), "undone, but the list says " + nextStart(win, id));
        skipButton(win, id, "Skip next", true, "undone")->click();  // closes the warning, like its own button
        pump(1200);
        CHECK(!findVisible(QStringLiteral("gfWarnPopup")), "skipped in the list, but the warning is still open");
        child<QPushButton>(win, "gfSkipButton")->click();
        skipTime(105);
        CHECK(moves.size() == 1, "skip undone, but not moved at the start");
        p.unload();
    }
    // The cancel hotkey too, also after a restart before the start.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        const QDateTime start = startOf(id);
        {
            Plugin p;
            p.load(dll);
            p.hotkey("gf_cancel_move");
            pump(100);
            CHECK(stored(id).skippedUtc == start, "the cancel hotkey did not store the skip");
            p.unload();
        }
        Plugin p;
        p.load(dll);
        skipTime(185);
        CHECK(moves.isEmpty(), "cancelled, but moved after a restart");
        p.unload();
    }
    // A one-time meeting has nothing after its skipped start, and is over then.
    {
        resetWorld();
        gf::Meeting once = movingIn(id, 180);
        const QDateTime start = QDateTime::currentDateTimeUtc().addSecs(180);
        once.schedule.repeat    = gf::Repeat::Once;
        once.schedule.startDate = start.date();
        once.schedule.time      = start.time();
        gf::Meeting past = once;
        past.id = past.name     = QStringLiteral("Past");
        past.schedule.startDate = start.date().addDays(-7);
        gf::MeetingStore(iniPath()).save({once, past});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        expectNextStart(win, past.id, QStringLiteral("over"), "one-time meeting of last week");
        skipButton(win, past.id, "Skip next", false, "one-time meeting of last week");
        skipButton(win, id, "Skip next", true, "one-time meeting")->click();
        expectNextStart(win, id, QStringLiteral("skips ") + dayText(start), "one-time meeting skipped");
        skipTime(185);
        CHECK(moves.isEmpty(), "one-time meeting moved although skipped");
        expectNextStart(win, id, QStringLiteral("over"), "one-time meeting after its date");
        skipButton(win, id, "Skip next", false, "one-time meeting after its date");
        p.unload();
    }
    // Long but usual texts can be read in the window as it opens. For anything longer there are tooltips.
    {
        resetWorld();
        g_clockShiftMs += QDateTime::currentDateTimeUtc().msecsTo(QDateTime(QDate(2027, 2, 20), QTime(12, 0), Qt::UTC));  // the dates decide the width
        gf::Meeting m = startingIn(id, 0);
        m.name                 = QStringLiteral("Weekly op");
        m.schedule.repeat      = gf::Repeat::Monthly;
        m.schedule.monthlyOn   = gf::MonthlyOn::Weekday;
        m.schedule.startDate   = QDate(2020, 1, 1);  // the first Wednesday
        m.schedule.time        = QTime(23, 55);
        m.schedule.timeZoneId  = QTimeZone::systemTimeZoneId() == "Europe/Berlin" ? "Europe/Vienna" : "Europe/Berlin";
        m.skippedUtc           = gf::nextOccurrence(m.schedule, QDateTime::currentDateTimeUtc());
        gf::MeetingStore(iniPath()).save({m});
        Plugin p;
        p.load(dll);
        auto* table = child<QTableWidget>(schedulerWindow(p), "gfMeetingTable");
        int needed = 0;
        for (int col = 0; col < table->columnCount(); ++col)
            needed += qMax(static_cast<QAbstractItemView*>(table)->sizeHintForColumn(col), table->horizontalHeader()->sectionSizeHint(col));
        CHECK(needed <= table->viewport()->width(), QStringLiteral("the columns need %1 px and the table has %2").arg(needed).arg(table->viewport()->width()));
        for (const int col : {1, 2, 4, 5})
            CHECK(readTip(table->item(0, col)->toolTip()) == table->item(0, col)->text(), QStringLiteral("column %1: tooltip \"%2\"").arg(col).arg(table->item(0, col)->toolTip()));
        CHECK(readTip(table->item(0, 3)->toolTip()) == QLatin1String("Ops/Briefing"), "channel: tooltip " + table->item(0, 3)->toolTip());
        p.unload();
    }
}

// What the dialog says about the next start. Invalid `next` = there is none; invalid `skipped` = no word about a skip.
void expectPreview(QWidget* dlg, const QDateTime& next, const QDateTime& skipped, const char* what)
{
    const QString text  = child<QLabel>(dlg, "gfPreviewLabel")->text();
    const QString start = QStringLiteral("Next: <b>%1</b>").arg(QLocale::system().toString(next.toLocalTime(), QStringLiteral("dddd d MMM yyyy, HH:mm")));
    const bool nextOk    = next.isValid() ? text.startsWith(start) : !text.contains(QLatin1String("Next:"));
    const bool skippedOk = skipped.isValid() ? text.contains(dayText(skipped) + QStringLiteral(" is skipped")) : !text.contains(QLatin1String("skipped"));
    CHECK(nextOk && skippedOk, QStringLiteral("%1: the dialog says \"%2\"").arg(QString::fromUtf8(what), text));
}

void modeSkipDialog(const QString& dll)
{
    // The dialog of a skipped meeting announces the same next start as the list.
    hookClock();
    const QString id = QStringLiteral("Raid");
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 6 * 3600)});
        const QDateTime start = startOf(id), after = start.addDays(1);
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        QWidget* dlg = editMeeting(win, id);
        expectPreview(dlg, start, QDateTime(), "not skipped");
        endDialog(dlg, false);
        skipButton(win, id, "Skip next", true, "daily")->click();
        dlg = editMeeting(win, id);
        expectPreview(dlg, after, start, "skipped");
        auto* time = child<QTimeEdit>(dlg, "gfTimeEdit");
        const QTime before = time->time();
        time->setTime(before.addSecs(3600));
        expectPreview(dlg, start.addSecs(3600), QDateTime(), "another time");
        time->setTime(before);
        expectPreview(dlg, after, start, "the old time again");
        child<QCheckBox>(dlg, "gfEnabledCheck")->click();
        expectPreview(dlg, after, start, "switched off");
        CHECK(child<QLabel>(dlg, "gfPreviewLabel")->text().contains(QLatin1String("Disabled")), "no word about being switched off");
        child<QCheckBox>(dlg, "gfEnabledCheck")->click();
        endDialog(dlg, true);
        expectNextStart(win, id, QStringLiteral("skips %1, next %2").arg(dayText(start), dayText(after)), "saved");
        skipTime(6 * 3600 + 5);
        CHECK(moves.isEmpty(), "moved although the dialog said that the date is skipped");
        dlg = editMeeting(win, id);
        expectPreview(dlg, after, QDateTime(), "after the skipped start");
        p.unload();
    }
    // Skipped, and undone, while the dialog is open.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        const QDateTime start = startOf(id);
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        QWidget* dlg = editMeeting(win, id);
        typeInto(dlg, "gfNameEdit", QStringLiteral("Raid 2"));
        p.hotkey("gf_cancel_move");
        pump(100);
        expectPreview(dlg, start.addDays(1), start, "skipped while the dialog is open");
        skipButton(win, id, "Undo skip", true, "skipped while the dialog is open")->click();
        expectPreview(dlg, start, QDateTime(), "undone while the dialog is open");
        CHECK(endDialog(dlg, true).id == id && !stored(id).skippedUtc.isValid(), "undone, but saved with the dialog");
        p.unload();
    }
    // Nothing is left of a skipped one-time meeting.
    {
        resetWorld();
        gf::Meeting once = movingIn(id, 180);
        const QDateTime start = QDateTime::currentDateTimeUtc().addSecs(180);
        once.schedule.repeat    = gf::Repeat::Once;
        once.schedule.startDate = start.date();
        once.schedule.time      = start.time();
        gf::MeetingStore(iniPath()).save({once});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        skipButton(win, id, "Skip next", true, "one-time meeting")->click();
        QWidget* dlg = editMeeting(win, id);
        expectPreview(dlg, QDateTime(), start, "one-time meeting skipped");
        auto* date = child<QDateEdit>(dlg, "gfDateEdit");
        date->setDate(date->date().addDays(7));
        expectPreview(dlg, start.addDays(7), QDateTime(), "one-time meeting on another date");
        p.unload();
    }
}

QByteArray rawFile()
{
    QFile f(iniPath());
    CHECK(f.open(QIODevice::ReadOnly), "no meeting file");
    return f.readAll();
}

// A comment that is gone as soon as the plugin writes the file.
QByteArray markFile()
{
    QFile f(iniPath());
    CHECK(f.open(QIODevice::Append), "no meeting file");
    f.write("\n; not written since\n");
    f.close();
    return rawFile();
}

// Writes the file like another running client: not through this process' settings cache.
void saveElsewhere(const QVector<gf::Meeting>& meetings)
{
    QTemporaryDir dir;
    const QString path = dir.filePath(QStringLiteral("other.ini"));
    gf::MeetingStore(path).save(meetings);
    QFile from(path), to(iniPath());
    CHECK(from.open(QIODevice::ReadOnly) && to.open(QIODevice::WriteOnly | QIODevice::Truncate), "file not writable");
    to.write(from.readAll());
}

void modeClients(const QString& dll)
{
    // Another running client has changed the list since the plugin read it. A skip and renewed server data are no edits:
    // they change nothing else in the file.
    const QString id = QStringLiteral("Raid");
    for (const char* what : {"Don't move me", "cancel hotkey", "Skip next", "Undo skip", "renewed server"}) {
        const QString label = QString::fromLatin1(what);
        resetWorld();
        gf::Meeting raid = startingIn(id, 100), gone = fixture(QStringLiteral("Gone"), QStringLiteral("Gone"), QStringLiteral("Lobby"), 10);
        gf::Meeting other = fixture(QStringLiteral("Other"), QStringLiteral("Other"), QStringLiteral("Lobby"), 10);
        gf::MeetingStore(iniPath()).save({raid, gone, other});
        const QDateTime start = startOf(id);
        Plugin p;
        p.load(dll);
        QWidget* pop = warning();
        QWidget* win = schedulerWindow(p);
        if (!strcmp(what, "Undo skip")) {
            pressRowButton(win, id, "gfSkipButton");
            raid.skippedUtc = start;
        }
        raid.name        = QStringLiteral("Raid 2");
        other.skippedUtc = startOf(other.id);
        saveElsewhere({raid, other, fixture(QStringLiteral("New"), QStringLiteral("New"), QStringLiteral("AFK"), 13)});
        if (!strcmp(what, "Don't move me")) {
            child<QPushButton>(pop, "gfDontMoveButton")->click();
        } else if (!strcmp(what, "cancel hotkey")) {
            p.hotkey("gf_cancel_move");
        } else if (!strcmp(what, "renewed server")) {
            g_serverPasswords[1] = QStringLiteral("new pw");
            status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        } else {
            pressRowButton(win, id, "gfSkipButton");
        }
        pump(100);
        QStringList names;
        for (const gf::Meeting& m : gf::MeetingStore(iniPath()).load())
            names << m.name;
        names.sort();
        CHECK(names == QStringList({QStringLiteral("New"), QStringLiteral("Other"), QStringLiteral("Raid 2")}), label + ": the file has " + names.join(QStringLiteral(", ")));
        CHECK(stored(other.id).skippedUtc == other.skippedUtc, label + ": the other client's skip is gone");
        const bool renewed = !strcmp(what, "renewed server"), undone = !strcmp(what, "Undo skip");
        CHECK(stored(id).skippedUtc == (renewed || undone ? QDateTime() : start), label + ": wrong skip in the file");
        for (const QString& each : {id, other.id, QStringLiteral("New")})
            CHECK(stored(each).serverPassword == QLatin1String(renewed ? "new pw" : ""), label + ": wrong password in the file for " + each);
        p.unload();
    }
    // The file is gone, or has none of the plugin's meetings: a skip does not write it, but holds.
    hookClock();
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        saveElsewhere({});
        const QByteArray before = markFile();
        p.hotkey("gf_cancel_move");
        pump(100);
        CHECK(rawFile() == before, "written although none of its meetings was skipped");
        skipTime(185);
        CHECK(moves.isEmpty(), "moved although skipped");
        p.unload();
    }
}

void modeSkipKept(const QString& dll)
{
    hookClock();
    const QString id = QStringLiteral("Raid");
    // Skips in the file that are over, or for a start that the meeting does not have, change nothing.
    for (const int offset : {-24 * 3600, 60}) {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 60)});
        gf::Meeting m = stored(id);
        m.skippedUtc  = startOf(id).addSecs(offset);
        const QDateTime start = startOf(id);
        gf::MeetingStore(iniPath()).save({m});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        CHECK(nextStart(win, id).startsWith(timeText(start)) && !nextStart(win, id).contains(QLatin1String("skips")), "useless skip in the list: " + nextStart(win, id));
        switchMeeting(win, id, false);
        switchMeeting(win, id, true);
        CHECK(!stored(id).skippedUtc.isValid(), "useless skip saved again");
        skipTime(65);
        CHECK(moves.size() == 1, QStringLiteral("not moved because of a skip %1 s from the start").arg(offset));
        p.unload();
    }
    // The dialog is open while the user clicks "Don't move me": saving it does not bring the move back.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({startingIn(id, 100)});
        Plugin p;
        p.load(dll);
        QWidget* dlg = editMeeting(schedulerWindow(p), id);
        child<QPushButton>(warning(), "gfDontMoveButton")->click();
        pump(100);
        endDialog(dlg, true);
        skipTime(105);
        CHECK(moves.isEmpty(), "saving an open dialog forgot \"Don't move me\"");
        p.unload();
    }
    // A later start stays skipped when the meeting gets an earlier one, and the list says so.
    {
        resetWorld();
        gf::Meeting weekly = movingIn(id, 180);
        const QDate today = QDateTime::currentDateTimeUtc().addSecs(180).date();
        weekly.schedule.repeat   = gf::Repeat::Weekly;
        weekly.schedule.weekdays = quint8(dayBit(today.addDays(2)));
        gf::MeetingStore(iniPath()).save({weekly});
        const QDateTime skipped = startOf(id);
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        skipButton(win, id, "Skip next", true, "weekly")->click();
        QWidget* dlg = editMeeting(win, id);
        child<QCheckBox>(dlg, QByteArray("gfDay" + QByteArray::number(today.dayOfWeek())).constData())->click();
        endDialog(dlg, true);
        CHECK(nextStart(win, id).startsWith(timeText(skipped.addDays(-2))) && nextStart(win, id).endsWith(QStringLiteral(", skips ") + dayText(skipped)), "earlier day added: " + nextStart(win, id));
        skipButton(win, id, "Skip next", true, "the next start is not the skipped one");
        skipTime(185);
        CHECK(moves.size() == 1, "not moved on the day that was added");
        expectNextStart(win, id, QStringLiteral("skips %1, next %2").arg(dayText(skipped), dayText(skipped.addDays(5))), "only the skipped day is ahead");
        p.unload();
    }
    // Skipping the next start does not stop the new attempts for the one that has just begun.
    {
        Plugin p;
        status(p, startRaid(p, dll), STATUS_DISCONNECTED, ERROR_connection_lost);
        pressRowButton(schedulerWindow(p), id, "gfSkipButton");
        skipTime(60);
        expectConnects(2, "next start skipped while the second attempt is planned");
        p.unload();
    }
    // Skipped while an early connection is being made: if that fails after the start, it is not tried again.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({movingIn(id, 60)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        pressRowButton(win, id, "gfSkipButton");
        skipTime(65);
        clearPrints();
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        CHECK(!prints.join('\n').contains(kAgain), "announced another attempt for a skipped start");
        skipTime(65);
        expectConnects(1, "skipped while connecting early");
        p.unload();
    }
}

// Moves the clock to a time of today in the PC's own time zone.
void setLocalTime(const QTime& time)
{
    const QDateTime now = QDateTime::currentDateTimeUtc().toLocalTime();
    g_clockShiftMs += now.msecsTo(QDateTime(now.date(), time));
}

void modeLate(const QString& dll)
{
    // "Join next meeting now" a few minutes after a start: the meeting that is running, also right after TeamSpeak was opened.
    hookClock();
    const QString raid = QStringLiteral("Raid"), next = QStringLiteral("Next");
    auto meetings = [&](int beganSecsAgo) {
        setLocalTime(QTime(12, 0));
        gf::Meeting late = movingIn(next, 3600);
        late.channelPath = QStringLiteral("AFK");
        late.channelId   = 13;
        return QVector<gf::Meeting>{late, movingIn(raid, -beganSecsAgo)};
    };
    const QString later = QStringLiteral("Later");
    auto pressed = [&](Plugin& p, uint64 channel, const char* what) {
        clearPrints();
        moves.clear();
        p.hotkey("gf_join_next");
        pump(150);
        CHECK(moves.size() == 1 && moves[0].channel == channel, QStringLiteral("%1: moved to %2 instead of %3").arg(QString::fromUtf8(what)).arg(moves.isEmpty() ? 0 : moves[0].channel).arg(channel));
        expectLine(1, {channel == 12 ? raid : channel == 13 ? next : later}, what);
        CHECK(!prints.join('\n').contains(QLatin1String(" on ")), QStringLiteral("%1: a date although it is today: %2").arg(QString::fromUtf8(what), prints.join('|')));
    };
    const struct { const char* what; int secsAgo; uint64 channel; void (*change)(gf::Meeting&); } cases[] = {
        {"began 3 min ago", 180, 12, nullptr},
        {"began 29 min ago", 29 * 60, 12, nullptr},
        {"began 31 min ago", 31 * 60, 13, nullptr},
        {"switched off", 180, 13, [](gf::Meeting& m) { m.enabled = false; }},
        {"skipped before the restart", 180, 13, [](gf::Meeting& m) { m.skippedUtc = gf::nextOccurrence(m.schedule, QDateTime::currentDateTimeUtc()).addDays(-1); }},
        {"already in its channel", 180, 13, [](gf::Meeting&) { servers[0].selfChannel = 12; }},
    };
    for (const auto& c : cases) {
        resetWorld();
        gf::MeetingStore(iniPath()).save(meetings(c.secsAgo));  // drops the milliseconds
        auto list = gf::MeetingStore(iniPath()).load();
        for (gf::Meeting& m : list)
            if (m.id == raid && c.change)
                c.change(m);
        gf::MeetingStore(iniPath()).save(list);
        Plugin p;
        p.load(dll);
        pump(1100);
        CHECK(moves.isEmpty(), "moved by itself after TeamSpeak was opened late");
        pressed(p, c.channel, c.what);
        p.unload();
    }
    // The later one of two that have begun. Who is there goes on to the next meeting, not back to the earlier one.
    for (const int secsAgo : {180, 20 * 60}) {
        resetWorld();
        auto list = meetings(20 * 60);
        list[0].schedule.time = QDateTime::currentDateTimeUtc().addSecs(-secsAgo).time();
        gf::Meeting third = movingIn(later, 3600);
        third.channelPath = QStringLiteral("Ops");
        third.channelId   = 11;
        list << third;
        gf::MeetingStore(iniPath()).save(list);
        Plugin p;
        p.load(dll);
        if (secsAgo == 180)
            pressed(p, 13, "two have begun");
        servers[0].selfChannel = 13;
        pressed(p, 11, "in the channel of the later one");
        servers[0].selfChannel = 12;
        pressed(p, secsAgo == 180 ? 13 : 11, "in the channel of the earlier one, or of the other one that began at the same time");
        p.unload();
    }
    // Not connected to its server, and nothing else is planned.
    {
        resetAway();
        gf::Meeting once = meetings(180)[1];
        once.schedule.repeat    = gf::Repeat::Once;
        once.schedule.startDate = QDateTime::currentDateTimeUtc().addSecs(-180).date();
        gf::MeetingStore(iniPath()).save({once});
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(150);
        expectConnects(1, "one-time meeting that has begun");
        expectLine(2, {"Connecting to Test Server", "Raid"}, "one-time meeting that has begun");
        p.unload();
    }
    // Without a restart: back into the running meeting, but not after "Don't move me".
    for (const bool skip : {false, true}) {
        resetWorld();
        auto list = meetings(0);
        list[1]   = startingIn(raid, 3);
        gf::MeetingStore(iniPath()).save(list);
        Plugin p;
        p.load(dll);
        QWidget* pop = warning();
        if (skip)
            child<QPushButton>(pop, "gfDontMoveButton")->click();
        skipTime(60);
        CHECK(moves.size() == (skip ? 0 : 1), "wrong number of moves at the start");
        servers[0].selfChannel = 11;
        pressed(p, skip ? 13 : 12, skip ? "skipped and begun" : "left after the start");
        p.unload();
    }
    // A start that was cancelled while connecting, or while the next attempt was planned, counts as skipped as well.
    for (const bool failedYet : {true, false}) {
        const QString label = failedYet ? QStringLiteral("cancelled before the second attempt") : QStringLiteral("cancelled while connecting");
        Plugin p;
        const uint64 tab = startRaid(p, dll);
        const QDateTime begun = startOf(raid).addDays(-1);
        if (failedYet)
            status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        p.hotkey("gf_cancel_move");
        pump(100);
        CHECK(stored(raid).skippedUtc == begun, label + ": not stored as a skip");
        if (!failedYet)
            status(p, tab, STATUS_DISCONNECTED, ERROR_connection_lost);
        clearPrints();
        p.hotkey("gf_join_next");
        pump(150);
        expectLine(2, {raid, "starts on", timeText(begun.addDays(1))}, "the cancelled start is not joined again");
        p.unload();
    }
    // A skipped start is not the next one.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save(meetings(-1800));
        Plugin p;
        p.load(dll);
        pressRowButton(schedulerWindow(p), raid, "gfSkipButton");
        pressed(p, 13, "the next start is skipped");
        p.unload();
    }
    // Another date than today is printed with the meeting's name.
    const struct { const char* what; QTime now; int startsIn; const char* verb; } dates[] = {
        {"in three days", QTime(12, 0), 3 * 24 * 3600, "starts on"},
        {"tomorrow", QTime(23, 50), 1200, "starts on"},
        {"began yesterday", QTime(0, 10), -1200, "began on"},
    };
    for (const auto& d : dates) {
        resetWorld();
        gf::Meeting once = movingIn(raid, 60);
        setLocalTime(d.now);
        const QDateTime start = QDateTime::currentDateTimeUtc().addSecs(d.startsIn);
        once.schedule.repeat    = gf::Repeat::Once;
        once.schedule.startDate = start.date();
        once.schedule.time      = start.time();
        gf::MeetingStore(iniPath()).save({once});
        Plugin p;
        p.load(dll);
        p.hotkey("gf_join_next");
        pump(150);
        expectLine(1, {raid, QString::fromLatin1(d.verb), timeText(start)}, d.what);
        CHECK(moves.size() == 1, QStringLiteral("%1: not moved").arg(QString::fromUtf8(d.what)));
        p.unload();
    }
}

void expectServer(const gf::Meeting& m, const char* name, const char* address, const char* password, const char* what)
{
    const QString now = QStringLiteral("%1 | %2:%3 | %4 | %5").arg(m.serverName, m.host).arg(m.port).arg(m.serverPassword, m.nickname);
    const QString want = QStringLiteral("%1 | %2 | %3 | Gaunt").arg(QString::fromLatin1(name), QString::fromLatin1(address), QString::fromLatin1(password));
    CHECK(now == want, QStringLiteral("%1: %2 has %3 instead of %4").arg(QString::fromUtf8(what), m.name, now, want));
}

void modeRenew(const QString& dll)
{
    // A server is connected again under another name, address or password: its meetings follow.
    auto withPassword = [](const char* id) {
        gf::Meeting m    = fixture(QString::fromLatin1(id), QString::fromLatin1(id), QStringLiteral("Ops/Briefing"), 12);
        m.serverPassword = QStringLiteral("old pw");
        return m;
    };
    const gf::Meeting raid = withPassword("Raid"), op = withPassword("Op");
    gf::Meeting other = withPassword("Other");
    other.serverUid   = QStringLiteral("UID2");
    other.serverName  = kOtherServer.name;
    other.host        = kOtherServer.host;
    // Tab 3 is the meetings' server; `known` = TeamSpeak knows the password.
    auto connectAs = [](Plugin& p, const char* name, const char* host, unsigned short port, const char* password) {
        if (!server(3))
            servers << FakeServer{3, STATUS_DISCONNECTED, QString(), QStringLiteral("UID1"), QString(), 0, 10};
        FakeServer* s = server(3);
        s->name = QString::fromLatin1(name);
        s->host = QString::fromLatin1(host);
        s->port = port;
        g_serverPasswords[3] = QString::fromLatin1(password);
        g_nicknames[3]       = QStringLiteral("Someone");
        status(p, 3, STATUS_CONNECTING);
        status(p, 3, STATUS_CONNECTION_ESTABLISHED);
    };
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({raid, op, other});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        QByteArray before = markFile();
        connectAs(p, "Test Server", "ts.example.com", 9987, "old pw");
        CHECK(rawFile() == before, "file written although nothing changed");
        connectAs(p, "Test Server", "ts.example.com", 9987, "");
        CHECK(rawFile() == before, "file written because TeamSpeak does not know the password");
        connectAs(p, "Renamed", "new.example.com", 9988, "new pw");
        for (const char* id : {"Raid", "Op"}) {
            expectServer(stored(QString::fromLatin1(id)), "Renamed", "new.example.com:9988", "new pw", "everything changed");
            const QString listed = child<QTableWidget>(win, "gfMeetingTable")->item(rowOf(win, QString::fromLatin1(id)), 2)->text();
            CHECK(listed == QLatin1String("Renamed"), "old server name in the list: " + listed);
        }
        expectServer(stored(QStringLiteral("Other")), "Other Server", "other.example.com:9987", "old pw", "meeting on another server");
        connectAs(p, "Renamed", "new.example.com", 10000, "");
        expectServer(stored(QStringLiteral("Raid")), "Renamed", "new.example.com:10000", "new pw", "another port, password not known");
        before = markFile();
        connectAs(p, "Renamed", "new.example.com", 10000, "new pw");
        CHECK(rawFile() == before, "file written although it is up to date");
        p.unload();
    }
    // The server is connected already when the plugin is switched on.
    {
        resetWorld();
        servers[0].host      = QStringLiteral("new.example.com");
        g_serverPasswords[1] = QStringLiteral("new pw");
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        expectServer(stored(QStringLiteral("Raid")), "Test Server", "new.example.com:9987", "new pw", "connected before the plugin was loaded");
        p.unload();
    }
    // Saving a dialog that was opened before does not bring the old data back.
    for (const char* what : {"not connected when opened", "connected when opened", "new meeting"}) {
        resetAway();
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        if (strcmp(what, "not connected when opened") != 0)
            connectAs(p, "Test Server", "ts.example.com", 9987, "old pw");
        QWidget* dlg = nullptr;
        if (!strcmp(what, "new meeting")) {
            p.sym<OnMenu>("ts3plugin_onMenuItemEvent")(3, PLUGIN_MENU_TYPE_CHANNEL, 1004, 12);
            dlg = meetingDialog();
            typeInto(dlg, "gfNicknameEdit", QStringLiteral("Gaunt"));
        } else {
            dlg = editMeeting(schedulerWindow(p), raid.id);
        }
        typeInto(dlg, "gfNameEdit", QStringLiteral("Saved"));
        connectAs(p, "Renamed", "new.example.com", 9988, "new pw");
        status(p, 3, STATUS_DISCONNECTED);
        expectServer(endDialog(dlg, true), "Renamed", "new.example.com:9988", "new pw", what);
        p.unload();
    }
    // The same for a server that was picked in the dialog. Its password was known when the dialog was opened.
    {
        resetAway();
        gf::MeetingStore(iniPath()).save({other});
        Plugin p;
        p.load(dll);
        connectAs(p, "Test Server", "ts.example.com", 9987, "old pw");
        QWidget* dlg = editMeeting(schedulerWindow(p), other.id);
        pickServer(dlg, "Test Server");
        typeInto(dlg, "gfNicknameEdit", QStringLiteral("Gaunt"));
        connectAs(p, "Renamed", "new.example.com", 9988, "");
        expectServer(endDialog(dlg, true), "Renamed", "new.example.com:9988", "old pw", "another server picked");
        p.unload();
    }
    // Neither an open warning nor a skip is touched.
    {
        resetAway();
        gf::Meeting soon    = startingIn(QStringLiteral("Soon"), 60);
        gf::Meeting skipped = withPassword("Skipped");
        gf::MeetingStore(iniPath()).save({soon, skipped});
        Plugin p;
        p.load(dll);
        pressRowButton(schedulerWindow(p), skipped.id, "gfSkipButton");
        const QDateTime start = startOf(skipped.id);
        QPointer<QWidget> pop = warning();
        connectAs(p, "Renamed", "new.example.com", 9988, "new pw");
        pump(100);
        CHECK(stored(soon.id).host == QLatin1String("new.example.com"), "not renewed while a warning is open");
        CHECK(pop && pop->isVisible(), "renewing the server closed the warning");
        CHECK(stored(skipped.id).skippedUtc == start, "renewing the server forgot the skip");
        p.unload();
    }
}

void modeMonthly(const QString& dll, const QString& out)
{
    // "on day 7", "on the first Monday" or "on the last Monday": filled from the picked date.
    resetWorld();
    gf::Meeting old = fixture(QStringLiteral("old"), QStringLiteral("Old"), QStringLiteral("Lobby"), 10);
    old.schedule.repeat    = gf::Repeat::Monthly;
    old.schedule.startDate = QDate(2030, 1, 7);  // a Monday
    gf::MeetingStore(iniPath()).save({old});
    {
        QFile f(iniPath());  // as an older version saved it
        CHECK(f.open(QIODevice::ReadOnly), "no meeting file");
        QList<QByteArray> lines = f.readAll().split('\n');
        f.close();
        for (int i = lines.size() - 1; i >= 0; --i)
            if (lines[i].startsWith("monthlyOn"))
                lines.removeAt(i);
        CHECK(f.open(QIODevice::WriteOnly | QIODevice::Truncate), "file not writable");
        f.write(lines.join('\n'));
    }
    auto choices = [](QWidget* dlg) {
        QStringList out;
        auto* box = child<QComboBox>(dlg, "gfMonthlyCombo");
        for (int i = 0; i < box->count(); ++i)
            out << (i == box->currentIndex() ? QStringLiteral("*") : QString()) + box->itemText(i);
        return out.join(QStringLiteral(", "));
    };
    auto expect = [&](QWidget* dlg, const char* text, const char* what) {
        CHECK(choices(dlg) == QLatin1String(text), QStringLiteral("%1: \"%2\" instead of \"%3\"").arg(QString::fromLatin1(what), choices(dlg), QString::fromLatin1(text)));
    };
    auto pick = [](QWidget* dlg, const char* text) {
        auto* box = child<QComboBox>(dlg, "gfMonthlyCombo");
        CHECK(box->findText(QString::fromLatin1(text)) >= 0, "not offered: " + QString::fromLatin1(text));
        box->setCurrentIndex(box->findText(QString::fromLatin1(text)));
    };
    auto setDate = [](QWidget* dlg, int month, int day) { child<QDateEdit>(dlg, "gfDateEdit")->setDate(QDate(2030, month, day)); };
    auto preview = [](QWidget* dlg, const QDate& date) {
        const QString text = child<QLabel>(dlg, "gfPreviewLabel")->text();
        CHECK(text.contains(QLocale::system().toString(date, QStringLiteral("dddd d MMM yyyy"))), "the preview says " + text);
    };
    auto repeats = [](QWidget* win, const char* id) { return child<QTableWidget>(win, "gfMeetingTable")->item(rowOf(win, QString::fromLatin1(id)), 4)->text(); };

    Plugin p;
    p.load(dll);
    QWidget* win = schedulerWindow(p);
    CHECK(repeats(win, "old").startsWith(QLatin1String("Monthly on day 7 at")), "meeting of an older version: " + repeats(win, "old"));
    QWidget* dlg = editMeeting(win, old.id);
    auto* box = child<QComboBox>(dlg, "gfMonthlyCombo");
    CHECK(box->isVisible(), "no choice for a monthly meeting");
    expect(dlg, "*on day 7, on the first Monday", "meeting of an older version");
    auto* repeat = child<QComboBox>(dlg, "gfRepeatCombo");
    for (const char* text : {"Once", "Daily", "Weekly", "Monthly"}) {
        repeat->setCurrentIndex(repeat->findText(QString::fromLatin1(text)));
        CHECK(box->isVisible() == !strcmp(text, "Monthly"), QStringLiteral("monthly choice with ") + QString::fromLatin1(text));
    }

    // It follows the date and stays the same kind.
    setDate(dlg, 1, 16);
    expect(dlg, "*on day 16, on the third Wednesday", "day number, other date");
    pick(dlg, "on the third Wednesday");
    setDate(dlg, 1, 28);
    expect(dlg, "on day 28, *on the fourth Monday, on the last Monday", "weekday, date in the last seven days");
    setDate(dlg, 1, 30);
    expect(dlg, "on day 30, *on the last Wednesday", "weekday, fifth in its month");
    setDate(dlg, 1, 8);
    expect(dlg, "on day 8, *on the second Tuesday", "weekday, back");
    setDate(dlg, 1, 25);
    pick(dlg, "on the last Friday");
    setDate(dlg, 1, 23);
    expect(dlg, "on day 23, *on the fourth Wednesday", "last weekday, date in the middle of the month");
    setDate(dlg, 2, 22);
    expect(dlg, "on day 22, on the fourth Friday, *on the last Friday", "last weekday, back in the last seven days");
    preview(dlg, QDate(2030, 2, 22));
    child<QSpinBox>(dlg, "gfIntervalSpin")->setValue(2);
    pump(50);
    grab(dlg, out, QStringLiteral("meeting-dialog-monthly"));
    gf::Meeting saved = endDialog(dlg, true);
    CHECK(saved.schedule.monthlyOn == gf::MonthlyOn::LastWeekday && saved.schedule.startDate == QDate(2030, 2, 22), "last Friday not saved");
    CHECK(repeats(win, "old").startsWith(QLatin1String("Every 2 months on the last Friday at")), "last Friday in the list: " + repeats(win, "old"));

    dlg = editMeeting(win, old.id);
    expect(dlg, "on day 22, on the fourth Friday, *on the last Friday", "opened again");
    pick(dlg, "on day 22");
    saved = endDialog(dlg, true);
    CHECK(saved.schedule.monthlyOn == gf::MonthlyOn::Day, "day number not saved");
    CHECK(repeats(win, "old").startsWith(QLatin1String("Every 2 months on day 22 at")), "day number in the list: " + repeats(win, "old"));
    p.unload();
}

void modeTabs(const QString& dll)
{
    // The meeting's server is connected, but the user looks at the tab of another one.
    const gf::Meeting raid = movingIn(QStringLiteral("Raid"), 2);
    gf::Meeting       gone = raid;
    gone.channelPath       = QStringLiteral("Nope");
    gone.channelId         = 999;
    const struct { const char* what; gf::Meeting meeting; bool refuse; const char* result; } cases[] = {
        {"moved", raid, false, "Moving you to Briefing"},
        {"refused", raid, true, "Could not move you to Briefing: invalid channel password"},
        {"no such channel", gone, false, "not found"},
    };
    for (const uint64 current : {2, 1})
        for (const auto& c : cases) {
            resetWorld();
            servers << kOtherServer;
            currentSchid  = current;
            g_refuseMoves = c.refuse;
            gf::Meeting m = c.meeting;
            m.schedule.time = QDateTime::currentDateTimeUtc().addSecs(2).time();
            gf::MeetingStore(iniPath()).save({m});
            Plugin p;
            p.load(dll);
            CHECK(waitFor([&c] { return printedIn(1).contains(QLatin1String(c.result)); }), QStringLiteral("%1: no result in the meeting's tab").arg(QString::fromLatin1(c.what)));
            pump(100);
            if (current == 2)
                expectLine(2, {"Test Server", QString::fromLatin1(c.result)}, c.what);
            else
                CHECK(printedIn(1).count(QLatin1String(c.result)) == 1 && printedIn(2).isEmpty(), QStringLiteral("%1: printed twice or in the wrong tab").arg(QString::fromLatin1(c.what)));
            p.unload();
        }
}

// ------------------------------------------------------------------ keyboard focus (real Windows windows)
void pressKey(WPARAM key)
{
    PostMessageW(GetFocus(), WM_KEYDOWN, key, 1);
    PostMessageW(GetFocus(), WM_KEYUP, key, LPARAM(0xC0000001));
    pump(100);
}

QVector<HWND> flashed;  // windows whose taskbar button was made to flash while they were on the screen

BOOL WINAPI recordFlash(FLASHWINFO* info)
{
    if ((info->dwFlags & FLASHW_TRAY) && IsWindowVisible(info->hwnd))
        flashed << info->hwnd;
    return FlashWindowEx(info);
}

void modeFocus(const QString& dll)
{
    CHECK(QGuiApplication::platformName() == QLatin1String("windows"), "needs real windows, not " + QGuiApplication::platformName());
    hookImport(L"qwindows.dll", "FlashWindowEx", reinterpret_cast<void*>(&recordFlash));
    resetWorld();
    QWidget client;  // stands for TeamSpeak's window
    client.setAttribute(Qt::WA_QuitOnClose, false);
    client.resize(500, 300);
    QLineEdit chat(&client);
    client.show();
    client.activateWindow();
    chat.setFocus();
    CHECK(waitFor([&] { return chat.hasFocus() && GetFocus(); }), "the test window did not get the keyboard");
    gf::MeetingStore(iniPath()).save({startingIn(QStringLiteral("Raid"), 100)});
    Plugin p;
    p.load(dll);
    auto popup = [] { return findVisible(QStringLiteral("gfWarnPopup")); };
    CHECK(waitFor([&] { return popup() != nullptr; }), "no warning");
    pump(300);

    // The user is typing a message and presses Enter.
    const bool kept = chat.hasFocus() && QApplication::activeWindow() == &client && GetActiveWindow() == HWND(client.winId());
    pressKey(VK_RETURN);
    CHECK(moves.isEmpty(), "Enter meant for the chat line pressed Move now");
    CHECK(kept, "the warning took the keyboard");
    const HWND hwnd = HWND(popup()->winId());
    CHECK(IsWindowVisible(hwnd) && (GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST), "the warning is not on top");
    CHECK(flashed.contains(hwnd), "the taskbar button of the warning does not flash");
    client.showMinimized();
    pump(300);
    CHECK(IsWindowVisible(hwnd) && !IsIconic(hwnd), "the warning is hidden with the minimised main window");

    // Clicking into the window does not arm Enter or Space either.
    for (auto* b : popup()->findChildren<QPushButton*>())
        CHECK(!b->isDefault() && !b->autoDefault(), "default button: " + b->text());
    popup()->activateWindow();
    CHECK(waitFor([&] { return popup()->isActiveWindow() && GetFocus() == hwnd; }), "the warning cannot be activated");
    pressKey(VK_RETURN);
    pressKey(VK_SPACE);
    CHECK(moves.isEmpty() && popup(), "Enter or Space pressed a button nobody chose");

    // The user goes to the button with the Tab key: now Enter means it.
    auto* moveNow = child<QPushButton>(popup(), "gfMoveNowButton");
    for (int i = 0; i < 3 && !moveNow->hasFocus(); ++i)
        pressKey(VK_TAB);
    CHECK(moveNow->hasFocus(), "Move now cannot be reached with the Tab key");
    pressKey(VK_RETURN);
    CHECK(moves.size() == 1, "Enter on the focused Move now did nothing");
    p.unload();
}

// ------------------------------------------------------------------ connections that TeamSpeak does not report as failed
// Like resetAway(), and the address of the meeting's server is not found: the new tab stays disconnected, without an event.
void startSilent(Plugin& p, const QString& dll, const QVector<gf::Meeting>& meetings)
{
    resetAway();
    g_silentLookup = true;
    gf::MeetingStore(iniPath()).save(meetings);
    p.load(dll);
}

void modeSilent(const QString& dll)
{
    hookClock();
    const QString id = QStringLiteral("Raid");
    // Said after a while like any other failure, and tried again. It does not block a later start on that server.
    {
        Plugin p;
        startSilent(p, dll, {movingIn(id, 2), movingIn(QStringLiteral("Other"), 3600)});
        CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
        for (int attempt = 1; attempt <= 3; ++attempt) {
            expectConnects(attempt, "address not found");
            clearPrints();
            if (attempt == 1) {
                skipTime(20);
                CHECK(prints.isEmpty(), "given up after 20 s: " + printed());
            }
            skipTime(attempt == 1 ? 15 : 35);
            expectLine(2, {id, "Test Server", "address was not found", attempt < 3 ? kAgain : QStringLiteral("Use Join now")}, "address not found");
            CHECK(sounds == 1, QStringLiteral("address not found: %1 sounds").arg(sounds));
            skipTime(60);
        }
        expectConnects(3, "after the last attempt");
        skipTime(3600 - 3 * 95);
        expectConnects(4, "another meeting on that server an hour later");
        p.unload();
    }
    // The lookup only takes long: the tab connects after all, and the user is moved there.
    {
        Plugin p;
        startSilent(p, dll, {movingIn(id, 2)});
        CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
        skipTime(35);
        expectLine(2, {id, "address", kAgain}, "slow lookup");
        status(p, connects[0].schid, STATUS_CONNECTING);
        skipTime(65);
        status(p, connects[0].schid, STATUS_CONNECTION_ESTABLISHED);
        skipTime(1);
        expectConnects(1, "slow lookup");
        CHECK(moves.size() == 1 && moves[0].schid == connects[0].schid && moves[0].channel == 12, "not moved after a slow lookup");
        p.unload();
    }
    // "Join now" before the start: the warning and the start still come.
    {
        Plugin p;
        startSilent(p, dll, {startingIn(id, 480)});
        p.hotkey("gf_join_next");
        pump(100);
        expectConnects(1, "Join next before the start");
        skipTime(35);
        expectLine(2, {id, "address", "again at the start"}, "Join next before the start");
        skipTime(345);
        CHECK(findVisible(QStringLiteral("gfWarnPopup")), "no warning after Join next has failed");
        skipTime(100);
        expectConnects(2, "at the start");
        p.unload();
    }
}

void modeSilentTab(const QString& dll)
{
    // The same, and the user does something with that tab, or with another one, meanwhile.
    hookClock();
    const QString id = QStringLiteral("Raid");
    auto start = [&](Plugin& p) {
        startSilent(p, dll, {movingIn(id, 2)});
        servers << FakeServer{1, STATUS_DISCONNECTED, QStringLiteral("Test Server"), QStringLiteral("UID1"), QStringLiteral("ts.example.com"), 9987, 10};
        CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
        clearPrints();
        return connects[0].schid;
    };
    // His own tab of that server is back: moved there, once.
    {
        Plugin p;
        start(p);
        skipTime(20);
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        skipTime(12);
        CHECK(moves.size() == 1 && moves[0].schid == 1 && moves[0].channel == 12, QStringLiteral("own tab is back: %1 moves").arg(moves.size()));
        expectConnects(1, "own tab is back");
        p.unload();
    }
    // The same, and he uses "Join now" there: the other attempt does not matter any more.
    {
        Plugin p;
        start(p);
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        pressRowButton(schedulerWindow(p), id, "gfJoinNowButton");
        CHECK(moves.size() == 1 && moves[0].schid == 1, "Join now in the own tab did not move");
        server(1)->selfChannel = 13;  // he goes elsewhere
        clearPrints();
        skipTime(35);
        CHECK(moves.size() == 1 && prints.isEmpty(), QStringLiteral("after Join now in the own tab: %1 moves, %2").arg(moves.size()).arg(printed()));
        p.unload();
    }
    // He connects the tab to another server: not moved there, although it has a channel with the same name and ID.
    {
        Plugin p;
        const uint64 tab = start(p);
        server(tab)->uid  = QStringLiteral("UID3");
        server(tab)->host = QStringLiteral("third.example.com");
        status(p, tab, STATUS_CONNECTING);
        status(p, tab, STATUS_CONNECTION_ESTABLISHED);
        CHECK(moves.isEmpty(), "moved on another server");
        expectLine(2, {id, "was cancelled"}, "tab connected to another server");
        p.unload();
    }
    // He closes it: his decision, so no new attempt, but Join next works again.
    {
        Plugin p;
        const uint64 tab = start(p);
        servers.erase(std::remove_if(servers.begin(), servers.end(), [&](const FakeServer& s) { return s.schid == tab; }), servers.end());
        skipTime(35);
        expectLine(2, {id, "was cancelled"}, "tab closed");
        CHECK(sounds == 0, "a sound although the user has closed the tab");
        skipTime(65);
        expectConnects(1, "tab closed");
        p.hotkey("gf_join_next");
        pump(100);
        expectConnects(2, "Join next after the tab was closed");
        p.unload();
    }
    // The PC sleeps while the tab is connecting: too late for that start.
    {
        Plugin p;
        const uint64 tab = start(p);
        status(p, tab, STATUS_CONNECTING);
        skipTime(600);
        status(p, tab, STATUS_CONNECTION_ESTABLISHED);
        skipTime(1);
        CHECK(moves.isEmpty(), "moved 10 minutes after the start");
        p.unload();
    }
}

void modeTwoServers(const QString& dll)
{
    // Two meetings on two servers that are not connected, the second one while the first is still connecting: a tab for each.
    hookClock();
    for (const int apart : {0, 30}) {
        const QByteArray what = QByteArray::number(apart) + " s apart";
        resetAway();
        g_newTabInFront = true;
        g_uidAt.insert(QStringLiteral("third.example.com"), QStringLiteral("UID3"));
        gf::Meeting first = movingIn(QStringLiteral("First"), 2), second = movingIn(QStringLiteral("Second"), 2 + apart);
        second.serverName  = QStringLiteral("Third Server");
        second.serverUid   = QStringLiteral("UID3");
        second.host        = QStringLiteral("third.example.com");
        second.channelPath = QStringLiteral("AFK");
        second.channelId   = 13;
        gf::MeetingStore(iniPath()).save({first, second});
        Plugin p;
        p.load(dll);
        CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
        skipTime(apart);
        expectConnects(2, what.constData());
        const uint64 a = connects[0].schid, b = connects[1].schid;
        CHECK(a != b, QString::fromLatin1(what) + ": the second connection takes the tab of the first");
        status(p, b, STATUS_CONNECTION_ESTABLISHED);
        status(p, a, STATUS_CONNECTION_ESTABLISHED);
        CHECK(moves.size() == 2 && moves[0].schid == b && moves[0].channel == 13 && moves[1].schid == a && moves[1].channel == 12, QString::fromLatin1(what) + ": moved into the wrong channels");
        p.unload();
    }
    // The user is connecting the tab in front himself: it stays his.
    resetAway();
    servers[0].status = STATUS_CONNECTING;
    gf::MeetingStore(iniPath()).save({movingIn(QStringLiteral("Raid"), 2)});
    Plugin p;
    p.load(dll);
    CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
    CHECK(connects[0].schid != 2 && server(2)->uid == QLatin1String("UID2"), "the meeting takes a tab that the user is connecting");
    p.unload();
}

// ------------------------------------------------------------------ moves that get lost, two meetings on one server
void modeLostMove(const QString& dll)
{
    // TeamSpeak has not noticed yet that the connection is dead (e.g. after sleep): the move is sent, but never answered.
    hookClock();
    const QString id = QStringLiteral("Raid");
    auto start = [&](Plugin& p, int secs) {
        resetWorld();
        g_deadLine = true;
        gf::MeetingStore(iniPath()).save({movingIn(id, secs)});
        p.load(dll);
    };
    auto back = [](Plugin& p) {  // TeamSpeak connects the tab again, into the channel from before
        g_deadLine = false;
        status(p, 1, STATUS_CONNECTING);
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        skipTime(1);
    };
    // Said when the connection turns out to be dead, and moved when it is back.
    {
        Plugin p;
        start(p, 2);
        CHECK(waitFor([] { return moves.size() == 1; }), "no move at the start");
        skipTime(20);
        clearPrints();
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectLine(1, {"Raid", "Briefing", "connection was lost", kAgain}, "connection lost before the answer");
        CHECK(sounds == 1, QStringLiteral("connection lost before the answer: %1 sounds").arg(sounds));
        back(p);
        CHECK(moves.size() == 2 && moves[1].channel == 12 && server(1)->selfChannel == 12, "not moved after the connection was back");
        // That move was answered. Losing the connection later has nothing to do with it.
        clearPrints();
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        CHECK(prints.isEmpty(), "answered move called lost: " + printed());
        server(1)->selfChannel = 10;
        back(p);
        skipTime(65);
        CHECK(moves.size() == 2 && connects.isEmpty(), "moved or connected again after the move was answered");
        p.unload();
    }
    // It does not come back: the plugin connects, like after any failed start.
    {
        Plugin p;
        start(p, 2);
        CHECK(waitFor([] { return moves.size() == 1; }), "no move at the start");
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        skipTime(50);
        expectConnects(0, "50 s after the connection was lost");
        skipTime(12);
        expectConnects(1, "a minute after the connection was lost");
        p.unload();
    }
    // The user has disconnected by himself: his decision.
    {
        Plugin p;
        start(p, 2);
        CHECK(waitFor([] { return moves.size() == 1; }), "no move at the start");
        clearPrints();
        status(p, 1, STATUS_DISCONNECTED);
        CHECK(!printed().contains(kAgain), "announced another attempt after the user has disconnected: " + printed());
        back(p);
        skipTime(65);
        CHECK(moves.size() == 1 && connects.isEmpty(), "moved or connected although the user has disconnected");
        p.unload();
    }
    // "Join now" shortly before the start: the start still counts.
    {
        Plugin p;
        start(p, 180);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        CHECK(moves.size() == 1 && nextStart(win, id).contains(QLatin1String("joined early")), "Join now did not move");
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectLine(1, {"Raid", "connection was lost", "again at the start"}, "early move lost");
        back(p);
        CHECK(moves.size() == 1 && nextStart(win, id).contains(QLatin1String("in 2 min")), "early move lost, the list says: " + nextStart(win, id));
        skipTime(180);
        CHECK(moves.size() == 2 && server(1)->selfChannel == 12, "not moved at the start after the early move was lost");
        p.unload();
    }
}

void modeLostCancel(const QString& dll)
{
    // The user decides otherwise before TeamSpeak notices that a move went over a dead connection.
    hookClock();
    const QString id = QStringLiteral("Raid");
    for (const bool early : {false, true})
        for (const char* what : {"cancel", "edit", "switch off"}) {
            const QByteArray label = QByteArray(what) + (early ? " after joining early" : " after the start");
            const bool cancel = !strcmp(what, "cancel"), off = !strcmp(what, "switch off");
            if (early && off)
                break;  // nothing left that could start
            resetWorld();
            g_deadLine = true;
            gf::MeetingStore(iniPath()).save({movingIn(id, early ? 180 : 2)});
            const QDateTime start = startOf(id);
            Plugin p;
            p.load(dll);
            QWidget* win = schedulerWindow(p);
            if (early)
                pressRowButton(win, id, "gfJoinNowButton");
            CHECK(waitFor([] { return moves.size() == 1; }), QString::fromLatin1(label) + ": no move");
            clearPrints();
            if (cancel) {
                p.hotkey("gf_cancel_move");
                pump(100);
                expectLine(1, {"Not moving you for", id}, label.constData());
                CHECK(printedLines(QStringLiteral("No meeting move is pending")) == 0, QString::fromLatin1(label) + ": " + printed());
                CHECK(stored(id).skippedUtc == start, QString::fromLatin1(label) + ": skip not stored");
            } else if (off) {
                switchMeeting(win, id, false);
            } else {
                QWidget* dlg = editMeeting(win, id);
                typeInto(dlg, "gfNameEdit", QStringLiteral("Raid 2"));
                endDialog(dlg, true);
            }
            clearPrints();
            status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
            CHECK(!printed().contains(kAgain), QString::fromLatin1(label) + ": announced another attempt: " + printed());
            const QString next = nextStart(win, id);
            CHECK(next.contains(off ? QLatin1String("off") : !early ? QLatin1String("in 24 h") : cancel ? QLatin1String("skips ") : QLatin1String("in 2 min")),
                  QStringLiteral("%1: the list says \"%2\"").arg(QString::fromLatin1(label), next));
            skipTime(65);
            expectConnects(0, label.constData());
            g_deadLine = false;
            status(p, 1, STATUS_CONNECTING);
            status(p, 1, STATUS_CONNECTION_ESTABLISHED);
            skipTime(early ? 120 : 1);
            const int expected = early && !cancel ? 2 : 1;  // an edited meeting is still on: its start counts
            CHECK(moves.size() == expected, QStringLiteral("%1: %2 moves instead of %3").arg(QString::fromLatin1(label)).arg(moves.size()).arg(expected));
            p.unload();
        }
}

void modeLostJoin(const QString& dll)
{
    // A lost move is always reported, also if it is not tried again: too late, or not for a start.
    hookClock();
    const QString id = QStringLiteral("Raid");
    const struct { const char* what; int startsIn, joinAfter, lostAfter; bool byHand; } cases[] = {
        {"Join next, 10 minutes after the start", -600, 0, 5, true},
        {"Join next, hours before the start", 6 * 3600, 0, 5, true},
        {"moved 4 minutes after the start, noticed a minute later", 5, 250, 60, false},
    };
    for (const auto& c : cases) {
        resetWorld();
        g_deadLine = true;
        gf::MeetingStore(iniPath()).save({movingIn(id, c.startsIn)});
        Plugin p;
        p.load(dll);
        if (c.joinAfter)
            skipTime(c.joinAfter);
        for (int i = 0; c.byHand && i < 2; ++i) {  // nothing happens, so he tries again
            p.hotkey("gf_join_next");
            pump(100);
        }
        CHECK(moves.size() == (c.byHand ? 2 : 1), QStringLiteral("%1: %2 moves").arg(QString::fromLatin1(c.what)).arg(moves.size()));
        skipTime(c.lostAfter);
        clearPrints();
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectLine(1, {"Could not move you to Briefing", id, "connection was lost", "Use Join now"}, c.what);
        CHECK(prints.size() == 1 && sounds == 1, QStringLiteral("%1: %2 sounds, %3").arg(QString::fromLatin1(c.what)).arg(sounds).arg(printed()));
        const int before = moves.size();
        g_deadLine = false;
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        skipTime(65);
        CHECK(moves.size() == before && connects.isEmpty(), QString::fromLatin1(c.what) + ": moved or connected again");
        p.unload();
    }
    // The start and "Join next" by hand, both lost: one line, and the start is still tried again.
    resetWorld();
    g_deadLine = true;
    gf::MeetingStore(iniPath()).save({movingIn(id, 2)});
    Plugin p;
    p.load(dll);
    CHECK(waitFor([] { return moves.size() == 1; }), "no move at the start");
    for (int i = 0; i < 4; ++i) {
        p.hotkey("gf_join_next");
        pump(50);
    }
    clearPrints();
    status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
    expectLine(1, {"Could not move you to Briefing", "connection was lost", kAgain}, "start and Join next");
    CHECK(prints.size() == 1 && sounds == 1, QStringLiteral("start and Join next: %1 sounds, %2").arg(sounds).arg(printed()));
    p.unload();
    // The move worked, but its "ok" never came: who is in the channel has arrived. Nothing is lost when he disconnects.
    resetWorld();
    g_noAnswer = true;
    gf::MeetingStore(iniPath()).save({movingIn(id, 2)});
    Plugin q;
    q.load(dll);
    CHECK(waitFor([] { return moves.size() == 1; }), "no answer: no move at the start");
    pump(1500);
    clearPrints();
    q.hotkey("gf_cancel_move");
    pump(100);
    expectLine(1, {"No meeting move is pending"}, "no answer, cancel after the move");
    clearPrints();
    status(q, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
    status(q, 1, STATUS_CONNECTION_ESTABLISHED);
    skipTime(65);
    CHECK(prints.isEmpty() && sounds == 0 && moves.size() == 1 && connects.isEmpty(), QStringLiteral("no answer, disconnected after the move: %1 sounds, %2 moves, %3").arg(sounds).arg(moves.size()).arg(printed()));
    q.unload();
}

// ------------------------------------------------------------------ editing a meeting shortly before it starts
void modeEditKept(const QString& dll)
{
    hookClock();
    const QString id = QStringLiteral("Raid");
    auto rename = [&](QWidget* win, const char* name) {
        QWidget* dlg = editMeeting(win, id);
        typeInto(dlg, "gfNameEdit", QString::fromLatin1(name));
        endDialog(dlg, true);
    };
    auto popup = [] { return findVisible(QStringLiteral("gfWarnPopup")); };
    auto expectNext = [&](QWidget* win, const char* text, const char* what) {
        CHECK(nextStart(win, id).contains(QLatin1String(text)), QStringLiteral("%1: the list says \"%2\" instead of \"%3\"").arg(QString::fromUtf8(what), nextStart(win, id), QLatin1String(text)));
    };
    // Joined early, with and without a warning: a new name does not change that, nor does Save without a change.
    for (const bool warned : {true, false}) {
        resetWorld();
        gf::MeetingStore(iniPath()).save({warned ? startingIn(id, 100) : movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        if (warned)
            child<QPushButton>(warning(), "gfMoveNowButton")->click();
        else
            pressRowButton(win, id, "gfJoinNowButton");
        pump(100);
        expectNext(win, "joined early", "joined");
        clearPrints();
        rename(win, "Raid 2");
        expectNext(win, "joined early", "renamed after joining early");
        endDialog(editMeeting(win, id), true);
        pump(1200);  // a tick
        expectNext(win, "joined early", "saved without a change after joining early");
        CHECK(!popup() && sounds == 0, "the warning is back although the user has joined early");
        server(1)->selfChannel = 13;  // he goes elsewhere
        skipTime(180);
        CHECK(moves.size() == 1 && server(1)->selfChannel == 13, "moved again at the start");
        expectNext(win, "in 24 h", "after the start");
        p.unload();
    }
    // Another channel, or switched off and on: the start counts again, with its warning.
    for (const bool otherChannel : {true, false}) {
        resetWorld();
        gf::MeetingStore(iniPath()).save({startingIn(id, 100)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        child<QPushButton>(warning(), "gfMoveNowButton")->click();
        pump(100);
        expectNext(win, "joined early", "joined");
        if (otherChannel) {
            QWidget* dlg = editMeeting(win, id);
            pickChannel(dlg, 13);
            endDialog(dlg, true);
        } else {
            switchMeeting(win, id, false);
            switchMeeting(win, id, true);
        }
        expectNext(win, "in 1 min", otherChannel ? "another channel" : "switched off and on");
        warning();
        server(1)->selfChannel = 10;
        skipTime(105);
        CHECK(moves.size() == 2 && moves[1].channel == (otherChannel ? 13 : 12), "not moved at the start");
        p.unload();
    }
    // Another time is another start.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({movingIn(id, 180)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        pressRowButton(win, id, "gfJoinNowButton");
        QWidget* dlg = editMeeting(win, id);
        auto* time = child<QTimeEdit>(dlg, "gfTimeEdit");
        time->setTime(time->time().addSecs(1800));
        endDialog(dlg, true);
        expectNext(win, "in 3", "another time after joining early");  // 32 or 33 minutes
        p.unload();
    }
    // A warning that the user has closed stays closed, unless he changes when to warn. An open one shows the new name.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({startingIn(id, 110)});
        Plugin p;
        p.load(dll);
        QWidget* win = schedulerWindow(p);
        warning();
        rename(win, "Raid 2");
        const auto labels = warning()->findChildren<QLabel*>();
        CHECK(std::any_of(labels.begin(), labels.end(), [](const QLabel* l) { return l->text().contains(QLatin1String("Raid 2")); }), "the open warning has the old name");
        warning()->close();
        clearPrints();
        rename(win, "Raid 3");
        pump(1200);
        CHECK(!popup() && sounds == 0, "a warning that the user has closed is back after another name");
        QWidget* dlg = editMeeting(win, id);
        child<QSpinBox>(dlg, "gfWarnSpin")->setValue(3);
        endDialog(dlg, true);
        warning()->close();
        skipTime(110);
        CHECK(moves.size() == 1, "not moved at the start");
        p.unload();
    }
}

// "First" and "Second" start at the same time on a server that is not connected: one connection for both.
void startTwo(Plugin& p, const QString& dll, bool newTabInFront = false)
{
    resetAway();
    g_newTabInFront   = newTabInFront;
    gf::Meeting first = movingIn(QStringLiteral("First"), 3), second = first;
    second.id = second.name = QStringLiteral("Second");
    second.channelPath      = QStringLiteral("AFK");
    second.channelId        = 13;
    gf::MeetingStore(iniPath()).save({first, second});
    p.load(dll);
    CHECK(waitFor([] { return !connects.isEmpty(); }), "no connection attempt at the start");
    pump(1200);
    expectConnects(1, "two meetings on one server");
    expectLine(currentSchid, {"Already connecting", "Second"}, "second meeting");
    clearPrints();
}

// The server does not answer: said for both, and three attempts in all.
void failThreeTimes(Plugin& p)
{
    for (int attempt = 1; attempt <= 3; ++attempt) {
        expectConnects(attempt, "server does not answer");
        clearPrints();
        status(p, connects.last().schid, STATUS_DISCONNECTED, ERROR_failed_connection_initialisation);
        for (const char* name : {"First", "Second"})
            expectLine(currentSchid, {QString::fromLatin1(name), "did not answer", attempt < 3 ? kAgain : QStringLiteral("Use Join now")}, name);
        skipTime(65);
    }
    expectConnects(3, "after the last attempt");
}

void modeSameServer(const QString& dll)
{
    hookClock();
    // Once it is connected the user ends up in the same channel as if he had been on that server.
    {
        Plugin p;
        startTwo(p, dll);
        status(p, connects[0].schid, STATUS_CONNECTION_ESTABLISHED);
        CHECK(moves.size() == 2 && moves[0].channel == 12 && moves[1].channel == 13, QStringLiteral("%1 moves, the last into channel %2").arg(moves.size()).arg(moves.isEmpty() ? 0 : moves.last().channel));
        skipTime(65);
        expectConnects(1, "after joining");
        p.unload();
    }
    {
        Plugin p;
        startTwo(p, dll);
        failThreeTimes(p);
        p.unload();
    }
    // One of them is given up: the other one still counts.
    {
        Plugin p;
        startTwo(p, dll);
        switchMeeting(schedulerWindow(p), QStringLiteral("First"), false);
        status(p, connects[0].schid, STATUS_DISCONNECTED, ERROR_connection_lost);
        expectLine(2, {"Second", kAgain}, "first meeting switched off");
        CHECK(printedLines(QStringLiteral("First"), kAgain) == 0, "announced an attempt for a meeting that is switched off: " + printed());
        skipTime(65);
        expectConnects(2, "second attempt for the second meeting");
        p.unload();
    }
}

void modeSameTab(const QString& dll)
{
    hookClock();
    // The user looks at the failed tab, so TeamSpeak uses it again: both meetings still share every attempt.
    {
        Plugin p;
        startTwo(p, dll, true);
        failThreeTimes(p);
        CHECK(servers.size() == 2, QStringLiteral("%1 tabs instead of 2").arg(servers.size()));
        p.unload();
    }
    // Several moves are lost: reported and tried again in the order of the list, so it is always the same one that wins.
    {
        resetWorld();
        g_deadLine = true;
        QVector<gf::Meeting> meetings;
        for (int i = 0; i < 6; ++i) {
            const QString name = QStringLiteral("M%1").arg(i);
            g_channelsOf[1] << FakeChannel{uint64(50 + i), 0, uint64(i ? 49 + i : 0), name};
            meetings << movingIn(name, 2);
            meetings.last().channelPath   = name;
            meetings.last().channelId     = 50 + quint64(i);
            meetings.last().schedule.time = meetings.first().schedule.time;
        }
        gf::MeetingStore(iniPath()).save(meetings);
        Plugin p;
        p.load(dll);
        CHECK(waitFor([] { return moves.size() == 6; }), "no moves at the start");
        clearPrints();
        status(p, 1, STATUS_DISCONNECTED, ERROR_connection_lost);
        const QStringList lost = prints;
        g_deadLine = false;
        status(p, 1, STATUS_CONNECTION_ESTABLISHED);
        skipTime(1);
        CHECK(lost.size() == 6 && moves.size() == 12, QStringLiteral("%1 lines, %2 moves").arg(lost.size()).arg(moves.size()));
        for (int i = 0; i < 6; ++i) {
            CHECK(lost[i].contains(QStringLiteral("'M%1'").arg(i)), "lost moves not in the order of the list: " + lost.join(QLatin1Char('\n')));
            CHECK(moves[6 + i].channel == uint64(50 + i), QStringLiteral("move %1 into channel %2: not in the order of the list").arg(i).arg(moves[6 + i].channel));
        }
        p.unload();
    }
}

// ------------------------------------------------------------------ a meeting file that cannot be read or written
HANDLE lockFile(const QString& path)  // like a backup program: nobody else can open it
{
    const HANDLE h = CreateFileW(reinterpret_cast<const wchar_t*>(path.utf16()), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE, QStringLiteral("cannot lock the file, error %1").arg(GetLastError()));
    return h;
}

void modeLocked(const QString& dll, const QString& out)
{
    const QString file = QStringLiteral("groupfinder_meetings.ini");
    auto names = [&] {  // read by hand: the settings cache of this process is the plugin's, too
        QStringList out;
        for (const QByteArray& line : rawFile().split('\n'))
            if (line.startsWith("name="))
                out << QString::fromUtf8(line.mid(5)).trimmed();
        out.sort();
        return out.join(QLatin1Char(','));
    };
    auto rows = [](QWidget* win) { return child<QTableWidget>(win, "gfMeetingTable")->rowCount(); };
    auto addNew = [&](Plugin& p, const char* name) {
        QWidget* dlg = addMeeting(p, 12);
        child<QLineEdit>(dlg, "gfNameEdit")->setText(QString::fromLatin1(name));
        endDialog(dlg, true);
    };
    // Another program has the file open while the plugin starts: said, and nothing in it is lost.
    {
        resetWorld();
        saveElsewhere({movingIn(QStringLiteral("Old one"), 3), fixture(QStringLiteral("Old two"), QStringLiteral("Old two"), QStringLiteral("Lobby"), 10)});
        CHECK(names() == QLatin1String("Old one,Old two"), "test file: " + names());
        HANDLE lock = lockFile(iniPath());
        Plugin p;
        p.load(dll);
        expectLine(1, {"could not be read", "nothing is saved", file}, "file locked at the start");
        QWidget* win = schedulerWindow(p);
        CHECK(rows(win) == 0, "meetings from a file that cannot be read");
        auto shown = [&](const char* label) { return child<QLabel>(win, label)->isVisible(); };
        CHECK(!shown("gfEmptyLabel"), "the list says that there are no meetings although they cannot be read");
        CHECK(shown("gfUnreadLabel"), "the list does not say that the meetings cannot be read");
        grab(win, out, QStringLiteral("meetings-unread"));
        for (const char* key : {"gf_join_next", "gf_cancel_move"}) {
            clearPrints();
            p.hotkey(key);
            pump(100);
            expectLine(1, {"cannot be read right now"}, key);
            CHECK(prints.size() == 1, QString::fromLatin1(key) + ": " + printed());
        }
        clearPrints();
        addNew(p, "New");
        CHECK(rows(win) == 1, "new meeting not in the list");
        CHECK(shown("gfUnreadLabel"), "a new meeting hides that the others cannot be read");
        CHECK(prints.isEmpty(), "said again that nothing is saved: " + printed());
        pump(3000);  // the start of the first meeting passes
        CHECK(moves.isEmpty(), "moved for an unknown meeting");
        CloseHandle(lock);
        CHECK(waitFor([&] { return rows(win) == 3; }), QStringLiteral("%1 meetings in the list after the file can be read again").arg(rows(win)));
        expectLine(1, {"have been read now"}, "file can be read again");
        CHECK(!shown("gfUnreadLabel"), "the list still says that the meetings cannot be read");
        CHECK(names() == QLatin1String("New,Old one,Old two"), "in the file afterwards: " + names());
        CHECK(waitFor([] { return moves.size() == 1; }), "start missed while the file was locked");
        addNew(p, "Newer");
        CHECK(rows(win) == 4 && names() == QLatin1String("New,Newer,Old one,Old two"), "in the file after another meeting: " + names());
        p.unload();
    }
    // Locked while a meeting is saved: said, and the next change saves both.
    {
        resetWorld();
        saveElsewhere({});
        Plugin p;
        p.load(dll);
        CHECK(!printed().contains(QLatin1String("[Meetings]")), "complaint about a file without meetings: " + printed());
        QWidget* win = schedulerWindow(p);
        CHECK(child<QLabel>(win, "gfEmptyLabel")->isVisible() && !child<QLabel>(win, "gfUnreadLabel")->isVisible(), "no meetings: wrong text in the list");
        HANDLE lock = lockFile(iniPath());
        addNew(p, "One");
        CloseHandle(lock);
        expectLine(1, {"Could not save", "lost when TeamSpeak is closed", file}, "locked file");
        clearPrints();
        addNew(p, "Two");
        CHECK(names() == QLatin1String("One,Two") && !printed().contains(QLatin1String("Could not save")), "after the next change: " + names() + printed());
        p.unload();
    }
    // Read-only: said for a new meeting and for a skipped start.
    {
        resetWorld();
        saveElsewhere({movingIn(QStringLiteral("Raid"), 180)});
        Plugin p;
        p.load(dll);
        const auto* path = reinterpret_cast<const wchar_t*>(iniPath().utf16());
        const std::wstring keep(path);
        CHECK(SetFileAttributesW(keep.c_str(), FILE_ATTRIBUTE_READONLY), "cannot make the file read-only");
        addNew(p, "One");
        expectLine(1, {"Could not save", file}, "read-only file");
        clearPrints();
        p.hotkey("gf_cancel_move");
        pump(100);
        expectLine(1, {"Could not save", file}, "skip in a read-only file");
        CHECK(names() == QLatin1String("Raid"), "read-only file changed: " + names());
        SetFileAttributesW(keep.c_str(), FILE_ATTRIBUTE_NORMAL);
        p.unload();
    }
}

// ------------------------------------------------------------------ more of the alarm
void modeTwoTabs(const QString& dll)
{
    // One server in two tabs has one alarm: a change in one tab counts for the other as well.
    resetWorld();
    servers << FakeServer{2, STATUS_CONNECTION_ESTABLISHED, QStringLiteral("Test Server"), QStringLiteral("UID1"), QStringLiteral("ts.example.com"), 9987, 10} << otherServer();
    servers[2].schid   = 3;
    const QString name = QStringLiteral("Test Server");
    Plugin p;
    p.load(dll);
    command(p, 3, QStringLiteral("alarm set 62"));
    command(p, 1, QStringLiteral("alarm set 62"));
    auto soundsIn = [&](uint64 tab, anyID who) {
        clearPrints();
        join(p, tab, who);
        return sounds;
    };
    CHECK(soundsIn(1, 8) == 1 && soundsIn(2, 8) == 1, "alarm set in one tab is not on in the other");
    command(p, 1, QStringLiteral("alarm set 10"));
    CHECK(soundsIn(2, 8) == 0 && soundsIn(2, 9) == 1, "the other tab still has the old groups");
    command(p, 1, QStringLiteral("alarm off"));
    CHECK(soundsIn(2, 9) == 0, "switched off in one tab, but the other one sounds: " + printed());
    command(p, 2, QStringLiteral("alarm on"));
    CHECK(readAlarm(name).startsWith("enabled=1\nquery=10\n"), "the other tab brought its old groups back: " + readAlarm(name));
    CHECK(soundsIn(1, 9) == 1, "switched on in the second tab, but not in the first");

    // The same through the window.
    openFinderMenu(p);
    QWidget* alarm = clickToAlarm();
    child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(false);
    child<QPushButton>(alarm, "gfAlarmSaveButton")->click();
    pump(100);
    CHECK(soundsIn(1, 9) == 0 && soundsIn(2, 9) == 0, "switched off in the window, but a tab still sounds: " + printed());

    // Another server is not concerned, nor is a tab that has gone to another one.
    CHECK(soundsIn(3, 8) == 1, "the alarm of another server was changed");
    setStatus(p, 2, STATUS_DISCONNECTED);
    server(2)->uid = QStringLiteral("UID3");
    setStatus(p, 2, STATUS_CONNECTION_ESTABLISHED);
    command(p, 1, QStringLiteral("alarm on"));
    CHECK(soundsIn(2, 9) == 0, "a tab that is on another server now got the alarm");
    p.unload();
}

void modeAlarmLocked(const QString& dll, const QString& out)
{
    // Another program has the alarm file open while the tab connects: said once, nothing in the file is lost, and the
    // alarm is back as soon as the file can be read.
    resetWorld();
    const QString name = QStringLiteral("Test Server"), unread = QStringLiteral("could not be read");
    auto fileName = [](const QString& path) { return QFileInfo(path).fileName(); };
    auto connectLocked = [&](Plugin& p, const QString& path) {
        setStatus(p, 1, STATUS_DISCONNECTED);
        clearPrints();
        const HANDLE lock = lockFile(path);
        setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
        pump(100);  // the group list
        CHECK(prints.size() == 1 && printedLines(unread, fileName(path)) == 1 && printedIn(1) == printed(), "connected while the file is locked: " + printed());
        return lock;
    };
    QByteArray saved = "enabled=1\nquery=\"Head Administrator\"\nsound=\nmatch=any\n";
    writeAlarm(name, saved);
    Plugin p;
    p.load(dll);
    HANDLE lock = connectLocked(p, alarmPath(name));
    join(p, 1, 8);  // Bob: Head Administrator
    CHECK(sounds == 0 && prints.size() == 1, "said again when somebody connects: " + printed());
    for (const char* args : {"status", "on", "off", "clear", "set 10", "toggle", "find"}) {
        prints.clear();
        if (!strcmp(args, "toggle"))
            p.hotkey("gf_alarm_toggle");
        else if (!strcmp(args, "find"))
            p.hotkey("gf_find_alarm");
        else
            command(p, 1, QStringLiteral("alarm ") + QString::fromLatin1(args));
        CHECK(prints.size() == 1 && printedLines(unread, fileName(alarmPath(name))) == 1, QStringLiteral("alarm %1 while the file is locked: %2").arg(QString::fromLatin1(args), printed()));
    }
    prints.clear();
    command(p, 1, QStringLiteral("alarm"));
    CHECK(printed().contains(QLatin1String("Usage")), "no usage while the file is locked: " + printed());
    CloseHandle(lock);
    clearPrints();
    join(p, 1, 8);
    CHECK(sounds == 1, "alarm silent although the file can be read again: " + printed());
    CHECK(printedLines(QStringLiteral("have been read now")) == 1, "no word that the settings have been read: " + printed());
    join(p, 1, 8);
    CHECK(sounds == 2 && printedLines(QStringLiteral("have been read now")) == 1, "read again for every user who connects: " + printed());
    CHECK(readAlarm(name) == saved, "alarm file changed: " + readAlarm(name));

    // In the window nothing can be saved meanwhile. Afterwards only the change of the user counts.
    saved = "enabled=0\nquery=62\nsound=\nmatch=all\n";
    writeAlarm(name, saved);
    lock = connectLocked(p, alarmPath(name));
    openFinderMenu(p);
    QWidget* alarm = clickToAlarm();
    auto told = [&] { return child<QLabel>(alarm, "gfAlarmPreview")->text().contains(QLatin1String("cannot be read")); };
    auto save = [&] { child<QPushButton>(alarm, "gfAlarmSaveButton")->click(); pump(100); };
    CHECK(told(), "no word in the window: " + child<QLabel>(alarm, "gfAlarmPreview")->text());
    child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(true);
    save();
    CHECK(alarmWindow() && told(), "Save while the file is locked");
    grab(alarm, out, QStringLiteral("alarm-locked"));
    CloseHandle(lock);
    CHECK(readAlarm(name) == saved, "alarm file changed: " + readAlarm(name));
    CHECK(waitFor([&] { return !told(); }) && ticked(child<QListWidget>(alarm, "gfAlarmGroupList")) == QStringList{"Head Administrator"}, "the window does not show the saved groups");
    save();
    CHECK(!alarmWindow() && readAlarm(name) == "enabled=1\nquery=62\nsound=\nmatch=all\n", "saved after the file was locked: " + readAlarm(name));

    // The file of an older version, at the first connect: still taken over afterwards.
    server(1)->name = QStringLiteral("Old Server");
    server(1)->uid  = QStringLiteral("UID_OLD");
    const QString oldFile = oldAlarmPath(QStringLiteral("Old Server"));
    writeFile(oldFile, "enabled=1\nquery=62\nsound=\n");
    lock = connectLocked(p, oldFile);
    command(p, 1, QStringLiteral("alarm off"));
    CHECK(!QFile::exists(alarmPathOf(QStringLiteral("UID_OLD"))), "new file written although the old one could not be read");
    CloseHandle(lock);
    clearPrints();
    join(p, 1, 8);
    CHECK(sounds == 1 && readFile(alarmPathOf(QStringLiteral("UID_OLD"))).startsWith("enabled=1\nquery=62\n"), "alarm of an older version lost: " + printed());
    p.unload();

    // The plugin is switched on while the tab is connected.
    clearPrints();
    lock = lockFile(alarmPathOf(QStringLiteral("UID_OLD")));
    Plugin again;
    again.load(dll);
    CHECK(printedLines(unread) == 1, "plugin switched on while the file is locked: " + printed());
    CloseHandle(lock);
    again.unload();
}

void modeManyTabs(const QString& dll)
{
    // 32 servers at once, each with an alarm by group name: nobody who connects is missed.
    resetWorld();
    servers.clear();
    const uint64 count = 32;
    for (uint64 n = 1; n <= count; ++n) {
        servers << FakeServer{n, STATUS_DISCONNECTED, QStringLiteral("Server %1").arg(n), QStringLiteral("UID%1").arg(n), QStringLiteral("s%1.example.com").arg(n), 9987, 10};
        writeAlarm(servers.last().name, n % 2 ? "enabled=1\nquery=\"Head Administrator\"\nsound=\n" : "enabled=1\nquery=\"Admin\"\nsound=\n");
    }
    Plugin p;
    p.load(dll);
    for (uint64 n = 1; n <= count; ++n)
        setStatus(p, n, STATUS_CONNECTION_ESTABLISHED);
    clearPrints();
    QStringList missed, wrong;
    for (int round = 0; round < 3; ++round)
        for (uint64 n = 1; n <= count; ++n)
            for (const anyID who : {anyID(8), anyID(9)}) {  // Bob: Head Administrator, Carol: Admin
                const int before = sounds;
                join(p, n, who);
                pump(10);
                const bool meant = (who == 8) == (n % 2 == 1);
                if (sounds != before + meant)
                    (meant ? missed : wrong) << QString::number(n);
            }
    CHECK(missed.isEmpty() && wrong.isEmpty(), QStringLiteral("no alarm in tab %1; a wrong one in tab %2").arg(missed.join(','), wrong.join(',')));
    p.unload();
}

void modeCrowded(const QString& dll, const QString& out)
{
    // The alarm window with many groups and with many people online who match.
    resetWorld();
    const QString name = QStringLiteral("Test Server");
    QStringList ids;
    for (int i = 0; i < 40; ++i) {
        g_extraGroups << qMakePair(uint64(100 + i), QStringLiteral("Clan member rank %1").arg(i));
        ids << QString::number(100 + i);
    }
    for (int i = 0; i < 150; ++i)
        g_crowd << FakeClient{anyID(100 + i), QStringLiteral("Long nickname %1").arg(i, 3, 10, QLatin1Char('0')), QStringLiteral("crowd%1=").arg(i), i < 10 ? QStringLiteral("100,101") : QStringLiteral("100"), 10};
    Plugin p;
    p.load(dll);
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    const QByteArray query = "query=" + ids.join(QLatin1Char(' ')).toUtf8() + "\n";
    command(p, 1, QStringLiteral("alarm set any ") + ids.join(QLatin1Char(' ')));
    CHECK(readAlarm(name).contains(query), "alarm for 40 IDs not saved: " + readAlarm(name));
    openFinderMenu(p);
    QWidget* alarm  = nullptr;
    auto label      = [&](const char* which) { return child<QLabel>(alarm, which); };
    auto open       = [&] { alarm = clickToAlarm(); return child<QListWidget>(alarm, "gfAlarmGroupList"); };
    auto switchTo   = [&](bool on) { child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(on); };
    auto save       = [&] { child<QPushButton>(alarm, "gfAlarmSaveButton")->click(); pump(100); };

    // 40 IDs fit into an alarm, their names do not. An alarm whose groups were not touched stays as it was set.
    QListWidget* list = open();
    CHECK(ticked(list).size() == 40, "groups of the alarm not ticked: " + ticked(list).join(','));
    switchTo(false);
    save();
    CHECK(!alarmWindow() && readAlarm(name).startsWith("enabled=0\n" + query), "an alarm set by IDs cannot be switched off in the window: " + readAlarm(name));

    // Too many groups ticked: the reason stays until the user changes something.
    list = open();
    groupItem(list, QStringLiteral("Guest"))->setCheckState(Qt::Checked);
    const QByteArray before = readAlarm(name);
    save();
    CHECK(alarmWindow() && readAlarm(name) == before, "more groups saved than fit");
    auto refused = [&] { return label("gfAlarmSaveNote")->isVisible() && label("gfAlarmSaveNote")->text().contains(QLatin1String("Too many groups")); };
    CHECK(refused(), "no word why Save did nothing");
    pump(3300);  // the preview is refreshed every 3 seconds
    CHECK(refused(), "the reason has disappeared by itself");
    grab(alarm, out, QStringLiteral("alarm-too-many"));
    switchTo(true);
    CHECK(!label("gfAlarmSaveNote")->isVisible(), "the reason stays although something was changed");
    save();
    CHECK(refused(), "no word why the second Save did nothing");

    // 10 matching people are listed, of 150 only some. What the user has to know is never cut off.
    auto needs = [&] { return label("gfAlarmPreview")->heightForWidth(label("gfAlarmPreview")->width()); };
    auto fits  = [&] { return needs() <= label("gfAlarmPreview")->height() && list->height() > 120; };
    auto room  = [&] { return QStringLiteral(": the text needs %1 px and has %2, the list has %3").arg(needs()).arg(label("gfAlarmPreview")->height()).arg(list->height()); };
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Clan member rank 1")});
    CHECK(!label("gfAlarmSaveNote")->isVisible(), "the reason stays although other groups are ticked");
    switchTo(false);
    pump(100);
    const QString few = label("gfAlarmPreview")->text();
    CHECK(few.contains(QLatin1String("matching (10)")) && few.contains(QLatin1String("Long nickname 009")) && !few.contains(QLatin1String("more")), "10 people: " + few);
    CHECK(fits(), "10 people do not fit" + room());
    tick(alarm, "gfAlarmGroupList", {QStringLiteral("Clan member rank 0")});
    pump(100);
    const QString many = label("gfAlarmPreview")->text();
    CHECK(many.contains(QLatin1String("matching (150)")) && many.contains(QLatin1String("Long nickname 000")) && many.contains(QLatin1String("and 140 more")), "150 people: " + many);
    for (const char* hint : {"The alarm is off", "Not saved yet"})
        CHECK(many.contains(QString::fromLatin1(hint)) && many.indexOf(QString::fromLatin1(hint)) < many.indexOf(QLatin1String("Long nickname")), QStringLiteral("%1 is not in front of the names: %2").arg(QString::fromLatin1(hint), many));
    grab(alarm, out, QStringLiteral("alarm-many-online"));
    CHECK(fits(), "150 people do not fit" + room());
    p.unload();
}

void modeEarlyList(const QString& dll)
{
    // The group list has come while the tab was still connecting, and the server refuses to send it again on request.
    resetWorld();
    const QString byName = QStringLiteral("\"Head Administrator\"");
    writeAlarm(QStringLiteral("Test Server"), "enabled=1\nquery=\"Head Administrator\"\nsound=\n");
    servers[0].status = STATUS_DISCONNECTED;
    g_listAnswer      = {{1, ListAnswer::NoRight}};
    Plugin p;
    p.load(dll);
    openFinderMenu(p);
    auto* groups = child<QListWidget>(finderWindow(), "gfGroupList");
    auto connecting = [&] {
        for (int status : {STATUS_CONNECTING, STATUS_CONNECTED, STATUS_CONNECTION_ESTABLISHING})
            setStatus(p, 1, status);
    };
    connecting();
    sendGroupList(1);
    pump(50);
    clearPrints();
    setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
    CHECK(waitFor([] { return g_handledErrors == 1; }), "the group list was not requested on connect");
    pump(100);
    CHECK(printedLines(QStringLiteral("does not let you")) == 0, "a list that is there is called refused: " + printed());
    join(p, 1, 8);  // Bob: Head Administrator
    CHECK(sounds == 1, "alarm by name silent although the list has come");
    prints.clear();
    command(p, 1, byName);
    CHECK(printedLines(QStringLiteral("Found 2 user(s)")) == 1, "/findgroup by name although the list has come: " + printed());
    CHECK(groups->count() == 3, "Find Users does not show the list that has come: " + groups->item(0)->text());

    // The tab goes to another server that sends no list at all: nothing is left of the old one.
    for (const bool disconnected : {true, false}) {
        if (disconnected)
            setStatus(p, 1, STATUS_DISCONNECTED);
        server(1)->name = QStringLiteral("Third Server");
        server(1)->uid  = disconnected ? QStringLiteral("UID3") : QStringLiteral("UID4");
        connecting();
        setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
        pump(100);
        prints.clear();
        command(p, 1, byName);
        CHECK(printedLines(QStringLiteral("does not let you list its groups")) == 1, "groups of the server before still known: " + printed());
        CHECK(groups->count() == 1 && groups->item(0)->text().contains(QLatin1String("does not let you")), "Find Users shows the groups of the server before");
        sendGroupList(1);
        pump(50);
        CHECK(groups->count() == 3, "list that came after the refusal not shown");
    }
    p.unload();
}

void modeMarkup(const QString& dll, const QString& out)
{
    // Names with characters that mean something in HTML are shown as they are, in the warning and in the alarm window.
    const QStringList names = {QStringLiteral("Raid & Loot"), QStringLiteral("Say \"hi\""), QStringLiteral("a > b"), QStringLiteral("a < b"),
                               QStringLiteral("<b>x</b>"), QStringLiteral("&amp;"), QStringLiteral("Max & Moritz \"MM\"")};
    for (const QString& name : names) {
        resetWorld();
        gf::Meeting m = startingIn(QStringLiteral("m"), 100);
        m.name        = name;
        gf::MeetingStore(iniPath()).save({m});
        g_extraClient = {20, name, QStringLiteral("extraUID="), QStringLiteral("62"), 10};
        Plugin p;
        p.load(dll);
        QStringList texts;
        for (const QLabel* l : warning()->findChildren<QLabel*>())
            texts << readText(l);
        CHECK(texts.contains(name), QStringLiteral("the warning for '%1' says: %2").arg(name, texts.join(QLatin1String(" | "))));

        setStatus(p, 1, STATUS_CONNECTION_ESTABLISHED);
        command(p, 1, QStringLiteral("alarm set 62"));
        openFinderMenu(p);
        QWidget* alarm = clickToAlarm();
        auto* preview  = child<QLabel>(alarm, "gfAlarmPreview");
        for (const bool saved : {true, false}) {  // a hint in front of the names when something is not saved
            if (!saved)
                child<QCheckBox>(alarm, "gfAlarmEnabled")->setChecked(false);
            const QString text = readText(preview);
            CHECK(text.contains(QLatin1String("Not saved yet")) != saved, "wrong hint: " + text);
            CHECK(text.contains(QLatin1String("matching (3): ")) && text.section(QLatin1String("matching (3): "), 1).split(QLatin1String(", ")).contains(name),
                  QStringLiteral("the alarm window for '%1' says: %2").arg(name, text));
            if (saved && name == names.last()) {
                grab(warning(), out, QStringLiteral("markup-warning"));
                grab(alarm, out, QStringLiteral("markup-alarm"));
            }
        }
        p.unload();
    }
    // The tooltips of the meeting list. The names come from the server: <img> in one of them must not load anything.
    for (const QString& name : names + QStringList{QStringLiteral("<img src=\"x.png\">")}) {
        resetWorld();
        gf::Meeting m = fixture(QStringLiteral("m"), name, name, 12);
        m.serverName  = name;
        m.serverUid   = QStringLiteral("otherUID=");  // not connected, so the name stays
        m.host        = QStringLiteral("other.example.com");
        gf::MeetingStore(iniPath()).save({m});
        Plugin p;
        p.load(dll);
        auto* table = child<QTableWidget>(schedulerWindow(p), "gfMeetingTable");
        for (int col : {1, 2, 3}) {
            const QString tip = table->item(0, col)->toolTip();
            CHECK(readTip(tip) == name, QStringLiteral("tooltip of column %1 for '%2' shows: %3").arg(col).arg(name, readTip(tip)));
        }
        p.unload();
    }
}

// ------------------------------------------------------------------ windows and dialogs that are open at once (real Windows windows)
// Ends the process if the GUI thread hangs; it cannot do that itself.
class Watchdog {
public:
    explicit Watchdog(const QString& what) : m_thread([this, what] {
        for (int i = 0; i < 80; ++i) {
            if (m_done)
                return;
            QThread::msleep(100);
        }
        fail(what + QStringLiteral(": TeamSpeak hangs"));
    }) {}
    ~Watchdog()
    {
        m_done = true;
        m_thread.join();
    }

private:
    std::atomic<bool> m_done{false};
    std::thread       m_thread;
};

bool usable(QWidget* w) { return w && w->isVisible() && IsWindowEnabled(HWND(w->winId())); }

void closeDialog(QDialog* dlg)
{
    dlg->reject();
    pump(100);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);  // as TS3's event loop would
    pump(50);
}

void modeOwnDialogs(const QString& dll)
{
    // The hotkeys for the plugin's windows while one of its own dialogs is open.
    CHECK(QGuiApplication::platformName() == QLatin1String("windows"), "needs real windows, not " + QGuiApplication::platformName());
    QMainWindow client;  // stands for TeamSpeak's window
    client.setAttribute(Qt::WA_QuitOnClose, false);
    client.show();
    const QString id = QStringLiteral("Raid");
    const gf::Meeting raid = fixture(id, id, QStringLiteral("Ops/Briefing"), 12);

    {   // The question before a meeting is removed names it as it is written.
        const QString name = QStringLiteral("<b>x</b> & y");
        resetWorld();
        gf::MeetingStore(iniPath()).save({fixture(id, name, QStringLiteral("Ops/Briefing"), 12)});
        Plugin p;
        p.load(dll);
        QWidget* list = schedulerWindow(p);
        child<QTableWidget>(list, "gfMeetingTable")->selectRow(0);
        child<QPushButton>(list, "gfRemoveButton")->click();
        pump(100);
        auto* box = list->findChild<QMessageBox*>();
        CHECK(box, "no question before removing a meeting");
        const QString text = readText(box->findChild<QLabel*>(QStringLiteral("qt_msgbox_label")));
        CHECK(text == QStringLiteral("Remove \"%1\"?").arg(name), "the question says: " + text);
        box->button(QMessageBox::No)->click();
        p.unload();
    }

    // The meeting list has a dialog open. TeamSpeak hung for good when the list was made a child of its own child.
    for (const char* what : {"Edit", "Add", "Add meeting here", "Remove", "Connect first"}) {
        const QString label = QString::fromLatin1(what);
        resetWorld();
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        QWidget* list = schedulerWindow(p);
        if (label == QLatin1String("Edit") || label == QLatin1String("Remove")) {
            pressRowButton(list, id, label == QLatin1String("Edit") ? "gfEditButton" : "gfRemoveButton");
        } else if (label == QLatin1String("Add meeting here")) {
            addMeeting(p, 12);
        } else {
            if (label == QLatin1String("Connect first"))
                servers[0].status = STATUS_DISCONNECTED;
            child<QPushButton>(list, "gfAddButton")->click();
        }
        pump(100);
        QPointer<QDialog> dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        CHECK(dlg && dlg != list && dlg->parentWidget() == list, label + ": no dialog on the list");
        if (auto* edit = dlg->findChild<QLineEdit*>(QStringLiteral("gfNameEdit")))
            edit->setText(QStringLiteral("Typed"));
        client.activateWindow();  // the user looks at something else
        for (const char* hotkey : {"gf_open_meetings", "gf_open_meetings", "gf_open_finder"}) {
            const Watchdog dog(label + QStringLiteral(", ") + QString::fromLatin1(hotkey));
            p.hotkey(hotkey);
            pump(200);
        }
        CHECK(dlg && dlg->isVisible() && QApplication::activeWindow() == dlg, label + ": the dialog is not in front");
        if (auto* edit = dlg->findChild<QLineEdit*>(QStringLiteral("gfNameEdit")))
            CHECK(edit->text() == QLatin1String("Typed"), label + ": the input in the dialog is lost");
        closeDialog(dlg);
        CHECK(!dlg, label + ": dialog not closed");
        CHECK(findVisible(QStringLiteral("gfSchedulerWindow")) == list && usable(list), label + ": list gone or blocked after its dialog was closed");
        CHECK(usable(finderWindow()), label + ": Find Users gone or blocked after the dialog was closed");
        p.unload();
    }

    // Only the dialog is open. A window opened now does not disappear with it.
    for (const bool save : {true, false}) {
        resetWorld();
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        QWidget* dlg = addMeeting(p, 12);
        for (const char* hotkey : {"gf_open_meetings", "gf_open_finder"}) {
            p.hotkey(hotkey);
            pump(200);
        }
        QWidget* list   = findVisible(QStringLiteral("gfSchedulerWindow"));
        QWidget* finder = finderWindow();
        CHECK(list && finder, "window not opened by its hotkey");
        CHECK(QApplication::activeWindow() == dlg, "the open dialog is not in front");
        endDialog(dlg, save);
        CHECK(findVisible(QStringLiteral("gfSchedulerWindow")) == list && usable(list), "the meeting list disappeared with the dialog");
        CHECK(finderWindow() == finder && usable(finder), "Find Users disappeared with the dialog");
        CHECK(child<QTableWidget>(list, "gfMeetingTable")->rowCount() == (save ? 2 : 1), "wrong number of meetings");
        p.unload();
    }

    // TeamSpeak's own modal dialog: the list goes into it, also if it was open before, and only once.
    {
        resetWorld();
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        QWidget* list = schedulerWindow(p);
        QDialog options(&client);
        options.setAttribute(Qt::WA_QuitOnClose, false);
        options.setWindowModality(Qt::ApplicationModal);
        options.show();
        pump(100);
        CHECK(!usable(list), "the test dialog blocks nothing");
        p.sym<Configure>("ts3plugin_configure")(nullptr, &options);
        pump(200);
        CHECK(usable(list) && list->parentWidget() == &options, "list blocked behind the Options");
        pressRowButton(list, id, "gfEditButton");
        QWidget* dlg = meetingDialog();
        {
            const Watchdog dog(QStringLiteral("Edit in the Options"));
            p.hotkey("gf_open_meetings");
            pump(200);
        }
        CHECK(list->isVisible() && list->parentWidget() == &options && QApplication::activeWindow() == dlg, "list taken out of the Options");
        closeDialog(static_cast<QDialog*>(dlg));
        CHECK(usable(list), "list blocked in the Options");
        p.unload();
    }

    // TeamSpeak is minimized with the plugin's windows open: Windows hides them, but Qt takes them for visible.
    auto onScreen = [](QWidget* w) { return w && w->isVisible() && IsWindowVisible(HWND(w->winId())) && !IsIconic(HWND(w->winId())); };
    for (const char* button : {"", "gfEditButton", "gfRemoveButton"}) {
        const QString label = QStringLiteral("minimized, dialog '%1': ").arg(QString::fromLatin1(button));
        resetWorld();
        gf::MeetingStore(iniPath()).save({raid});
        Plugin p;
        p.load(dll);
        QWidget* list = schedulerWindow(p);
        openFinderMenu(p);
        QWidget* finder = finderWindow();
        QWidget* alarm  = clickToAlarm();
        QPointer<QDialog> dlg;
        if (*button) {
            pressRowButton(list, id, button);
            dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            CHECK(dlg && dlg->parentWidget() == list, label + "no dialog on the list");
            if (auto* edit = dlg->findChild<QLineEdit*>(QStringLiteral("gfNameEdit")))
                edit->setText(QStringLiteral("Typed"));
        }
        const QRect listPlace = list->geometry(), finderPlace = finder->geometry();
        finder->showMaximized();
        pump(100);
        client.showMinimized();
        pump(300);
        CHECK(!onScreen(list) && !onScreen(finder) && !onScreen(alarm) && !onScreen(dlg), label + "the test does not hide the windows");
        auto opened = [&](QWidget* w, const QString& how) {
            pump(200);
            CHECK(onScreen(w), label + how + " shows nothing");
            CHECK(!dlg || onScreen(dlg), label + how + " shows a window that is blocked by a hidden dialog");
            CHECK(QApplication::activeWindow() == (dlg ? dlg.data() : w), label + how + ": wrong window in front");
            CHECK(client.isMinimized(), label + how + " restored TeamSpeak");
        };
        p.hotkey("gf_open_finder");
        opened(finder, QStringLiteral("the hotkey for Find Users"));
        if (!dlg) {
            child<QPushButton>(finder, "gfUseAsAlarmButton")->click();
            opened(alarm, QStringLiteral("the button for the alarm"));
        }
        for (int i = 0; i < 2; ++i) {
            p.hotkey("gf_open_meetings");
            opened(list, QStringLiteral("the hotkey for the meetings"));
        }
        CHECK(finderWindow() == finder && findVisible(QStringLiteral("gfSchedulerWindow")) == list, label + "a second window was opened");
        client.showNormal();
        finder->showNormal();
        pump(300);
        CHECK(list->geometry() == listPlace && finder->geometry() == finderPlace, label + "a window has lost its place or size");
        CHECK(onScreen(list) && onScreen(finder) && onScreen(alarm), label + "a window is missing after TeamSpeak was restored");
        if (dlg) {
            CHECK(onScreen(dlg) && !usable(list), label + "the dialog does not block the list any more");
            if (auto* edit = dlg->findChild<QLineEdit*>(QStringLiteral("gfNameEdit")))
                CHECK(edit->text() == QLatin1String("Typed"), label + "the input in the dialog is lost");
            closeDialog(dlg);
            CHECK(!dlg, label + "dialog not closed");
        }
        CHECK(usable(list) && usable(finder), label + "a window stays blocked");
        p.unload();
    }
}

void clickWithMouse(QWidget* button)
{
    QWidget* window = button->window();
    const QPoint at = button->mapTo(window, button->rect().center()) * window->devicePixelRatioF();
    PostMessageW(HWND(window->winId()), WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(at.x(), at.y()));
    PostMessageW(HWND(window->winId()), WM_LBUTTONUP, 0, MAKELPARAM(at.x(), at.y()));
    pump(200);
}

void modeWarnBlocked(const QString& dll)
{
    // TeamSpeak's Options are open and block all other windows: the warning can be answered all the same.
    CHECK(QGuiApplication::platformName() == QLatin1String("windows"), "needs real windows, not " + QGuiApplication::platformName());
    const QString id = QStringLiteral("Raid");
    for (const bool optionsFirst : {true, false})
        for (const bool closeOptions : {false, true}) {
            const QString label = QStringLiteral("Options opened %1 the warning%2: ").arg(optionsFirst ? "before" : "after", closeOptions ? ", then closed" : "");
            resetWorld();
            gf::MeetingStore(iniPath()).save({startingIn(id, 100)});
            QPointer<QDialog> options = new QDialog;
            options->setAttribute(Qt::WA_QuitOnClose, false);
            options->setWindowModality(Qt::ApplicationModal);
            auto* field = new QLineEdit(options);
            options->resize(500, 300);
            if (optionsFirst) {
                options->show();
                pump(100);
            }
            Plugin p;
            p.load(dll);
            QPoint pos = warning()->pos();
            if (!optionsFirst) {
                options->show();
                options->activateWindow();
            }
            field->setFocus();
            pump(500);
            QWidget* pop = findVisible(QStringLiteral("gfWarnPopup"));
            CHECK(usable(pop), label + "the warning is blocked");
            CHECK(GetWindowLongPtrW(HWND(pop->winId()), GWL_EXSTYLE) & WS_EX_TOPMOST, label + "the warning is not on top");
            CHECK(QApplication::activeWindow() == options && field->hasFocus(), label + "the warning took the keyboard");
            CHECK(optionsFirst || (pop->pos() - pos).manhattanLength() < 5, label + "the warning jumped");
            if (closeOptions) {
                pos = pop->pos();
                closeDialog(options);
                delete options;
                pump(300);
                pop = findVisible(QStringLiteral("gfWarnPopup"));
                CHECK(usable(pop), label + "the warning is gone or blocked");
                CHECK((pop->pos() - pos).manhattanLength() < 5, label + "the warning jumped");
            }
            clickWithMouse(child<QPushButton>(pop, "gfDontMoveButton"));
            CHECK(!findVisible(QStringLiteral("gfWarnPopup")) && stored(id).skippedUtc.isValid(), label + "Don't move me does nothing");
            p.unload();
            delete options;
        }

    // The Options with a dialog of their own, both closed one after the other; then the user closes the warning.
    resetWorld();
    gf::MeetingStore(iniPath()).save({startingIn(id, 100)});
    QDialog options, inner(&options);
    for (QDialog* d : {&options, &inner}) {
        d->setAttribute(Qt::WA_QuitOnClose, false);
        d->setWindowModality(Qt::ApplicationModal);
        d->show();
        pump(100);
    }
    Plugin p;
    p.load(dll);
    warning();
    pump(300);
    CHECK(usable(findVisible(QStringLiteral("gfWarnPopup"))), "blocked by the inner dialog");
    closeDialog(&inner);
    pump(300);
    CHECK(usable(findVisible(QStringLiteral("gfWarnPopup"))), "blocked by the Options after the inner dialog was closed");
    findVisible(QStringLiteral("gfWarnPopup"))->close();
    closeDialog(&options);
    pump(300);
    CHECK(!findVisible(QStringLiteral("gfWarnPopup")), "a warning that the user has closed is back");
    p.unload();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: gf_harness <groupfinder.dll> <mode> <outdir>\n");
        return 2;
    }
    if (!strcmp(argv[2], "focus") || !strcmp(argv[2], "retrystop") || !strcmp(argv[2], "retrybusy") || !strcmp(argv[2], "owndialogs") ||
        !strcmp(argv[2], "warnblocked")) {
        // Keyboard focus only exists with real windows, and QMessageBox (Remove) crashes on the offscreen platform.
        // They get a desktop of their own, so nothing appears on the user's screen or takes his keyboard.
        const HDESK desk = CreateDesktopW(QStringLiteral("gf_harness_%1").arg(QLatin1String(argv[2])).toStdWString().c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
        if (!desk || !SetThreadDesktop(desk)) {
            fprintf(stderr, "no desktop of its own: error %lu\n", GetLastError());
            return 2;
        }
        qputenv("QT_QPA_PLATFORM", "windows");
    }
    QApplication app(argc, argv);
    const QString dll  = QString::fromLocal8Bit(argv[1]);
    const QString mode = QString::fromLocal8Bit(argv[2]);
    const QString out  = QString::fromLocal8Bit(argv[3]);
    QDir().mkpath(out);
    g_log.setFileName(QDir(out).filePath(QStringLiteral("harness-%1.log").arg(mode)));
    g_log.open(QIODevice::WriteOnly | QIODevice::Truncate);
    qInstallMessageHandler(qtMessages);

    QTemporaryDir cfg;
    configDir = QDir::toNativeSeparators(cfg.path()).toUtf8();
    QApplication::setQuitOnLastWindowClosed(true);  // TS3 may run like this, e.g. while minimized to the tray
    QObject::connect(&app, &QGuiApplication::lastWindowClosed, [] { g_lastWindowClosed = true; });

    // Run inside app.exec() like a real application: some Qt behaviour (e.g. lastWindowClosed) only
    // happens while the event loop is running.
    QTimer::singleShot(0, [&] {
        if (mode == QLatin1String("lifecycle"))
            modeLifecycle(dll);
        else if (mode == QLatin1String("execute"))
            modeExecute(dll);
        else if (mode == QLatin1String("screenshots"))
            modeScreenshots(dll, out);
        else if (mode == QLatin1String("warn"))
            modeWarn(dll);
        else if (mode == QLatin1String("thread"))
            modeThread(dll);
        else if (mode == QLatin1String("edit"))
            modeEdit(dll);
        else if (mode == QLatin1String("weekday"))
            modeWeekday(dll);
        else if (mode == QLatin1String("modal"))
            modeModal(dll);
        else if (mode == QLatin1String("alarm"))
            modeAlarm(dll);
        else if (mode == QLatin1String("query"))
            modeQuery(dll, out);
        else if (mode == QLatin1String("limits"))
            modeLimits(dll);
        else if (mode == QLatin1String("unicode"))
            modeUnicode(dll);
        else if (mode == QLatin1String("numeric"))
            modeNumeric(dll);
        else if (mode == QLatin1String("midsession"))
            modeMidSession(dll);
        else if (mode == QLatin1String("match"))
            modeMatch(dll);
        else if (mode == QLatin1String("matchwindows"))
            modeMatchWindows(dll, out);
        else if (mode == QLatin1String("missing"))
            modeMissing(dll);
        else if (mode == QLatin1String("switch"))
            modeSwitch(dll);
        else if (mode == QLatin1String("servers"))
            modeServers(dll);
        else if (mode == QLatin1String("subscribe"))
            modeSubscribe(dll, out);
        else if (mode == QLatin1String("sound"))
            modeSound(dll);
        else if (mode == QLatin1String("drafts"))
            modeDrafts(dll);
        else if (mode == QLatin1String("serverid"))
            modeServerId(dll);
        else if (mode == QLatin1String("grouplist"))
            modeGroupList(dll, out);
        else if (mode == QLatin1String("joinuser"))
            modeJoinUser(dll, out);
        else if (mode == QLatin1String("help"))
            modeHelp(dll);
        else if (mode == QLatin1String("unsaved"))
            modeUnsaved(dll);
        else if (mode == QLatin1String("unload"))
            modeUnload(dll);
        else if (mode == QLatin1String("password"))
            modePassword(dll);
        else if (mode == QLatin1String("name"))
            modeName(dll);
        else if (mode == QLatin1String("server"))
            modeServer(dll);
        else if (mode == QLatin1String("connect"))
            modeConnect(dll);
        else if (mode == QLatin1String("retry"))
            modeRetry(dll);
        else if (mode == QLatin1String("retrystop"))
            modeRetryStopped(dll, true);
        else if (mode == QLatin1String("retrybusy"))
            modeRetryStopped(dll, false);
        else if (mode == QLatin1String("retryjoin"))
            modeRetryJoin(dll);
        else if (mode == QLatin1String("joinonce"))
            modeJoinOnce(dll);
        else if (mode == QLatin1String("early"))
            modeEarly(dll);
        else if (mode == QLatin1String("skip"))
            modeSkip(dll, out);
        else if (mode == QLatin1String("skipkept"))
            modeSkipKept(dll);
        else if (mode == QLatin1String("skipdialog"))
            modeSkipDialog(dll);
        else if (mode == QLatin1String("clients"))
            modeClients(dll);
        else if (mode == QLatin1String("late"))
            modeLate(dll);
        else if (mode == QLatin1String("renew"))
            modeRenew(dll);
        else if (mode == QLatin1String("monthly"))
            modeMonthly(dll, out);
        else if (mode == QLatin1String("tabs"))
            modeTabs(dll);
        else if (mode == QLatin1String("focus"))
            modeFocus(dll);
        else if (mode == QLatin1String("silent"))
            modeSilent(dll);
        else if (mode == QLatin1String("silenttab"))
            modeSilentTab(dll);
        else if (mode == QLatin1String("twoservers"))
            modeTwoServers(dll);
        else if (mode == QLatin1String("lostmove"))
            modeLostMove(dll);
        else if (mode == QLatin1String("lostcancel"))
            modeLostCancel(dll);
        else if (mode == QLatin1String("lostjoin"))
            modeLostJoin(dll);
        else if (mode == QLatin1String("editkept"))
            modeEditKept(dll);
        else if (mode == QLatin1String("sameserver"))
            modeSameServer(dll);
        else if (mode == QLatin1String("sametab"))
            modeSameTab(dll);
        else if (mode == QLatin1String("locked"))
            modeLocked(dll, out);
        else if (mode == QLatin1String("twotabs"))
            modeTwoTabs(dll);
        else if (mode == QLatin1String("alarmlocked"))
            modeAlarmLocked(dll, out);
        else if (mode == QLatin1String("manytabs"))
            modeManyTabs(dll);
        else if (mode == QLatin1String("crowded"))
            modeCrowded(dll, out);
        else if (mode == QLatin1String("earlylist"))
            modeEarlyList(dll);
        else if (mode == QLatin1String("owndialogs"))
            modeOwnDialogs(dll);
        else if (mode == QLatin1String("warnblocked"))
            modeWarnBlocked(dll);
        else if (mode == QLatin1String("markup"))
            modeMarkup(dll, out);
        else
            fail(QStringLiteral("unknown mode ") + mode);

        CHECK(!g_lastWindowClosed, "closing a plugin window emitted lastWindowClosed (would quit TeamSpeak when it is in the tray)");
        logLine(QStringLiteral("HARNESS OK ") + mode);
        QCoreApplication::exit(0);
    });
    app.exec();
    return 0;
}
