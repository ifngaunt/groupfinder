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
#include <QComboBox>
#include <QDateEdit>
#include <QDialog>
#include <QSettings>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QTableWidget>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QFile>
#include <QKeyEvent>
#include <QLabel>
#include <QTemporaryDir>
#include <QTimeZone>
#include <QThread>
#include <QTimer>
#include <QWidget>
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "meetings/meeting.h"
#include "teamspeak/public_definitions.h"
#include "teamspeak/public_errors.h"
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
const QVector<QPair<uint64, QString>> kGroups = {
    {6, QStringLiteral("Guest")}, {62, QStringLiteral("Head Administrator")}, {9, QStringLiteral("Admin")}, {10, QStringLiteral("Admin")}};
const FakeClient* client(anyID clid)
{
    if (g_extraClient.clid && g_extraClient.clid == clid)
        return &g_extraClient;
    for (const auto& c : kClients)
        if (c.clid == clid)
            return &c;
    return nullptr;
}
// Plugin callbacks the fake client calls back into asynchronously (set while a plugin is loaded).
void (*g_onGroup)(uint64, uint64, const char*, int, int, int) = nullptr;
void (*g_onGroupsDone)(uint64)                                = nullptr;
int  groupListRequests                                        = 0;
QVector<QPair<uint64, QString>> g_extraGroups;  // extra server groups for a single mode
QString lastSound;

QVector<FakeServer> servers;
QVector<Move>       moves;
QVector<Connect>    connects;
QStringList         prints;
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
const FakeChannel* channel(uint64 id)
{
    for (const auto& c : kChannels)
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
QString pathOf(uint64 id)
{
    QStringList parts;
    for (const FakeChannel* c = channel(id); c; c = c->parent ? channel(c->parent) : nullptr)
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
    if (!connected(schid))
        return ERROR_not_connected;
    const FakeServer* s = server(schid);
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
    copyOut(password, maxLen, QString());
    return 0;
}
unsigned int f_getClientSelfVariableAsString(uint64 schid, size_t flag, char** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    *r = dup(flag == CLIENT_NICKNAME ? QStringLiteral("Dave") : QString());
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
    *r = c->channel;
    return ERROR_ok;
}
unsigned int f_getChannelList(uint64 schid, uint64** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    *r = static_cast<uint64*>(malloc(sizeof(uint64) * size_t(kChannels.size() + 1)));
    for (int i = 0; i < kChannels.size(); ++i)
        (*r)[i] = kChannels[i].id;
    (*r)[kChannels.size()] = 0;
    return ERROR_ok;
}
unsigned int f_getChannelVariableAsString(uint64 schid, uint64 id, size_t flag, char** r)
{
    const FakeChannel* c = channel(id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = dup(flag == CHANNEL_NAME ? c->name : QString());
    return ERROR_ok;
}
unsigned int f_getChannelVariableAsUInt64(uint64 schid, uint64 id, size_t flag, uint64* r)
{
    const FakeChannel* c = channel(id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = flag == CHANNEL_ORDER ? c->order : 0;
    return ERROR_ok;
}
unsigned int f_getParentChannelOfChannel(uint64 schid, uint64 id, uint64* r)
{
    const FakeChannel* c = channel(id);
    if (!connected(schid) || !c)
        return ERROR_channel_invalid_id;
    *r = c->parent;
    return ERROR_ok;
}
unsigned int f_getChannelConnectInfo(uint64 schid, uint64 id, char* path, char* password, size_t maxLen)
{
    if (!connected(schid) || !channel(id))
        return 1;
    copyOut(path, maxLen, pathOf(id));
    copyOut(password, maxLen, QString());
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
        for (const auto& c : kChannels)
            if (c.parent == parent && c.name == QString::fromUtf8(names[i]))
                found = c.id;
        if (!found)
            return ERROR_channel_invalid_id;
        parent = found;
    }
    *r = parent;
    return ERROR_ok;
}
unsigned int f_requestClientMove(uint64 schid, anyID clid, uint64 ch, const char* pw, const char*)
{
    moves << Move{schid, clid, ch, QString::fromUtf8(pw ? pw : "")};
    if (FakeServer* s = server(schid))
        s->selfChannel = ch;
    logLine(QStringLiteral("[ts3] move schid=%1 clid=%2 channel=%3").arg(schid).arg(clid).arg(ch));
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
    const QString addr = QString::fromUtf8(address);
    servers << FakeServer{id, STATUS_CONNECTING, QString::fromUtf8(label), QStringLiteral("UID1"), addr.section(QLatin1Char(':'), 0, 0),
                          static_cast<unsigned short>(addr.section(QLatin1Char(':'), 1).toUInt()), 10};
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
    logLine(QStringLiteral("[ts3 tab %1] %2").arg(schid).arg(QString::fromUtf8(m)));
}
void f_printMessageToCurrentTab(const char* m)
{
    prints << QString::fromUtf8(m);
    logLine(QStringLiteral("[ts3 current tab] ") + QString::fromUtf8(m));
}
unsigned int f_playWaveFile(uint64, const char* path)
{
    ++sounds;
    lastSound = QString::fromUtf8(path);
    logLine(QStringLiteral("[ts3] playWaveFile ") + QString::fromUtf8(path));
    return ERROR_ok;
}
unsigned int f_requestServerGroupList(uint64 schid, const char*)
{
    ++groupListRequests;
    // Like TS3: the list arrives later, one onServerGroupListEvent per group, then ...FinishedEvent.
    // May be called from any thread (e.g. a connect callback), so schedule the reply on the main thread.
    QMetaObject::invokeMethod(qApp, [schid] {
        QTimer::singleShot(10, [schid] {
            if (!g_onGroup || !g_onGroupsDone || !connected(schid))
                return;
            for (const auto& g : kGroups + g_extraGroups)
                g_onGroup(schid, g.first, g.second.toUtf8().constData(), 1, 0, 1);
            g_onGroupsDone(schid);
        });
    }, Qt::QueuedConnection);
    return ERROR_ok;
}
unsigned int f_getClientList(uint64 schid, anyID** r)
{
    if (!connected(schid))
        return ERROR_not_connected;
    *r = static_cast<anyID*>(malloc(sizeof(anyID) * size_t(kClients.size() + 2)));
    for (int i = 0; i < kClients.size(); ++i)
        (*r)[i] = kClients[i].clid;
    (*r)[kClients.size()]     = g_extraClient.clid;  // 0 ends the list
    (*r)[kClients.size() + 1] = 0;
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

TS3Functions fakeFunctions()
{
    TS3Functions f{};
    f.freeMemory                    = f_freeMemory;
    f.logMessage                    = f_logMessage;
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
        sym<RegId>("ts3plugin_registerPluginID")("harness.plugin.id");
        pump(300);
    }
    void hotkey(const char* keyword) { sym<OnHotkey>("ts3plugin_onHotkeyEvent")(keyword); }
    void unload()
    {
        g_onGroup      = nullptr;
        g_onGroupsDone = nullptr;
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
    sounds            = 0;
    lastSound.clear();
    groupListRequests = 0;
    g_extraGroups.clear();
    g_extraClient     = FakeClient{};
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
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("[Alarm] ENABLED")), "gf_alarm_toggle did not enable the alarm");
    prints.clear();
    p.hotkey("gf_find_alarm");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("No criteria")), "gf_find_alarm without criteria gave no hint");

    CHECK(p.sym<ProcCmd>("ts3plugin_processCommand")(1, "help") == 0, "processCommand(help) not handled");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Usage: /findgroup")), "help text not printed");
    prints.clear();
    CHECK(p.sym<ProcCmd>("ts3plugin_processCommand")(1, "") == 0, "processCommand without arguments not handled");
    CHECK(prints.join(QLatin1Char('\n')).contains(QLatin1String("Usage: /findgroup")), "bare /findgroup printed no usage");

    p.sym<Configure>("ts3plugin_configure")(nullptr, nullptr);
    pump(500);
    CHECK(findVisible(QStringLiteral("gfSchedulerWindow")), "scheduler window not shown by ts3plugin_configure");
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
        onMenu(1, PLUGIN_MENU_TYPE_CHANNEL, 1004, 12);
        onConnect(1, STATUS_CONNECTION_ESTABLISHED, 0);
        errorResult = onError(1, "some error", 1, "not-ours", "");
    });
    worker.join();
    pump(600);
    CHECK(findVisible(QStringLiteral("gfSchedulerWindow")), "scheduler not shown after hotkey from worker thread");
    CHECK(findVisible(QStringLiteral("gfMeetingDialog")), "dialog not shown after channel menu from worker thread");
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
    {
        QFile f(QDir(QString::fromUtf8(configDir)).filePath(QStringLiteral("Test Server_alarm.cfg")));
        CHECK(f.open(QIODevice::WriteOnly), "cannot write alarm cfg");
        f.write(QStringLiteral("enabled=1\nquery=62\nsound=%1\n").arg(wav).toUtf8());
    }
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
    CHECK(QFile::exists(profile + QStringLiteral("/Test Server_alarm.cfg")), "alarm not saved in a non-ASCII config folder");
    QString status = run({QStringLiteral("alarm status")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 62")), "alarm lost after a restart: " + status);

    // Up to 1.4.1 the file name of a server with a non-ASCII name was read in the ANSI code page: still loaded,
    // and saved under the right name from then on.
    configDir       = asciiDir;
    servers[0].name = QStringLiteral("Jörgs Server");
    {
        FILE* f = fopen((asciiDir + "/" + servers[0].name.toUtf8() + "_alarm.cfg").constData(), "w");
        CHECK(f, "cannot write the old alarm cfg");
        fputs("enabled=1\nquery=13\nsound=\n", f);
        fclose(f);
    }
    status = run({QStringLiteral("alarm status"), QStringLiteral("alarm set 62")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 13")), "alarm file of an older version not loaded: " + status);
    CHECK(QFile::exists(QDir(QString::fromUtf8(asciiDir)).filePath(QStringLiteral("Jörgs Server_alarm.cfg"))), "alarm not saved under the server's name");
    status = run({QStringLiteral("alarm status")});
    CHECK(status.contains(QLatin1String("[Alarm] ENABLED  query: 62")), "old alarm file used instead of the new one: " + status);

    // Settings that cannot be written are reported.
    configDir = QDir::toNativeSeparators(dir + QStringLiteral("/missing")).toUtf8();
    status    = run({QStringLiteral("alarm on")});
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

void modeUnload(const QString& dll)
{
    // Qt's style keeps the last item it drew. If the plugin drew it, its text must not live in the unloaded DLL:
    // the next list that the application paints compares against it.
    gf::Meeting off  = fixture(QStringLiteral("off"), QStringLiteral("Off"), QStringLiteral("Lobby"), 10);
    off.enabled      = false;  // "Next start" is a fixed text: "off"
    gf::Meeting done = fixture(QStringLiteral("done"), QStringLiteral("Done"), QStringLiteral("Lobby"), 10);
    done.schedule.repeat = gf::Repeat::Once;  // in the past: "—"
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

} // namespace

int main(int argc, char** argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: gf_harness <groupfinder.dll> <mode> <outdir>\n");
        return 2;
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
        else if (mode == QLatin1String("unload"))
            modeUnload(dll);
        else
            fail(QStringLiteral("unknown mode ") + mode);

        CHECK(!g_lastWindowClosed, "closing a plugin window emitted lastWindowClosed (would quit TeamSpeak when it is in the tray)");
        logLine(QStringLiteral("HARNESS OK ") + mode);
        QCoreApplication::exit(0);
    });
    app.exec();
    return 0;
}
