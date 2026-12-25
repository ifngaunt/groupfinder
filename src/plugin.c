/*
 * TeamSpeak 3 Group Finder plugin (cleaned) + Connect-Alarm via Menus & Persistence
 *
 * Based on the TeamSpeak 3 client plugin SDK demo, Copyright (c) TeamSpeak Systems GmbH
 *
 * Alarm configuration uses the same token syntax and matching logic as /findgroup:
 *   - Tokens may be server-group IDs or names (names can be quoted; a quoted number is a name first)
 *   - AND across tokens, OR across IDs that match a single name token
 *   - /findgroup alarm set "Head Administrator" "Guest"  -> both groups required
 *   - /findgroup alarm set 62 13                          -> both IDs required
 */

#if defined(WIN32) || defined(__WIN32__) || defined(_WIN32)
  #if defined(_MSC_VER)
    #pragma warning(disable : 4100)
  #endif
  #include <windows.h>
#endif

#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "teamspeak/public_definitions.h"
#include "teamspeak/public_errors.h"
#include "teamspeak/public_errors_rare.h"
#include "teamspeak/public_rare_definitions.h"
#include "ts3_functions.h"

#include "gf_alarm.h"
#include "gf_meetings.h"
#include "gf_query.h"
#include "plugin.h"

/* ------------------------------ Small utilities ------------------------------ */
#ifdef _WIN32
/* Truncate, never abort: strcpy_s/sprintf_s call the CRT invalid-parameter handler on overflow, which
 * terminates TeamSpeak. (MSVC 2015+ snprintf is the standard, truncating one — no sprintf_s mapping.) */
#define _strcpy(dest, destSize, src) strncpy_s(dest, destSize, src, _TRUNCATE)
#else
#define _strcpy(dest, destSize, src)                \
    {                                              \
        strncpy(dest, src, destSize - 1);          \
        (dest)[destSize - 1] = '\0';               \
    }
#endif

#define PLUGIN_API_VERSION 26
#define PATH_BUFSIZE 512

static struct TS3Functions ts3Functions;
static char* pluginID = NULL; /* set by ts3plugin_registerPluginID() */

/* ------------------------------ Group cache ------------------------------ */
#define MAX_GROUPS 256

typedef struct {
    uint64 id;
    char   name[128];
} GroupEntry;

typedef struct {
    uint64 schid;
    GroupEntry items[MAX_GROUPS];
    size_t count;
    int ready;
} GroupCache;

/* One cache per server tab: alarms and /findgroup name lookups on every tab need their own server's groups. */
#define MAX_CACHED_SERVERS 8
static GroupCache g_caches[MAX_CACHED_SERVERS];

static GroupCache* cache_for(uint64 schid) {
    for (int i = 0; i < MAX_CACHED_SERVERS; ++i)
        if (g_caches[i].schid == schid) return &g_caches[i];
    return NULL;
}

/* Start an empty cache for schid (reusing its slot, a free one, or the first one if all are taken). */
static GroupCache* cache_reset(uint64 schid) {
    GroupCache* c = cache_for(schid);
    for (int i = 0; !c && i < MAX_CACHED_SERVERS; ++i)
        if (g_caches[i].schid == 0) c = &g_caches[i];
    if (!c) c = &g_caches[0];
    c->schid = schid; c->count = 0; c->ready = 0;
    return c;
}

static void cache_forget(uint64 schid) {
    GroupCache* c = cache_for(schid);
    if (c) c->schid = 0;
}

/* Groups also arrive when someone else (e.g. the Find Users window) requests the list. */
static void cache_add(uint64 schid, uint64 sgid, const char* name) {
    GroupCache* c = cache_for(schid);
    if (!c) c = cache_reset(schid);
    for (size_t i = 0; i < c->count; ++i)
        if (c->items[i].id == sgid) { /* refresh renamed groups */
            _strcpy(c->items[i].name, sizeof(c->items[i].name), name ? name : "");
            return;
        }
    if (c->count >= MAX_GROUPS) return;
    c->items[c->count].id = sgid;
    _strcpy(c->items[c->count].name, sizeof(c->items[c->count].name), name ? name : "");
    c->count++;
}

/* The cache for schid if its group list has fully arrived, else NULL. */
static const GroupCache* ready_cache(uint64 schid) {
    const GroupCache* c = cache_for(schid);
    return (c && c->ready) ? c : NULL;
}

/* Ask TS3 for schid's group list; it arrives through ts3plugin_onServerGroupList*Event. */
static void request_groups(uint64 schid) {
    if (!cache_for(schid)) cache_reset(schid);
    ts3Functions.requestServerGroupList(schid, NULL);
}

static const char* resolve_group_name_by_id(uint64 schid, uint64 sgid) {
    const GroupCache* c = ready_cache(schid);
    if (!c) return NULL;
    for (size_t i = 0; i < c->count; ++i)
        if (c->items[i].id == sgid) return c->items[i].name;
    return NULL;
}

/* case-insensitive strcmp */
static int icmp(const char* a, const char* b) {
    while (*a && *b) {
        int da = tolower((unsigned char)*a++), db = tolower((unsigned char)*b++);
        if (da != db) return da - db;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

/* true if CSV of ints contains wanted id */
static int csv_contains_id(const char* csv, uint64 wanted) {
    const char* p = csv;
    while (*p) {
        char* end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p) break;
        if ((uint64)v == wanted) return 1;
        p = (*end == ',') ? end + 1 : end;
    }
    return 0;
}

/* ------------------------------ Matching logic ------------------------------ */
typedef struct {
    const char* name;
    uint64 ids[16];
    int m;
} GroupSet;

static int client_matches_sets(const char* csv, const GroupSet* sets, int sN) {
    for (int s = 0; s < sN; ++s) {
        int ok = 0;
        for (int j = 0; j < sets[s].m; ++j)
            if (csv_contains_id(csv, sets[s].ids[j])) { ok = 1; break; }
        if (!ok) return 0;
    }
    return 1;
}

/* split a string into argv respecting double quotes. Returns argc. quoted[i] tells whether argv[i] was quoted.
 * Allocates argv+strings+quoted; caller frees with free_args. */
static int split_quoted_args(const char* s, char*** outv, char** outquoted) {
    char**  argv = NULL; char* quoted = NULL; size_t cap = 0, argc = 0; const char* p = s;
    while (*p == ' ') ++p;
    while (*p) {
        if (argc == cap) {
            size_t ncap = cap ? cap * 2 : 4;
            char** n = (char**)realloc(argv, ncap * sizeof(char*));
            if (!n) break;
            argv = n;
            char* q = (char*)realloc(quoted, ncap);
            if (!q) break;
            quoted = q;
            cap = ncap;
        }
        char buf[256]; size_t bi = 0; const char is_quoted = (*p == '"');
        if (*p == '"') {
            ++p;
            while (*p && *p != '"' && bi + 1 < sizeof(buf)) buf[bi++] = *p++;
            if (*p == '"') ++p;
        } else {
            while (*p && *p != ' ' && bi + 1 < sizeof(buf)) buf[bi++] = *p++;
        }
        buf[bi] = '\0';
        if (bi) {
            argv[argc] = (char*)malloc(bi + 1);
            if (!argv[argc]) break;
            memcpy(argv[argc], buf, bi + 1);
            quoted[argc] = is_quoted;
            ++argc;
        }
        while (*p == ' ') ++p;
    }
    *outv = argv;
    *outquoted = quoted;
    return (int)argc;
}

static void free_args(char** argv, char* quoted, int argc) {
    for (int i = 0; i < argc; ++i) free(argv[i]);
    free(argv);
    free(quoted);
}

/* Is this token a group ID? A quoted number is a name first: it counts as an ID only once the group list is
 * there and has no group of that name. */
static int token_is_id(uint64 schid, const char* tok, int quoted, uint64* id) {
    char* endp = NULL; long v = strtol(tok, &endp, 10);
    if (!endp || *endp != '\0' || v <= 0) return 0;
    if (quoted) {
        const GroupCache* gc = ready_cache(schid);
        if (!gc) return 0;
        for (size_t k = 0; k < gc->count; ++k)
            if (strcmp(gc->items[k].name, tok) == 0) return 0;
    }
    *id = (uint64)v;
    return 1;
}

/* Build GroupSet[] from tokens using the same logic as /findgroup */
static int build_groupsets_from_tokens(uint64 schid, char** tokens, const char* quoted, int tokc, GroupSet* sets_out, int max_sets) {
    int sN = 0;
    for (int i = 0; i < tokc && sN < max_sets; ++i) {
        const char* tok = tokens[i];
        if (!tok || !*tok) continue;
        GroupSet gs; memset(&gs, 0, sizeof(gs));
        uint64 id = 0;
        if (token_is_id(schid, tok, quoted[i], &id)) {
            gs.ids[gs.m++] = id;
            const char* nm = resolve_group_name_by_id(schid, id);
            gs.name = nm ? nm : tok;
        } else {
            const GroupCache* gc = ready_cache(schid);
            if (!gc) return -1;
            int added_exact = 0;
            for (size_t k=0; k<gc->count && gs.m<16; ++k)
                if (strcmp(gc->items[k].name, tok) == 0)
                    gs.ids[gs.m++] = gc->items[k].id, added_exact = 1;
            if (!added_exact)
                for (size_t k=0; k<gc->count && gs.m<16; ++k)
                    if (icmp(gc->items[k].name, tok) == 0)
                        gs.ids[gs.m++] = gc->items[k].id;
            if (gs.m == 0) return -2;
            gs.name = tok;
        }
        sets_out[sN++] = gs;
    }
    return sN;
}

/* ------------------------------ Alarm state + persistence ------------------------------ */
/* One alarm config per server tab (schid), loaded from "<configPath>/<serverName>_alarm.cfg" on connect.
 * Accessed from TS3's callback threads and from the Qt alarm window, so every access goes through
 * alarm_get()/alarm_put() which copy under g_alarm_lock; file I/O and TS3 calls happen outside the lock. */
#define MAX_ALARM_SLOTS 16

typedef struct {
    uint64        schid; /* 0 = free */
    GfAlarmConfig cfg;
} AlarmSlot;

static AlarmSlot g_alarms[MAX_ALARM_SLOTS];
static SRWLOCK   g_alarm_lock = SRWLOCK_INIT;
static char      g_default_wav[PATH_BUFSIZE] = {0};

/* Make "<configPath>/<serverName>_alarm.cfg" (serverName sanitized) */
static void sanitize_filename(char* s) {
    /* replace characters that are illegal/problematic on Windows and most filesystems */
    for (char* p = s; *p; ++p) {
        switch (*p) {
            case '\\': case '/': case ':': case '*': case '?':
            case '"':  case '<': case '>': case '|': case '\r':
            case '\n': case '\t':
                *p = '_';
                break;
            default: break;
        }
    }
}

static void make_cfg_path_for_server(uint64 schid, char* out, size_t outsz) {
    char cfgDir[PATH_BUFSIZE] = {0};
    ts3Functions.getConfigPath(cfgDir, PATH_BUFSIZE);

    /* ask TS3 to refresh, then read the server name */
    ts3Functions.requestServerVariables(schid);

    char* sname = NULL;
    if (ts3Functions.getServerVariableAsString(schid, VIRTUALSERVER_NAME, &sname) == ERROR_ok && sname && *sname) {
        char nameBuf[PATH_BUFSIZE];
        _strcpy(nameBuf, sizeof(nameBuf), sname);
        ts3Functions.freeMemory(sname);
        sanitize_filename(nameBuf);
        snprintf(out, outsz, "%s/%s_alarm.cfg", cfgDir, nameBuf);
    } else {
        /* fallback if name unavailable */
        snprintf(out, outsz, "%s/groupfinder_alarm.cfg", cfgDir);
    }
}

/* Copy the value after "key=" (line ending stripped) into dst. */
static void copy_cfg_value(const char* value, char* dst, size_t dstsz) {
    size_t L = strlen(value);
    while (L && (value[L - 1] == '\n' || value[L - 1] == '\r')) --L;
    if (L >= dstsz) L = dstsz - 1;
    memcpy(dst, value, L);
    dst[L] = '\0';
}

/* fopen for a UTF-8 path (narrow fopen would read it in the ANSI code page) */
static FILE* utf8_fopen(const char* path, const wchar_t* mode) {
    wchar_t wide[PATH_BUFSIZE];
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, PATH_BUFSIZE)) return NULL;
    return _wfopen(wide, mode);
}

static void alarm_read_file(uint64 schid, GfAlarmConfig* cfg) {
    char path[PATH_BUFSIZE] = {0};
    char line[PATH_BUFSIZE + 32];
    FILE* f;
    memset(cfg, 0, sizeof(*cfg));
    make_cfg_path_for_server(schid, path, sizeof(path));
    f = utf8_fopen(path, L"r");
    if (!f) f = fopen(path, "r"); /* where versions before 1.4.2 saved non-ASCII names */
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "enabled=", 8)) {
            int v = 0; sscanf(line + 8, "%d", &v); cfg->enabled = v ? 1 : 0;
        } else if (!strncmp(line, "query=", 6)) {
            copy_cfg_value(line + 6, cfg->query, sizeof(cfg->query));
        } else if (!strncmp(line, "sound=", 6)) {
            copy_cfg_value(line + 6, cfg->sound, sizeof(cfg->sound));
        }
    }
    fclose(f);
}

/* Print to schid's tab (or the current tab when schid is 0). */
static void print_to(uint64 schid, const char* msg) {
    if (schid) ts3Functions.printMessage(schid, msg, PLUGIN_MESSAGE_TARGET_SERVER);
    else ts3Functions.printMessageToCurrentTab(msg);
}

static void alarm_write_file(uint64 schid, const GfAlarmConfig* cfg) {
    char path[PATH_BUFSIZE] = {0};
    FILE* f;
    int ok = 0;
    make_cfg_path_for_server(schid, path, sizeof(path));
    f = utf8_fopen(path, L"w");
    if (f) {
        ok = fprintf(f, "enabled=%d\nquery=%s\nsound=%s\n", cfg->enabled ? 1 : 0, cfg->query, cfg->sound) >= 0;
        if (fclose(f) != 0) ok = 0;
    }
    if (!ok) {
        char msg[PATH_BUFSIZE + 96];
        snprintf(msg, sizeof(msg), "[Alarm] Could not save the settings, they will be lost when you disconnect. File: %s", path);
        print_to(schid, msg);
    }
}

/* Store cfg for schid in memory (taking a free slot, or the oldest one if all are used). Caller holds the lock. */
static void alarm_store_locked(uint64 schid, const GfAlarmConfig* cfg) {
    int free_slot = -1;
    for (int i = 0; i < MAX_ALARM_SLOTS; ++i) {
        if (g_alarms[i].schid == schid) { g_alarms[i].cfg = *cfg; return; }
        if (g_alarms[i].schid == 0 && free_slot < 0) free_slot = i;
    }
    if (free_slot < 0) free_slot = 0;
    g_alarms[free_slot].schid = schid;
    g_alarms[free_slot].cfg   = *cfg;
}

/* (Re)load schid's alarm from its file into memory. */
static void alarm_load_for_server(uint64 schid) {
    GfAlarmConfig cfg;
    alarm_read_file(schid, &cfg);
    AcquireSRWLockExclusive(&g_alarm_lock);
    alarm_store_locked(schid, &cfg);
    ReleaseSRWLockExclusive(&g_alarm_lock);
}

static void alarm_forget_server(uint64 schid) {
    AcquireSRWLockExclusive(&g_alarm_lock);
    for (int i = 0; i < MAX_ALARM_SLOTS; ++i)
        if (g_alarms[i].schid == schid) g_alarms[i].schid = 0;
    ReleaseSRWLockExclusive(&g_alarm_lock);
}

/* Copy of schid's alarm; loads it from disk the first time a tab is asked for. */
static void alarm_get(uint64 schid, GfAlarmConfig* out) {
    int found = 0;
    AcquireSRWLockShared(&g_alarm_lock);
    for (int i = 0; i < MAX_ALARM_SLOTS; ++i)
        if (g_alarms[i].schid == schid) { *out = g_alarms[i].cfg; found = 1; break; }
    ReleaseSRWLockShared(&g_alarm_lock);
    if (!found) {
        alarm_load_for_server(schid);
        AcquireSRWLockShared(&g_alarm_lock);
        memset(out, 0, sizeof(*out));
        for (int i = 0; i < MAX_ALARM_SLOTS; ++i)
            if (g_alarms[i].schid == schid) { *out = g_alarms[i].cfg; break; }
        ReleaseSRWLockShared(&g_alarm_lock);
    }
}

/* Replace schid's alarm and save it to that server's file. */
static void alarm_put(uint64 schid, const GfAlarmConfig* cfg) {
    AcquireSRWLockExclusive(&g_alarm_lock);
    alarm_store_locked(schid, cfg);
    ReleaseSRWLockExclusive(&g_alarm_lock);
    alarm_write_file(schid, cfg);
}

static void alarm_print_status(uint64 schid) {
    GfAlarmConfig cfg;
    char buf[PATH_BUFSIZE + 700];
    alarm_get(schid, &cfg);
    snprintf(buf, sizeof(buf), "[Alarm] %s  query: %s%s%s",
             cfg.enabled ? "ENABLED" : "DISABLED",
             cfg.query[0] ? cfg.query : "<not set>",
             cfg.sound[0] ? "  sound: " : "", cfg.sound);
    print_to(schid, buf);
}

static void alarm_toggle(uint64 schid) {
    GfAlarmConfig cfg;
    alarm_get(schid, &cfg);
    cfg.enabled = !cfg.enabled;
    alarm_put(schid, &cfg);
    alarm_print_status(schid);
}

/* Does the UTF-8 path name an existing file? (narrow fopen would read it in the ANSI code page) */
static int utf8_file_exists(const char* path) {
    wchar_t wide[PATH_BUFSIZE];
    DWORD attr;
    if (!path || !path[0] || !MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, PATH_BUFSIZE)) return 0;
    attr = GetFileAttributesW(wide);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

/* Plays `sound` (UTF-8; the plugin's default.wav when empty) on schid. Returns 0 if the file is missing. */
static int alarm_play(uint64 schid, const char* sound) {
    const char* path = (sound && sound[0]) ? sound : g_default_wav;
    if (!utf8_file_exists(path)) return 0;
    ts3Functions.playWaveFile(schid, path);
    return 1;
}

/* ---- C API for the Qt alarm window (src/gf_alarm.h) ---- */
void gf_alarm_get(uint64 schid, GfAlarmConfig* out) { alarm_get(schid, out); }
void gf_alarm_set(uint64 schid, const GfAlarmConfig* cfg) { alarm_put(schid, cfg); alarm_print_status(schid); }
int  gf_alarm_play(uint64 schid, const char* soundPath) { return alarm_play(schid, soundPath); }
const char* gf_alarm_default_sound(void) { return g_default_wav; }

/* ------------------------------ Plugin entry points ------------------------------ */

#ifdef _WIN32
/* Convert wchar_t to UTF-8 (needed because ts3plugin_name returns UTF-8) */
static int wcharToUtf8(const wchar_t* str, char** result) {
    int outlen = WideCharToMultiByte(CP_UTF8, 0, str, -1, 0, 0, 0, 0);
    *result    = (char*)malloc(outlen);
    if (WideCharToMultiByte(CP_UTF8, 0, str, -1, *result, outlen, 0, 0) == 0) {
        *result = NULL;
        return -1;
    }
    return 0;
}
#endif

const char* ts3plugin_name() {
#ifdef _WIN32
    static char* result = NULL;
    if (!result) {
        const wchar_t* name = L"Group Finder Plugin";
        if (wcharToUtf8(name, &result) == -1) result = "Group Finder Plugin";
    }
    return result;
#else
    return "Group Finder Plugin";
#endif
}

#ifndef GF_VERSION
#define GF_VERSION "dev"
#endif
const char* ts3plugin_version() { return GF_VERSION; }
int ts3plugin_apiVersion() { return PLUGIN_API_VERSION; }
const char* ts3plugin_author() { return "PhysicsGaunt"; }
const char* ts3plugin_description() { return "Find users by server group, connect alarm, and a meeting scheduler that moves you into channels at meeting time."; }

void ts3plugin_setFunctionPointers(const struct TS3Functions funcs) { ts3Functions = funcs; }

int ts3plugin_init() {
    /* Paths depending on DLL/plugin location are resolved later in registerPluginID */
    return 0;
}

void ts3plugin_shutdown() {
    gf_query_shutdown();    /* close every plugin window before the DLL unloads */
    gf_meetings_shutdown();
    if (pluginID) { free(pluginID); pluginID = NULL; }
}

/* Releases memory this plugin handed to the client (menus, hotkeys). */
void ts3plugin_freeMemory(void* data) { free(data); }

/* The "Settings" button in TS3's addon list opens the meeting scheduler. */
int ts3plugin_offersConfigure() { return PLUGIN_OFFERS_CONFIGURE_QT_THREAD; }
void ts3plugin_configure(void* handle, void* qParentWidget) {
    (void)handle; (void)qParentWidget;
    gf_meetings_open_scheduler();
}

/* Errors for requests made with our return codes (meeting moves) are reported by the scheduler. */
int ts3plugin_onServerErrorEvent(uint64 schid, const char* errorMessage, unsigned int error, const char* returnCode, const char* extraMessage) {
    (void)extraMessage;
    return gf_meetings_on_server_error(schid, errorMessage, error, returnCode);
}

/* Bindable in TS3: Options -> Hotkeys -> Add -> Plugins -> Group Finder Plugin. */
static const struct { const char* keyword; const char* description; } kHotkeys[] = {
    {"gf_open_finder",   "Open Find Users by Group"},
    {"gf_open_meetings", "Open meeting scheduler"},
    {"gf_join_next",     "Join next meeting now"},
    {"gf_cancel_move",   "Cancel pending meeting move"},
    {"gf_alarm_toggle",  "Toggle connect alarm"},
    {"gf_find_alarm",    "List online users matching alarm criteria"},
};

void ts3plugin_initHotkeys(struct PluginHotkey*** hotkeys) {
    const size_t n = sizeof(kHotkeys) / sizeof(kHotkeys[0]);
    struct PluginHotkey** h = (struct PluginHotkey**)malloc(sizeof(struct PluginHotkey*) * (n + 1));
    for (size_t i = 0; i < n; ++i) {
        h[i] = (struct PluginHotkey*)malloc(sizeof(struct PluginHotkey));
        _strcpy(h[i]->keyword, PLUGIN_HOTKEY_BUFSZ, kHotkeys[i].keyword);
        _strcpy(h[i]->description, PLUGIN_HOTKEY_BUFSZ, kHotkeys[i].description);
    }
    h[n] = NULL;
    *hotkeys = h;
}

void ts3plugin_onHotkeyEvent(const char* keyword) {
    uint64 schid;
    if (!keyword || gf_meetings_handle_hotkey(keyword)) return;
    schid = ts3Functions.getCurrentServerConnectionHandlerID();
    if (strcmp(keyword, "gf_open_finder") == 0) {
        gf_query_open_finder();
    } else if (strcmp(keyword, "gf_alarm_toggle") == 0) {
        alarm_toggle(schid);
    } else if (strcmp(keyword, "gf_find_alarm") == 0) {
        GfAlarmConfig cfg;
        alarm_get(schid, &cfg);
        if (!cfg.query[0])
            print_to(schid, "[Alarm] No criteria set. Use Plugins > Find Users by Group > Set as connect alarm, or /findgroup alarm set <groups...>.");
        else
            ts3plugin_processCommand(schid, cfg.query); /* same output as typing /findgroup <criteria> */
    }
}

void ts3plugin_registerPluginID(const char* id) {
    const size_t sz = strlen(id) + 1;
    pluginID = (char*)malloc(sz);
    _strcpy(pluginID, sz, id);

#if defined(_WIN32)
    /* Derive asset dir from the DLL filename:
       .../TS3Client/plugins/<dllName>.dll  -> assets at .../TS3Client/plugins/<dllName>/sound/default.wav */
    char modPath[PATH_BUFSIZE] = {0};
    wchar_t modPathW[PATH_BUFSIZE] = {0};
    HMODULE hmod = NULL;
    /* Wide API + UTF-8: TS3 (playWaveFile) and the Qt code expect UTF-8, and the plugins folder is under the
     * user profile, which may contain non-ASCII characters (e.g. C:\Users\Jörg). */
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)&ts3plugin_registerPluginID, &hmod)) {
        if (GetModuleFileNameW(hmod, modPathW, PATH_BUFSIZE) &&
            WideCharToMultiByte(CP_UTF8, 0, modPathW, -1, modPath, sizeof(modPath), NULL, NULL)) {
            char* lastSlash = strrchr(modPath, '\\'); if (!lastSlash) lastSlash = strrchr(modPath, '/');
            char dllDir[PATH_BUFSIZE] = {0};
            char dllName[PATH_BUFSIZE] = {0};
            if (lastSlash) {
                *lastSlash = '\0';
                _strcpy(dllDir, sizeof(dllDir), modPath);
                _strcpy(dllName, sizeof(dllName), lastSlash + 1);
            } else {
                _strcpy(dllDir, sizeof(dllDir), ".");
                _strcpy(dllName, sizeof(dllName), modPath);
            }
            char* dot = strrchr(dllName, '.'); if (dot) *dot = '\0';
            char assetDir[PATH_BUFSIZE] = {0};
            snprintf(assetDir, sizeof(assetDir), "%s/%s", dllDir, dllName);
            for (char* p = assetDir; *p; ++p) if (*p == '\\') *p = '/';
            snprintf(g_default_wav, sizeof(g_default_wav), "%s/sound/default.wav", assetDir);
        }
    }
#else
    g_default_wav[0] = '\0';
#endif

    if (!g_default_wav[0]) _strcpy(g_default_wav, sizeof(g_default_wav), "/sound/default.wav");

    {
        char cfgDir[PATH_BUFSIZE] = {0};
        ts3Functions.getConfigPath(cfgDir, PATH_BUFSIZE);
        gf_meetings_init(&ts3Functions, pluginID, cfgDir, g_default_wav);
        gf_query_init(&ts3Functions, pluginID);
    }

    /* Tabs that are already connected (plugin enabled mid-session) get no connect event */
    {
        uint64* ids = NULL;
        if (ts3Functions.getServerConnectionHandlerList(&ids) == ERROR_ok && ids) {
            for (size_t i = 0; ids[i]; ++i) {
                int status = STATUS_DISCONNECTED;
                if (ts3Functions.getConnectionStatus(ids[i], &status) != ERROR_ok || status != STATUS_CONNECTION_ESTABLISHED) continue;
                request_groups(ids[i]);
                alarm_load_for_server(ids[i]);
            }
            ts3Functions.freeMemory(ids);
        }
    }
}

/* Make our "/findgroup" command available */
const char* ts3plugin_commandKeyword() { return "findgroup"; }

/* Load per-server state when connection becomes ready */
void ts3plugin_onConnectStatusChangeEvent(uint64 schid, int newStatus, unsigned int errorNumber) {
    (void)errorNumber;
    gf_meetings_on_connect_status(schid, newStatus);
    gf_query_on_connect_status(schid, newStatus);
    if (newStatus == STATUS_DISCONNECTED) { alarm_forget_server(schid); cache_forget(schid); }
    if (newStatus == STATUS_CONNECTION_ESTABLISHED) {
        cache_reset(schid);
        ts3Functions.requestServerGroupList(schid, NULL);

        /* Load this server's alarm (<server name>_alarm.cfg) */
        alarm_load_for_server(schid);
        GfAlarmConfig cfg;
        alarm_get(schid, &cfg);
        if (cfg.query[0]) alarm_print_status(schid);
    }
}

/* Fill cache as TS3 streams the groups */
void ts3plugin_onServerGroupListEvent(uint64 schid, uint64 serverGroupID, const char* name, int type, int iconID, int saveDB) {
    (void)type; (void)iconID; (void)saveDB;
    cache_add(schid, serverGroupID, name ? name : "");
    gf_query_on_group(schid, serverGroupID, name);
}

/* Mark cache ready */
void ts3plugin_onServerGroupListFinishedEvent(uint64 schid) {
    GroupCache* c = cache_for(schid);
    if (c) c->ready = 1;
    gf_query_on_groups_done(schid);
}

/* ------------------------------ Menu scaffolding ------------------------------ */
enum {
    MENU_ID_GLOBAL_ALARM_TOGGLE   = 1001,
    /* 1002 (alarm settings) retired in 1.4.1: Find Users by Group opens the alarm window */
    MENU_ID_GLOBAL_MEETINGS       = 1003, /* Plugins menu: open the meeting scheduler */
    MENU_ID_CHANNEL_ADD_MEETING   = 1004, /* channel right-click: add a meeting for this channel */
    MENU_ID_GLOBAL_FIND_USERS     = 1005  /* Plugins menu: Find Users by Group window */
};

static struct PluginMenuItem* make_menu_item(enum PluginMenuType type, int id, const char* text) {
    struct PluginMenuItem* item = (struct PluginMenuItem*)malloc(sizeof(struct PluginMenuItem));
    item->type = type;
    item->id   = id;
    _strcpy(item->text, PLUGIN_MENU_BUFSZ, text);
    item->icon[0] = '\0';
    return item;
}

void ts3plugin_initMenus(struct PluginMenuItem*** menuItems, char** menuIcon) {
    const size_t count = 4;
    struct PluginMenuItem** m = (struct PluginMenuItem**)malloc(sizeof(struct PluginMenuItem*) * (count + 1));
    m[0] = make_menu_item(PLUGIN_MENU_TYPE_GLOBAL,  MENU_ID_GLOBAL_FIND_USERS,     "Find Users by Group\u2026");
    m[1] = make_menu_item(PLUGIN_MENU_TYPE_GLOBAL,  MENU_ID_GLOBAL_ALARM_TOGGLE,   "Connect Alarm: Toggle");
    m[2] = make_menu_item(PLUGIN_MENU_TYPE_GLOBAL,  MENU_ID_GLOBAL_MEETINGS,       "Meeting Scheduler\u2026");
    m[3] = make_menu_item(PLUGIN_MENU_TYPE_CHANNEL, MENU_ID_CHANNEL_ADD_MEETING,   "Add meeting here\u2026");
    m[4] = NULL;
    *menuItems = m;
    *menuIcon = NULL;
}

void ts3plugin_onMenuItemEvent(uint64 schid, enum PluginMenuType type, int menuItemID, uint64 selectedItemID) {
    if (type == PLUGIN_MENU_TYPE_CHANNEL) {
        if (menuItemID == MENU_ID_CHANNEL_ADD_MEETING) gf_meetings_add_for_channel(schid, selectedItemID);
        return;
    }
    if (type != PLUGIN_MENU_TYPE_GLOBAL) return;
    switch (menuItemID) {
        case MENU_ID_GLOBAL_MEETINGS:
            gf_meetings_open_scheduler();
            break;
        case MENU_ID_GLOBAL_ALARM_TOGGLE:
            alarm_toggle(schid);
            break;
        case MENU_ID_GLOBAL_FIND_USERS:
            gf_query_open_finder();
            break;
        default: break;
    }
}

/* ------------------------------ Connect detection + alarm ------------------------------ */
void ts3plugin_onClientMoveEvent(uint64 schid, anyID clid, uint64 oldChannelID, uint64 newChannelID, int visibility, const char* moveMessage) {
    GfAlarmConfig cfg;
    (void)visibility; (void)moveMessage;
    if (oldChannelID != 0 || newChannelID == 0) return; /* only initial connect */
    alarm_get(schid, &cfg);                              /* this server's alarm */
    if (!cfg.enabled || !cfg.query[0]) return;

    /* Build GroupSet[] from stored query */
    char** toks = NULL; char* quoted = NULL; int tokc = split_quoted_args(cfg.query, &toks, &quoted);
    if (tokc <= 0) { free_args(toks, quoted, tokc); return; }

    GroupSet sets[32]; int sN = build_groupsets_from_tokens(schid, toks, quoted, tokc, sets, 32);
    free_args(toks, quoted, tokc);
    if (sN == -1 && !cache_for(schid)) request_groups(schid); /* never requested: ready for the next join */
    if (sN < 0) return;

    char* sgroups = NULL;
    if (ts3Functions.getClientVariableAsString(schid, clid, CLIENT_SERVERGROUPS, &sgroups) != ERROR_ok || !sgroups) return;
    int hit = client_matches_sets(sgroups, sets, sN);
    ts3Functions.freeMemory(sgroups);
    if (!hit) return;

    /* Print clickable client link in this server's tab */
    {
        char* uid  = NULL;
        char* nick = NULL;
        if (ts3Functions.getClientVariableAsString(schid, clid, CLIENT_UNIQUE_IDENTIFIER, &uid)  == ERROR_ok &&
            ts3Functions.getClientVariableAsString(schid, clid, CLIENT_NICKNAME,          &nick) == ERROR_ok) {
            char line[512];
            snprintf(line, sizeof(line),
                    "[Alarm] Match: [URL=client://%u/%s]%s[/URL] — playing sound...",
                    (unsigned)clid, uid, nick);
            print_to(schid, line);
        } else {
            print_to(schid, "[Alarm] Match detected, playing sound...");
        }
        if (uid)  ts3Functions.freeMemory(uid);
        if (nick) ts3Functions.freeMemory(nick);
    }

    if (!alarm_play(schid, cfg.sound)) {
        char msg[PATH_BUFSIZE + 64];
        snprintf(msg, sizeof(msg), "[Alarm] WAV not found: %s", cfg.sound[0] ? cfg.sound : g_default_wav);
        print_to(schid, msg);
    }
}

/* ------------------------------ Command implementation ------------------------------ */
/* /findgroup <group_id_or_name> [...]  |  /findgroup alarm on|off|status|set <tokens...>|clear */
int ts3plugin_processCommand(uint64 schid, const char* command) {
    static const char* kUsage =
        "Usage: /findgroup <group_id_or_name> [<group_id_or_name> ...]\n"
        "       /findgroup alarm on|off|status|set <criteria tokens...>|clear\n"
        "Notes:\n"
        "  • Names may be quoted, matching is case-insensitive for names.\n"
        "  • A number is a group ID. Put it in quotes if it is the name of a group.\n"
        "  • Multiple tokens are ANDed; IDs within a token are ORed (for name matches).\n"
        "Examples:\n"
        "  /findgroup 62\n"
        "  /findgroup \"Head Administrator\" \"Rust\"\n"
        "  /findgroup alarm set 62 13\n"
        "  /findgroup alarm set \"Head Administrator\" Guest\n";

    char** argv = NULL; char* quoted = NULL;
    int argc = split_quoted_args(command, &argv, &quoted);
    if (argc <= 0) {
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    /* Handle alarm subcommand (settings of this server tab) */
    if (icmp(argv[0], "alarm") == 0) {
        GfAlarmConfig cfg;
        alarm_get(schid, &cfg);
        if (argc >= 2 && icmp(argv[1], "on") == 0)  { cfg.enabled = 1; alarm_put(schid, &cfg); alarm_print_status(schid); goto done; }
        if (argc >= 2 && icmp(argv[1], "off") == 0) { cfg.enabled = 0; alarm_put(schid, &cfg); alarm_print_status(schid); goto done; }
        if (argc >= 2 && icmp(argv[1], "status") == 0){ alarm_print_status(schid); goto done; }
        if (argc >= 2 && icmp(argv[1], "clear") == 0) { cfg.query[0] = '\0'; alarm_put(schid, &cfg); alarm_print_status(schid); goto done; }
        if (argc >= 3 && icmp(argv[1], "set") == 0) {
            cfg.query[0] = '\0';
            for (int i=2; i<argc; ++i) {
                const char* tok = argv[i]; if (!tok) continue;
                int need_quote = quoted[i] || strchr(tok, ' ') != NULL;
                size_t cur = strlen(cfg.query);
                if (cur + strlen(tok) + 4 >= sizeof(cfg.query)) break;
                if (cur) strncat(cfg.query, " ", sizeof(cfg.query)-cur-1);
                if (need_quote) {
                    strncat(cfg.query, "\"", sizeof(cfg.query)-strlen(cfg.query)-1);
                    strncat(cfg.query, tok, sizeof(cfg.query)-strlen(cfg.query)-1);
                    strncat(cfg.query, "\"", sizeof(cfg.query)-strlen(cfg.query)-1);
                } else {
                    strncat(cfg.query, tok, sizeof(cfg.query)-strlen(cfg.query)-1);
                }
            }
            alarm_put(schid, &cfg);
            alarm_print_status(schid);
            goto done;
        }
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    /* Explicit help */
    if (argc == 1 && (
            icmp(argv[0], "help") == 0 ||
            icmp(argv[0], "-h") == 0 ||
            icmp(argv[0], "--help") == 0 ||
            icmp(argv[0], "?") == 0))
    {
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    /* Build per-token ID sets */
    GroupSet sets[32]; int sN = 0;
    for (int i = 0; i < argc && sN < 32; ++i) {
        const char* tok = argv[i];
        if (!tok || !*tok) continue;
        GroupSet gs; memset(&gs, 0, sizeof(gs));
        uint64 id = 0;

        if (token_is_id(schid, tok, quoted[i], &id)) {
            gs.ids[gs.m++] = id;
            const char* nm = resolve_group_name_by_id(schid, id);
            gs.name = nm ? nm : tok;
        } else {
            const GroupCache* gc = ready_cache(schid);
            if (!gc) {
                request_groups(schid);
                ts3Functions.printMessageToCurrentTab("Group list not ready yet. Try again in a moment.");
                goto done;
            }
            int added_exact = 0;
            for (size_t k = 0; k < gc->count && gs.m < 16; ++k)
                if (strcmp(gc->items[k].name, tok) == 0)
                    gs.ids[gs.m++] = gc->items[k].id, added_exact = 1;
            if (!added_exact)
                for (size_t k = 0; k < gc->count && gs.m < 16; ++k)
                    if (icmp(gc->items[k].name, tok) == 0)
                        gs.ids[gs.m++] = gc->items[k].id;

            if (gs.m == 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "No matching server-group(s) found for \"%s\".", tok);
                ts3Functions.printMessageToCurrentTab(msg);
                goto done;
            }
            gs.name = tok;
        }
        sets[sN++] = gs;
    }

    if (sN == 0) {
        ts3Functions.printMessageToCurrentTab("No valid groups provided.\n\nTip: '/findgroup help' shows usage.");
        goto done;
    }

    /* Get clients */
    anyID* clids = NULL;
    if (ts3Functions.getClientList(schid, &clids) != ERROR_ok || !clids) {
        ts3Functions.logMessage("Could not get client list", LogLevel_ERROR, "Plugin", schid);
        goto done;
    }

    /* Count matches */
    size_t hits = 0;
    for (size_t i = 0; clids[i]; ++i) {
        char* sgroups = NULL;
        if (ts3Functions.getClientVariableAsString(schid, clids[i], CLIENT_SERVERGROUPS, &sgroups) != ERROR_ok || !sgroups)
            continue;
        if (client_matches_sets(sgroups, sets, sN)) ++hits;
        ts3Functions.freeMemory(sgroups);
    }

    /* Header + list */
    {
        char namesBuf[512] = {0};
        for (int s = 0; s < sN; ++s) {
            char idsPart[192] = {0};
            for (int j = 0; j < sets[s].m; ++j) {
                char tmp[32]; snprintf(tmp, sizeof(tmp), "%s%llu", (j ? ", " : ""), (unsigned long long)sets[s].ids[j]);
                strncat(idsPart, tmp, sizeof(idsPart) - strlen(idsPart) - 1);
            }
            char piece[256]; snprintf(piece, sizeof(piece), "%s\"%s\" (id %s)", (s ? ", " : ""), (sets[s].name ? sets[s].name : ""), idsPart);
            strncat(namesBuf, piece, sizeof(namesBuf) - strlen(namesBuf) - 1);
        }
        char head[512];
        snprintf(head, sizeof(head), "Found %llu user(s) in group%s %s:",
                 (unsigned long long)hits, (sN > 1 ? "s" : ""), namesBuf[0] ? namesBuf : "(unknown)");
        ts3Functions.printMessageToCurrentTab(head);
    }

    for (size_t i = 0; clids[i]; ++i) {
        char* sgroups = NULL;
        if (ts3Functions.getClientVariableAsString(schid, clids[i], CLIENT_SERVERGROUPS, &sgroups) != ERROR_ok || !sgroups)
            continue;
        if (client_matches_sets(sgroups, sets, sN)) {
            char* uid  = NULL; 
            char* nick = NULL;
            if (ts3Functions.getClientVariableAsString(schid, clids[i], CLIENT_UNIQUE_IDENTIFIER, &uid)  == ERROR_ok &&
                ts3Functions.getClientVariableAsString(schid, clids[i], CLIENT_NICKNAME,          &nick) == ERROR_ok) {
                char line[512]; snprintf(line, sizeof(line), "[URL=client://%u/%s]%s[/URL]", (unsigned)clids[i], uid, nick);
                ts3Functions.printMessageToCurrentTab(line);
            }
            if (uid)  ts3Functions.freeMemory(uid);
            if (nick) ts3Functions.freeMemory(nick);
        }
        ts3Functions.freeMemory(sgroups);
    }

    ts3Functions.freeMemory(clids);

 done:
    free_args(argv, quoted, argc);
    return 0;
}
