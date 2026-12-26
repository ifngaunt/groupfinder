/*
 * TeamSpeak 3 Group Finder plugin (cleaned) + Connect-Alarm via Menus & Persistence
 *
 * Based on the TeamSpeak 3 client plugin SDK demo, Copyright (c) TeamSpeak Systems GmbH
 *
 * Alarm configuration uses the same token syntax and matching logic as /findgroup:
 *   - Tokens may be server-group IDs or names (names can be quoted; a quoted number is a name first)
 *   - AND across tokens, or OR after the unquoted first word any; OR across IDs that match a single name token
 *   - /findgroup alarm set "Head Administrator" "Guest"  -> both groups required
 *   - /findgroup alarm set 62 13                          -> both IDs required
 *   - /findgroup alarm set any "Admin" "Moderator"        -> one of the groups is enough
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
#define MAX_GROUPS 2048 /* large servers have hundreds; the windows list them all, so an alarm must know them, too */

typedef struct {
    uint64 id;
    char   name[128];
    int    listed; /* part of the list that is arriving */
} GroupEntry;

typedef struct {
    uint64 schid;
    GroupEntry items[MAX_GROUPS];
    size_t count;
    int ready;
} GroupCache;

/* One cache per server tab: alarms and /findgroup name lookups on every tab need their own server's groups. With more
 * tabs than this, the first one loses its list, and its alarm by group name misses people until the list is back. */
#define MAX_SERVERS 32
static GroupCache g_caches[MAX_SERVERS];

static GroupCache* cache_for(uint64 schid) {
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (g_caches[i].schid == schid) return &g_caches[i];
    return NULL;
}

/* Start an empty cache for schid (reusing its slot, a free one, or the first one if all are taken). */
static GroupCache* cache_reset(uint64 schid) {
    GroupCache* c = cache_for(schid);
    for (int i = 0; !c && i < MAX_SERVERS; ++i)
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
            c->items[i].listed = 1;
            return;
        }
    if (c->count >= MAX_GROUPS) return;
    c->items[c->count].id = sgid;
    c->items[c->count].listed = 1;
    _strcpy(c->items[c->count].name, sizeof(c->items[c->count].name), name ? name : "");
    c->count++;
}

/* The list is complete: groups that were not in it any more have been deleted on the server. */
static void cache_finish(uint64 schid) {
    GroupCache* c = cache_for(schid);
    size_t kept = 0;
    if (!c) return;
    for (size_t i = 0; i < c->count; ++i)
        if (c->items[i].listed) { c->items[kept] = c->items[i]; c->items[kept++].listed = 0; }
    c->count = kept;
    c->ready = 1;
}

/* The cache for schid if its group list has fully arrived, else NULL. */
static const GroupCache* ready_cache(uint64 schid) {
    const GroupCache* c = cache_for(schid);
    return (c && c->ready) ? c : NULL;
}

/* Requests for the group list, one entry per server tab. They have a return code of their own, so a refusal can be told
 * from the errors of other requests. Also used by the Qt windows, so every access is locked. */
typedef struct {
    uint64 schid;     /* 0 = free */
    char   code[128]; /* return code of the last request */
    int    waiting;   /* its answer is still due */
    int    problem;   /* GF_LIST_*: why there is no list, 0 = not known (yet) */
} ListRequest;

static ListRequest g_requests[MAX_SERVERS];
static SRWLOCK     g_request_lock = SRWLOCK_INIT;

static ListRequest* list_request_locked(uint64 schid) {
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (g_requests[i].schid == schid) return &g_requests[i];
    return NULL;
}

/* The tab is on another server now, or on none. */
static void list_request_forget(uint64 schid) {
    AcquireSRWLockExclusive(&g_request_lock);
    ListRequest* r = list_request_locked(schid);
    if (r) memset(r, 0, sizeof(*r));
    ReleaseSRWLockExclusive(&g_request_lock);
}

/* The list is here. The return code stays, its "ok" is still to come. */
static void list_request_done(uint64 schid) {
    AcquireSRWLockExclusive(&g_request_lock);
    ListRequest* r = list_request_locked(schid);
    if (r) r->waiting = r->problem = 0;
    ReleaseSRWLockExclusive(&g_request_lock);
}

static int list_problem(uint64 schid) {
    AcquireSRWLockShared(&g_request_lock);
    const ListRequest* r = list_request_locked(schid);
    int problem = r ? r->problem : 0;
    ReleaseSRWLockShared(&g_request_lock);
    return problem;
}

/* Ask TS3 for schid's group list, unless an answer is still due. It arrives through ts3plugin_onServerGroupList*Event;
 * groups_failed() is called if it does not. */
static void request_groups(uint64 schid) {
    char code[128] = {0};
    ts3Functions.createReturnCode(pluginID, code, sizeof(code));
    AcquireSRWLockExclusive(&g_request_lock);
    ListRequest* r = list_request_locked(schid);
    if (!r) r = list_request_locked(0);
    if (!r) r = &g_requests[0];
    if (r->schid != schid) { memset(r, 0, sizeof(*r)); r->schid = schid; }
    int due = r->waiting;
    if (!due) { r->waiting = 1; _strcpy(r->code, sizeof(r->code), code); }
    ReleaseSRWLockExclusive(&g_request_lock);
    if (due) return;
    gf_query_on_groups_requested(schid); /* first: the answer may come at once, on another thread */
    ts3Functions.requestServerGroupList(schid, code);
}

static const char* resolve_group_name_by_id(uint64 schid, uint64 sgid) {
    const GroupCache* c = ready_cache(schid);
    if (!c) return NULL;
    for (size_t i = 0; i < c->count; ++i)
        if (c->items[i].id == sgid) return c->items[i].name;
    return NULL;
}

/* strcmp that ignores the case of ASCII letters, for the words of a command. Group names: gf_query_same_name(). */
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

/* As many tokens as fit into a saved query, none of them may be dropped */
#define MAX_SETS (GF_ALARM_QUERY_SIZE / 2)

/* any: one of the sets is enough. Same rules as clientMatches() in src/query/groupquery.cpp. */
static int client_matches_sets(const char* csv, const GroupSet* sets, int sN, int any) {
    if (sN <= 0) return 0;
    for (int s = 0; s < sN; ++s) {
        int ok = 0;
        for (int j = 0; j < sets[s].m; ++j)
            if (csv_contains_id(csv, sets[s].ids[j])) { ok = 1; break; }
        if (ok == any) return any;
    }
    return !any;
}

/* Is this token the word any or all, which says how the groups after it are combined? In quotes it is a group. */
static int token_is_mode(const char* tok, int quoted, int* any) {
    if (quoted || (icmp(tok, "any") != 0 && icmp(tok, "all") != 0)) return 0;
    *any = icmp(tok, "any") == 0;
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

/* Build GroupSet[] from tokens using the same logic as /findgroup. Returns -1 if a name cannot be looked up without the
 * group list and -2 if a group does not exist; with any, such a group is left out, and only none at all is an error. */
static int build_groupsets_from_tokens(uint64 schid, char** tokens, const char* quoted, int tokc, int any, GroupSet* sets_out, int max_sets) {
    int sN = 0, no_list = 0;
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
            if (!gc) {
                if (!any) return -1;
                no_list = 1;
                continue;
            }
            int added_exact = 0;
            for (size_t k=0; k<gc->count && gs.m<16; ++k)
                if (strcmp(gc->items[k].name, tok) == 0)
                    gs.ids[gs.m++] = gc->items[k].id, added_exact = 1;
            if (!added_exact)
                for (size_t k=0; k<gc->count && gs.m<16; ++k)
                    if (gf_query_same_name(gc->items[k].name, tok))
                        gs.ids[gs.m++] = gc->items[k].id;
            if (gs.m == 0) {
                if (any) continue;
                return -2;
            }
            gs.name = tok;
        }
        sets_out[sN++] = gs;
    }
    return sN ? sN : no_list ? -1 : -2;
}

/* ------------------------------ Alarm state + persistence ------------------------------ */
/* One alarm config per server tab (schid), loaded on connect from "<configPath>/groupfinder_alarm_<unique ID>.cfg".
 * Accessed from TS3's callback threads and from the Qt alarm window, so every access goes through
 * alarm_get()/alarm_put() which copy under g_alarm_lock; file I/O and TS3 calls happen outside the lock. */
typedef struct {
    uint64        schid; /* 0 = free */
    GfAlarmConfig cfg;
    int           told;   /* TOLD_*: what the user already knows about this cfg */
    int           unread; /* the file is there but could not be read yet: cfg is empty and must not be saved */
} AlarmSlot;

enum { TOLD_MISSING = 1, TOLD_NO_LIST = 2 };

static AlarmSlot g_alarms[MAX_SERVERS];
static SRWLOCK   g_alarm_lock = SRWLOCK_INIT;
static char      g_default_wav[PATH_BUFSIZE] = {0};

/* "<configPath>/groupfinder_alarm_<unique ID>.cfg". The ID is written in hex: it is base64, which contains '/', and IDs
 * that differ only in upper and lower case would be one file on Windows. Returns 0 if the server has no usable ID. */
#define MAX_UID 64

static int make_cfg_path_for_id(uint64 schid, char* out, size_t outsz) {
    char cfgDir[PATH_BUFSIZE] = {0};
    char hex[2 * MAX_UID + 1] = {0};
    char* uid = NULL;
    if (ts3Functions.getServerVariableAsString(schid, VIRTUALSERVER_UNIQUE_IDENTIFIER, &uid) != ERROR_ok || !uid) return 0;
    if (strlen(uid) <= MAX_UID)
        for (int i = 0; uid[i]; ++i) snprintf(hex + 2 * i, 3, "%02x", (unsigned char)uid[i]);
    ts3Functions.freeMemory(uid);
    if (!hex[0]) return 0;
    ts3Functions.getConfigPath(cfgDir, PATH_BUFSIZE);
    snprintf(out, outsz, "%s/groupfinder_alarm_%s.cfg", cfgDir, hex);
    return 1;
}

/* Up to 1.4.3, and for servers without an ID: "<configPath>/<serverName>_alarm.cfg" (serverName sanitized) */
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

/* Does the UTF-8 path name an existing file? (narrow fopen would read it in the ANSI code page) */
static int utf8_file_exists(const char* path) {
    wchar_t wide[PATH_BUFSIZE];
    DWORD attr;
    if (!path || !path[0] || !MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, PATH_BUFSIZE)) return 0;
    attr = GetFileAttributesW(wide);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static int alarm_write(const char* path, const GfAlarmConfig* cfg) {
    FILE* f = utf8_fopen(path, L"w");
    int ok;
    if (!f) return 0;
    ok = fprintf(f, "enabled=%d\nquery=%s\nsound=%s\nmatch=%s\n", cfg->enabled ? 1 : 0, cfg->query, cfg->sound,
                 cfg->any ? "any" : "all") >= 0;
    return fclose(f) == 0 && ok;
}

/* The file with schid's alarm. Returns 1 if there is none under the unique ID, so it is the one of an older version. */
static int alarm_find_file(uint64 schid, char* out, size_t outsz) {
    if (make_cfg_path_for_id(schid, out, outsz) && utf8_file_exists(out)) return 0;
    make_cfg_path_for_server(schid, out, outsz);
    return 1;
}

/* Returns 0 if there is a file, but it cannot be read right now, e.g. because another program has it open. */
static int alarm_read_file(uint64 schid, GfAlarmConfig* cfg) {
    char path[PATH_BUFSIZE] = {0}, newPath[PATH_BUFSIZE] = {0};
    char line[PATH_BUFSIZE + 32];
    int old = alarm_find_file(schid, path, sizeof(path)), failed;
    FILE* f = utf8_fopen(path, L"r");
    memset(cfg, 0, sizeof(*cfg));
    if (!f && utf8_file_exists(path)) return 0;
    if (!f && old) f = fopen(path, "r"); /* where versions before 1.4.2 saved non-ASCII names */
    if (!f) return GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "enabled=", 8)) {
            int v = 0; sscanf(line + 8, "%d", &v); cfg->enabled = v ? 1 : 0;
        } else if (!strncmp(line, "query=", 6)) {
            copy_cfg_value(line + 6, cfg->query, sizeof(cfg->query));
        } else if (!strncmp(line, "sound=", 6)) {
            copy_cfg_value(line + 6, cfg->sound, sizeof(cfg->sound));
        } else if (!strncmp(line, "match=", 6)) { /* not in files up to 1.4.3: all groups are required */
            cfg->any = !strncmp(line + 6, "any", 3);
        }
    }
    failed = ferror(f);
    fclose(f);
    if (failed) { memset(cfg, 0, sizeof(*cfg)); return 0; }
    /* Taken over from an older version. The old file stays for people who go back; if this fails, it is read again. */
    if (old && make_cfg_path_for_id(schid, newPath, sizeof(newPath))) alarm_write(newPath, cfg);
    return 1;
}

/* Print to schid's tab (or the current tab when schid is 0). */
static void print_to(uint64 schid, const char* msg) {
    if (schid) ts3Functions.printMessage(schid, msg, PLUGIN_MESSAGE_TARGET_SERVER);
    else ts3Functions.printMessageToCurrentTab(msg);
}

static void alarm_write_file(uint64 schid, const GfAlarmConfig* cfg) {
    char path[PATH_BUFSIZE] = {0};
    if (!make_cfg_path_for_id(schid, path, sizeof(path))) make_cfg_path_for_server(schid, path, sizeof(path));
    if (!alarm_write(path, cfg)) {
        char msg[PATH_BUFSIZE + 96];
        snprintf(msg, sizeof(msg), "[Alarm] Could not save the settings, they will be lost when you disconnect. File: %s", path);
        print_to(schid, msg);
    }
}

/* For a user who connects or gives a command: why there is no alarm. */
static void alarm_print_unread(uint64 schid) {
    char path[PATH_BUFSIZE] = {0}, msg[PATH_BUFSIZE + 224];
    alarm_find_file(schid, path, sizeof(path));
    snprintf(msg, sizeof(msg), "[Alarm] The settings could not be read, another program may be using the file. "
             "The alarm is off until they can be read, and nothing is saved before that. File: %s", path);
    print_to(schid, msg);
}

/* Store cfg for schid in memory (taking a free slot, or the first one if all are used). Caller holds the lock.
 * Returns whether schid's settings were unread before. */
static int alarm_store_locked(uint64 schid, const GfAlarmConfig* cfg, int unread) {
    int slot = -1, before;
    for (int i = 0; i < MAX_SERVERS; ++i) {
        if (g_alarms[i].schid == schid) { slot = i; break; }
        if (g_alarms[i].schid == 0 && slot < 0) slot = i;
    }
    if (slot < 0) slot = 0;
    before = g_alarms[slot].schid == schid && g_alarms[slot].unread;
    g_alarms[slot].schid  = schid;
    g_alarms[slot].cfg    = *cfg;
    g_alarms[slot].told   = 0;
    g_alarms[slot].unread = unread;
    return before;
}

/* (Re)load schid's alarm from its file into memory. Returns 0 if the file cannot be read right now. */
static int alarm_load_for_server(uint64 schid) {
    GfAlarmConfig cfg;
    int read = alarm_read_file(schid, &cfg), before;
    AcquireSRWLockExclusive(&g_alarm_lock);
    before = alarm_store_locked(schid, &cfg, !read);
    ReleaseSRWLockExclusive(&g_alarm_lock);
    if (read && before) print_to(schid, "[Alarm] The settings have been read now.");
    return read;
}

static void alarm_forget_server(uint64 schid) {
    AcquireSRWLockExclusive(&g_alarm_lock);
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (g_alarms[i].schid == schid) g_alarms[i].schid = 0;
    ReleaseSRWLockExclusive(&g_alarm_lock);
}

/* Copy of schid's alarm; loads it from disk the first time a tab is asked for, and again after the file could not be
 * read. Returns 0 if it still cannot be read: out is empty then and must not be saved. */
static int alarm_get(uint64 schid, GfAlarmConfig* out) {
    int found = 0;
    AcquireSRWLockShared(&g_alarm_lock);
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (g_alarms[i].schid == schid && !g_alarms[i].unread) { *out = g_alarms[i].cfg; found = 1; break; }
    ReleaseSRWLockShared(&g_alarm_lock);
    if (!found) {
        found = alarm_load_for_server(schid);
        AcquireSRWLockShared(&g_alarm_lock);
        memset(out, 0, sizeof(*out));
        for (int i = 0; i < MAX_SERVERS; ++i)
            if (g_alarms[i].schid == schid) { *out = g_alarms[i].cfg; break; }
        ReleaseSRWLockShared(&g_alarm_lock);
    }
    return found;
}

/* Replace schid's alarm, which alarm_get() has read, and save it to that server's file. Other tabs on the same server
 * share the file, so they get the alarm as well. */
static void alarm_put(uint64 schid, const GfAlarmConfig* cfg) {
    uint64 tabs[MAX_SERVERS];
    char path[PATH_BUFSIZE] = {0}, other[PATH_BUFSIZE] = {0};
    int has_id = make_cfg_path_for_id(schid, path, sizeof(path));
    AcquireSRWLockShared(&g_alarm_lock);
    for (int i = 0; i < MAX_SERVERS; ++i) tabs[i] = g_alarms[i].schid;
    ReleaseSRWLockShared(&g_alarm_lock);
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (tabs[i] && (!has_id || !make_cfg_path_for_id(tabs[i], other, sizeof(other)) || strcmp(path, other) != 0)) tabs[i] = 0;
    AcquireSRWLockExclusive(&g_alarm_lock);
    alarm_store_locked(schid, cfg, 0);
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (tabs[i] && g_alarms[i].schid == tabs[i]) { g_alarms[i].cfg = *cfg; g_alarms[i].told = g_alarms[i].unread = 0; }
    ReleaseSRWLockExclusive(&g_alarm_lock);
    alarm_write_file(schid, cfg);
}

/* What was the user already told about schid's current alarm (TOLD_*)? He knows `now` from here on. */
static int alarm_told(uint64 schid, int now) {
    int before = 0;
    AcquireSRWLockExclusive(&g_alarm_lock);
    for (int i = 0; i < MAX_SERVERS; ++i)
        if (g_alarms[i].schid == schid) { before = g_alarms[i].told; g_alarms[i].told |= now; break; }
    ReleaseSRWLockExclusive(&g_alarm_lock);
    return before;
}

/* Is the group list missing, and does the alarm need it to look up a name? IDs work without it. */
static int alarm_needs_list(uint64 schid, const GfAlarmConfig* cfg) {
    if (ready_cache(schid)) return 0;
    char** toks = NULL; char* quoted = NULL; int tokc = split_quoted_args(cfg->query, &toks, &quoted);
    int needs = 0; uint64 id = 0;
    for (int i = 0; i < tokc && !needs; ++i) needs = !token_is_id(schid, toks[i], quoted[i], &id);
    free_args(toks, quoted, tokc);
    return needs;
}

static const char* list_problem_text(int problem) { return problem == GF_LIST_REFUSED ? GF_LIST_REFUSED_TEXT : GF_LIST_LATE_TEXT; }

/* Say that the alarm cannot work because the server does not send its group list, once that is known. */
static void alarm_print_no_list(uint64 schid, const GfAlarmConfig* cfg) {
    char msg[256];
    int problem = list_problem(schid);
    if (!problem || !alarm_needs_list(schid, cfg)) return;
    snprintf(msg, sizeof(msg), "[Alarm] %s An alarm by group name cannot sound now, group IDs work: /findgroup alarm set 62", list_problem_text(problem));
    print_to(schid, msg);
    alarm_told(schid, TOLD_NO_LIST);
}

/* Name the alarm's groups that schid does not have (renamed, deleted or mistyped): the alarm waits for them in vain.
 * Needs the group list; its arrival starts this check again. */
static void alarm_print_missing(uint64 schid, const GfAlarmConfig* cfg) {
    const GroupCache* c = ready_cache(schid);
    if (!c) {
        alarm_print_no_list(schid, cfg);
        request_groups(schid);
        return;
    }
    if (c->count == 0 || c->count >= MAX_GROUPS) return; /* no real list, or cut off: the groups may exist */

    char** toks = NULL; char* quoted = NULL; int tokc = split_quoted_args(cfg->query, &toks, &quoted);
    char* missing = (char*)calloc((size_t)tokc + 1, 1);
    int n = 0;
    for (int i = 0; missing && i < tokc; ++i) {
        GroupSet gs;
        missing[i] = build_groupsets_from_tokens(schid, &toks[i], &quoted[i], 1, 0, &gs, 1) != 1 ||
                     !resolve_group_name_by_id(schid, gs.ids[0]); /* an ID is taken as it is */
        n += missing[i];
    }
    for (int i = 0; n && i < tokc; ++i) {
        char msg[480]; uint64 id = 0;
        if (!missing[i]) continue;
        const char* q = !quoted[i] && token_is_id(schid, toks[i], 0, &id) ? "" : "\"";
        snprintf(msg, sizeof(msg), "[Alarm] Group %s%s%s%s does not exist on this server%s", *q ? "" : "ID ", q, toks[i], q,
                 cfg->any && n < tokc ? " and is ignored." : ", so the alarm cannot sound. Choose the groups again in Find Users by Group > Connect alarm settings.");
        print_to(schid, msg);
    }
    if (n) alarm_told(schid, TOLD_MISSING);
    free(missing);
    free_args(toks, quoted, tokc);
}

static const char* kNoCriteria = "[Alarm] No groups chosen yet. Use Plugins > Group Finder Plugin > Find Users by Group, or /findgroup alarm set <groups...>.";

static void alarm_print_settings(uint64 schid, const GfAlarmConfig* cfg) {
    char buf[PATH_BUFSIZE + 700];
    snprintf(buf, sizeof(buf), "[Alarm] %s  query: %s%s  sound: %s",
             cfg->enabled ? "ENABLED" : "DISABLED",
             cfg->query[0] ? cfg->query : "<not set>",
             !cfg->query[0] ? "" : cfg->any ? "  match: any group" : "  match: all groups",
             cfg->sound[0] ? cfg->sound : "default");
    print_to(schid, buf);
    if (cfg->enabled && !cfg->query[0]) print_to(schid, kNoCriteria);
}

static void alarm_print_status(uint64 schid) {
    GfAlarmConfig cfg;
    alarm_get(schid, &cfg);
    alarm_print_settings(schid, &cfg);
    alarm_print_missing(schid, &cfg);
}

static int is_connected(uint64 schid) {
    int status = STATUS_DISCONNECTED;
    return ts3Functions.getConnectionStatus(schid, &status) == ERROR_ok && status == STATUS_CONNECTION_ESTABLISHED;
}

/* The request for schid's group list has ended without a list, or, with problem 0, well. `code` is the return code of the
 * answer, NULL if there was none. Returns 1 if that request was ours. */
static int groups_failed(uint64 schid, const char* code, int problem) {
    GfAlarmConfig cfg;
    AcquireSRWLockExclusive(&g_request_lock);
    ListRequest* r = list_request_locked(schid);
    int ours   = r && (!code || strcmp(r->code, code) == 0);
    int failed = ours && problem && r->waiting;
    if (failed) { r->waiting = 0; r->problem = problem; }
    ReleaseSRWLockExclusive(&g_request_lock);
    if (!failed) return ours;
    gf_query_on_groups_failed(schid, problem);
    if (is_connected(schid)) {
        alarm_get(schid, &cfg);
        if (cfg.enabled && !(alarm_told(schid, 0) & TOLD_NO_LIST)) alarm_print_no_list(schid, &cfg);
    }
    return 1;
}

/* Alarms belong to a server, so a tab without a connection has none. Prints that and returns 0. */
static int alarm_connected(uint64 schid) {
    if (is_connected(schid)) return 1;
    ts3Functions.printMessageToCurrentTab("[Alarm] This tab is not connected. Every server has its own alarm, so connect first.");
    return 0;
}

static void alarm_switch(uint64 schid, int on) {
    GfAlarmConfig cfg;
    alarm_get(schid, &cfg);
    if (on && !cfg.query[0]) { print_to(schid, kNoCriteria); return; } /* it could never sound */
    cfg.enabled = on;
    alarm_put(schid, &cfg);
    alarm_print_status(schid);
}

static void alarm_toggle(uint64 schid) {
    GfAlarmConfig cfg;
    if (!alarm_connected(schid)) return;
    if (!alarm_get(schid, &cfg)) { alarm_print_unread(schid); return; }
    alarm_switch(schid, !cfg.enabled);
}

/* Plays `sound` (UTF-8; the plugin's default.wav when empty) on schid. Returns 0 if the file is missing and -1 if
 * TS3 cannot play it. */
static int alarm_play(uint64 schid, const char* sound) {
    const char* path = (sound && sound[0]) ? sound : g_default_wav;
    if (!utf8_file_exists(path)) return 0;
    return ts3Functions.playWaveFile(schid, path) == ERROR_ok ? 1 : -1;
}

/* ---- C API for the Qt alarm window (src/gf_alarm.h) ---- */
int  gf_alarm_get(uint64 schid, GfAlarmConfig* out) { return alarm_get(schid, out); }
/* Without the check for missing groups: with the group list the window saves only groups that exist. Without it the
 * alarm keeps its groups, and one by name cannot sound. */
void gf_alarm_set(uint64 schid, const GfAlarmConfig* cfg) {
    alarm_put(schid, cfg);
    alarm_print_settings(schid, cfg);
    if (cfg->enabled) alarm_print_no_list(schid, cfg);
}
int  gf_alarm_play(uint64 schid, const char* soundPath) { return alarm_play(schid, soundPath); }
const char* gf_alarm_default_sound(void) { return g_default_wav; }
void gf_groups_request(uint64 schid) { request_groups(schid); }
void gf_groups_late(uint64 schid) { groups_failed(schid, NULL, GF_LIST_LATE); }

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

/* Errors for requests made with our return codes (meeting moves, moves from Find Users, group lists) are reported by
 * the part that made the request. */
int ts3plugin_onServerErrorEvent(uint64 schid, const char* errorMessage, unsigned int error, const char* returnCode, const char* extraMessage) {
    (void)extraMessage;
    if (!returnCode || !returnCode[0]) return 0;
    return gf_meetings_on_server_error(schid, errorMessage, error, returnCode) ||
           gf_query_on_server_error(schid, errorMessage, error, returnCode) ||
           groups_failed(schid, returnCode, error == ERROR_ok ? 0 : error == ERROR_permissions_client_insufficient ? GF_LIST_REFUSED : GF_LIST_LATE);
}

/* TS3 reports a missing right here instead. */
int ts3plugin_onServerPermissionErrorEvent(uint64 schid, const char* errorMessage, unsigned int error, const char* returnCode, unsigned int failedPermissionID) {
    (void)failedPermissionID;
    return ts3plugin_onServerErrorEvent(schid, errorMessage, error, returnCode, "");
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
        if (!alarm_connected(schid)) return;
        if (!alarm_get(schid, &cfg)) {
            alarm_print_unread(schid);
        } else if (!cfg.query[0]) {
            print_to(schid, kNoCriteria);
        } else { /* same output as typing /findgroup any|all <criteria>; the word also keeps a group "any" a group */
            char cmd[GF_ALARM_QUERY_SIZE + 4];
            snprintf(cmd, sizeof(cmd), "%s %s", cfg.any ? "any" : "all", cfg.query);
            ts3plugin_processCommand(schid, cmd);
        }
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
                if (!alarm_load_for_server(ids[i])) alarm_print_unread(ids[i]);
            }
            ts3Functions.freeMemory(ids);
        }
    }
}

/* Make our "/findgroup" command available */
const char* ts3plugin_commandKeyword() { return "findgroup"; }

/* Load per-server state when connection becomes ready */
void ts3plugin_onConnectStatusChangeEvent(uint64 schid, int newStatus, unsigned int errorNumber) {
    gf_meetings_on_connect_status(schid, newStatus, errorNumber);
    if (newStatus == STATUS_DISCONNECTED || newStatus == STATUS_CONNECTION_ESTABLISHED) list_request_forget(schid);
    gf_query_on_connect_status(schid, newStatus);
    if (newStatus == STATUS_DISCONNECTED) alarm_forget_server(schid);
    /* The tab may go to another server. Forget the list now: the new one can come before the connection is complete. */
    if (newStatus == STATUS_DISCONNECTED || newStatus == STATUS_CONNECTING) cache_forget(schid);
    if (newStatus == STATUS_CONNECTION_ESTABLISHED) {
        /* Load this server's alarm */
        GfAlarmConfig cfg;
        if (!alarm_load_for_server(schid)) alarm_print_unread(schid);
        else if (alarm_get(schid, &cfg) && cfg.query[0]) alarm_print_status(schid);
        request_groups(schid); /* after the status, which the answer may add something to */
    }
}

/* Fill cache as TS3 streams the groups. Templates (type 0) are left out: nobody can be a member of one, but they have
 * the names of the default groups, so a renamed default group would still seem to exist. */
void ts3plugin_onServerGroupListEvent(uint64 schid, uint64 serverGroupID, const char* name, int type, int iconID, int saveDB) {
    (void)iconID; (void)saveDB;
    if (type == 0) return;
    cache_add(schid, serverGroupID, name ? name : "");
    gf_query_on_group(schid, serverGroupID, name);
}

/* Mark cache ready */
void ts3plugin_onServerGroupListFinishedEvent(uint64 schid) {
    cache_finish(schid);
    list_request_done(schid);
    if (is_connected(schid)) { /* a list can come earlier, but the alarm is loaded, and the list requested, on connect */
        GfAlarmConfig cfg;
        alarm_get(schid, &cfg);
        if (cfg.enabled && !(alarm_told(schid, 0) & TOLD_MISSING)) alarm_print_missing(schid, &cfg);
    }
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

    GroupSet sets[MAX_SETS]; int sN = build_groupsets_from_tokens(schid, toks, quoted, tokc, cfg.any, sets, MAX_SETS);
    free_args(toks, quoted, tokc);
    if (alarm_needs_list(schid, &cfg) && list_problem(schid) != GF_LIST_REFUSED) request_groups(schid); /* ready for the next join */
    if (sN < 0) return;

    char* sgroups = NULL;
    if (ts3Functions.getClientVariableAsString(schid, clid, CLIENT_SERVERGROUPS, &sgroups) != ERROR_ok || !sgroups) return;
    int hit = client_matches_sets(sgroups, sets, sN, cfg.any);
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

    int played = alarm_play(schid, cfg.sound);
    if (played <= 0) {
        char msg[PATH_BUFSIZE + 96];
        int replaced = cfg.sound[0] && alarm_play(schid, NULL) > 0;
        snprintf(msg, sizeof(msg), "[Alarm] %s: %s%s", played ? "TeamSpeak cannot play" : "WAV not found",
                 cfg.sound[0] ? cfg.sound : g_default_wav, replaced ? "  Played the default sound instead." : "");
        print_to(schid, msg);
    }
}

/* ------------------------------ Command implementation ------------------------------ */
/* /findgroup [any|all] <group_id_or_name> [...]  |  /findgroup alarm on|off|status|set [any|all] <tokens...>|clear */
int ts3plugin_processCommand(uint64 schid, const char* command) {
    static const char* kUsage =
        "Usage: /findgroup <group> [<group> ...]\n"
        "Lists who is online in all of the groups. With the word any in front, one of them is enough.\n"
        "  /findgroup 62\n"
        "  /findgroup \"Head Administrator\" Rust\n"
        "  /findgroup any Admin Moderator\n"
        "How to write a group:\n"
        "  • Its name must be complete, upper and lower case do not matter.\n"
        "  • Names with spaces need quotes, and so does a group that is called any, all, alarm or help.\n"
        "  • A number is a group ID. Put it in quotes if it is the name of a group.\n"
        "Connect alarm of this server, a sound when such a user connects:\n"
        "  /findgroup alarm set \"Head Administrator\" Rust  sets the groups and switches the alarm on\n"
        "  /findgroup alarm set any Admin Moderator  the same, for any of them\n"
        "  /findgroup alarm clear  removes the groups and switches the alarm off\n"
        "  /findgroup alarm on, /findgroup alarm off  switches it, the groups stay\n"
        "  /findgroup alarm status  shows the groups and the sound\n"
        "Windows: Plugins > Group Finder Plugin > Find Users by Group (search and alarm) or Meeting Scheduler\n";

    char** argv = NULL; char* quoted = NULL;
    int argc = split_quoted_args(command, &argv, &quoted);
    if (argc <= 0) {
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    /* Handle alarm subcommand (settings of this server tab) */
    if (!quoted[0] && icmp(argv[0], "alarm") == 0) {
        GfAlarmConfig cfg;
        if (!alarm_connected(schid)) goto done;
        if (!alarm_get(schid, &cfg) && argc >= 2) { alarm_print_unread(schid); goto done; } /* it would replace what is in the file */
        if (argc >= 2 && icmp(argv[1], "on") == 0)  { alarm_switch(schid, 1); goto done; }
        if (argc >= 2 && icmp(argv[1], "off") == 0) { alarm_switch(schid, 0); goto done; }
        if (argc >= 2 && icmp(argv[1], "status") == 0){ alarm_print_status(schid); goto done; }
        if (argc >= 2 && icmp(argv[1], "clear") == 0) {
            cfg.query[0] = '\0'; cfg.enabled = 0;
            alarm_put(schid, &cfg);
            print_to(schid, "[Alarm] Groups removed, the alarm is off.");
            alarm_print_status(schid);
            goto done;
        }
        if (argc >= 3 && icmp(argv[1], "set") == 0) {
            int first = 2;
            cfg.any = 0;
            if (token_is_mode(argv[2], quoted[2], &cfg.any)) ++first;
            if (first == argc) {
                print_to(schid, "[Alarm] No groups given, nothing changed. A group that is called any or all needs quotes.");
                goto done;
            }
            cfg.query[0] = '\0'; cfg.enabled = 1;
            for (int i=first; i<argc; ++i) {
                const char* tok = argv[i]; if (!tok) continue;
                int need_quote = quoted[i] || strchr(tok, ' ') != NULL;
                size_t cur = strlen(cfg.query);
                if (cur + strlen(tok) + 4 >= sizeof(cfg.query)) {
                    print_to(schid, "[Alarm] Too many groups for one alarm, nothing changed.");
                    goto done;
                }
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
            print_to(schid, "[Alarm] Groups set, the alarm is on.");
            alarm_print_status(schid);
            goto done;
        }
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    /* Explicit help */
    if (argc == 1 && !quoted[0] && (
            icmp(argv[0], "help") == 0 ||
            icmp(argv[0], "-h") == 0 ||
            icmp(argv[0], "--help") == 0 ||
            icmp(argv[0], "?") == 0))
    {
        ts3Functions.printMessageToCurrentTab(kUsage);
        goto done;
    }

    if (!is_connected(schid)) { /* before the group list, which cannot come */
        ts3Functions.printMessageToCurrentTab("This tab is not connected, so nobody can be found here. Connect to a server first.");
        goto done;
    }

    /* Build per-token ID sets */
    GroupSet sets[MAX_SETS]; int sN = 0, any = 0;
    int first = token_is_mode(argv[0], quoted[0], &any);
    if (argc - first > MAX_SETS) {
        ts3Functions.printMessageToCurrentTab("Too many groups for one search.");
        goto done;
    }
    for (int i = first; i < argc; ++i) {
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
                char msg[256] = "Group list not ready yet. Try again in a moment.";
                int problem = list_problem(schid);
                if (problem) snprintf(msg, sizeof(msg), "%s Group IDs work all the same: /findgroup 62", list_problem_text(problem));
                ts3Functions.printMessageToCurrentTab(msg);
                request_groups(schid); /* the user may have got the right in the meantime */
                goto done;
            }
            int added_exact = 0;
            for (size_t k = 0; k < gc->count && gs.m < 16; ++k)
                if (strcmp(gc->items[k].name, tok) == 0)
                    gs.ids[gs.m++] = gc->items[k].id, added_exact = 1;
            if (!added_exact)
                for (size_t k = 0; k < gc->count && gs.m < 16; ++k)
                    if (gf_query_same_name(gc->items[k].name, tok))
                        gs.ids[gs.m++] = gc->items[k].id;

            if (gs.m == 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "No matching server-group(s) found for \"%s\".", tok);
                ts3Functions.printMessageToCurrentTab(msg);
                if (any) continue; /* the other groups still count */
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
        if (client_matches_sets(sgroups, sets, sN, any)) ++hits;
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
        snprintf(head, sizeof(head), "Found %llu user(s) in %s %s:",
                 (unsigned long long)hits, (sN < 2 ? "group" : any ? "any of the groups" : "all of the groups"),
                 namesBuf[0] ? namesBuf : "(unknown)");
        ts3Functions.printMessageToCurrentTab(head);
        if (!hits && gf_query_unsubscribed_channels(schid)) ts3Functions.printMessageToCurrentTab(GF_UNSUBSCRIBED_NOTE);
    }

    for (size_t i = 0; clids[i]; ++i) {
        char* sgroups = NULL;
        if (ts3Functions.getClientVariableAsString(schid, clids[i], CLIENT_SERVERGROUPS, &sgroups) != ERROR_ok || !sgroups)
            continue;
        if (client_matches_sets(sgroups, sets, sN, any)) {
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
