/*
 * Connect-alarm settings and requests for the group list, implemented in plugin.c and used by the Qt windows
 * (src/query/). One config per server tab; saved to "<TS3 config dir>/groupfinder_alarm_<unique ID in hex>.cfg".
 * Thread-safe.
 */
#ifndef GF_ALARM_H
#define GF_ALARM_H

#include "teamspeak/public_definitions.h"

#define GF_ALARM_QUERY_SIZE 512
#define GF_ALARM_SOUND_SIZE 512

typedef struct GfAlarmConfig {
    int  enabled;
    int  any;                        /* 0 = users must be in all groups of the query, 1 = one of them is enough */
    char query[GF_ALARM_QUERY_SIZE]; /* /findgroup tokens: "Head Administrator" 62 ... */
    char sound[GF_ALARM_SOUND_SIZE]; /* WAV path; empty = the plugin's default.wav */
} GfAlarmConfig;

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 if the server's file cannot be read right now: out is empty then and must not be saved. The next call tries again. */
int         gf_alarm_get(uint64 schid, GfAlarmConfig* out);
/* Stores, saves to the server's file and prints the new status in that server's tab. */
void        gf_alarm_set(uint64 schid, const GfAlarmConfig* cfg);
/* Plays soundPath (default sound when empty) on schid; returns 0 if the file doesn't exist, -1 if TS3 can't play it. */
int         gf_alarm_play(uint64 schid, const char* soundPath);
const char* gf_alarm_default_sound(void);

/* Asks TS3 for a server's groups, unless an answer is still due. gf_query_on_groups_*() tell what comes of it. */
void        gf_groups_request(uint64 schid);
/* There was no answer for a while: nobody waits for it any longer. */
void        gf_groups_late(uint64 schid);

#ifdef __cplusplus
}
#endif

#endif
