/*
 * C interface between plugin.c and the Qt "query" windows in src/query/ (Find Users by Group,
 * Connect Alarm Settings). Every function may be called from any thread; GUI work is queued onto
 * Qt's GUI thread.
 */
#ifndef GF_QUERY_H
#define GF_QUERY_H

#include "teamspeak/public_definitions.h"

struct TS3Functions;

#ifdef __cplusplus
extern "C" {
#endif

void gf_query_init(const struct TS3Functions* funcs, const char* pluginID);
void gf_query_shutdown(void); /* destroys the windows; call from ts3plugin_shutdown */

void gf_query_open_finder(void); /* the alarm window is opened from inside Find Users */

/* Forwarded TS3 events */
void gf_query_on_group(uint64 schid, uint64 groupID, const char* name);
void gf_query_on_groups_done(uint64 schid);
void gf_query_on_groups_requested(uint64 schid);           /* the list or gf_query_on_groups_failed() will follow */
void gf_query_on_groups_failed(uint64 schid, int problem); /* GF_LIST_* */
void gf_query_on_connect_status(uint64 schid, int newStatus);
/* Returns 1 if `returnCode` belongs to a move from Find Users (the client should not print the error itself). */
int  gf_query_on_server_error(uint64 schid, const char* errorMessage, unsigned int error, const char* returnCode);

/* Why there is no group list */
#define GF_LIST_REFUSED 1
#define GF_LIST_LATE    2 /* no answer, or an error that may be gone the next time */
#define GF_LIST_REFUSED_TEXT "This server does not let you list its groups."
#define GF_LIST_LATE_TEXT    "This server has not sent its list of groups."

/* Are these two (UTF-8) group names the same, apart from upper and lower case? One answer for both matchers. */
int gf_query_same_name(const char* a, const char* b);

/* TS3 reports nobody in channels that are not subscribed: 1 if schid has such channels (answers at once). */
int gf_query_unsubscribed_channels(uint64 schid);
#define GF_UNSUBSCRIBED_NOTE "People in channels you are not subscribed to cannot be seen."

#ifdef __cplusplus
}
#endif

#endif
