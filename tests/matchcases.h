#pragma once
// One table for the two matchers that must agree: the windows' (query/groupquery.cpp, test_groupquery.cpp) and the
// one behind /findgroup and the alarm (plugin.c, harness mode "match").
#include <QPair>
#include <QString>
#include <QVector>

struct MatchCase {
    const char* query;   // as typed after /findgroup, or as saved for the alarm
    const char* client;  // the user's server groups (CLIENT_SERVERGROUPS)
    bool        all;     // expected result when every group is required
    bool        any;     // ... and when one of them is enough
};

// Two groups called "Admin", one named like another group's ID, two named like the keywords, two that differ only in
// upper and lower case, one with letters outside ASCII.
inline QVector<QPair<quint64, QString>> matchGroups()
{
    return {{6, QString::fromUtf8("Guest")}, {62, QString::fromUtf8("Head Administrator")}, {9, QString::fromUtf8("Admin")},
            {10, QString::fromUtf8("Admin")}, {71, QString::fromUtf8("Moderator")}, {99, QString::fromUtf8("62")},
            {70, QString::fromUtf8("any")}, {72, QString::fromUtf8("all")}, {80, QString::fromUtf8("Pilot")},
            {81, QString::fromUtf8("PILOT")}, {82, QString::fromUtf8("Ärzte")}};
}

const MatchCase kMatchCases[] = {
    // two different groups
    {"\"Admin\" \"Moderator\"", "9,71", true, true},
    {"\"Admin\" \"Moderator\"", "9", false, true},
    {"\"Admin\" \"Moderator\"", "71", false, true},
    {"\"Admin\" \"Moderator\"", "6,62", false, false},
    // one of the groups that share a name is enough, in both modes
    {"\"Admin\"", "10", true, true},
    {"\"Admin\" \"Guest\"", "10,6", true, true},
    {"\"Admin\" \"Guest\"", "10", false, true},
    // IDs, and a group whose name is another group's ID
    {"62", "62", true, true},
    {"62", "99", false, false},
    {"\"62\"", "99", true, true},
    {"\"62\"", "62", false, false},
    {"62 \"62\"", "62", false, true},
    {"62 \"62\"", "99", false, true},
    {"62 \"62\"", "62,99", true, true},
    {"6 71", "6", false, true},
    {"6 71", "71,6", true, true},
    {"6 71", "16,7,1", false, false},
    // unquoted names, any case
    {"admin MODERATOR", "71", false, true},
    {"admin MODERATOR", "71,10", true, true},
    // the ID of one of the groups that share a name means only that one
    {"9", "9", true, true},
    {"9", "10", false, false},
    {"9 10", "10", false, true},
    {"9 10", "9,10", true, true},
    {"9 \"Admin\"", "10", false, true},
    {"\"9\"", "10", false, false},
    // names that differ only in case: the exact one, else both of them as one group
    {"Pilot", "80", true, true},
    {"Pilot", "81", false, false},
    {"pilot", "80", true, true},
    {"pilot", "81", true, true},
    {"pilot Guest", "81", false, true},
    {"pilot Guest", "81,6", true, true},
    // upper and lower case outside ASCII
    {"ÄRZTE", "82", true, true},
    {"ärzte", "82", true, true},
    // quoted keywords are group names
    {"\"any\" \"Guest\"", "70", false, true},
    {"\"any\" \"Guest\"", "6,70", true, true},
    {"\"any\" \"Guest\"", "9", false, false},
    {"\"all\"", "72", true, true},
    {"\"all\"", "6", false, false},
};
