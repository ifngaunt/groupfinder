#pragma once
// Server-group matching shared by the Find Users and Connect Alarm windows. Pure logic on QtCore
// (tests/test_groupquery.cpp). Semantics match plugin.c's /findgroup: a user matches when they are in
// EVERY required group, or with `any` in at least one; a group name that several server groups share matches ANY
// of their IDs. Both matchers are tested with the cases in tests/matchcases.h.
#include <QPair>
#include <QString>
#include <QStringList>
#include <QVector>

namespace gf {

struct GroupInfo {
    QString          name;
    QVector<quint64> ids;    // ascending; >1 when several server groups share the name
    QString          token;  // how a query refers to it, if not by the name in quotes
};

// Upper and lower case do not matter, for all letters.
bool sameName(const QString& a, const QString& b);
void sortByName(QVector<GroupInfo>& groups);
// One entry per distinct name, sorted case-insensitively by name; duplicate (id, name) pairs ignored.
QVector<GroupInfo> mergeGroupsByName(const QVector<QPair<quint64, QString>>& raw);
// CLIENT_SERVERGROUPS value "6,13,62" -> {6, 13, 62}; non-numbers are skipped.
QVector<quint64> parseGroupCsv(const QString& csv);
// AND over `required` (OR with `any`), OR within each entry. No requirements -> false.
bool clientMatches(const QVector<quint64>& clientGroups, const QVector<QVector<quint64>>& required, bool any = false);
// "all of A, B" / "any of A, B"; just the name if there is only one.
QString describeGroups(const QStringList& names, bool any);
// Same tokenizer as plugin.c's split_quoted_args: spaces separate, "double quotes" group. `quoted` gets one
// entry per token.
QStringList splitQueryTokens(const QString& query, QVector<bool>* quoted = nullptr);
// Alarm query text for ticked groups: the token, else the name in quotes; a name containing '"' is written as its first ID.
QString buildQuery(const QVector<GroupInfo>& ticked);
// Indexes into `groups` that a stored query refers to (numeric token = group holding that ID, unless it is
// quoted and a group has that name; name = exact match, else case-insensitive). A token that stands for something
// else than one entry gets an entry of its own at the end: the ID of one of several groups that share a name, or a name
// that fits several groups if case is ignored. Tokens that match nothing are appended to `unresolved`.
QVector<int> resolveQuery(const QString& query, QVector<GroupInfo>& groups, QStringList* unresolved = nullptr);

} // namespace gf
