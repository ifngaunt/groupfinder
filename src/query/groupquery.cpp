#include "query/groupquery.h"

#include <algorithm>

namespace gf {

bool sameName(const QString& a, const QString& b) { return a.compare(b, Qt::CaseInsensitive) == 0; }

void sortByName(QVector<GroupInfo>& groups)
{
    std::stable_sort(groups.begin(), groups.end(), [](const GroupInfo& a, const GroupInfo& b) {
        return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
    });
}

QVector<GroupInfo> mergeGroupsByName(const QVector<QPair<quint64, QString>>& raw)
{
    QVector<GroupInfo> out;
    for (const auto& p : raw) {
        auto it = std::find_if(out.begin(), out.end(), [&](const GroupInfo& g) { return g.name == p.second; });
        if (it == out.end())
            out.append(GroupInfo{p.second, {p.first}, {}});
        else if (!it->ids.contains(p.first))
            it->ids.append(p.first);
    }
    for (GroupInfo& g : out)
        std::sort(g.ids.begin(), g.ids.end());
    sortByName(out);
    return out;
}

QVector<quint64> parseGroupCsv(const QString& csv)
{
    QVector<quint64> out;
    for (const QString& part : csv.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        bool ok = false;
        const quint64 id = part.trimmed().toULongLong(&ok);
        if (ok)
            out.append(id);
    }
    return out;
}

bool clientMatches(const QVector<quint64>& clientGroups, const QVector<QVector<quint64>>& required, bool any)
{
    if (required.isEmpty())
        return false;
    for (const auto& anyOf : required) {
        const bool in = std::any_of(anyOf.begin(), anyOf.end(), [&](quint64 id) { return clientGroups.contains(id); });
        if (in == any)
            return any;  // any: the first hit decides; all: the first miss
    }
    return !any;
}

QString describeGroups(const QStringList& names, bool any)
{
    const QString list = names.join(QString::fromUtf8(", "));
    if (names.size() < 2)
        return list;
    return (any ? QString::fromUtf8("any of ") : QString::fromUtf8("all of ")) + list;
}

QStringList splitQueryTokens(const QString& query, QVector<bool>* quoted)
{
    QStringList out;
    int i = 0;
    const int n = query.size();
    while (i < n) {
        while (i < n && query.at(i) == QLatin1Char(' '))
            ++i;
        if (i >= n)
            break;
        QString tok;
        const bool isQuoted = query.at(i) == QLatin1Char('"');
        if (isQuoted) {
            ++i;
            while (i < n && query.at(i) != QLatin1Char('"'))
                tok += query.at(i++);
            if (i < n)
                ++i;  // closing quote
        } else {
            while (i < n && query.at(i) != QLatin1Char(' '))
                tok += query.at(i++);
        }
        if (!tok.isEmpty()) {
            out << tok;
            if (quoted)
                quoted->append(isQuoted);
        }
    }
    return out;
}

QString buildQuery(const QVector<GroupInfo>& ticked)
{
    QStringList parts;
    for (const GroupInfo& g : ticked) {
        if (!g.token.isEmpty())
            parts << g.token;
        else if (g.name.contains(QLatin1Char('"')) || g.name.isEmpty())
            parts << (g.ids.isEmpty() ? QString() : QString::number(g.ids.first()));
        else
            parts << QLatin1Char('"') + g.name + QLatin1Char('"');
    }
    parts.removeAll(QString());
    return parts.join(QLatin1Char(' '));
}

QVector<int> resolveQuery(const QString& query, QVector<GroupInfo>& groups, QStringList* unresolved)
{
    QVector<int> out;
    const int listed = groups.size();
    // The entry for exactly these IDs, a new one if there is none.
    auto entry = [&](const GroupInfo& wanted) {
        for (int i = 0; i < groups.size(); ++i)
            if (groups[i].ids == wanted.ids)
                return i;
        groups.append(wanted);
        return groups.size() - 1;
    };
    QVector<bool> quoted;
    const QStringList tokens = splitQueryTokens(query, &quoted);
    for (int t = 0; t < tokens.size(); ++t) {
        const QString& tok = tokens[t];
        bool isNumber = false;
        const quint64 id = tok.toULongLong(&isNumber);
        if (quoted[t] && std::any_of(groups.begin(), groups.end(), [&](const GroupInfo& g) { return g.name == tok; }))
            isNumber = false;  // a quoted number is a name first
        QVector<int> hits;
        if (isNumber && id > 0) {
            for (int i = 0; i < listed; ++i)
                if (groups[i].ids.contains(id))
                    hits << i;
        } else {
            for (int i = 0; i < listed; ++i)
                if (groups[i].name == tok)
                    hits << i;
            if (hits.isEmpty())
                for (int i = 0; i < listed; ++i)
                    if (sameName(groups[i].name, tok))
                        hits << i;
        }
        if (hits.isEmpty()) {
            if (unresolved)
                unresolved->append(tok);
            continue;
        }
        GroupInfo meant = groups[hits.first()];
        if (isNumber && id > 0) {
            meant = GroupInfo{meant.name + QString::fromUtf8(", only ID ") + QString::number(id), {id}, QString::number(id)};
        } else if (hits.size() > 1) {
            for (int h : hits.mid(1)) {
                meant.name += QString::fromUtf8(" or ") + groups[h].name;
                meant.ids += groups[h].ids;
            }
            std::sort(meant.ids.begin(), meant.ids.end());
            meant.token = QLatin1Char('"') + tok + QLatin1Char('"');
        }
        const int idx = entry(meant);
        if (!out.contains(idx))
            out.append(idx);
    }
    return out;
}

} // namespace gf
