#include <QtTest>

#include "matchcases.h"
#include "query/groupquery.h"
#include "tests.h"

using gf::GroupInfo;

namespace {
QVector<GroupInfo> sampleGroups()
{
    return gf::mergeGroupsByName({{62, QStringLiteral("Head Administrator")},
                                  {9, QStringLiteral("Admin")},
                                  {10, QStringLiteral("Admin")},
                                  {6, QStringLiteral("Guest")}});
}
} // namespace

class TestGroupQuery : public QObject {
    Q_OBJECT
private slots:
    void merge_byNameSortedWithIds()
    {
        const auto g = gf::mergeGroupsByName({{62, QStringLiteral("Head Administrator")},
                                              {10, QStringLiteral("Admin")},
                                              {9, QStringLiteral("Admin")},
                                              {6, QStringLiteral("Guest")},
                                              {9, QStringLiteral("Admin")}});
        QCOMPARE(g.size(), 3);
        QCOMPARE(g[0].name, QStringLiteral("Admin"));
        QCOMPARE(g[0].ids, (QVector<quint64>{9, 10}));
        QCOMPARE(g[1].name, QStringLiteral("Guest"));
        QCOMPARE(g[2].name, QStringLiteral("Head Administrator"));
        QCOMPARE(g[2].ids, (QVector<quint64>{62}));
    }
    void merge_sortIgnoresCase()
    {
        const auto g = gf::mergeGroupsByName({{1, QStringLiteral("bravo")}, {2, QStringLiteral("Alpha")}});
        QCOMPARE(g[0].name, QStringLiteral("Alpha"));
        QCOMPARE(g[1].name, QStringLiteral("bravo"));
    }
    void csv_cases()
    {
        QCOMPARE(gf::parseGroupCsv(QStringLiteral("6,13,62")), (QVector<quint64>{6, 13, 62}));
        QCOMPARE(gf::parseGroupCsv(QString()), QVector<quint64>());
        QCOMPARE(gf::parseGroupCsv(QStringLiteral("6,,x,7")), (QVector<quint64>{6, 7}));
    }
    void matches_andAcrossOrWithin()
    {
        const QVector<quint64> client{6, 62};
        QVERIFY(gf::clientMatches(client, {{62}}));
        QVERIFY(gf::clientMatches(client, {{62}, {6}}));
        QVERIFY(!gf::clientMatches(client, {{62}, {9, 10}}));
        QVERIFY(gf::clientMatches({10}, {{9, 10}}));
        QVERIFY(!gf::clientMatches(client, {}));
    }
    void matches_anyOfTheGroups()
    {
        QVERIFY(gf::clientMatches({6, 62}, {{62}, {9, 10}}, true));
        QVERIFY(gf::clientMatches({10}, {{62}, {9, 10}}, true));
        QVERIFY(!gf::clientMatches({6}, {{62}, {9, 10}}, true));
        QVERIFY(!gf::clientMatches({6}, {}, true));  // nothing ticked: nobody, not everybody
    }
    void matches_sameCasesAsThePlugin_data()
    {
        QTest::addColumn<QString>("query");
        QTest::addColumn<QString>("client");
        QTest::addColumn<bool>("any");
        QTest::addColumn<bool>("expected");
        for (const MatchCase& c : kMatchCases)
            for (bool any : {false, true})
                QTest::addRow("%s %s for %s", any ? "any" : "all", c.query, c.client)
                    << QString::fromUtf8(c.query) << QString::fromUtf8(c.client) << any << (any ? c.any : c.all);
    }
    void matches_sameCasesAsThePlugin()  // the harness mode "match" runs this table through plugin.c
    {
        QFETCH(QString, query);
        QFETCH(QString, client);
        QFETCH(bool, any);
        auto groups = gf::mergeGroupsByName(matchGroups());
        QVector<QVector<quint64>> ids;
        QStringList unresolved;
        for (int i : gf::resolveQuery(query, groups, &unresolved))
            ids << groups[i].ids;
        QCOMPARE(unresolved, QStringList());
        QTEST(gf::clientMatches(gf::parseGroupCsv(client), ids, any), "expected");
    }
    void describe_saysWhichChoiceApplies()
    {
        const QStringList two{QStringLiteral("Admin"), QStringLiteral("Guest")};
        QCOMPARE(gf::describeGroups(two, false), QStringLiteral("all of Admin, Guest"));
        QCOMPARE(gf::describeGroups(two, true), QStringLiteral("any of Admin, Guest"));
        QCOMPARE(gf::describeGroups({QStringLiteral("Admin")}, true), QStringLiteral("Admin"));  // no difference
    }
    void tokens_likeFindgroup()
    {
        QCOMPARE(gf::splitQueryTokens(QStringLiteral("  \"Head Administrator\" Guest  62 ")),
                 (QStringList{"Head Administrator", "Guest", "62"}));
        QCOMPARE(gf::splitQueryTokens(QString()), QStringList());
    }
    void build_quotesNamesAndFallsBackToId()
    {
        const auto g = sampleGroups();
        QCOMPARE(gf::buildQuery({g[2], g[1]}), QStringLiteral("\"Head Administrator\" \"Guest\""));
        GroupInfo quoted{QStringLiteral("My \"VIP\""), {7}};
        QCOMPARE(gf::buildQuery({quoted}), QStringLiteral("7"));
        QCOMPARE(gf::buildQuery({}), QString());
    }
    void resolve_namesIdsAndUnknown()
    {
        auto g = sampleGroups();  // 0 Admin{9,10}, 1 Guest{6}, 2 Head Administrator{62}
        QStringList unresolved;
        const auto idx = gf::resolveQuery(QStringLiteral("\"Head Administrator\" guest 6 admin 999 Nope"), g, &unresolved);
        QCOMPARE(idx, (QVector<int>{2, 1, 0}));
        QCOMPARE(g.size(), 3);
        QCOMPARE(unresolved, (QStringList{"999", "Nope"}));
    }
    void resolve_addsWhatNoListedNameStandsFor()
    {
        auto g = gf::mergeGroupsByName(matchGroups());
        const int listed = g.size();
        const QString query = QStringLiteral("9 pilot 9 \"Admin\"");
        const auto idx = gf::resolveQuery(query, g);
        QCOMPARE(g.size(), listed + 2);  // one of the groups called Admin; Pilot and PILOT together
        QCOMPARE(g[1].name, QStringLiteral("Admin"));
        QCOMPARE(idx, (QVector<int>{listed, listed + 1, 1}));
        QCOMPARE(g[listed].name, QStringLiteral("Admin, only ID 9"));
        QCOMPARE(g[listed].ids, (QVector<quint64>{9}));
        QCOMPARE(g[listed + 1].ids, (QVector<quint64>{80, 81}));
        QCOMPARE(gf::buildQuery({g[listed], g[listed + 1], g[1]}), QStringLiteral("9 \"pilot\" \"Admin\""));  // saved again as it was
    }
    void resolve_keepsPercentSignsInNames()
    {
        auto g = gf::mergeGroupsByName({{1, QStringLiteral("100%1 %2")}, {2, QStringLiteral("100%1 %2")}});
        QCOMPARE(g.value(gf::resolveQuery(QStringLiteral("2"), g).value(0)).name, QStringLiteral("100%1 %2, only ID 2"));
    }
    void resolve_roundTripsBuild()
    {
        auto g = sampleGroups();
        QCOMPARE(gf::resolveQuery(gf::buildQuery({g[0], g[2]}), g), (QVector<int>{0, 2}));
    }
    void resolve_groupNamedLikeAnId()
    {
        // 0 "62"{99}, 1 Guest{6}, 2 Head Administrator{62}
        auto g = gf::mergeGroupsByName({{99, QStringLiteral("62")}, {6, QStringLiteral("Guest")}, {62, QStringLiteral("Head Administrator")}});
        QCOMPARE(gf::resolveQuery(gf::buildQuery({g[0]}), g), (QVector<int>{0}));
        QCOMPARE(gf::resolveQuery(QStringLiteral("\"62\""), g), (QVector<int>{0}));  // quoted: name first
        QCOMPARE(gf::resolveQuery(QStringLiteral("62"), g), (QVector<int>{2}));        // unquoted: ID
        QCOMPARE(gf::resolveQuery(QStringLiteral("\"6\""), g), (QVector<int>{1}));   // no group is named "6"
    }
};

QObject* createTestGroupQuery() { return new TestGroupQuery; }

#include "test_groupquery.moc"
