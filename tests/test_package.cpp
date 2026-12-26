#include <QSettings>
#include <QtTest>

#include "tests.h"

class TestPackage : public QObject {
    Q_OBJECT
private slots:
    // QSettings takes a value with commas for a list, unless it is in quotes. TeamSpeak's installer may read it like that.
    void everyValueIsOneText()
    {
        QSettings ini(QStringLiteral(GF_PACKAGE_INI), QSettings::IniFormat);
        for (const char* key : {"Name", "Type", "Author", "Version", "Platforms", "Description"})
            QVERIFY2(!ini.value(QLatin1String(key)).toString().isEmpty(), key);
        QVERIFY(ini.value(QStringLiteral("Description")).toString().endsWith(QLatin1String("in the chat.")));
    }
};

QObject* createTestPackage() { return new TestPackage; }
#include "test_package.moc"
