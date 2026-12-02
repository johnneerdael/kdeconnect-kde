/**
 * SPDX-FileCopyrightText: 2026 KDE Connect contributors
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#include "virtualmonitorhelpers.h"

#include <QHostAddress>
#include <QTest>

using namespace VirtualMonitorHelpers;

class VirtualMonitorTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void parseHelperLine_ready();
    void parseHelperLine_error_message_with_spaces();
    void parseHelperLine_garbage();
    void macHelperArguments_exact();
    void helperErrorMessage_exit2();
    void rdpHostString_v4();
    void rdpHostString_v4mapped();
    void rdpHostString_v6();
    void nearestDesktopScaleFactor_data();
    void nearestDesktopScaleFactor();
    void rdpFileContents_lines();
    void certHashFromHex_valid();
    void certHashFromHex_invalid();
    void credentialTarget_stripsBrackets();
};

void VirtualMonitorTest::parseHelperLine_ready()
{
    const HelperEvent event = parseHelperLine(u"READY port=5901 cert_sha1=AB");
    QCOMPARE(event.kind, HelperEvent::Ready);
    QCOMPARE(event.fields.value(QStringLiteral("port")), QStringLiteral("5901"));
    QCOMPARE(event.fields.value(QStringLiteral("cert_sha1")), QStringLiteral("AB"));
}

void VirtualMonitorTest::parseHelperLine_error_message_with_spaces()
{
    const HelperEvent event = parseHelperLine(u"ERROR code=2 message=screen recording denied");
    QCOMPARE(event.kind, HelperEvent::Error);
    QCOMPARE(event.fields.value(QStringLiteral("code")), QStringLiteral("2"));
    QCOMPARE(event.fields.value(QStringLiteral("message")), QStringLiteral("screen recording denied"));
}

void VirtualMonitorTest::parseHelperLine_garbage()
{
    QCOMPARE(parseHelperLine(u"").kind, HelperEvent::Unknown);
    QCOMPARE(parseHelperLine(u"hello").kind, HelperEvent::Unknown);

    const HelperEvent ready = parseHelperLine(u"READY");
    QCOMPARE(ready.kind, HelperEvent::Ready);
    QVERIFY(ready.fields.isEmpty());
}

void VirtualMonitorTest::macHelperArguments_exact()
{
    const QStringList expected{
        QStringLiteral("--kdeconnect"),
        QStringLiteral("--virtual-monitor"),
        QStringLiteral("2560x1440@1.5"),
        QStringLiteral("--username"),
        QStringLiteral("user"),
        QStringLiteral("--password-stdin"),
        QStringLiteral("--port"),
        QStringLiteral("5901"),
        QStringLiteral("--allow-address"),
        QStringLiteral("192.168.1.20"),
    };
    QCOMPARE(macHelperArguments(QStringLiteral("2560x1440"), 1.5, 5901, QStringLiteral("192.168.1.20")), expected);
}

void VirtualMonitorTest::helperErrorMessage_exit2()
{
    QVERIFY(helperErrorMessage(0).isEmpty());
    QVERIFY(helperErrorMessage(1).isEmpty());
    QVERIFY(helperErrorMessage(2).contains(QStringLiteral("Screen Recording")));

    const QStringList messages{
        helperErrorMessage(3),
        helperErrorMessage(4),
        helperErrorMessage(5),
        helperErrorMessage(6),
    };
    for (const QString &message : messages) {
        QVERIFY(!message.isEmpty());
    }
    for (int i = 0; i < messages.count(); ++i) {
        for (int j = i + 1; j < messages.count(); ++j) {
            QVERIFY(messages.at(i) != messages.at(j));
        }
    }
}

void VirtualMonitorTest::rdpHostString_v4()
{
    QCOMPARE(rdpHostString(QHostAddress(QStringLiteral("192.168.1.5"))), QStringLiteral("192.168.1.5"));
}

void VirtualMonitorTest::rdpHostString_v4mapped()
{
    QCOMPARE(rdpHostString(QHostAddress(QStringLiteral("::ffff:192.168.1.5"))), QStringLiteral("192.168.1.5"));
}

void VirtualMonitorTest::rdpHostString_v6()
{
    QCOMPARE(rdpHostString(QHostAddress(QStringLiteral("fe80::1%en0"))), QStringLiteral("[fe80::1]"));
}

void VirtualMonitorTest::nearestDesktopScaleFactor_data()
{
    QTest::addColumn<double>("scale");
    QTest::addColumn<int>("expected");

    QTest::newRow("100") << 1.0 << 100;
    QTest::newRow("125") << 1.25 << 125;
    QTest::newRow("130 snap down") << 1.3 << 125;
    QTest::newRow("140 snap up") << 1.4 << 150;
    QTest::newRow("220") << 2.2 << 200;
    QTest::newRow("600 clamp") << 6.0 << 500;
}

void VirtualMonitorTest::nearestDesktopScaleFactor()
{
    QFETCH(double, scale);
    QFETCH(int, expected);
    QCOMPARE(VirtualMonitorHelpers::nearestDesktopScaleFactor(scale), expected);
}

void VirtualMonitorTest::rdpFileContents_lines()
{
    const QByteArray contents = rdpFileContents(QStringLiteral("192.168.1.5"),
                                               5901,
                                               QStringLiteral("user"),
                                               QSize(2560, 1440),
                                               1.5);
    const QList<QByteArray> lines = contents.split('\n');
    const QStringList expected{
        QStringLiteral("full address:s:192.168.1.5:5901"),
        QStringLiteral("username:s:user"),
        QStringLiteral("screen mode id:i:2"),
        QStringLiteral("desktopwidth:i:2560"),
        QStringLiteral("desktopheight:i:1440"),
        QStringLiteral("desktopscalefactor:i:150"),
        QStringLiteral("use multimon:i:0"),
        QStringLiteral("audiomode:i:2"),
        QStringLiteral("redirectclipboard:i:0"),
        QStringLiteral("redirectdrives:i:0"),
        QStringLiteral("redirectprinters:i:0"),
        QStringLiteral("autoreconnection enabled:i:0"),
        QStringLiteral("prompt for credentials:i:0"),
        QStringLiteral("enablecredsspsupport:i:1"),
        QStringLiteral("authentication level:i:2"),
    };
    for (const QString &line : expected) {
        QVERIFY2(lines.contains(line.toLatin1() + '\r'), qPrintable(line));
    }
    QVERIFY(!contents.contains("password"));
}

void VirtualMonitorTest::certHashFromHex_valid()
{
    const QByteArray expected = QByteArray::fromHex("0123456789abcdef0123456789ABCDEF01234567");
    QCOMPARE(certHashFromHex(u"0123456789abcdef0123456789ABCDEF01234567"), expected);
}

void VirtualMonitorTest::certHashFromHex_invalid()
{
    // Too short, too long, and a non-hex character each give an empty hash.
    QVERIFY(certHashFromHex(u"").isEmpty());
    QVERIFY(certHashFromHex(u"0123456789abcdef0123456789ABCDEF0123456").isEmpty());
    QVERIFY(certHashFromHex(u"0123456789abcdef0123456789ABCDEF012345678").isEmpty());
    QVERIFY(certHashFromHex(u"0123456789abcdef0123456789ABCDEF0123456G").isEmpty());
}

void VirtualMonitorTest::credentialTarget_stripsBrackets()
{
    // mstsc's generic credential target; IPv6 brackets are not part of it.
    QCOMPARE(credentialTarget(QStringLiteral("192.168.1.5")), QStringLiteral("TERMSRV/192.168.1.5"));
    QCOMPARE(credentialTarget(QStringLiteral("[fe80::1]")), QStringLiteral("TERMSRV/fe80::1"));
    QCOMPARE(credentialTarget(QStringLiteral("::1")), QStringLiteral("TERMSRV/::1"));
}

QTEST_GUILESS_MAIN(VirtualMonitorTest)

#include "virtualmonitortest.moc"
