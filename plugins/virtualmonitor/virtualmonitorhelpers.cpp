/**
 * SPDX-FileCopyrightText: 2026 KDE Connect contributors
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#include "virtualmonitorhelpers.h"

#include <KLocalizedString>

#include <QCoreApplication>
#include <QFileInfo>
#include <QStandardPaths>

namespace VirtualMonitorHelpers
{
QString findMacHelper()
{
    const QString bundled = QCoreApplication::applicationDirPath() + u'/' + MacHelperName;
    if (QFileInfo(bundled).isExecutable()) {
        return bundled;
    }
    return QStandardPaths::findExecutable(MacHelperName);
}

HelperEvent parseHelperLine(QStringView line)
{
    HelperEvent event;

    // Tolerate CRLF and stray whitespace from a pty or a shell wrapper.
    const QStringView trimmed = line.trimmed();
    const auto space = trimmed.indexOf(u' ');
    const QStringView kind = space < 0 ? trimmed : trimmed.left(space);

    if (kind == QLatin1StringView("READY")) {
        event.kind = HelperEvent::Ready;
    } else if (kind == QLatin1StringView("CONNECTED")) {
        event.kind = HelperEvent::Connected;
    } else if (kind == QLatin1StringView("ENDED")) {
        event.kind = HelperEvent::Ended;
    } else if (kind == QLatin1StringView("ERROR")) {
        event.kind = HelperEvent::Error;
    } else {
        return event;
    }

    const QStringView rest = trimmed.mid(space + 1);
    qsizetype pos = 0;
    while (pos < rest.size()) {
        while (pos < rest.size() && rest.at(pos) == u' ') {
            ++pos;
        }
        if (pos >= rest.size()) {
            break;
        }
        qsizetype end = rest.indexOf(u' ', pos);
        if (end < 0) {
            end = rest.size();
        }
        const QStringView token = rest.mid(pos, end - pos);
        const auto equals = token.indexOf(u'=');
        if (equals > 0) {
            const QString key = token.left(equals).toString();
            if (event.kind == HelperEvent::Error && key == QLatin1String("message")) {
                // Free text: everything after "message=" to the end of the line.
                event.fields.insert(key, rest.mid(pos + equals + 1).toString());
                break;
            }
            event.fields.insert(key, token.mid(equals + 1).toString());
        }
        pos = end;
    }
    return event;
}

QStringList macHelperArguments(const QString &resolution, double scale, quint16 port, const QString &allowAddress)
{
    return {
        QStringLiteral("--kdeconnect"),
        QStringLiteral("--virtual-monitor"),
        resolution + u'@' + QString::number(scale),
        QStringLiteral("--username"),
        QStringLiteral("user"),
        QStringLiteral("--password-stdin"),
        QStringLiteral("--port"),
        QString::number(port),
        QStringLiteral("--allow-address"),
        allowAddress,
    };
}

QString helperErrorMessage(int exitCode)
{
    switch (exitCode) {
    case 2:
        return i18n("KDE Connect needs the Screen Recording and Accessibility permissions. Enable them in "
                    "System Settings > Privacy & Security, then try again.");
    case 3:
        return i18n("The virtual monitor helper rejected its arguments.");
    case 4:
        return i18n("The other device did not connect to the virtual monitor in time.");
    case 5:
        return i18n("This version of macOS does not allow creating a virtual display.");
    case 6:
        return i18n("The other device failed to authenticate to the virtual monitor.");
    default:
        return {};
    }
}

QString rdpHostString(const QHostAddress &address)
{
    bool isIpv4 = false;
    const quint32 ipv4 = address.toIPv4Address(&isIpv4);
    if (isIpv4) {
        // Also covers IPv4-mapped IPv6, which mstsc cannot parse as "full address".
        return QHostAddress(ipv4).toString();
    }

    QString host = address.toString();
    const auto scope = host.indexOf(u'%');
    if (scope >= 0) {
        host.truncate(scope);
    }
    return u'[' + host + u']';
}

int nearestDesktopScaleFactor(double scale)
{
    static const QList<int> supported{100, 125, 150, 175, 200, 250, 300, 400, 500};
    const int wanted = qRound(scale * 100.0);
    int best = supported.first();
    for (int candidate : supported) {
        if (qAbs(candidate - wanted) < qAbs(best - wanted)) {
            best = candidate;
        }
    }
    return best;
}

QByteArray rdpFileContents(const QString &host, quint16 port, const QString &username, const QSize &resolution, double scale)
{
    // Fields mstsc understands for a one-shot full-screen session: no audio, no
    // redirection, no reconnection, and NLA with the credential we stored for
    // TERMSRV/<host> for this session only.
    const QStringList lines{
        QStringLiteral("full address:s:%1:%2").arg(host).arg(port),
        QStringLiteral("username:s:%1").arg(username),
        QStringLiteral("screen mode id:i:2"),
        QStringLiteral("desktopwidth:i:%1").arg(resolution.width()),
        QStringLiteral("desktopheight:i:%1").arg(resolution.height()),
        QStringLiteral("desktopscalefactor:i:%1").arg(nearestDesktopScaleFactor(scale)),
        QStringLiteral("session bpp:i:32"),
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
    return (lines.join(QLatin1StringView("\r\n")) + QLatin1StringView("\r\n")).toUtf8();
}

QByteArray certHashFromHex(QStringView hex40)
{    if (hex40.size() != 40) {
        return {};
    }
    const auto hexDigit = [](QChar c) -> int {
        const ushort u = c.unicode();
        if (u >= '0' && u <= '9') {
            return u - '0';
        }
        if (u >= 'a' && u <= 'f') {
            return u - 'a' + 10;
        }
        if (u >= 'A' && u <= 'F') {
            return u - 'A' + 10;
        }
        return -1;
    };

    QByteArray hash;
    hash.reserve(20);
    for (qsizetype i = 0; i < hex40.size(); i += 2) {
        const int high = hexDigit(hex40.at(i));
        const int low = hexDigit(hex40.at(i + 1));
        if (high < 0 || low < 0) {
            return {};
        }
        hash.append(char((high << 4) | low));
    }
    return hash;
}

QString credentialTarget(const QString &host)
{
    QString bare = host;
    if (bare.startsWith(u'[') && bare.endsWith(u']')) {
        bare = bare.mid(1, bare.size() - 2);
    }
    return QStringLiteral("TERMSRV/") + bare;
}
}
