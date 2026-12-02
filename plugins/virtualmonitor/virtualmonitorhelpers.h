/**
 * SPDX-FileCopyrightText: 2026 KDE Connect contributors
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#pragma once

#include <QByteArray>
#include <QHash>
#include <QHostAddress>
#include <QLatin1StringView>
#include <QSize>
#include <QString>
#include <QStringList>
#include <QStringView>

/* Pure helpers for the macOS server backend (the bundled
 * kdeconnect-virtualmonitor-helper) and the Windows viewer (mstsc.exe).
 * No Qt GUI, no process handling, so they can be unit-tested. */
namespace VirtualMonitorHelpers
{
inline constexpr QLatin1StringView MacHelperName{"kdeconnect-virtualmonitor-helper"};

/// The bundled helper next to the application binary, else the first one on PATH. Empty if absent.
QString findMacHelper();

/// One status line printed by the helper on stdout.
struct HelperEvent {
    enum Kind {
        Unknown,
        Ready,
        Connected,
        Ended,
        Error,
    };

    Kind kind = Unknown;
    /// "port", "cert_sha1", ... For Error, "message" holds the rest of the line.
    QHash<QString, QString> fields;
};

HelperEvent parseHelperLine(QStringView line);

/// The helper's command line in KDE Connect mode. The password is NOT part of it.
QStringList macHelperArguments(const QString &resolution, double scale, quint16 port, const QString &allowAddress);

/// User-facing message for a helper exit code; empty for 0 (clean end) and 1 (retryable).
QString helperErrorMessage(int exitCode);

/// Host part of an RDP address: v4-mapped becomes plain IPv4, other IPv6 is bracketed, no scope id.
QString rdpHostString(const QHostAddress &address);

/// Snap a desktop scale (1.5 = 150%) to a value mstsc's desktopscalefactor accepts.
int nearestDesktopScaleFactor(double scale);

/// Text of the temporary .rdp file handed to mstsc.exe. CRLF line endings.
QByteArray rdpFileContents(const QString &host, quint16 port, const QString &username, const QSize &resolution, double scale);

/// The 20 raw bytes of a SHA-1 given as 40 hex digits (the helper's cert_sha1); empty if invalid.
QByteArray certHashFromHex(QStringView hex40);

/// mstsc's credential target for \a host: "TERMSRV/<host>" without IPv6 brackets.
QString credentialTarget(const QString &host);
}
