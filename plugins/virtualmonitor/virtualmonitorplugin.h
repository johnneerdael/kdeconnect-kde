/**
 * SPDX-FileCopyrightText: 2021 Aleix Pol i Gonzalez <aleixpol@kde.org>
 * SPDX-FileCopyrightText: 2024 Fabian Arndt <fabian.arndt@root-core.net>
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#pragma once

#include "plugin_virtualmonitor_debug.h"
#include "virtualmonitorhelpers.h"
#include <QJsonObject>
#include <QOperatingSystemVersion>
#include <QPair>
#include <QSize>
#include <core/kdeconnectplugin.h>

#include <memory>

#define PACKET_TYPE_VIRTUALMONITOR QStringLiteral("kdeconnect.virtualmonitor")
#define PACKET_TYPE_VIRTUALMONITOR_REQUEST QStringLiteral("kdeconnect.virtualmonitor.request")

class QProcess;
class QTemporaryFile;
class QHostAddress;

class VirtualMonitorPlugin : public KdeConnectPlugin
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.kde.kdeconnect.device.virtualmonitor")
    Q_PROPERTY(QString lastError READ lastError)
    Q_PROPERTY(bool isVirtualMonitorAvailable READ isVirtualMonitorAvailable CONSTANT)
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)

public:
    using KdeConnectPlugin::KdeConnectPlugin;
    ~VirtualMonitorPlugin() override;

    Q_SCRIPTABLE bool requestVirtualMonitor();

    /// stops the active session
    Q_SCRIPTABLE void stop();

    QString lastError() const
    {
        return m_lastError;
    }

    void connected() override;
    QString dbusPath() const override;
    void receivePacket(const NetworkPacket &np) override;

    // The remote device has a RDP client installed
    bool hasRemoteClient() const
    {
        return m_capabilitiesRemote.rdpClient;
    }

    // The local device can supply an extra desktop: krdpserver on Linux, the bundled
    // helper on macOS (which needs macOS Sonoma or later for CGVirtualDisplay).
    bool isVirtualMonitorAvailable() const
    {
#if defined(Q_OS_MACOS)
        return !VirtualMonitorHelpers::findMacHelper().isEmpty() && QOperatingSystemVersion::current() >= QOperatingSystemVersion::MacOSSonoma;
#else
        return m_capabilitiesLocal.virtualMonitor;
#endif
    }

    /// Returns true if there's a running virtual monitor
    bool active() const;

Q_SIGNALS:
    Q_SCRIPTABLE void activeChanged();

private:
    bool checkRdpClient() const;
    bool checkDefaultSchemeHandler(const QString &scheme) const;
    bool requestRdp();
    bool startKrdp(const QString &password, const QString &port);
    /// Size in device pixels and devicePixelRatio of this machine's primary screen.
    static QPair<QSize, double> primaryScreenGeometry();

#ifdef Q_OS_MACOS
    /// Starts the bundled kdeconnect-virtualmonitor-helper and gates the request packet on its READY line.
    bool startMacHelper(const QString &password, quint16 port);
    void onMacHelperOutput();

    QString m_macHelperBuffer;
    QString m_macHelperPort;
    QString m_macHelperCertSha1;
    QString m_macHelperPassword;
    bool m_macHelperRequestSent = false;
#endif
#ifdef Q_OS_WIN
    bool launchMstsc(const QHostAddress &host, quint16 port, const QString &user, const QString &password);
    void cleanupViewer();

    QProcess *m_viewer = nullptr;
    QString m_credentialTarget;
    std::unique_ptr<QTemporaryFile> m_rdpFile;
#endif

    struct Capabilities {
        bool virtualMonitor = false;
        bool rdpClient = false;
    };

    Capabilities m_capabilitiesLocal;
    Capabilities m_capabilitiesRemote;

    QProcess *m_process = nullptr;
    QJsonObject m_remoteResolution;
    uint m_retries = 0;
    QString m_lastError;
};
