/**
 * SPDX-FileCopyrightText: 2021 Aleix Pol i Gonzalez <aleixpol@kde.org>
 * SPDX-FileCopyrightText: 2024 Fabian Arndt <fabian.arndt@root-core.net>
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#include "virtualmonitorplugin.h"

#include "virtualmonitorhelpers.h"

#include <KLocalizedString>
#include <KPluginFactory>

#include "plugin_virtualmonitor_debug.h"
#include <QDesktopServices>
#include <QDir>
#include <QGuiApplication>
#include <QJsonArray>
#include <QProcess>
#include <QScreen>
#include <QStandardPaths>
#include <QTemporaryFile>

#if defined(Q_OS_WIN)
#include <QSettings>

#include "virtualmonitorwin32.h"

#include <cstddef>
#else
#include <KApplicationTrader>
#endif

K_PLUGIN_CLASS_WITH_JSON(VirtualMonitorPlugin, "kdeconnect_virtualmonitor.json")
#define QS QLatin1String
static const int DEFAULT_PORT = 5901;

class EmitActive
{
public:
    EmitActive(VirtualMonitorPlugin *p)
        : p(p)
        , wasActive(p->active())
    {
        if (!s_outmost) {
            s_outmost = this;
            isOutmost = true;
        } else {
            isOutmost = false;
        }
    }
    ~EmitActive()
    {
        if (isOutmost) {
            s_outmost = nullptr;
            if (p->active() != wasActive) {
                Q_EMIT p->activeChanged();
            }
        }
    }

private:
    static EmitActive *s_outmost;
    bool isOutmost;
    VirtualMonitorPlugin *const p;
    const bool wasActive;
};

EmitActive *EmitActive::s_outmost = nullptr;

#if defined(Q_OS_WIN)
/* mstsc trusts a server certificate without asking when the SHA-1 of the
 * certificate it is served equals the CertHash stored for that host. The hash
 * arrives over the already paired, TLS-authenticated KDE Connect channel. */
static void pinServerCertificate(const QString &host, const QByteArray &sha1)
{
    if (!vmonWinPinCertHash(reinterpret_cast<const wchar_t *>(host.utf16()),
                            reinterpret_cast<const unsigned char *>(sha1.constData()),
                            std::size_t(sha1.size())))
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Could not store the virtual monitor certificate hash for" << host;
}
#endif

VirtualMonitorPlugin::~VirtualMonitorPlugin()
{
    stop();
#if defined(Q_OS_WIN)
    cleanupViewer();
#endif
}

bool VirtualMonitorPlugin::active() const
{
    if (m_process && m_process->state() == QProcess::Running)
        return true;
#if defined(Q_OS_WIN)
    if (m_viewer && m_viewer->state() == QProcess::Running)
        return true;
#endif
    return false;
}

void VirtualMonitorPlugin::stop()
{
    EmitActive emitter(this);
#if defined(Q_OS_WIN)
    if (m_viewer) {
        m_viewer->terminate();
        if (!m_viewer->waitForFinished(2000)) {
            m_viewer->kill();
            m_viewer->waitForFinished();
        }
    }
    cleanupViewer();
#endif
    if (!m_process)
        return;

    // Disconnect the slot to avoid re-entrancy and calling requestVirtualMonitor during destruction.
    QObject::disconnect(m_process, &QProcess::finished, this, nullptr);

    m_process->terminate();
    if (!m_process->waitForFinished()) {
        m_process->kill();
        m_process->waitForFinished();
    }
    m_process->deleteLater();
    m_process = nullptr;
#if defined(Q_OS_MACOS)
    m_macHelperPassword.clear();
#endif
}

void VirtualMonitorPlugin::connected()
{
    // Get local capabilities
    // We test again, since the user may have installed the necessary packages in the meantime
    m_capabilitiesLocal.rdpClient = checkRdpClient();
    m_capabilitiesLocal.virtualMonitor = isVirtualMonitorAvailable();
    qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Local device supports RDP: " << m_capabilitiesLocal.rdpClient;
    qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Local device supports Virtual Monitor:" << m_capabilitiesLocal.virtualMonitor;

    const auto geometry = primaryScreenGeometry();
    // QScreen size() is in logical pixels.
    QString resolutionString = QString::number(geometry.first.width()) + QLatin1Char('x') + QString::number(geometry.first.height());
    NetworkPacket np(PACKET_TYPE_VIRTUALMONITOR,
                     {
                         {QS("resolutions"),
                          QJsonArray{QJsonObject{
                              {QS("resolution"), resolutionString},
                              {QS("scale"), geometry.second},
                          }}},
                         {QS("supports_rdp"), m_capabilitiesLocal.rdpClient},
                         {QS("supports_virt_mon"), m_capabilitiesLocal.virtualMonitor},
                     });
    sendPacket(np);
}

QPair<QSize, double> VirtualMonitorPlugin::primaryScreenGeometry()
{
    auto screen = QGuiApplication::primaryScreen();
    // QScreen size() is in logical pixels.
    return {screen->size() * screen->devicePixelRatio(), screen->devicePixelRatio()};
}

void VirtualMonitorPlugin::receivePacket(const NetworkPacket &received)
{
    if (received.type() == PACKET_TYPE_VIRTUALMONITOR_REQUEST) {
        // At least a password is necessary, we have defaults for all other parameters
        if (!received.has(QS("password"))) {
            qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Request invalid, missing password";
            return;
        }

        // Try to get the IP address of the paired device
        QHostAddress addr = device()->getLocalIpAddress();
        if (addr == QHostAddress::Null) {
            qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Device doesn't have a LanDeviceLink, unable to get IP address";
            return;
        }

        const int port = received.get<int>(QS("port"), DEFAULT_PORT);
        const QString user = received.get<QString>(QS("username"), QS("user"));
        const QString password = received.get<QString>(QS("password"));

#if defined(Q_OS_WIN)
        // mstsc registers no rdp: URL scheme, so hand it a .rdp file instead.
        if (!QStandardPaths::findExecutable(QS("mstsc")).isEmpty()) {
            const QString host = VirtualMonitorHelpers::rdpHostString(addr);
            qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Received request, launching mstsc for" << host << port;

            const QString certSha1 = received.get<QString>(QS("cert_sha1"));
            if (!certSha1.isEmpty()) {
                const QByteArray hash = VirtualMonitorHelpers::certHashFromHex(certSha1);
                if (hash.isEmpty())
                    qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Ignoring malformed cert_sha1" << certSha1;
                else
                    pinServerCertificate(host, hash);
            }

            if (!launchMstsc(addr, quint16(port), user, password)) {
                qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Failed to launch mstsc";
                NetworkPacket np(PACKET_TYPE_VIRTUALMONITOR, {{QS("failed"), 0}});
                sendPacket(np);
            }
            return;
        }
#endif

        QUrl url;
        url.setScheme(received.get<QString>(QS("protocol"), QS("rdp")));
        url.setUserName(user);
        url.setPassword(password);
        url.setPort(port);
        url.setHost(addr.toString());

        qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Received request, try connecting to" << url.toDisplayString();

        if (!QDesktopServices::openUrl(url)) {
            qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Failed to open" << url.toDisplayString();
            NetworkPacket np(PACKET_TYPE_VIRTUALMONITOR, {{QS("failed"), 0}});
            sendPacket(np);
        }
    } else if (received.type() == PACKET_TYPE_VIRTUALMONITOR) {
        if (received.has(QS("resolutions"))) {
            m_remoteResolution = received.get<QJsonArray>(QS("resolutions")).first().toObject();
        }
        if (received.has(QS("failed"))) {
            m_lastError = received.get<QString>(QS("failed"));
            stop();
        }

        // Get device's capabilities
        m_capabilitiesRemote.rdpClient = received.get<bool>(QS("supports_rdp"), false);
        m_capabilitiesRemote.virtualMonitor = received.get<bool>(QS("supports_virt_mon"), false);
        qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Remote device supports RDP:" << m_capabilitiesRemote.rdpClient;
        qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Remote device supports Virtual Monitor:" << m_capabilitiesRemote.virtualMonitor << m_remoteResolution;
    }
}

QString VirtualMonitorPlugin::dbusPath() const
{
    return QLatin1String("/modules/kdeconnect/devices/%1/virtualmonitor").arg(device()->id());
}

bool VirtualMonitorPlugin::requestVirtualMonitor()
{
    EmitActive emitter(this);

    stop();
    m_lastError.clear();
    auto addError = [&](QStringView error) {
        if (!m_lastError.isEmpty()) {
            m_lastError.append(u"\n\n");
        }
        m_lastError.append(error);
    };

    if (!hasRemoteClient()) {
        addError(i18n("Remote device does not have a VNC or RDP client (eg. krdc) installed."));
    }
    if (!isVirtualMonitorAvailable()) {
#if defined(Q_OS_MACOS)
        addError(i18n("The KDE Connect virtual monitor helper is missing from this installation."));
#else
        addError(i18n("The krdp package is required on the local device."));
#endif
    }
    if (m_remoteResolution.isEmpty()) {
        addError(i18n("Cannot start a request without a resolution"));
    }
    if (!m_lastError.isEmpty()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Cannot request virtual display" << device()->name() << m_lastError;
        return false;
    }

    bool ret = false;
    qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Requesting display" << m_capabilitiesRemote.rdpClient;
    if (m_capabilitiesRemote.rdpClient && m_capabilitiesLocal.virtualMonitor) {
        ret = requestRdp();
    }

    qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Requested virtual display " << ret << m_lastError;
    return ret;
}

bool VirtualMonitorPlugin::requestRdp()
{
    // Cutting by 8 because rdp gets confused when the password is longer
    QString password = QUuid::createUuid().toString(QUuid::Id128).left(20);
    static uint s_port = DEFAULT_PORT;
    const quint16 port = quint16(s_port++);

#if defined(Q_OS_MACOS)
    return startMacHelper(password, port);
#else
    return startKrdp(password, QString::number(port));
#endif
}

bool VirtualMonitorPlugin::startKrdp(const QString &password, const QString &port)
{
    auto process = new QProcess(this);
#ifdef Q_OS_UNIX
    process->setUnixProcessParameters(QProcess::UnixProcessFlag::CloseFileDescriptors);
#endif
    process->setProgram(QS("krdpserver"));
    const double scale = m_remoteResolution.value(QLatin1String("scale")).toDouble();
    QStringList args = {QS("--virtual-monitor"),
                        m_remoteResolution.value(QLatin1String("resolution")).toString() + u'@' + QString::number(scale),
                        QS("--username"),
                        QS("user"),
                        QS("--password"),
                        password,
                        QS("--port"),
                        port};

    static const bool s_plasma = qgetenv("XDG_CURRENT_DESKTOP").compare("KDE", Qt::CaseInsensitive) == 0;
    if (s_plasma) {
        args << QS("--plasma");
    }
    process->setArguments(args);
    connect(process, &QProcess::finished, this, [this, process](int exitCode, QProcess::ExitStatus exitStatus) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "krdp virtual display finished with" << device()->name() << process->readAllStandardError();
        if (m_retries < 5 && (exitCode == 1 || exitStatus == QProcess::CrashExit)) {
            m_retries++;
            requestRdp();
        } else {
            EmitActive emitter(this);
            process->deleteLater();
            if (m_process == process) {
                m_process = nullptr;
            }
        }
    });

    m_process = process;
    m_process->start();

    if (!m_process->waitForStarted()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Failed to start krfb-virtualmonitor" << m_process->error() << m_process->errorString();
        m_lastError = m_process->errorString();
        return false;
    }

    NetworkPacket np(PACKET_TYPE_VIRTUALMONITOR_REQUEST);
    np.set(QS("protocol"), QS("rdp"));
    np.set(QS("username"), QS("user"));
    np.set(QS("password"), password);
    np.set(QS("port"), port);
    sendPacket(np);
    return true;
}

#if defined(Q_OS_MACOS)
bool VirtualMonitorPlugin::startMacHelper(const QString &password, quint16 port)
{
    const QString helper = VirtualMonitorHelpers::findMacHelper();
    if (helper.isEmpty()) {
        m_lastError = i18n("The KDE Connect virtual monitor helper is missing from this installation.");
        return false;
    }

    // Screen Recording and Accessibility are granted per responsible application, so
    // check before listening: the helper would otherwise serve a black screen.
    {
        QProcess preflight;
        preflight.setProgram(helper);
        preflight.setArguments({QS("--check-permissions")});
        preflight.setProcessChannelMode(QProcess::MergedChannels);
        preflight.start();
        const bool checked = preflight.waitForFinished(3000) && preflight.exitStatus() == QProcess::NormalExit && preflight.exitCode() == 0;
        if (!checked) {
            const QString report = QString::fromUtf8(preflight.readAll()).trimmed();
            qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor helper lacks permissions:" << report;
            // Fire and forget: the system prompts name this application.
            QProcess::startDetached(helper, {QS("--request-permissions")});
            m_lastError = VirtualMonitorHelpers::helperErrorMessage(2);
            return false;
        }
    }

    const double scale = m_remoteResolution.value(QLatin1String("scale")).toDouble();
    const QString resolution = m_remoteResolution.value(QLatin1String("resolution")).toString();
    const QString allowAddress = device()->getLocalIpAddress().toString();

    auto process = new QProcess(this);
    process->setUnixProcessParameters(QProcess::UnixProcessFlag::CloseFileDescriptors);
    process->setProgram(helper);
    process->setArguments(VirtualMonitorHelpers::macHelperArguments(resolution, scale, port, allowAddress));

    m_macHelperBuffer.clear();
    m_macHelperPassword = password;
    m_macHelperPort = QString::number(port);
    m_macHelperCertSha1.clear();
    m_macHelperRequestSent = false;

    connect(process, &QProcess::readyReadStandardOutput, this, &VirtualMonitorPlugin::onMacHelperOutput);
    connect(process, &QProcess::finished, this, [this, process](int exitCode, QProcess::ExitStatus exitStatus) {
        const QString stdErr = QString::fromUtf8(process->readAllStandardError()).trimmed();
        if (!stdErr.isEmpty())
            qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor helper:" << stdErr;

        if (m_process != process) {
            process->deleteLater();
            return;
        }

        if (m_retries < 5 && (exitCode == 1 || exitStatus == QProcess::CrashExit)) {
            m_retries++;
            process->deleteLater();
            m_process = nullptr;
            requestRdp();
        } else {
            EmitActive emitter(this);
            m_lastError = VirtualMonitorHelpers::helperErrorMessage(exitCode);
            process->deleteLater();
            m_process = nullptr;
            m_macHelperRequestSent = false;
        }
    });

    m_process = process;
    process->start();

    if (!process->waitForStarted()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Failed to start virtual monitor helper" << process->error() << process->errorString();
        m_lastError = process->errorString();
        m_process = nullptr;
        process->deleteLater();
        return false;
    }

    // The helper takes the password on stdin so it never shows up in argv.
    process->write(password.toUtf8() + '\n');
    process->closeWriteChannel();
    return true;
}

void VirtualMonitorPlugin::onMacHelperOutput()
{
    if (!m_process)
        return;

    m_macHelperBuffer += QString::fromUtf8(m_process->readAllStandardOutput());
    qsizetype newline = -1;
    while ((newline = m_macHelperBuffer.indexOf(u'\n')) >= 0) {
        const QString line = m_macHelperBuffer.left(newline);
        m_macHelperBuffer.remove(0, newline + 1);
        const auto event = VirtualMonitorHelpers::parseHelperLine(line);
        switch (event.kind) {
        case VirtualMonitorHelpers::HelperEvent::Ready: {
            const QString readyPort = event.fields.value(QStringLiteral("port"), m_macHelperPort);
            const QString certSha1 = event.fields.value(QStringLiteral("cert_sha1"));
            qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor helper listening on port" << readyPort << "cert" << certSha1;
            if (m_macHelperRequestSent)
                break;
            // The listener is up now, so the peer can connect as soon as it gets this.
            m_macHelperRequestSent = true;
            m_macHelperPort = readyPort;
            m_macHelperCertSha1 = certSha1;
            NetworkPacket np(PACKET_TYPE_VIRTUALMONITOR_REQUEST);
            np.set(QS("protocol"), QS("rdp"));
            np.set(QS("username"), QS("user"));
            np.set(QS("password"), m_macHelperPassword);
            np.set(QS("port"), m_macHelperPort);
            if (!m_macHelperCertSha1.isEmpty())
                np.set(QS("cert_sha1"), m_macHelperCertSha1);
            sendPacket(np);
            break;
        }
        case VirtualMonitorHelpers::HelperEvent::Connected:
            qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor client connected:" << event.fields;
            break;
        case VirtualMonitorHelpers::HelperEvent::Ended:
            qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor session ended:" << event.fields.value(QStringLiteral("reason"));
            break;
        case VirtualMonitorHelpers::HelperEvent::Error:
            qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "virtual monitor helper error:" << event.fields.value(QStringLiteral("message"));
            break;
        case VirtualMonitorHelpers::HelperEvent::Unknown:
            break;
        }
    }
}
#endif

#if defined(Q_OS_WIN)
bool VirtualMonitorPlugin::launchMstsc(const QHostAddress &host, quint16 port, const QString &user, const QString &password)
{
    EmitActive emitter(this);

    // A second request replaces a running viewer rather than stacking windows.
    if (m_viewer) {
        m_viewer->terminate();
        if (!m_viewer->waitForFinished(2000)) {
            m_viewer->kill();
            m_viewer->waitForFinished();
        }
    }
    cleanupViewer();

    const QString executable = QStandardPaths::findExecutable(QS("mstsc"));
    if (executable.isEmpty()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "mstsc.exe not found";
        return false;
    }

    const QString hostString = VirtualMonitorHelpers::rdpHostString(host);
    const auto geometry = primaryScreenGeometry();
    m_rdpFile = std::make_unique<QTemporaryFile>(QDir::tempPath() + QS("/kdeconnect-XXXXXX.rdp"));
    if (!m_rdpFile->open()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Could not create the .rdp file" << m_rdpFile->errorString();
        m_rdpFile.reset();
        return false;
    }
    m_rdpFile->write(VirtualMonitorHelpers::rdpFileContents(hostString, port, user, geometry.first, geometry.second));
    m_rdpFile->close();

    // Session-only generic credential, the same entry "cmdkey /generic:" writes.
    const QString target = VirtualMonitorHelpers::credentialTarget(hostString);
    m_credentialTarget = target;
    if (!vmonWinWriteCredential(reinterpret_cast<const wchar_t *>(target.utf16()),
                                reinterpret_cast<const wchar_t *>(user.utf16()),
                                reinterpret_cast<const wchar_t *>(password.utf16()),
                                std::size_t(password.size()))) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR)
            << "could not store the one-time credential for" << m_credentialTarget;
        cleanupViewer();
        return false;
    }

    m_viewer = new QProcess(this);
    m_viewer->setProgram(executable);
    m_viewer->setArguments({QDir::toNativeSeparators(m_rdpFile->fileName())});
    connect(m_viewer, &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus) {
        EmitActive emitter(this);
        qCDebug(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "mstsc finished with" << exitCode;
        cleanupViewer();
    });

    m_viewer->start();
    if (!m_viewer->waitForStarted()) {
        qCWarning(KDECONNECT_PLUGIN_VIRTUALMONITOR) << "Failed to start mstsc" << m_viewer->error() << m_viewer->errorString();
        cleanupViewer();
        return false;
    }
    return true;
}

void VirtualMonitorPlugin::cleanupViewer()
{
    if (!m_credentialTarget.isEmpty()) {
        vmonWinDeleteCredential(reinterpret_cast<const wchar_t *>(m_credentialTarget.utf16()));
        m_credentialTarget.clear();
    }
    m_rdpFile.reset();
    if (m_viewer) {
        QProcess *viewer = m_viewer;
        m_viewer = nullptr;
        QObject::disconnect(viewer, nullptr, this, nullptr);
        viewer->deleteLater();
    }
}
#endif

bool VirtualMonitorPlugin::checkRdpClient() const
{
#if defined(Q_OS_WIN)
    // mstsc is always present on Windows and we drive it directly.
    if (!QStandardPaths::findExecutable(QS("mstsc")).isEmpty())
        return true;
#endif

    // krdc is default on KDE
    if (!QStandardPaths::findExecutable(QS("krdc")).isEmpty())
        return true;

    // Check if another client is available
    return checkDefaultSchemeHandler(QS("rdp"));
}

bool VirtualMonitorPlugin::checkDefaultSchemeHandler(const QString &scheme) const
{
    // TODO: macOS. Could use: defaults read com.apple.LaunchServices/com.apple.launchservices.secure
#if defined(Q_OS_WIN)
    // Scheme handlers are stored in the registry on Windows
    // https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/aa767914(v=vs.85)

    // Check if url handler is present
    QSettings handler(QS("HKEY_CLASSES_ROOT\\") + scheme, QSettings::Registry64Format);
    if (handler.value("URL Protocol").isNull())
        return false;

    // Check if a command is actually present
    QSettings command(QS("HKEY_CLASSES_ROOT\\") + scheme + QS("\\shell\\open\\command"), QSettings::Registry64Format);
    return !command.value("Default").isNull();
#else
    KService::Ptr service = KApplicationTrader::preferredService(QS("x-scheme-handler/") + scheme);
    const QString defaultApp = service ? service->desktopEntryName() : QString();
    return !defaultApp.isEmpty();
#endif
}

#include "moc_virtualmonitorplugin.cpp"
#include "virtualmonitorplugin.moc"
