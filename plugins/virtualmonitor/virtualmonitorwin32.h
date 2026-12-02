/**
 * SPDX-FileCopyrightText: 2026 KDE Connect contributors
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#pragma once

/* The Win32 side of the Windows viewer: the session-only credential mstsc reads
 * (the same entry "cmdkey /generic:" writes) and the certificate pin mstsc keeps
 * per server host. Deliberately free of Qt so it can be compiled on its own
 * against the Windows headers. */

#ifdef _WIN32

#include <cstddef>

/// CredWriteW a generic credential for \a target (CRED_PERSIST_SESSION).
/// \a password is UTF-16 and \a passwordChars code units long; 0 disables it.
bool vmonWinWriteCredential(const wchar_t *target, const wchar_t *user,
                            const wchar_t *password, std::size_t passwordChars);

/// CredDeleteW the credential for \a target. Missing credentials are not an error.
void vmonWinDeleteCredential(const wchar_t *target);

/// Store SHA-1 \a sha1 as regeneration-free CertHash under
/// HKCU\Software\Microsoft\Terminal Server Client\Servers\<host>.
bool vmonWinPinCertHash(const wchar_t *host, const unsigned char *sha1, std::size_t len);

#endif
