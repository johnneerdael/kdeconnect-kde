/**
 * SPDX-FileCopyrightText: 2026 KDE Connect contributors
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#include "virtualmonitorwin32.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincred.h>

#include <cstring>

bool vmonWinWriteCredential(const wchar_t *target, const wchar_t *user,
                            const wchar_t *password, std::size_t passwordChars)
{
    if (!target || !*target || !user)
        return false;

    CREDENTIALW cred = {};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(target);
    cred.UserName = const_cast<LPWSTR>(user);
    if (password && passwordChars > 0) {
        cred.CredentialBlob = const_cast<LPBYTE>(reinterpret_cast<const BYTE *>(password));
        cred.CredentialBlobSize = static_cast<DWORD>(passwordChars * sizeof(wchar_t));
    }
    cred.Persist = CRED_PERSIST_SESSION;
    return CredWriteW(&cred, 0) != FALSE;
}

void vmonWinDeleteCredential(const wchar_t *target)
{
    if (!target || !*target)
        return;
    CredDeleteW(target, CRED_TYPE_GENERIC, 0);
}

bool vmonWinPinCertHash(const wchar_t *host, const unsigned char *sha1, std::size_t len)
{
    if (!host || !*host || !sha1 || len == 0)
        return false;

    const wchar_t *keyPrefix = L"Software\\Microsoft\\Terminal Server Client\\Servers\\";
    wchar_t key[512];
    const std::size_t prefixChars = (sizeof(L"Software\\Microsoft\\Terminal Server Client\\Servers\\") / sizeof(wchar_t)) - 1;
    std::size_t hostChars = 0;
    while (host[hostChars] && prefixChars + hostChars + 1 < sizeof(key) / sizeof(key[0]))
        hostChars++;
    if (host[hostChars] != L'\0')
        return false;
    memcpy(key, keyPrefix, prefixChars * sizeof(wchar_t));
    memcpy(key + prefixChars, host, (hostChars + 1) * sizeof(wchar_t));

    HKEY handle = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &handle, nullptr)
        != ERROR_SUCCESS)
        return false;
    const LONG rc = RegSetValueExW(handle,
                                   L"CertHash",
                                   0,
                                   REG_BINARY,
                                   reinterpret_cast<const BYTE *>(sha1),
                                   static_cast<DWORD>(len));
    RegCloseKey(handle);
    return rc == ERROR_SUCCESS;
}

#endif
