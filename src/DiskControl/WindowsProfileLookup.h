#pragma once

#include <windows.h>
#include <wbemidl.h>
#include <oleauto.h>
#include <sddl.h>
#include <aclapi.h>

#include <memory>
#include <string>
#include <utility>

namespace WindowsProfileLookup {
inline bool isUserProfileSid(const std::wstring& sidText) {
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(sidText.c_str(), &sid)) return false;

    const bool system = IsWellKnownSid(sid, WinLocalSystemSid) ||
        IsWellKnownSid(sid, WinLocalServiceSid) || IsWellKnownSid(sid, WinNetworkServiceSid);
    LocalFree(sid);
    return !system;
}

inline DWORD readProfileOwner(std::wstring path, PSID expected, bool& matches, bool& systemOwned) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD error = GetNamedSecurityInfoW(path.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner, nullptr, nullptr, nullptr, &descriptor);
    matches = owner && IsValidSid(owner) && EqualSid(owner, expected);
    systemOwned = owner && IsValidSid(owner) &&
        (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    LocalFree(descriptor);
    return error;
}

inline DWORD findOwnedProfileDirectory(const std::wstring& profilesRoot, const std::wstring& sid, std::wstring& path) {
    path.clear();
    PSID expected = nullptr;
    if (!isUserProfileSid(sid) || !ConvertStringSidToSidW(sid.c_str(), &expected)) return ERROR_INVALID_SID;
    const std::unique_ptr<void, decltype(&LocalFree)> sidMemory(expected, LocalFree);

    WIN32_FIND_DATAW item{};
    const HANDLE search = FindFirstFileW((profilesRoot + L"\\*").c_str(), &item);
    if (search == INVALID_HANDLE_VALUE) return GetLastError();
    const std::unique_ptr<void, decltype(&FindClose)> entries(search, FindClose);
    std::wstring match;
    DWORD metadataError = ERROR_SUCCESS;
    do {
        const std::wstring name = item.cFileName;
        if (!(item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || name == L"." || name == L"..") continue;
        const std::wstring candidate = profilesRoot + L"\\" + name;
        const std::wstring hive = candidate + L"\\NTUSER.DAT";
        const DWORD hiveAttributes = GetFileAttributesW(hive.c_str());
        if (hiveAttributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) metadataError = error;
            continue;
        }
        if (hiveAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;

        bool directoryMatches, directoryManaged, hiveMatches, hiveManaged;
        const DWORD directoryError = readProfileOwner(candidate, expected, directoryMatches, directoryManaged);
        const DWORD hiveError = readProfileOwner(hive, expected, hiveMatches, hiveManaged);
        if (directoryError || hiveError) {
            metadataError = directoryError ? directoryError : hiveError;
            continue;
        }
        if ((!directoryMatches && !directoryManaged) || (!hiveMatches && !hiveManaged) ||
            (!directoryMatches && !hiveMatches)) continue;
        if (!match.empty()) return ERROR_DUP_NAME;
        match = candidate;
    } while (FindNextFileW(search, &item));
    const DWORD enumerationError = GetLastError();
    if (enumerationError != ERROR_NO_MORE_FILES) return enumerationError;
    if (match.empty()) return metadataError ? metadataError : ERROR_NOT_FOUND;
    path = std::move(match);
    return ERROR_SUCCESS;
}

inline DWORD checkProfilePolicyPath(const std::wstring& profileDirectory) {
    for (const auto suffix : { L"\\AppData", L"\\AppData\\Local", L"\\AppData\\Local\\DistControl",
            L"\\AppData\\Local\\DistControl\\allow.json" }) {
        const DWORD attributes = GetFileAttributesW((profileDirectory + suffix).c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) return GetLastError();
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}

template<class T>
struct ComRelease {
    void operator()(T* object) const {
        if (object) object->Release();
    }
};

struct Apartment {
    const HRESULT status = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    ~Apartment() {
        if (SUCCEEDED(status)) CoUninitialize();
    }
};

inline HRESULT useWindowsCredentials(IUnknown* proxy) {
    return CoSetProxyBlanket(proxy, RPC_C_AUTHN_DEFAULT, RPC_C_AUTHZ_DEFAULT,
        COLE_DEFAULT_PRINCIPAL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE);
}

inline HRESULT readWmiValue(IWbemClassObject* profile, const wchar_t* name, std::wstring& text) {
    text.clear();
    VARIANT value{};
    VariantInit(&value);
    const HRESULT result = profile->Get(name, 0, &value, nullptr, nullptr);
    if (SUCCEEDED(result) && value.vt == VT_BSTR && value.bstrVal) {
        const std::unique_ptr<OLECHAR, decltype(&SysFreeString)> stringValue(value.bstrVal, SysFreeString);
        value.vt = VT_EMPTY;
        text.assign(stringValue.get(), SysStringLen(stringValue.get()));
    }
    VariantClear(&value);
    return FAILED(result) ? result : text.empty() ? WBEM_E_INVALID_OBJECT : S_OK;
}

inline HRESULT readWmiProfilePath(const std::wstring& computer, const std::wstring& sid, std::wstring& path) {
    path.clear();
    // The SID is a canonical Windows SID. Restrict characters before embedding it in WQL.
    if (computer.empty() || computer.find_first_of(L"\\/:\" \t\r\n") != std::wstring::npos ||
        sid.compare(0, 4, L"S-1-") != 0 || sid.find_first_not_of(L"0123456789-", 4) != std::wstring::npos) {
        return E_INVALIDARG;
    }

    Apartment apartment;
    if (FAILED(apartment.status) && apartment.status != RPC_E_CHANGED_MODE) return apartment.status;

    HRESULT result = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    if (FAILED(result) && result != RPC_E_TOO_LATE) return result;

    IWbemLocator* rawLocator = nullptr;
    result = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
        reinterpret_cast<void**>(&rawLocator));
    std::unique_ptr<IWbemLocator, ComRelease<IWbemLocator>> locator(rawLocator);
    if (FAILED(result)) return result;

    const auto makeBstr = [](const std::wstring& value) {
        return std::unique_ptr<OLECHAR, decltype(&SysFreeString)>(SysAllocString(value.c_str()), SysFreeString);
    };
    const auto nameSpace = makeBstr(L"\\\\" + computer + L"\\root\\cimv2");
    if (!nameSpace) return E_OUTOFMEMORY;

    IWbemServices* rawService = nullptr;
    result = locator->ConnectServer(nameSpace.get(), nullptr, nullptr, nullptr,
        WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &rawService);
    std::unique_ptr<IWbemServices, ComRelease<IWbemServices>> service(rawService);
    if (FAILED(result)) return result;

    result = useWindowsCredentials(service.get());
    if (FAILED(result)) return result;
    const auto language = makeBstr(L"WQL");
    const auto query = makeBstr(L"SELECT SID, LocalPath FROM Win32_UserProfile WHERE SID = '" + sid + L"' AND Special = FALSE");
    if (!language || !query) return E_OUTOFMEMORY;

    IEnumWbemClassObject* rawRows = nullptr;
    result = service->ExecQuery(language.get(), query.get(), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &rawRows);
    std::unique_ptr<IEnumWbemClassObject, ComRelease<IEnumWbemClassObject>> rows(rawRows);
    if (FAILED(result)) return result;

    result = useWindowsCredentials(rows.get());
    if (FAILED(result)) return result;
    IWbemClassObject* rawProfile = nullptr;
    ULONG count = 0;
    result = rows->Next(8000, 1, &rawProfile, &count);
    std::unique_ptr<IWbemClassObject, ComRelease<IWbemClassObject>> profile(rawProfile);
    if (FAILED(result)) return result;
    if (result == WBEM_S_TIMEDOUT) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (count != 1 || !profile) return WBEM_E_NOT_FOUND;

    std::wstring foundSid, foundPath;
    result = readWmiValue(profile.get(), L"SID", foundSid);
    if (FAILED(result)) return result;
    if (foundSid != sid) return WBEM_E_INVALID_OBJECT;
    result = readWmiValue(profile.get(), L"LocalPath", foundPath);
    if (FAILED(result)) return result;

    IWbemClassObject* rawExtra = nullptr;
    count = 0;
    result = rows->Next(8000, 1, &rawExtra, &count);
    std::unique_ptr<IWbemClassObject, ComRelease<IWbemClassObject>> extra(rawExtra);
    if (FAILED(result)) return result;
    if (result == WBEM_S_TIMEDOUT) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (count != 0 || result != WBEM_S_FALSE) return WBEM_E_INVALID_OBJECT;

    path = std::move(foundPath);
    return S_OK;
}
}
