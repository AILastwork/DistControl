#pragma once

#include <windows.h>
#include <wbemidl.h>
#include <oleauto.h>
#include <sddl.h>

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
