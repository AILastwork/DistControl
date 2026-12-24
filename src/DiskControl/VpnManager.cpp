#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#ifndef WINVER
#define WINVER 0x0601
#endif

#include "VpnManager.h"

#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ras.h>
#include <raserror.h>
#include <shlobj.h>
#include <winhttp.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <cwctype>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr DWORD kHttpConnectTimeoutMs = 5000;
constexpr DWORD kHttpOperationTimeoutMs = 8000;
constexpr size_t kMaximumPublicIpResponseBytes = 256;

std::mutex gLocalRouteMutex;
std::map<std::wstring, std::set<std::wstring>> gLocalRouteBaselines;

#ifdef DISKCONTROL_TESTING
bool gNetworkOperationsStubbedForTests = false;
DWORD gDialErrorForTests = 0;
#endif

bool equalsIgnoreCase(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(
        left.c_str(), static_cast<int>(left.size()),
        right.c_str(), static_cast<int>(right.size()),
        TRUE) == CSTR_EQUAL;
}

std::wstring trim(const std::wstring& text) {
    const size_t first = text.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) {
        return {};
    }
    const size_t last = text.find_last_not_of(L" \t\r\n");
    return text.substr(first, last - first + 1);
}

std::wstring utf8ToWide(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) {
        throw std::runtime_error("VPN public IP service returned invalid UTF-8.");
    }
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

std::string narrowAscii(const std::wstring& text) {
    std::string result;
    result.reserve(text.size());
    for (wchar_t ch : text) {
        result.push_back(ch >= 32 && ch <= 126 ? static_cast<char>(ch) : '?');
    }
    return result;
}

std::wstring widenError(const char* text) {
    std::wstring result;
    if (!text) {
        return result;
    }
    while (*text) {
        result.push_back(static_cast<unsigned char>(*text++));
    }
    return result;
}

void reportProgress(const VpnProgressCallback& progress, const std::wstring& message) {
    if (progress) {
        progress(message);
    }
}

std::runtime_error rasError(const char* operation, DWORD error) {
    wchar_t message[512]{};
    if (RasGetErrorStringW(error, message, static_cast<DWORD>(std::size(message))) != ERROR_SUCCESS) {
        return std::runtime_error(std::string(operation) + " failed. RAS error " + std::to_string(error) + ".");
    }
    return std::runtime_error(
        std::string(operation) + " failed. RAS error " + std::to_string(error) + ": " + narrowAscii(message));
}

void copyRasText(wchar_t* destination, size_t capacity, const std::wstring& source) {
    if (source.size() >= capacity) {
        throw std::runtime_error("VPN profile or credential value is too long for Windows RAS.");
    }
    wcscpy_s(destination, capacity, source.c_str());
}

std::wstring allUsersPhonebookPath() {
    wchar_t commonAppData[MAX_PATH]{};
    const HRESULT result = SHGetFolderPathW(
        nullptr, CSIDL_COMMON_APPDATA, nullptr, SHGFP_TYPE_CURRENT, commonAppData);
    if (FAILED(result)) {
        throw std::runtime_error("Cannot locate the all-users Windows VPN phonebook.");
    }
    return std::wstring(commonAppData) + L"\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk";
}

std::vector<RASCONNW> rasActiveConnections() {
    DWORD bytes = sizeof(RASCONNW);
    DWORD count = 0;
    std::vector<RASCONNW> connections(1);
    connections[0].dwSize = sizeof(RASCONNW);

    DWORD error = RasEnumConnectionsW(connections.data(), &bytes, &count);
    if (error == ERROR_BUFFER_TOO_SMALL) {
        connections.resize((bytes + sizeof(RASCONNW) - 1) / sizeof(RASCONNW));
        connections[0].dwSize = sizeof(RASCONNW);
        error = RasEnumConnectionsW(connections.data(), &bytes, &count);
    }
    if (error != ERROR_SUCCESS) {
        throw rasError("VPN connection enumeration", error);
    }
    connections.resize(count);
    return connections;
}

DWORD hangUpProfileConnections(const std::wstring& profileName) {
    DWORD firstError = ERROR_SUCCESS;
    for (const RASCONNW& connection : rasActiveConnections()) {
        if (!equalsIgnoreCase(connection.szEntryName, profileName)) {
            continue;
        }
        const DWORD error = RasHangUpW(connection.hrasconn);
        if (firstError == ERROR_SUCCESS && error != ERROR_SUCCESS) {
            firstError = error;
        }
    }
    return firstError;
}

const wchar_t* phonebookArgument(const std::wstring& phonebookPath) {
    return phonebookPath.empty() ? nullptr : phonebookPath.c_str();
}

std::wstring phonebookForProfile(const VpnProfile& profile) {
    return profile.phonebookScope == VpnPhonebookScope::AllUsers
        ? allUsersPhonebookPath()
        : std::wstring();
}

bool pathsEqual(const std::wstring& left, const std::wstring& right) {
    if (left.empty() || right.empty()) {
        return left.empty() && right.empty();
    }
    return equalsIgnoreCase(left, right);
}

bool connectionMatchesProfile(const RASCONNW& connection, const VpnProfile& profile) {
    if (!equalsIgnoreCase(connection.szEntryName, profile.name)) {
        return false;
    }
    const std::wstring allUsers = allUsersPhonebookPath();
    const std::wstring connectionPhonebook = connection.szPhonebook;
    if (profile.phonebookScope == VpnPhonebookScope::AllUsers) {
        return pathsEqual(connectionPhonebook, allUsers);
    }
    return !pathsEqual(connectionPhonebook, allUsers);
}

std::vector<WindowsVpnProfileInfo> enumeratePhonebookProfiles(
    const std::wstring& phonebookPath,
    VpnPhonebookScope scope) {
    DWORD bytes = sizeof(RASENTRYNAMEW);
    DWORD count = 0;
    std::vector<RASENTRYNAMEW> entries(1);
    entries[0].dwSize = sizeof(RASENTRYNAMEW);
    DWORD error = RasEnumEntriesW(
        nullptr, phonebookArgument(phonebookPath), entries.data(), &bytes, &count);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
        error == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY || error == ERROR_CANNOT_OPEN_PHONEBOOK) {
        return {};
    }
    if (error == ERROR_BUFFER_TOO_SMALL) {
        entries.resize((bytes + sizeof(RASENTRYNAMEW) - 1) / sizeof(RASENTRYNAMEW));
        entries[0].dwSize = sizeof(RASENTRYNAMEW);
        error = RasEnumEntriesW(
            nullptr, phonebookArgument(phonebookPath), entries.data(), &bytes, &count);
    }
    if (error != ERROR_SUCCESS) {
        throw rasError("VPN profile enumeration", error);
    }

    std::vector<WindowsVpnProfileInfo> result;
    result.reserve(count);
    for (DWORD index = 0; index < count; ++index) {
        WindowsVpnProfileInfo profile;
        profile.name = entries[index].szEntryName;
        profile.phonebookScope = scope;

        RASENTRYW entry{};
        entry.dwSize = sizeof(entry);
        DWORD entrySize = sizeof(entry);
        DWORD deviceInfoSize = 0;
        const DWORD readError = RasGetEntryPropertiesW(
            phonebookArgument(phonebookPath), profile.name.c_str(),
            &entry, &entrySize, nullptr, &deviceInfoSize);
        if (readError == ERROR_SUCCESS) {
            profile.serverAddress = entry.szLocalPhoneNumber;
            profile.tunnelType = entry.szDeviceName;
        }
        result.push_back(std::move(profile));
    }
    return result;
}

bool isValidIpAddressValue(const std::wstring& value) {
    IN_ADDR ipv4{};
    if (InetPtonW(AF_INET, value.c_str(), &ipv4) == 1) {
        return true;
    }
    IN6_ADDR ipv6{};
    return InetPtonW(AF_INET6, value.c_str(), &ipv6) == 1;
}

bool isLocalIpv4Address(const IN_ADDR& address) {
    const ULONG value = ntohl(address.S_un.S_addr);
    return (value & 0xFF000000UL) == 0x0A000000UL ||
        (value & 0xFFF00000UL) == 0xAC100000UL ||
        (value & 0xFFFF0000UL) == 0xC0A80000UL ||
        (value & 0xFFFF0000UL) == 0xA9FE0000UL;
}

std::wstring ipv4Text(const IN_ADDR& address) {
    wchar_t text[INET_ADDRSTRLEN]{};
    if (!InetNtopW(AF_INET, &address, text, static_cast<DWORD>(std::size(text)))) {
        throw std::runtime_error("VPN local network route address could not be formatted.");
    }
    return text;
}

std::set<std::wstring> captureLocalPhysicalRoutes() {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    const DWORD error = GetIpForwardTable2(AF_INET, &table);
    if (error != NO_ERROR) {
        throw std::runtime_error(
            "VPN local network route enumeration failed. Windows error " + std::to_string(error) + ".");
    }

    std::set<std::wstring> routes;
    try {
        for (ULONG index = 0; index < table->NumEntries; ++index) {
            const MIB_IPFORWARD_ROW2& route = table->Table[index];
            if (route.DestinationPrefix.Prefix.si_family != AF_INET ||
                route.DestinationPrefix.PrefixLength == 0 ||
                !isLocalIpv4Address(route.DestinationPrefix.Prefix.Ipv4.sin_addr)) {
                continue;
            }

            MIB_IF_ROW2 interfaceRow{};
            interfaceRow.InterfaceLuid = route.InterfaceLuid;
            if (GetIfEntry2(&interfaceRow) != NO_ERROR ||
                !interfaceRow.InterfaceAndOperStatusFlags.HardwareInterface ||
                interfaceRow.OperStatus != IfOperStatusUp) {
                continue;
            }

            routes.insert(
                ipv4Text(route.DestinationPrefix.Prefix.Ipv4.sin_addr) + L"/" +
                std::to_wstring(route.DestinationPrefix.PrefixLength) + L"@" +
                std::to_wstring(route.InterfaceLuid.Value));
        }
    }
    catch (...) {
        FreeMibTable(table);
        throw;
    }
    FreeMibTable(table);
    return routes;
}

void rememberLocalRouteBaseline(
    const std::wstring& profileName,
    const std::set<std::wstring>& routes,
    bool replaceExisting) {
    std::lock_guard<std::mutex> lock(gLocalRouteMutex);
    auto found = gLocalRouteBaselines.find(profileName);
    if (found == gLocalRouteBaselines.end() || replaceExisting) {
        gLocalRouteBaselines[profileName] = routes;
    }
}

size_t verifyLocalRoutePreservation(const std::wstring& profileName) {
    const std::set<std::wstring> currentRoutes = captureLocalPhysicalRoutes();
    std::set<std::wstring> baseline;
    {
        std::lock_guard<std::mutex> lock(gLocalRouteMutex);
        auto found = gLocalRouteBaselines.find(profileName);
        if (found == gLocalRouteBaselines.end()) {
            gLocalRouteBaselines.emplace(profileName, currentRoutes);
            baseline = currentRoutes;
        }
        else {
            baseline = found->second;
        }
    }

    std::vector<std::wstring> missing;
    for (const std::wstring& route : baseline) {
        if (currentRoutes.find(route) == currentRoutes.end()) {
            missing.push_back(route);
        }
    }
    if (!missing.empty()) {
        std::wstring details;
        for (const std::wstring& route : missing) {
            if (!details.empty()) {
                details += L", ";
            }
            details += route;
        }
        const DWORD disconnectError = hangUpProfileConnections(profileName);
        if (disconnectError != ERROR_SUCCESS) {
            details += L"; disconnectError=" + std::to_wstring(disconnectError);
        }
        throw std::runtime_error(
            "VPN local network routes were replaced. Missing=" + narrowAscii(details) + ".");
    }
    return baseline.size();
}

class InternetHandle {
public:
    explicit InternetHandle(HINTERNET handle = nullptr) : handle_(handle) {}
    ~InternetHandle() {
        if (handle_) {
            WinHttpCloseHandle(handle_);
        }
    }
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    HINTERNET get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr; }

private:
    HINTERNET handle_ = nullptr;
};
}

bool VpnManager::profileExists(const VpnProfile& profile) {
    if (profile.mode == VpnProfileMode::Direct) {
        return true;
    }
    const std::wstring phonebook = phonebookForProfile(profile);
    for (const WindowsVpnProfileInfo& installed : enumeratePhonebookProfiles(
        phonebook, profile.phonebookScope)) {
        if (equalsIgnoreCase(installed.name, profile.name)) {
            return true;
        }
    }
    return false;
}

bool VpnManager::hasStoredCredentials(const VpnProfile& profile) {
    if (profile.mode == VpnProfileMode::Direct) {
        return true;
    }
    const std::wstring phonebook = phonebookForProfile(profile);
    RASCREDENTIALSW credentials{};
    credentials.dwSize = sizeof(credentials);
    credentials.dwMask = RASCM_UserName | RASCM_Password;
    const DWORD error = RasGetCredentialsW(
        phonebookArgument(phonebook), profile.name.c_str(), &credentials);
    if (error == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY) {
        return false;
    }
    if (error != ERROR_SUCCESS) {
        throw rasError("VPN credential check", error);
    }
    return (credentials.dwMask & RASCM_UserName) != 0 &&
        (credentials.dwMask & RASCM_Password) != 0 &&
        credentials.szUserName[0] != L'\0';
}

void VpnManager::saveCredentials(
    const VpnProfile& profile,
    const std::wstring& userName,
    const std::wstring& password) {
    if (profile.mode == VpnProfileMode::Direct) {
        return;
    }
    if (profile.name.empty() || userName.empty() || password.empty()) {
        throw std::runtime_error("VPN profile, user name and password are required.");
    }

    const std::wstring phonebook = phonebookForProfile(profile);
    RASCREDENTIALSW credentials{};
    credentials.dwSize = sizeof(credentials);
    credentials.dwMask = RASCM_UserName | RASCM_Password;
    copyRasText(credentials.szUserName, std::size(credentials.szUserName), userName);
    copyRasText(credentials.szPassword, std::size(credentials.szPassword), password);
    const DWORD error = RasSetCredentialsW(
        phonebookArgument(phonebook), profile.name.c_str(), &credentials, FALSE);
    SecureZeroMemory(credentials.szPassword, sizeof(credentials.szPassword));
    if (error != ERROR_SUCCESS) {
        throw rasError("VPN credential save", error);
    }
}

bool VpnManager::isConnected(const VpnProfile& profile) {
    if (profile.mode == VpnProfileMode::Direct) {
        return rasActiveConnections().empty();
    }
    for (const RASCONNW& connection : rasActiveConnections()) {
        if (connectionMatchesProfile(connection, profile)) {
            return true;
        }
    }
    return false;
}

std::vector<WindowsVpnProfileInfo> VpnManager::installedProfiles() {
    return installedProfiles({}, allUsersPhonebookPath());
}

std::vector<WindowsVpnProfileInfo> VpnManager::installedProfiles(
    const std::wstring& currentUserPhonebookPath,
    const std::wstring& allUsersPhonebookPathValue) {
    std::vector<WindowsVpnProfileInfo> result = enumeratePhonebookProfiles(
        currentUserPhonebookPath, VpnPhonebookScope::CurrentUser);
    std::vector<WindowsVpnProfileInfo> allUsers = enumeratePhonebookProfiles(
        allUsersPhonebookPathValue, VpnPhonebookScope::AllUsers);
    result.insert(result.end(), allUsers.begin(), allUsers.end());

    const bool localEnumeration = currentUserPhonebookPath.empty() &&
        pathsEqual(allUsersPhonebookPathValue, allUsersPhonebookPath());
    if (localEnumeration) {
        for (WindowsVpnProfileInfo& profile : result) {
            VpnProfile configured;
            configured.name = profile.name;
            configured.phonebookScope = profile.phonebookScope;
            profile.connected = isConnected(configured);
        }
    }
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        const int nameOrder = CompareStringOrdinal(
            left.name.c_str(), static_cast<int>(left.name.size()),
            right.name.c_str(), static_cast<int>(right.name.size()), TRUE);
        if (nameOrder != CSTR_EQUAL) {
            return nameOrder == CSTR_LESS_THAN;
        }
        return left.phonebookScope == VpnPhonebookScope::CurrentUser &&
            right.phonebookScope == VpnPhonebookScope::AllUsers;
    });
    result.erase(std::unique(result.begin(), result.end(), [](const auto& left, const auto& right) {
        return equalsIgnoreCase(left.name, right.name) &&
            left.phonebookScope == right.phonebookScope;
    }), result.end());
    return result;
}

std::vector<ActiveVpnConnectionInfo> VpnManager::activeConnections() {
#ifdef DISKCONTROL_TESTING
    if (gNetworkOperationsStubbedForTests) {
        return {};
    }
#endif
    std::vector<ActiveVpnConnectionInfo> result;
    for (const RASCONNW& connection : rasActiveConnections()) {
        result.push_back({ connection.szEntryName, connection.szPhonebook });
    }
    return result;
}

namespace {
std::mutex reserveLock;
VpnProfile reservePrimary, reserveChannel;
constexpr wchar_t reserveName[] = L"VPN - Резерв";
struct ChannelUnavailable : std::runtime_error {
    using std::runtime_error::runtime_error;
};
void clearReserve() {
    std::lock_guard<std::mutex> guard(reserveLock);
    reservePrimary = {};
    reserveChannel = {};
}
}

bool VpnManager::canUseReserve(const VpnProfile& primary, unsigned long error) {
    if (primary.mode != VpnProfileMode::WindowsVpn || !primary.enabled ||
        primary.name.empty() || equalsIgnoreCase(primary.name, reserveName)) return false;
    switch (error) {
    case 619: case 678: case 718: case 721:
    case 800: case 807: case 809: case 868:
    case ERROR_TIMEOUT: case ERROR_NETWORK_UNREACHABLE: case ERROR_HOST_UNREACHABLE:
        return true;
    default: return false;
    }
}

VpnProfile VpnManager::sessionProfile(const VpnProfile& primary) {
    std::lock_guard<std::mutex> guard(reserveLock);
    if (!primary.enabled || primary.mode != VpnProfileMode::WindowsVpn ||
        reservePrimary.name.empty() || !equalsIgnoreCase(primary.name, reservePrimary.name) ||
        primary.phonebookScope != reservePrimary.phonebookScope) return primary;
    auto actual = reserveChannel;
    actual.id = primary.id;
    actual.ipCheckUrl = primary.ipCheckUrl;
    return actual;
}

VpnVerificationResult VpnManager::connectWithReserve(const VpnProfile& primary,
    const std::vector<VpnProfile>& policy, bool dropped, const VpnProgressCallback& progress) {
    auto actual = sessionProfile(primary);
    if (!equalsIgnoreCase(actual.name, primary.name)) {
        for (const auto& configured : policy) {
            if (equalsIgnoreCase(configured.name, reserveName) && !configured.enabled)
                throw std::runtime_error("VPN profile is disabled by policy.");
        }
        if (isConnected(actual)) return verifyConnected(actual, progress);
        if (dropped) throw std::runtime_error("Reserve VPN connection is not active.");
        clearReserve();
    }
    if (!dropped) {
        try { return connectAndVerify(primary, progress); }
        catch (const ChannelUnavailable& error) {
            reportProgress(progress, L"Основной VPN недоступен. " + widenError(error.what()));
        }
    }
    if (!canUseReserve(primary, ERROR_NETWORK_UNREACHABLE))
        throw std::runtime_error("VPN connection is not active.");
    for (const auto& configured : policy) {
        if (equalsIgnoreCase(configured.name, reserveName) && !configured.enabled)
            throw std::runtime_error("VPN profile is disabled by policy.");
    }
    VpnProfile backup = primary;
    backup.name = reserveName;
    backup.serverAddress.clear();
    backup.phonebookScope = VpnPhonebookScope::CurrentUser;
#ifdef DISKCONTROL_TESTING
    if (!gNetworkOperationsStubbedForTests)
#endif
    if (!profileExists(backup)) {
        backup.phonebookScope = VpnPhonebookScope::AllUsers;
        if (!profileExists(backup)) throw std::runtime_error("Reserve VPN profile is not installed.");
    }
    if (!activeConnections().empty())
        throw std::runtime_error("Unexpected additional Windows VPN connection is active.");
    reportProgress(progress, L"Основной VPN недоступен. Подключаем VPN - Резерв.");
    auto result = connectAndVerify(backup, progress);
    std::lock_guard<std::mutex> guard(reserveLock);
    reservePrimary = primary;
    reserveChannel = backup;
    return result;
}

void VpnManager::disconnectAll(const VpnProgressCallback& progress) {
#ifdef DISKCONTROL_TESTING
    if (gNetworkOperationsStubbedForTests) {
        reportProgress(progress, L"Тестовый режим: активных VPN Windows нет.");
        return;
    }
#endif
    std::vector<RASCONNW> connections = rasActiveConnections();
    if (connections.empty()) {
        clearReserve();
        reportProgress(progress, L"Активных VPN-подключений Windows нет.");
        return;
    }

    DWORD firstError = ERROR_SUCCESS;
    for (const RASCONNW& connection : connections) {
        reportProgress(progress, L"Отключаем VPN-профиль «" +
            std::wstring(connection.szEntryName) + L"».");
        const DWORD error = RasHangUpW(connection.hrasconn);
        if (firstError == ERROR_SUCCESS && error != ERROR_SUCCESS) {
            firstError = error;
        }
    }
    if (firstError != ERROR_SUCCESS) {
        throw rasError("VPN disconnect all", firstError);
    }

    constexpr int maximumChecks = 75;
    for (int check = 0; check < maximumChecks; ++check) {
        if (rasActiveConnections().empty()) {
            clearReserve();
            reportProgress(progress, L"Все VPN-подключения Windows отключены.");
            return;
        }
        Sleep(200);
    }
    throw std::runtime_error("VPN disconnect all timed out.");
}

void VpnManager::disconnect(
    const VpnProfile& profile,
    const VpnProgressCallback& progress) {
    if (profile.mode == VpnProfileMode::Direct || profile.name.empty()) {
        return;
    }
    if (!isConnected(profile)) {
        clearReserve();
        reportProgress(progress, L"VPN-профиль «" + profile.name + L"» уже отключён.");
        return;
    }

    reportProgress(progress, L"Отключаем VPN-профиль «" + profile.name + L"».");
    DWORD error = ERROR_SUCCESS;
    for (const RASCONNW& connection : rasActiveConnections()) {
        if (!connectionMatchesProfile(connection, profile)) {
            continue;
        }
        const DWORD currentError = RasHangUpW(connection.hrasconn);
        if (error == ERROR_SUCCESS && currentError != ERROR_SUCCESS) {
            error = currentError;
        }
    }
    if (error != ERROR_SUCCESS) {
        throw rasError("VPN disconnect", error);
    }

    constexpr int maximumChecks = 50;
    for (int check = 0; check < maximumChecks; ++check) {
        if (!isConnected(profile)) {
            clearReserve();
            reportProgress(progress, L"VPN-профиль «" + profile.name + L"» отключён.");
            return;
        }
        Sleep(200);
    }
    throw std::runtime_error("VPN disconnect timed out.");
}

size_t VpnManager::localPhysicalRouteCount() {
    return captureLocalPhysicalRoutes().size();
}

VpnVerificationResult VpnManager::connectAndVerify(
    const VpnProfile& profile,
    const VpnProgressCallback& progress) {
#ifdef DISKCONTROL_TESTING
    if (gNetworkOperationsStubbedForTests) {
        if (gDialErrorForTests) {
            DWORD error = gDialErrorForTests;
            gDialErrorForTests = 0;
            if (canUseReserve(profile, error)) throw ChannelUnavailable("Test timeout");
            throw std::runtime_error("Test dial failed");
        }
        if (!profile.enabled) {
            throw std::runtime_error("Test network profile is incomplete.");
        }
        reportProgress(progress, L"Тестовый режим: сетевой профиль проверен.");
        return {
            profile.mode == VpnProfileMode::Direct ? L"Без VPN" : profile.name,
            L"",
            false,
            0
        };
    }
#endif
    if (profile.mode == VpnProfileMode::Direct) {
        return verifyDirect(profile, progress);
    }
    reportProgress(progress, L"Начинаем проверку VPN-профиля «" + profile.name + L"».");
    if (!profile.enabled) {
        throw std::runtime_error("VPN profile is disabled by policy.");
    }
    if (profile.name.empty()) {
        throw std::runtime_error("VPN profile name is not configured.");
    }
    if (!profileExists(profile)) {
        throw std::runtime_error("VPN Windows profile is not installed: " + narrowAscii(profile.name));
    }

    VpnVerificationResult result;
    result.profileName = profile.name;
    result.alreadyConnected = isConnected(profile);
    reportProgress(progress, result.alreadyConnected
        ? L"VPN-профиль уже подключён. Повторное соединение не требуется."
        : L"VPN-профиль пока не подключён. Готовим соединение Windows RAS.");
    const std::set<std::wstring> localRoutesBefore = captureLocalPhysicalRoutes();
    rememberLocalRouteBaseline(profile.name, localRoutesBefore, !result.alreadyConnected);
    reportProgress(progress, L"Сохранено локальных маршрутов перед VPN: " +
        std::to_wstring(localRoutesBefore.size()) + L".");

    HRASCONN openedConnection = nullptr;
    if (!result.alreadyConnected) {
        reportProgress(progress, L"Читаем сохранённые в Windows логин и пароль VPN.");
        RASCREDENTIALSW credentials{};
        credentials.dwSize = sizeof(credentials);
        credentials.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
        const std::wstring phonebook = phonebookForProfile(profile);
        DWORD error = RasGetCredentialsW(
            phonebookArgument(phonebook), profile.name.c_str(), &credentials);
        if (error != ERROR_SUCCESS) {
            throw rasError("VPN credential read", error);
        }
        if ((credentials.dwMask & RASCM_UserName) == 0 ||
            (credentials.dwMask & RASCM_Password) == 0 ||
            credentials.szUserName[0] == L'\0') {
            SecureZeroMemory(credentials.szPassword, sizeof(credentials.szPassword));
            throw std::runtime_error("VPN credentials are not configured.");
        }

        RASDIALPARAMSW parameters{};
        parameters.dwSize = sizeof(parameters);
        copyRasText(parameters.szEntryName, std::size(parameters.szEntryName), profile.name);
        copyRasText(parameters.szUserName, std::size(parameters.szUserName), credentials.szUserName);
        copyRasText(parameters.szPassword, std::size(parameters.szPassword), credentials.szPassword);
        if ((credentials.dwMask & RASCM_Domain) != 0) {
            copyRasText(parameters.szDomain, std::size(parameters.szDomain), credentials.szDomain);
        }
        SecureZeroMemory(credentials.szPassword, sizeof(credentials.szPassword));

        reportProgress(progress, L"Передаём Windows команду подключения VPN.");
        error = RasDialW(
            nullptr, phonebookArgument(phonebook), &parameters, 0, nullptr, &openedConnection);
        SecureZeroMemory(parameters.szPassword, sizeof(parameters.szPassword));
        if (error != ERROR_SUCCESS) {
            if (openedConnection) {
                RasHangUpW(openedConnection);
            }
            if (canUseReserve(profile, error)) {
                for (int attempt = 0; attempt < 20 && isConnected(profile); ++attempt) Sleep(100);
                throw ChannelUnavailable(rasError("VPN connection", error).what());
            }
            throw rasError("VPN connection", error);
        }
        reportProgress(progress, L"Windows сообщила об успешном подключении VPN.");
    }

    try {
        VpnVerificationResult verified = verifyConnected(profile, progress);
        verified.alreadyConnected = result.alreadyConnected;
        reportProgress(progress, L"VPN полностью проверен и готов для подключения токена.");
        return verified;
    }
    catch (...) {
        if (openedConnection) {
            reportProgress(progress, L"Проверка VPN не пройдена. Отключаем созданное этой операцией VPN-соединение.");
            RasHangUpW(openedConnection);
        }
        throw;
    }
}

VpnVerificationResult VpnManager::verifyConnected(
    const VpnProfile& profile,
    const VpnProgressCallback& progress) {
    if (profile.mode == VpnProfileMode::Direct) {
        return verifyDirect(profile, progress);
    }
    if (!profile.enabled) {
        throw std::runtime_error("VPN profile is disabled by policy.");
    }
    if (profile.name.empty()) {
        throw std::runtime_error("VPN profile name is not configured.");
    }
    if (!profileExists(profile)) {
        throw std::runtime_error("VPN Windows profile is not installed: " + narrowAscii(profile.name));
    }
    if (!isConnected(profile)) {
        throw std::runtime_error("VPN connection is not active: " + narrowAscii(profile.name));
    }

    const std::vector<ActiveVpnConnectionInfo> connections = activeConnections();
    if (connections.size() != 1) {
        throw std::runtime_error("Unexpected additional Windows VPN connection is active.");
    }

    VpnVerificationResult result;
    result.profileName = profile.name;
    result.alreadyConnected = true;
    reportProgress(progress, L"Проверяем, что VPN не нарушил маршруты локальной сети.");
    result.preservedLocalRouteCount = verifyLocalRoutePreservation(profile.name);
    reportProgress(progress, L"Локальная сеть доступна. Проверено маршрутов: " +
        std::to_wstring(result.preservedLocalRouteCount) + L".");
    try {
        result.publicIp = queryPublicIp(profile.ipCheckUrl);
        reportProgress(progress, L"Текущий внешний IP после подключения: " + result.publicIp + L".");
    }
    catch (const std::runtime_error& error) {
        reportProgress(progress,
            L"Внешний IP не удалось записать в журнал, но VPN подключён. Техническая причина: " +
            widenError(error.what()));
    }
    return result;
}

VpnVerificationResult VpnManager::verifyDirect(
    const VpnProfile& profile,
    const VpnProgressCallback& progress) {
    if (!profile.enabled) {
        throw std::runtime_error("VPN profile is disabled by policy.");
    }
    if (!rasActiveConnections().empty()) {
        throw std::runtime_error("Direct network mode requires all Windows VPN connections to be disconnected.");
    }

    VpnVerificationResult result;
    result.profileName = profile.name.empty() ? L"Без VPN" : profile.name;
    try {
        result.publicIp = queryPublicIp(profile.ipCheckUrl);
        reportProgress(progress, L"Текущий внешний IP без VPN: " + result.publicIp + L".");
    }
    catch (const std::runtime_error& error) {
        reportProgress(progress, L"Внешний IP не удалось записать в журнал. Техническая причина: " +
            widenError(error.what()));
    }
    return result;
}

std::wstring VpnManager::currentPublicIp(const std::wstring& url) {
    return queryPublicIp(url.empty() ? L"https://api.ipify.org" : url);
}

bool VpnManager::isValidPublicIp(const std::wstring& value) {
    return isValidIpAddressValue(trim(value));
}

std::wstring VpnManager::allUsersPhonebook() {
    return allUsersPhonebookPath();
}

#ifdef DISKCONTROL_TESTING
void VpnManager::failNextDialForTests(DWORD error) {
    gDialErrorForTests = error;
}

void VpnManager::setNetworkOperationsStubbedForTests(bool enabled) {
    gNetworkOperationsStubbedForTests = enabled;
    gDialErrorForTests = 0;
    clearReserve();
}
#endif

std::wstring VpnManager::queryPublicIp(const std::wstring& url) {
    URL_COMPONENTSW components{};
    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = static_cast<DWORD>(-1);
    components.dwHostNameLength = static_cast<DWORD>(-1);
    components.dwUrlPathLength = static_cast<DWORD>(-1);
    components.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &components)) {
        throw std::runtime_error("VPN public IP check URL is invalid.");
    }

    const std::wstring host(components.lpszHostName, components.dwHostNameLength);
    std::wstring path;
    if (components.lpszUrlPath && components.dwUrlPathLength > 0) {
        path.assign(components.lpszUrlPath, components.dwUrlPathLength);
    }
    if (components.lpszExtraInfo && components.dwExtraInfoLength > 0) {
        path.append(components.lpszExtraInfo, components.dwExtraInfoLength);
    }
    if (path.empty()) {
        path = L"/";
    }

    InternetHandle session(WinHttpOpen(
        L"DistControl/0.5", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        throw std::runtime_error("VPN public IP check could not initialize WinHTTP.");
    }
    WinHttpSetTimeouts(
        session.get(), kHttpConnectTimeoutMs, kHttpConnectTimeoutMs,
        kHttpOperationTimeoutMs, kHttpOperationTimeoutMs);

    InternetHandle connection(WinHttpConnect(session.get(), host.c_str(), components.nPort, 0));
    if (!connection) {
        throw std::runtime_error("VPN public IP check could not connect to the verification service.");
    }

    const DWORD flags = components.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    InternetHandle request(WinHttpOpenRequest(
        connection.get(), L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!request) {
        throw std::runtime_error("VPN public IP check could not create an HTTP request.");
    }
    if (!WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0,
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(request.get(), nullptr)) {
        throw std::runtime_error("VPN public IP verification service did not respond.");
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(
        request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) || status != 200) {
        throw std::runtime_error("VPN public IP verification service returned an unexpected HTTP status.");
    }

    std::string response;
    while (response.size() < kMaximumPublicIpResponseBytes) {
        std::array<char, 128> buffer{};
        DWORD bytesRead = 0;
        if (!WinHttpReadData(request.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead)) {
            throw std::runtime_error("VPN public IP verification response could not be read.");
        }
        if (bytesRead == 0) {
            break;
        }
        response.append(buffer.data(), bytesRead);
    }
    if (response.size() >= kMaximumPublicIpResponseBytes) {
        throw std::runtime_error("VPN public IP verification response is too large.");
    }

    const std::wstring publicIp = trim(utf8ToWide(response));
    if (!isValidIpAddressValue(publicIp)) {
        throw std::runtime_error("VPN public IP verification service returned an invalid IP address.");
    }
    return publicIp;
}

namespace {
std::wstring collapseVpnChoiceText(const std::wstring& text) {
    std::wstring collapsed;
    bool pendingSpace = false;
    for (wchar_t ch : text) {
        if (ch == L'"' || ch == L'\'' || ch == L'«' || ch == L'»' ||
            ch == L'“' || ch == L'”' || ch == L'„') {
            continue;
        }
        if (iswspace(ch) || ch == L'\u00A0' || ch == L'\u202F') {
            pendingSpace = !collapsed.empty();
            continue;
        }
        if (pendingSpace) {
            collapsed.push_back(L' ');
            pendingSpace = false;
        }
        collapsed.push_back(ch);
    }
    if (!collapsed.empty()) {
        CharLowerBuffW(collapsed.data(), static_cast<DWORD>(collapsed.size()));
    }
    return collapsed;
}
}

namespace {
std::wstring normalizedVpnMatchName(std::wstring value) {
    value = trim(value);
    if (!value.empty()) CharLowerBuffW(value.data(), static_cast<DWORD>(value.size()));
    if (value.rfind(L"vpn", 0) == 0) {
        value.erase(0, 3);
    }
    else if (value.rfind(L"впн", 0) == 0) {
        value.erase(0, 3);
    }
    std::wstring normalized;
    bool pendingSpace = false;
    for (wchar_t ch : value) {
        if (IsCharAlphaNumericW(ch)) {
            if (pendingSpace && !normalized.empty()) {
                normalized.push_back(L' ');
            }
            normalized.push_back(ch);
            pendingSpace = false;
        }
        else {
            pendingSpace = true;
        }
    }
    return normalized;
}
}

const WindowsVpnProfileInfo* findAutomaticVpnMatch(
    const std::wstring& tokenName, const std::wstring& currentId,
    const std::vector<VpnProfile>& profiles, const std::vector<WindowsVpnProfileInfo>& installed) {
    if (!currentId.empty()) {
        const auto current = std::find_if(profiles.begin(), profiles.end(), [&](const VpnProfile& p) {
            return CompareStringOrdinal(p.id.c_str(), -1, currentId.c_str(), -1, TRUE) == CSTR_EQUAL;
        });
        if (current == profiles.end() || current->mode != VpnProfileMode::Direct) return nullptr;
    }
    const auto key = normalizedVpnMatchName(tokenName);
    if (key.empty()) return nullptr;

    const WindowsVpnProfileInfo* match = nullptr;
    for (const auto& candidate : installed) {
        if (normalizedVpnMatchName(candidate.name) != key) continue;
        if (match) return nullptr;
        match = &candidate;
    }
    return match;
}

std::wstring normalizeVpnChoiceText(const std::wstring& text) {
    std::wstring collapsed = collapseVpnChoiceText(text);
    for (const wchar_t* suffix : { L" [все пользователи]", L" [пользователь]" }) {
        const std::wstring tail = suffix;
        if (collapsed.size() > tail.size() &&
            collapsed.compare(collapsed.size() - tail.size(), tail.size(), tail) == 0) {
            collapsed.resize(collapsed.size() - tail.size());
            break;
        }
    }
    return collapsed;
}

VpnNameMatch matchVpnChoiceName(const std::vector<std::wstring>& names, const std::wstring& entered) {
    VpnNameMatch result;
    const std::wstring query = normalizeVpnChoiceText(entered);
    std::vector<std::wstring> normalizedNames;
    normalizedNames.reserve(names.size());
    for (const std::wstring& name : names) {
        normalizedNames.push_back(normalizeVpnChoiceText(name));
    }

    if (query.empty()) {
        for (size_t index = 0; index < names.size(); ++index) {
            result.candidates.push_back(index);
        }
        return result;
    }

    // A pasted display name with its scope suffix picks that exact entry even
    // when the same VPN name exists for both the user and all users.
    const std::wstring fullQuery = collapseVpnChoiceText(entered);
    std::vector<size_t> exact;
    for (size_t index = 0; index < names.size(); ++index) {
        if (collapseVpnChoiceText(names[index]) == fullQuery) {
            exact.push_back(index);
        }
    }
    if (exact.size() == 1) {
        result.kind = VpnNameMatchKind::Exact;
        result.index = exact.front();
        result.candidates = exact;
        return result;
    }

    exact.clear();
    for (size_t index = 0; index < normalizedNames.size(); ++index) {
        if (normalizedNames[index] == query) {
            exact.push_back(index);
        }
        if (normalizedNames[index].find(query) != std::wstring::npos) {
            result.candidates.push_back(index);
        }
    }

    if (exact.size() == 1) {
        result.kind = VpnNameMatchKind::Exact;
        result.index = exact.front();
    }
    else if (exact.size() > 1) {
        result.kind = VpnNameMatchKind::Ambiguous;
        result.candidates = exact;
    }
    else if (result.candidates.size() == 1) {
        result.kind = VpnNameMatchKind::Unique;
        result.index = result.candidates.front();
    }
    else if (!result.candidates.empty()) {
        result.kind = VpnNameMatchKind::Ambiguous;
    }
    return result;
}

unsigned long VpnManager::createUserVpn(const std::wstring& book, const std::wstring& name,
    const std::wstring& host, WindowsVpnProtocol protocol, const std::wstring& preSharedKey,
    const std::wstring& userName, const std::wstring& password) {
    // Never let RAS fall back to the administrator's default phonebook.
    const auto separator = book.find_last_of(L'\\');
    if (separator == std::wstring::npos || book.substr(separator + 1) != L"rasphone.pbk" ||
        name.empty() || name.size() > RAS_MaxEntryName || host.empty() ||
        host.size() > RAS_MaxPhoneNumber || host.find_first_of(L" \t\r\n/\\@?#") != std::wstring::npos)
        return ERROR_INVALID_PARAMETER;
    RASCREDENTIALSW credentials{};
    if ((protocol != WindowsVpnProtocol::L2tpPsk && !preSharedKey.empty()) ||
        preSharedKey.size() >= std::size(credentials.szPassword) ||
        userName.size() >= std::size(credentials.szUserName) || password.size() >= std::size(credentials.szPassword) ||
        (userName.empty() != password.empty()))
        return ERROR_INVALID_PARAMETER;
    if (host.find(L':') != std::wstring::npos) {
        IN6_ADDR ipv6{};
        if (InetPtonW(AF_INET6, host.c_str(), &ipv6) != 1) return ERROR_INVALID_PARAMETER;
    }
    const int created = SHCreateDirectoryExW(nullptr, book.substr(0, separator).c_str(), nullptr);
    if (created != ERROR_SUCCESS && created != ERROR_ALREADY_EXISTS && created != ERROR_FILE_EXISTS)
        return created;
    const DWORD check = RasValidateEntryNameW(book.c_str(), name.c_str());
    if (check != ERROR_SUCCESS) {
        if (check != ERROR_FILE_NOT_FOUND && check != ERROR_CANNOT_OPEN_PHONEBOOK) return check;
        if (GetFileAttributesW(book.c_str()) != INVALID_FILE_ATTRIBUTES ||
            GetLastError() != ERROR_FILE_NOT_FOUND) return check;
    }

    RASENTRYW entry{};
    entry.dwSize = sizeof(entry);
    entry.dwType = RASET_Vpn;
    switch (protocol) {
    case WindowsVpnProtocol::IkeV2: entry.dwVpnStrategy = 7; break; // VS_Ikev2Only
    case WindowsVpnProtocol::Sstp: entry.dwVpnStrategy = 5; break; // VS_SstpOnly
    case WindowsVpnProtocol::L2tpPsk:
        entry.dwVpnStrategy = VS_L2tpOnly;
        entry.dwfOptions2 |= RASEO2_UsePreSharedKey;
        break;
    }
    entry.dwfNetProtocols = RASNP_Ip;
    entry.dwFramingProtocol = RASFP_Ppp;
    entry.dwEncryptionType = ET_Require;
    entry.dwfOptions = RASEO_RequireMsCHAP2 | RASEO_RequireDataEncryption | RASEO_RemoteDefaultGateway;
    wcscpy_s(entry.szDeviceType, L"vpn");
    wcscpy_s(entry.szLocalPhoneNumber, host.c_str());
    DWORD result = RasSetEntryPropertiesW(book.c_str(), name.c_str(), &entry, sizeof(entry), nullptr, 0);
    if (result != ERROR_SUCCESS) return result;
    RASENTRYW saved{};
    saved.dwSize = sizeof(saved);
    DWORD size = sizeof(saved);
    result = RasGetEntryPropertiesW(book.c_str(), name.c_str(), &saved, &size, nullptr, nullptr);
    if (!result && (saved.dwType != RASET_Vpn || saved.dwVpnStrategy != entry.dwVpnStrategy ||
        host != saved.szLocalPhoneNumber)) result = ERROR_INVALID_DATA;

    credentials.dwSize = sizeof(credentials);
    if (!result && !preSharedKey.empty()) {
        credentials.dwMask = RASCM_PreSharedKey;
        copyRasText(credentials.szPassword, std::size(credentials.szPassword), preSharedKey);
        result = RasSetCredentialsW(book.c_str(), name.c_str(), &credentials, FALSE);
        SecureZeroMemory(credentials.szPassword, sizeof(credentials.szPassword));
    }
    if (!result && !userName.empty()) {
        credentials.dwMask = RASCM_UserName | RASCM_Password;
        copyRasText(credentials.szUserName, std::size(credentials.szUserName), userName);
        copyRasText(credentials.szPassword, std::size(credentials.szPassword), password);
        result = RasSetCredentialsW(book.c_str(), name.c_str(), &credentials, FALSE);
        SecureZeroMemory(credentials.szPassword, sizeof(credentials.szPassword));
    }
    if (result != ERROR_SUCCESS) RasDeleteEntryW(book.c_str(), name.c_str());
    return result;
}

unsigned long VpnManager::removeCreatedUserVpn(const std::wstring& book, const std::wstring& name) {
    return RasDeleteEntryW(book.c_str(), name.c_str());
}
