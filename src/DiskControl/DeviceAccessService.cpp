#include "DeviceAccessService.h"

#include "AuditLogger.h"
#include "DeviceParser.h"
#include "IpcClient.h"
#include "UseCommand.h"
#include "PolicyManager.h"
#include "UsageStateStore.h"
#include "UsageStateSync.h"
#include "VpnManager.h"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <stdexcept>
#include <utility>

namespace {
constexpr unsigned long kUseCommandTimeoutMs = 120UL * 1000UL;
constexpr unsigned long kStopCommandTimeoutMs = 30UL * 1000UL;
constexpr ULONGLONG kCommandConfirmationTimeoutMs = 15ULL * 1000ULL;
// The service sometimes answers FAILED or does not answer in time although the
// token gets connected a moment later, so a failure is re-checked this long.
#ifdef DISKCONTROL_TESTING
constexpr ULONGLONG kFailedCommandConfirmationMs = 1500ULL;
#else
constexpr ULONGLONG kFailedCommandConfirmationMs = 8ULL * 1000ULL;
#endif
constexpr unsigned long kVpnRecoveryCommandTimeoutMs = 5000UL;
constexpr unsigned long kActiveTokenScanCommandTimeoutMs = 1000UL;
constexpr ULONGLONG kVpnDeviceRecoveryTimeoutMs = 60ULL * 1000ULL;
constexpr DWORD kVpnDeviceRecoveryPollMs = 1000;

std::wstring widenAscii(const char* text) {
    if (!text || *text == '\0') {
        return {};
    }
    const int length = static_cast<int>(std::strlen(text));
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, length, nullptr, 0);
    UINT codePage = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (size <= 0) {
        codePage = CP_ACP;
        flags = 0;
        size = MultiByteToWideChar(codePage, flags, text, length, nullptr, 0);
    }
    if (size <= 0) {
        return L"Не удалось преобразовать технический текст ошибки.";
    }
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(codePage, flags, text, length, result.data(), size);
    return result;
}

bool containsTechnicalText(const char* text, const char* needle) {
    return text && needle && std::strstr(text, needle) != nullptr;
}

std::wstring humanErrorDescription(const char* error) {
    const std::wstring technical = widenAscii(error);
    std::wstring explanation;
    if (containsTechnicalText(error, "DEVICE MISMATCH: ")) {
        const std::wstring prefix = L"DEVICE MISMATCH: ";
        const size_t begin = technical.find(prefix) + prefix.size();
        const size_t end = technical.find(L". Device", begin);
        return L"На порту " + technical.substr(begin, end - begin) +
            L" теперь другой токен, обратитесь к администратору";
    }
    if (containsTechnicalText(error, "device catalog is temporarily empty")) {
        explanation = L"Служба DistKontrolUSB временно вернула пустой список устройств";
    }
    else if (containsTechnicalText(error, "Network profile is not assigned to the token")) {
        explanation = L"Для токена не выбран VPN Windows или режим «Без VPN»";
    }
    else if (containsTechnicalText(error, "device catalog did not recover after VPN connection")) {
        explanation = L"После подключения VPN служба DistKontrolUSB не успела восстановить список устройств";
    }
    else if (containsTechnicalText(error, "Invalid address")) {
        explanation = L"Служба DistKontrolUSB пока не принимает адрес токена после изменения сети";
    }
    else if (containsTechnicalText(error, "DistKontrol returned FAILED") ||
             containsTechnicalText(error, "DistKontrol returned ERROR")) {
        explanation = L"Служба DistKontrolUSB отказала в выполнении команды";
    }
    else if (containsTechnicalText(error, "pipe read timed out") ||
             containsTechnicalText(error, "pipe write timed out")) {
        explanation = L"Служба DistKontrolUSB не ответила за отведённое время";
    }
    else if (containsTechnicalText(error, "pipe is not available") ||
             containsTechnicalText(error, "Cannot open DistKontrol pipe")) {
        explanation = L"Приложение не смогло связаться со службой dkclient";
    }
    else if (containsTechnicalText(error, "VPN local network routes were replaced")) {
        explanation = L"VPN изменил маршруты локальной сети, поэтому подключение токена остановлено";
    }
    else if (containsTechnicalText(error, "Direct network mode requires all Windows VPN connections")) {
        explanation = L"Для прямого подключения осталось активное VPN-соединение Windows";
    }
    else if (containsTechnicalText(error, "Unexpected additional Windows VPN connection")) {
        explanation = L"После переключения осталось лишнее VPN-соединение Windows";
    }
    else if (containsTechnicalText(error, "VPN disconnect all timed out")) {
        explanation = L"Windows не успела отключить все VPN-соединения";
    }
    else if (containsTechnicalText(error, "VPN credentials are not configured")) {
        explanation = L"Для VPN не сохранены логин и пароль";
    }
    else if (containsTechnicalText(error, "RAS error 691")) {
        explanation = L"VPN-сервер отклонил логин или пароль";
    }
    else if (containsTechnicalText(error, "VPN Windows profile is not installed")) {
        explanation = L"На компьютере отсутствует требуемый профиль VPN Windows";
    }
    else if (containsTechnicalText(error, "Device is not allowed by policy")) {
        explanation = L"Токен не разрешён текущему пользователю в allow.json";
    }
    else if (containsTechnicalText(error, "The token is not connected by the current user")) {
        explanation = L"Токен сейчас не подключён текущим пользователем";
    }
    else if (containsTechnicalText(error, "The token is occupied by another user")) {
        explanation = L"Токен уже занят другим пользователем";
    }
    else if (containsTechnicalText(error, "Another active token requires a different VPN profile")) {
        explanation = L"Другой подключённый токен требует иной VPN-профиль";
    }
    else if (containsTechnicalText(error, "Cannot verify the previously connected token before switching VPN")) {
        explanation = L"Не удалось проверить состояние предыдущего токена, поэтому смена VPN безопасно остановлена";
    }
    else if (containsTechnicalText(error, "Cannot verify the token catalog before switching VPN")) {
        explanation = L"Не удалось полностью проверить список токенов, поэтому смена VPN безопасно остановлена";
    }
    else if (containsTechnicalText(error, "DistKontrol did not confirm token connection")) {
        explanation = L"Служба ответила на подключение, но не подтвердила нового владельца токена";
    }
    else if (containsTechnicalText(error, "DistKontrol did not confirm token release")) {
        explanation = L"Служба ответила на отключение, но токен всё ещё числится подключённым";
    }
    else if (containsTechnicalText(error, "usage state") ||
             containsTechnicalText(error, "Usage state")) {
        explanation = L"Не удалось прочитать или обновить общий файл таймеров";
    }
    else {
        explanation = L"Получена техническая ошибка";
    }

    return technical.empty() ? explanation : explanation + L" (технически: " + technical + L")";
}

class HumanOperationTrace {
public:
    explicit HumanOperationTrace(const wchar_t* prefix, const std::wstring& operationId = {},
        bool enabled = true)
        : id_(operationId.empty() ? AuditLogger::createOperationId(prefix) : operationId),
          startedAt_(GetTickCount64()),
          enabled_(enabled) {
    }

    void step(const std::wstring& message) const {
        if (!enabled_) {
            return;
        }
        AuditLogger::trace(id_, message + L" Прошло с начала операции: " +
            std::to_wstring(elapsedMs()) + L" мс.");
    }

    ULONGLONG elapsedMs() const {
        return GetTickCount64() - startedAt_;
    }

    const std::wstring& id() const {
        return id_;
    }

private:
    std::wstring id_;
    ULONGLONG startedAt_ = 0;
    bool enabled_ = true;
};

std::wstring trimResponse(const std::wstring& text) {
    const size_t first = text.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) {
        return {};
    }
    const size_t last = text.find_last_not_of(L" \t\r\n");
    return text.substr(first, last - first + 1);
}

bool startsWithIgnoreCase(const std::wstring& value, const wchar_t* prefix) {
    const std::wstring prefixValue(prefix);
    if (value.size() < prefixValue.size()) {
        return false;
    }
    return CompareStringOrdinal(
        value.c_str(), static_cast<int>(prefixValue.size()),
        prefixValue.c_str(), static_cast<int>(prefixValue.size()),
        TRUE) == CSTR_EQUAL;
}

std::string narrowAsciiForError(const std::wstring& text) {
    std::string result;
    result.reserve(text.size());
    for (wchar_t ch : text) {
        result.push_back(ch >= 32 && ch <= 126 ? static_cast<char>(ch) : '?');
    }
    return result;
}

bool isCommandFailureResponse(const std::wstring& response) {
    const std::wstring trimmed = trimResponse(response);
    return !trimmed.empty() &&
        (startsWithIgnoreCase(trimmed, L"FAILED") || startsWithIgnoreCase(trimmed, L"ERROR"));
}

std::wstring responseDetails(const std::wstring& response) {
    const std::wstring trimmed = trimResponse(response);
    return trimmed.empty() ? L"Response: <empty>" : L"Response: " + trimmed;
}

std::wstring stateDetails(const DeviceViewModel& device) {
    std::wstring details = L"User=" + PolicyManager::currentUserName() +
        L"; state=" + device.statusText;
    if (!device.usedBy.empty()) {
        details += L"; usedBy=" + device.usedBy;
    }
    if (!device.usedAt.empty()) {
        details += L"; location=" + device.usedAt;
    }
    if (!device.inUseBy.empty()) {
        details += L"; rawInUseBy=" + device.inUseBy;
    }
    if (!device.vpnProfileId.empty()) {
        details += L"; vpnProfile=" + device.vpnProfileId;
    }
    return details;
}

bool containsIgnoreCase(const std::wstring& value, const wchar_t* needle) {
    return FindStringOrdinal(
        FIND_FROMSTART,
        value.c_str(), static_cast<int>(value.size()),
        needle, -1,
        TRUE) >= 0;
}

void throwIfCommandFailed(const std::wstring& response, const char* action) {
    const std::wstring trimmed = trimResponse(response);
    if (!isCommandFailureResponse(response)) {
        return;
    }
    throw std::runtime_error(
        std::string("DistKontrol returned ") + narrowAsciiForError(trimmed) + " for " + action + ".");
}

DeviceViewModel toViewModel(const ParsedDevice& device, bool allowed, std::wstring usageStartedAt = {}) {
    const DeviceUsageInfo usage = DeviceParser::parseUsage(device.inUseBy, PolicyManager::currentUserName());
    DeviceViewModel result = {
        device.endpoint,
        device.nickname,
        device.product,
        device.inUseBy,
        usage.statusText,
        usage.userText,
        usage.locationText,
        std::move(usageStartedAt),
        L"",
        L"",
        allowed
    };
    result.serverAddress = device.serverAddress;
    result.serial = device.serial;
    return result;
}

ParsedDevice toParsedDevice(const DeviceViewModel& device) {
    ParsedDevice result = {
        device.endpoint,
        device.nickname,
        device.product,
        device.inUseBy
    };
    result.serverAddress = device.serverAddress;
    result.serial = device.serial;
    return result;
}

std::wstring endpointListForAudit(const std::vector<DeviceViewModel>& devices) {
    constexpr size_t maxLoggedEndpoints = 20;
    std::wstring result;
    const size_t count = (std::min)(devices.size(), maxLoggedEndpoints);
    for (size_t index = 0; index < count; ++index) {
        if (!result.empty()) {
            result += L"|";
        }
        result += devices[index].endpoint;
    }
    if (devices.size() > count) {
        result += L"|... ещё " + std::to_wstring(devices.size() - count);
    }
    return result;
}

bool equalsIgnoreCase(const std::wstring& left, const std::wstring& right);
void applyAccessEvaluation(DeviceViewModel& view, const ParsedDevice& device,
    const std::vector<DeviceRule>& rules, const std::wstring& subjectUser);

DeviceViewModel loadCurrentDevice(
    const IpcClient& ipc,
    const DeviceViewModel& device,
    unsigned long timeoutMs) {
    ParsedDevice current;
    current.endpoint = device.endpoint;
    current.serverAddress = device.serverAddress;
    const std::wstring response = ipc.issueCommand(L"DEVICE INFO," + current.endpoint, timeoutMs);
    throwIfCommandFailed(response, "DEVICE INFO");
    DeviceParser::applyDeviceInfo(current, response);
    // Control operations need fresh identity AND ownership. A partial reply
    // must not inherit stale fields from the UI or mean that a token is free.
    if (current.product.empty() || current.inUseBy.empty()) {
        throw std::runtime_error("DEVICE INFO response is incomplete; cannot verify token identity or owner.");
    }
    const auto infoUsage = DeviceParser::parseUsage(current.inUseBy, PolicyManager::currentUserName());
    if (!infoUsage.isFree && infoUsage.userText.empty()) {
        // Some service builds report SYSTEM in INFO while LIST names the real
        // owner. Corroborate with a NEW LIST, never with the old displayed row.
        const std::wstring listResponse = ipc.issueCommand(L"LIST", timeoutMs);
        throwIfCommandFailed(listResponse, "LIST");
        for (const auto& listed : DeviceParser::parseList(listResponse)) {
            if (!equalsIgnoreCase(listed.endpoint, current.endpoint) || listed.inUseBy.empty()) continue;
            const auto listedUsage = DeviceParser::parseUsage(listed.inUseBy, PolicyManager::currentUserName());
            if (!listedUsage.isFree && (!listedUsage.userText.empty() || listedUsage.isUsedByCurrentUser))
                current.inUseBy = listed.inUseBy;
            break;
        }
    }
    DeviceViewModel result = toViewModel(current, device.allowed, device.usageStartedAt);
    result.vpnProfileId = device.vpnProfileId;
    result.vpnProfileDisplay = device.vpnProfileDisplay;
    return result;
}

DeviceViewModel waitForDeviceAfterVpn(
    const PolicyManager& policy,
    const DeviceViewModel& device,
    const HumanOperationTrace& trace) {
    IpcClient ipc(policy.pipeName());
    const ULONGLONG startedAt = GetTickCount64();
    std::string lastError = "Device was not present in the DistKontrol catalog.";
    const size_t separator = device.endpoint.rfind(L'.');
    const std::wstring serverName = separator == std::wstring::npos
        ? std::wstring{}
        : device.endpoint.substr(0, separator);

    int attempt = 0;
    while (GetTickCount64() - startedAt < kVpnDeviceRecoveryTimeoutMs) {
        ++attempt;
        try {
            trace.step(L"Проверяем, восстановился ли каталог DistKontrolUSB после изменения сети. Попытка " +
                std::to_wstring(attempt) + L".");
            const std::wstring listResponse = ipc.issueCommand(L"LIST", kVpnRecoveryCommandTimeoutMs);
            throwIfCommandFailed(listResponse, "LIST");
            const std::vector<ParsedDevice> devices = DeviceParser::parseList(listResponse);
            const auto found = std::find_if(devices.begin(), devices.end(), [&device](const ParsedDevice& current) {
                return equalsIgnoreCase(current.endpoint, device.endpoint);
            });
            if (found == devices.end()) {
                lastError = "Device was not present in the DistKontrol catalog.";
                trace.step(L"Каталог получен: устройств " + std::to_wstring(devices.size()) +
                    L", но нужный endpoint пока отсутствует.");
            }
            else {
                trace.step(L"Каталог получен: устройств " + std::to_wstring(devices.size()) +
                    L", нужный endpoint найден.");
                if (!serverName.empty()) {
                    const std::wstring serverResponse =
                        ipc.issueCommand(L"SERVER INFO," + serverName, kVpnRecoveryCommandTimeoutMs);
                    throwIfCommandFailed(serverResponse, "SERVER INFO");
                    if (!containsIgnoreCase(serverResponse, L"STATE: Logged in")) {
                        throw std::runtime_error(
                            "DistKontrol hub is not logged in after VPN connection. Response: " +
                            narrowAsciiForError(trimResponse(serverResponse)));
                    }
                    trace.step(L"USB-концентратор снова авторизован в DistKontrolUSB.");
                }
                DeviceViewModel current = loadCurrentDevice(ipc, device, kVpnRecoveryCommandTimeoutMs);
                applyAccessEvaluation(current, toParsedDevice(current), policy.effectiveRules(), PolicyManager::currentUserName());
                if (!current.allowed) {
                    if (current.deviceMismatch) throw std::runtime_error(
                        "DEVICE MISMATCH: " + narrowAsciiForError(current.endpoint) + ". Device is not allowed by policy.");
                    throw std::runtime_error("Device is no longer allowed by policy after VPN connection.");
                }
                trace.step(L"DEVICE INFO получен, доступ по политике подтверждён.");
                return current;
            }
        }
        catch (const std::exception& error) {
            if (containsTechnicalText(error.what(), "DEVICE MISMATCH: ")) throw;
            lastError = error.what();
            trace.step(L"Каталог ещё не готов. " + humanErrorDescription(error.what()) + L".");
        }
        Sleep(kVpnDeviceRecoveryPollMs);
    }

    throw std::runtime_error(
        "DistKontrol device catalog did not recover after VPN connection. Last error: " + lastError);
}

void logUsageStateWarning(const char* details) {
    AuditEvent event;
    event.action = L"USAGE STATE";
    event.result = L"WARNING";
    event.details = widenAscii(details);
    AuditLogger::log(event);
}

bool markDeviceUsedBestEffort(const PolicyManager& policy, const DeviceViewModel& device,
    const std::wstring& publicIp, const VpnProfile& profile, const std::wstring& operationId) {
    try {
        UsageStateSync sync(policy.usageStatePath());
        const UsageStateRecord record = sync.markUsed(toParsedDevice(device), PolicyManager::currentUserName(),
            publicIp, profile.id, profile.name, operationId, false, {}, 0, policy.timerLimitMinutes());
        AuditLogger::trace(operationId, L"Таймер сохранён на компьютере. Токен: «" + device.nickname +
            L"»; время: " + record.updatedAt + L"; внешний IP: " +
            (publicIp.empty() ? L"не определён" : publicIp) + L". Общая папка обновляется в фоне.");
        sync.requestBackgroundSync(policy.pipeName());
        return true;
    }
    catch (const std::exception& error) {
        logUsageStateWarning(error.what());
        return false;
    }
}

void markDeviceReleasedBestEffort(const PolicyManager& policy, const DeviceViewModel& device,
    const std::wstring& operationId = {}, const std::wstring& userName = {}) {
    try {
        UsageStateSync sync(policy.usageStatePath());
        sync.markReleased(toParsedDevice(device),
            userName.empty() ? PolicyManager::currentUserName() : userName, operationId);
        AuditLogger::trace(operationId, L"Отключение токена «" + device.nickname +
            L"» записано на компьютере. Общая папка обновляется в фоне.");
        sync.requestBackgroundSync(policy.pipeName());
    }
    catch (const std::exception& error) {
        logUsageStateWarning(error.what());
    }
}

bool equalsIgnoreCase(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(
        left.c_str(), static_cast<int>(left.size()),
        right.c_str(), static_cast<int>(right.size()),
        TRUE) == CSTR_EQUAL;
}

bool isPotentiallyAllowedByRules(const ParsedDevice& device, const std::vector<DeviceRule>& rules) {
    for (const DeviceRule& rule : rules) {
        if (!rule.serial.empty() && (device.serial.empty() || !equalsIgnoreCase(rule.serial, device.serial))) continue;
        if (!rule.hubIp.empty()) {
            if (PolicyManager::isAllowedByRules(device, { rule })) return true;
            continue;
        }
        if (!equalsIgnoreCase(rule.endpoint, device.endpoint)) {
            continue;
        }
        if (rule.strictNickname && !rule.nickname.empty() && !device.nickname.empty() &&
            !equalsIgnoreCase(rule.nickname, device.nickname)) {
            continue;
        }
        if (!rule.product.empty() && !device.product.empty() &&
            !equalsIgnoreCase(rule.product, device.product)) {
            continue;
        }
        return true;
    }
    return false;
}

std::wstring vpnProfileIdForDevice(const ParsedDevice& device, const std::vector<DeviceRule>& rules) {
    for (const DeviceRule& rule : rules) {
        if (PolicyManager::isAllowedByRules(device, { rule })) return rule.vpnProfileId;
    }
    return {};
}

void applyAccessEvaluation(DeviceViewModel& view, const ParsedDevice& device,
    const std::vector<DeviceRule>& rules, const std::wstring& subjectUser) {
    const auto evaluation = PolicyManager::evaluateByRules(device, rules);
    view.allowed = evaluation.allowed;
    view.nicknameChanged = evaluation.nicknameChanged;
    view.deviceMismatch = evaluation.deviceMismatch;
    view.previousNickname = evaluation.previousNickname;
    view.statusText = DeviceParser::parseUsage(device.inUseBy, PolicyManager::currentUserName()).statusText;
    if (view.deviceMismatch) {
        view.statusText = L"На порту " + device.endpoint + L" теперь другой токен, обратитесь к администратору";
    }
    if (view.nicknameChanged || view.deviceMismatch) {
        AuditEvent event;
        event.action = view.nicknameChanged ? L"NICKNAME CHANGED" : L"DEVICE MISMATCH";
        event.endpoint = device.endpoint;
        event.nickname = device.nickname;
        event.product = device.product;
        event.result = view.allowed ? L"ALLOWED" : L"DENIED";
        event.details = L"user=" + subjectUser;
        if (view.nicknameChanged) {
            event.details += L"; oldNickname=" + view.previousNickname + L"; newNickname=" + device.nickname;
        }
        else {
            event.details += L"; actualSerial=" + device.serial;
            for (const DeviceRule& rule : rules) {
                if (equalsIgnoreCase(rule.endpoint, device.endpoint) ||
                    (!rule.serial.empty() && equalsIgnoreCase(rule.serial, device.serial))) {
                    event.details += L"; expectedProduct=" + rule.product + L"; expectedSerial=" + rule.serial;
                }
            }
        }
        AuditLogger::logOnce(event);
    }
}

std::wstring vpnProfileDisplayName(
    const std::wstring& profileId,
    const std::vector<VpnProfile>& profiles) {
    if (profileId.empty()) {
        return {};
    }
    const auto found = std::find_if(profiles.begin(), profiles.end(), [&profileId](const VpnProfile& profile) {
        return equalsIgnoreCase(profile.id, profileId);
    });
    if (found == profiles.end()) {
        return profileId;
    }
    return found->mode == VpnProfileMode::Direct
        ? L"Без VPN"
        : found->name;
}

DeviceViewModel confirmDeviceStateAfterCommand(
    const PolicyManager& policy,
    const DeviceViewModel& device,
    bool expectOwned,
    bool waitForTransition,
    const HumanOperationTrace& trace,
    const std::wstring& userName = {}) {
    IpcClient ipc(policy.pipeName());
    const ULONGLONG startedAt = GetTickCount64();
    int attempt = 0;
    while (true) {
        ++attempt;
        try {
            DeviceViewModel current = loadCurrentDevice(ipc, device, 3000);
            const DeviceUsageInfo usage =
                DeviceParser::parseUsage(current.inUseBy,
                    userName.empty() ? PolicyManager::currentUserName() : userName);
            const bool ownedHere = DeviceParser::isLocalUsage(usage, UsageStateStore::currentComputerName());
            trace.step(L"Контроль DEVICE INFO после команды, попытка " + std::to_wstring(attempt) +
                L": состояние «" + current.statusText + L"».");
            if (expectOwned && ownedHere) {
                return current;
            }
            // SYSTEM without a known owner does not confirm the release.
            if (!expectOwned && !ownedHere && (usage.isFree || !usage.userText.empty())) {
                return current;
            }
            if (expectOwned && !usage.isFree) {
                throw std::runtime_error("The token is occupied by another user.");
            }
        }
        catch (const std::runtime_error& error) {
            if (containsTechnicalText(error.what(), "occupied by another user")) {
                throw;
            }
            trace.step(L"Контрольное чтение DEVICE INFO пока не удалось. " +
                humanErrorDescription(error.what()) + L".");
        }

        const ULONGLONG confirmationLimitMs = waitForTransition
            ? kCommandConfirmationTimeoutMs
            : kFailedCommandConfirmationMs;
        if (GetTickCount64() - startedAt >= confirmationLimitMs) {
            break;
        }
        Sleep(500);
    }

    throw std::runtime_error(expectOwned
        ? "DistKontrol did not confirm token connection."
        : "DistKontrol did not confirm token release.");
}

void prepareVpnForTokenConnection(
    const PolicyManager& policy,
    IpcClient& ipc,
    const DeviceViewModel& target,
    const VpnProfile& targetProfile,
    const HumanOperationTrace& trace,
    const TokenActionProgressCallback& progress) {
    trace.step(L"Проверяем, нет ли у текущего пользователя токена, работающего через другой VPN-профиль.");
    const std::wstring listResponse = ipc.issueCommand(L"LIST", kVpnRecoveryCommandTimeoutMs);
    throwIfCommandFailed(listResponse, "LIST");
    const std::vector<ParsedDevice> devices = DeviceParser::parseList(listResponse);
    if (devices.empty()) {
        throw std::runtime_error("DistKontrol device catalog is temporarily empty.");
    }

    const std::vector<DeviceRule>& rules = policy.effectiveRules();
    std::vector<ParsedDevice> candidates;
    std::vector<std::wstring> expectedActiveEndpoints;
    const std::wstring currentUser = PolicyManager::currentUserName();
    const std::wstring currentComputer = UsageStateStore::currentComputerName();
    for (const ParsedDevice& device : devices) {
        if (equalsIgnoreCase(device.endpoint, target.endpoint)) {
            continue;
        }
        const DeviceUsageInfo usage =
            DeviceParser::parseUsage(device.inUseBy, currentUser);
        if (usage.isUsedByCurrentUser &&
            (usage.locationText.empty() || equalsIgnoreCase(usage.locationText, currentComputer))) {
            candidates.push_back(device);
            expectedActiveEndpoints.push_back(device.endpoint);
        }
    }

    // LIST can omit ownership immediately after USE. The local usage journal is the
    // durable source for candidates; DEVICE INFO below remains the final authority.
    try {
        const std::vector<UsageStateRecord> records = UsageStateSync(policy.usageStatePath()).snapshot();
        for (const UsageStateRecord& record : records) {
            if (!equalsIgnoreCase(record.user, currentUser) ||
                (!record.computer.empty() && !equalsIgnoreCase(record.computer, currentComputer)) ||
                equalsIgnoreCase(record.endpoint, target.endpoint)) {
                continue;
            }
            const auto found = std::find_if(candidates.begin(), candidates.end(), [&record](const ParsedDevice& item) {
                return equalsIgnoreCase(item.endpoint, record.endpoint);
            });
            if (found == candidates.end()) {
                ParsedDevice candidate;
                candidate.endpoint = record.endpoint;
                candidate.nickname = record.nickname;
                candidate.product = record.product;
                candidates.push_back(std::move(candidate));
            }
            expectedActiveEndpoints.push_back(record.endpoint);
        }
    }
    catch (const std::exception& error) {
        trace.step(L"Локальный таймер токенов прочитать не удалось; продолжаем проверку по данным службы. " +
            humanErrorDescription(error.what()) + L".");
    }

    // LIST often omits ownership immediately after USE, so query DEVICE INFO
    // directly instead of depending on the DFS usage file during full-tunnel VPN.
    for (const ParsedDevice& device : devices) {
        if (equalsIgnoreCase(device.endpoint, target.endpoint)) {
            continue;
        }
        const auto found = std::find_if(candidates.begin(), candidates.end(), [&device](const ParsedDevice& item) {
            return equalsIgnoreCase(item.endpoint, device.endpoint);
        });
        if (found == candidates.end()) {
            candidates.push_back(device);
        }
    }

    size_t releasedCount = 0;
    size_t scanWarnings = 0;
    for (const ParsedDevice& candidate : candidates) {
        const bool expectedActive = std::any_of(
            expectedActiveEndpoints.begin(), expectedActiveEndpoints.end(),
            [&candidate](const std::wstring& endpoint) {
                return equalsIgnoreCase(endpoint, candidate.endpoint);
            });
        DeviceViewModel candidateView = toViewModel(candidate, policy.isAllowed(candidate));
        candidateView.vpnProfileId = vpnProfileIdForDevice(candidate, rules);
        try {
            candidateView = loadCurrentDevice(ipc, candidateView, kActiveTokenScanCommandTimeoutMs);
        }
        catch (const std::exception& error) {
            ++scanWarnings;
            if (expectedActive) {
                trace.step(L"Не удалось подтвердить состояние ранее подключённого токена «" +
                    candidate.nickname + L"». " + humanErrorDescription(error.what()) + L".");
                throw std::runtime_error("Cannot verify the previously connected token before switching VPN.");
            }
            continue;
        }

        const DeviceUsageInfo usage = DeviceParser::parseUsage(candidateView.inUseBy, currentUser);
        if (!usage.isUsedByCurrentUser ||
            (!usage.locationText.empty() && !equalsIgnoreCase(usage.locationText, currentComputer))) {
            continue;
        }

        if (candidateView.serverAddress.empty() && std::any_of(rules.begin(), rules.end(),
                [](const DeviceRule& rule) { return !rule.hubIp.empty(); })) {
            const auto hub = candidate.endpoint.substr(0, candidate.endpoint.rfind(L'.'));
            const auto info = ipc.issueCommand(L"SERVER INFO," + hub, kVpnRecoveryCommandTimeoutMs);
            throwIfCommandFailed(info, "SERVER INFO");
            candidateView.serverAddress = DeviceParser::parseServerAddress(info);
            if (candidateView.serverAddress.empty()) throw std::runtime_error("Cannot verify active USB hub IP.");
        }
        const std::wstring activeProfileId = vpnProfileIdForDevice(toParsedDevice(candidateView), rules);
        if (usesSameVpn(activeProfileId, targetProfile.id, policy.vpnProfiles())) {
            continue;
        }

        if (progress) {
            progress(3, 9, L"Отключаем предыдущий токен «" + candidateView.nickname + L"»");
        }
        trace.step(L"Перед сменой VPN освобождаем предыдущий токен «" + candidateView.nickname + L"».");
        std::wstring response = ipc.issueCommand(
            L"STOP USING," + candidateView.endpoint, kStopCommandTimeoutMs);
        const bool reportedFailure = isCommandFailureResponse(response);
        try {
            confirmDeviceStateAfterCommand(policy, candidateView, false, !reportedFailure, trace);
        }
        catch (...) {
            if (reportedFailure) {
                throwIfCommandFailed(response, "STOP USING");
            }
            throw;
        }
        markDeviceReleasedBestEffort(policy, candidateView, trace.id());
        ++releasedCount;
        AuditLogger::logDeviceAction(L"AUTO STOP BEFORE VPN SWITCH", candidateView, L"OK",
            L"Released before connecting token " + target.endpoint + L".");
    }

    trace.step(L"Прямая проверка активных токенов завершена: проверено " +
        std::to_wstring(candidates.size()) + L", предупреждений " + std::to_wstring(scanWarnings) + L".");
    if (scanWarnings != 0) {
        throw std::runtime_error("Cannot verify the token catalog before switching VPN.");
    }

    trace.step(releasedCount == 0
        ? L"Других активных токенов текущего пользователя не найдено. Переключаем VPN Windows."
        : L"Предыдущие токены освобождены и подтверждены. Переключаем VPN Windows.");
    if (progress) {
        progress(4, 9, L"Отключаем прежние VPN-подключения Windows");
    }
    const std::vector<ActiveVpnConnectionInfo> activeConnections = VpnManager::activeConnections();
    if (activeConnections.empty()) {
        trace.step(L"Активных VPN Windows перед операцией нет.");
    }
    else {
        std::wstring names;
        for (const ActiveVpnConnectionInfo& connection : activeConnections) {
            if (!names.empty()) {
                names += L", ";
            }
            names += connection.name;
        }
        trace.step(L"Перед переключением активны VPN Windows: " + names + L".");
    }
    if (targetProfile.mode == VpnProfileMode::WindowsVpn && activeConnections.size() == 1 &&
        equalsIgnoreCase(activeConnections.front().name, targetProfile.name)) {
        // Other tokens may already work through this VPN; reconnecting would cut them off.
        trace.step(L"Нужный VPN «" + targetProfile.name +
            L"» уже подключён и может использоваться другими токенами. Оставляем его без переподключения.");
        return;
    }
    VpnManager::disconnectAll(
        [&trace](const std::wstring& message) { trace.step(message); });
}

std::wstring disconnectReleasedTokenVpnBestEffort(
    const PolicyManager& policy,
    IpcClient& ipc,
    const DeviceViewModel& released,
    const HumanOperationTrace& trace) {
    if (released.vpnProfileId.empty()) {
        return {};
    }

    const auto profile = std::find_if(
        policy.vpnProfiles().begin(), policy.vpnProfiles().end(),
        [&released](const VpnProfile& candidate) {
            return equalsIgnoreCase(candidate.id, released.vpnProfileId);
        });
    if (profile == policy.vpnProfiles().end()) {
        trace.step(L"VPN после отключения токена не изменяем: назначенный профиль отсутствует в конфигурации.");
        return L" VPN оставлен включённым: назначенный профиль отсутствует в конфигурации.";
    }
    if (profile->mode == VpnProfileMode::Direct) {
        trace.step(L"Токен работал в режиме без VPN; отключать сетевое соединение не требуется.");
        return {};
    }

    try {
        trace.step(L"Проверяем, нужен ли VPN-профиль «" + profile->name + L"» другим подключённым токенам.");
        const std::wstring listResponse = ipc.issueCommand(L"LIST", kVpnRecoveryCommandTimeoutMs);
        throwIfCommandFailed(listResponse, "LIST");
        const std::vector<ParsedDevice> devices = DeviceParser::parseList(listResponse);
        if (devices.empty()) {
            throw std::runtime_error("DistKontrol device catalog is temporarily empty.");
        }

        // LIST often omits the owner right after USE, so tokens with an unknown
        // owner and tokens from the local timer journal are checked with
        // DEVICE INFO. Any doubt keeps the VPN connected.
        const std::vector<DeviceRule>& rules = policy.effectiveRules();
        const std::wstring currentUser = PolicyManager::currentUserName();
        const std::wstring currentComputer = UsageStateStore::currentComputerName();
        std::vector<ParsedDevice> candidates;
        for (const ParsedDevice& device : devices) {
            if (equalsIgnoreCase(device.endpoint, released.endpoint)) {
                continue;
            }
            const DeviceUsageInfo usage = DeviceParser::parseUsage(device.inUseBy, currentUser);
            if (usage.isUsedByCurrentUser || (!usage.isFree && usage.userText.empty())) {
                candidates.push_back(device);
            }
        }
        try {
            for (const UsageStateRecord& record : UsageStateSync(policy.usageStatePath()).snapshot()) {
                if (!equalsIgnoreCase(record.user, currentUser) ||
                    (!record.computer.empty() && !equalsIgnoreCase(record.computer, currentComputer)) ||
                    equalsIgnoreCase(record.endpoint, released.endpoint) ||
                    std::any_of(candidates.begin(), candidates.end(), [&record](const ParsedDevice& item) {
                        return equalsIgnoreCase(item.endpoint, record.endpoint);
                    })) {
                    continue;
                }
                ParsedDevice candidate;
                candidate.endpoint = record.endpoint;
                candidate.nickname = record.nickname;
                candidate.product = record.product;
                candidates.push_back(std::move(candidate));
            }
        }
        catch (const std::exception& error) {
            trace.step(L"Локальный журнал таймеров прочитать не удалось; проверяем по данным службы. " +
                humanErrorDescription(error.what()) + L".");
        }

        for (const ParsedDevice& candidate : candidates) {
            if (!usesSameVpn(vpnProfileIdForDevice(candidate, rules), released.vpnProfileId, policy.vpnProfiles())) {
                continue;
            }
            DeviceViewModel candidateView = toViewModel(candidate, true);
            try {
                candidateView = loadCurrentDevice(ipc, candidateView, kActiveTokenScanCommandTimeoutMs);
            }
            catch (const std::exception& error) {
                trace.step(L"VPN оставлен подключённым: не удалось проверить токен «" + candidate.nickname +
                    L"» на том же VPN. " + humanErrorDescription(error.what()) + L".");
                return L" VPN оставлен включённым: его может использовать токен «" + candidate.nickname + L"».";
            }
            const DeviceUsageInfo usage = DeviceParser::parseUsage(candidateView.inUseBy, currentUser);
            if (usage.isUsedByCurrentUser &&
                (usage.locationText.empty() || equalsIgnoreCase(usage.locationText, currentComputer)) &&
                usesSameVpn(vpnProfileIdForDevice(toParsedDevice(candidateView), rules),
                    released.vpnProfileId, policy.vpnProfiles())) {
                trace.step(L"VPN остаётся подключённым: токен «" + candidateView.nickname +
                    L"» продолжает использовать этот же VPN.");
                return L" VPN оставлен включённым: им пользуется токен «" + candidateView.nickname + L"».";
            }
        }

        const auto actual = VpnManager::sessionProfile(*profile);
        VpnManager::disconnect(
            actual,
            [&trace](const std::wstring& message) { trace.step(message); });
        AuditLogger::logDeviceAction(
            L"VPN DISCONNECT", released, L"OK", L"profileId=" + profile->id + L"; profileName=" + actual.name);
        return L" VPN-профиль «" + actual.name + L"» отключён.";
    }
    catch (const std::exception& error) {
        trace.step(L"Токен уже освобождён, но VPN оставлен включённым. " +
            humanErrorDescription(error.what()) + L".");
        AuditLogger::logDeviceAction(
            L"VPN DISCONNECT", released, L"WARNING",
            L"profileId=" + profile->id + L"; technical=" + widenAscii(error.what()));
        return L" Токен освобождён, но VPN не удалось безопасно отключить; подробности записаны в журнал.";
    }
}
}

std::vector<DeviceViewModel> DeviceAccessService::listVisibleDevices(
    const DeviceListProgressCallback& progress) const {
    return listDevices(false, L"", progress, nullptr);
}

std::vector<DeviceViewModel> DeviceAccessService::listVisibleDevicesQuick(
    const std::vector<DeviceViewModel>& previous) const {
    return listDevices(false, L"", {}, nullptr, &previous);
}

std::vector<DeviceViewModel> DeviceAccessService::listAllDevices(
    const DeviceListProgressCallback& progress) const {
    return listDevices(true, L"", progress, nullptr);
}

bool usesSameVpn(const std::wstring& leftId, const std::wstring& rightId,
    const std::vector<VpnProfile>& profiles) {
    if (leftId.empty() || rightId.empty()) {
        return false;
    }
    if (CompareStringOrdinal(leftId.c_str(), -1, rightId.c_str(), -1, TRUE) == CSTR_EQUAL) {
        return true;
    }
    const auto findProfile = [&profiles](const std::wstring& id) -> const VpnProfile* {
        for (const VpnProfile& profile : profiles) {
            if (CompareStringOrdinal(profile.id.c_str(), -1, id.c_str(), -1, TRUE) == CSTR_EQUAL) {
                return &profile;
            }
        }
        return nullptr;
    };
    const VpnProfile* left = findProfile(leftId);
    const VpnProfile* right = findProfile(rightId);
    return left && right && left->mode == VpnProfileMode::WindowsVpn &&
        right->mode == VpnProfileMode::WindowsVpn && !left->name.empty() &&
        CompareStringOrdinal(left->name.c_str(), -1, right->name.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool canReuseDeviceInfo(const ParsedDevice& fromList, const DeviceViewModel& previous) {
    // LIST has neither product nor serial. A replacement may keep the same
    // nickname, so refresh granted identities and mismatch warnings from INFO.
    if (previous.allowed || previous.deviceMismatch || !previous.serial.empty()) return false;
    return !previous.listLine.empty() && !fromList.listLine.empty() &&
        CompareStringOrdinal(fromList.endpoint.c_str(), -1, previous.endpoint.c_str(), -1, TRUE) == CSTR_EQUAL &&
        fromList.listLine == previous.listLine;
}

std::vector<DeviceViewModel> DeviceAccessService::listAllDevicesForUser(
    const std::wstring& userName,
    const DeviceListProgressCallback& progress,
    std::wstring* policyRevision) const {
    return listDevices(true, userName, progress, policyRevision);
}

std::wstring DeviceAccessService::useDevice(
    const DeviceViewModel& device,
    const std::wstring& operationId,
    const TokenActionProgressCallback& progress) const {
    HumanOperationTrace trace(L"CONNECT", operationId);
    VpnProfile preparedProfile;
    std::wstring verifiedPublicIp;
    bool profileResolved = false;
    bool useCommandSent = false;
    DeviceViewModel rollbackDevice = device;
    trace.step(L"Пользователь запросил подключение токена «" + device.nickname +
        L"», endpoint=" + device.endpoint + L".");
    try {
        if (progress) progress(1, 9, L"Проверяем выбранный токен и разрешение доступа");
        AuditLogger::logDeviceAction(
            L"USE REQUEST",
            device,
            L"START",
            L"operationId=" + trace.id() + L"; User requested token connection. " + stateDetails(device));
        trace.step(L"Повторно запрашиваем DEVICE INFO и проверяем разрешение в allow.json.");
        DeviceViewModel verified = enrichAndVerify(device);
        trace.step(L"Токен найден и разрешён текущему пользователю. Состояние: " +
            verified.statusText + L".");
        const DeviceUsageInfo verifiedUsage =
            DeviceParser::parseUsage(verified.inUseBy, PolicyManager::currentUserName());
        if (DeviceParser::isLocalUsage(verifiedUsage, UsageStateStore::currentComputerName())) {
            trace.step(L"Токен уже подключён текущим пользователем. Повторная команда USE не требуется.");
            return L"Токен уже подключён вами.";
        }
        if (!verifiedUsage.isFree) {
            throw std::runtime_error("The token is occupied by another user.");
        }
        AuditLogger::logDeviceAction(
            L"USE VERIFY",
            verified,
            L"OK",
            L"Policy and device check passed. " + stateDetails(verified));
        PolicyManager policy;
        VpnProfile vpnProfile;
        if (!policy.tryGetVpnProfileForDevice(toParsedDevice(verified), vpnProfile)) {
            throw std::runtime_error("Network profile is not assigned to the token.");
        }
        preparedProfile = vpnProfile;
        profileResolved = true;
        rollbackDevice = verified;
        rollbackDevice.vpnProfileId = vpnProfile.id;

        if (progress) progress(2, 9, L"Проверяем ранее подключённые токены");
        IpcClient preparationIpc(policy.pipeName());
        prepareVpnForTokenConnection(policy, preparationIpc, verified, VpnManager::sessionProfile(vpnProfile), trace, progress);
        const std::wstring channelName = vpnProfile.mode == VpnProfileMode::Direct
            ? (vpnProfile.name.empty() ? L"Без VPN" : vpnProfile.name)
            : L"VPN Windows «" + vpnProfile.name + L"»";
        trace.step(L"Токену назначен сетевой профиль «" + vpnProfile.id + L"»: " +
            channelName + L". Начинаем проверку канала.");
        AuditLogger::logDeviceAction(
            L"VPN VERIFY",
            verified,
            L"START",
            L"profileId=" + vpnProfile.id + L"; profileName=" + vpnProfile.name +
                L"; mode=" + (vpnProfile.mode == VpnProfileMode::Direct ? L"direct" : L"windowsVpn") +
                L"; server=" + vpnProfile.serverAddress);
        try {
            if (progress) progress(5, 9, L"Подключаем нужный VPN и проверяем внешний IP");
            const VpnVerificationResult vpn = VpnManager::connectWithReserve(
                vpnProfile, policy.vpnProfiles(), false,
                [&trace, &progress](const std::wstring& message) {
                    trace.step(message);
                    if (progress) progress(5, 9, message);
                });
            preparedProfile = VpnManager::sessionProfile(vpnProfile);
            verifiedPublicIp = vpn.publicIp;
            AuditLogger::logDeviceAction(
                L"VPN VERIFY",
                verified,
                L"OK",
                L"profileId=" + vpnProfile.id + L"; profileName=" + vpn.profileName +
                    L"; publicIp=" + vpn.publicIp +
                    L"; preservedLocalRoutes=" + std::to_wstring(vpn.preservedLocalRouteCount) +
                    L"; alreadyConnected=" + (vpn.alreadyConnected ? L"true" : L"false"));
            AuditLogger::logDeviceAction(
                L"VPN DEVICE RECOVERY",
                verified,
                L"START",
                L"Waiting for dkclient to expose the token after the network route change.");
            if (progress) progress(6, 9, L"Ждём восстановления связи со службой токенов");
            verified = waitForDeviceAfterVpn(policy, verified, trace);
            rollbackDevice = verified;
            rollbackDevice.vpnProfileId = vpnProfile.id;
            AuditLogger::logDeviceAction(
                L"VPN DEVICE RECOVERY",
                verified,
                L"OK",
                L"Token address is present in LIST and DEVICE INFO.");
        }
        catch (const std::exception& error) {
            trace.step(L"Подключение остановлено на этапе проверки сети. " + humanErrorDescription(error.what()) + L".");
            AuditLogger::logDeviceAction(
                L"VPN VERIFY", verified, L"ERROR",
                L"profileId=" + vpnProfile.id + L"; profileName=" + vpnProfile.name +
                    L"; technical=" + widenAscii(error.what()));
            throw;
        }

        IpcClient ipc(policy.pipeName());
        std::wstring response;
        const auto command = DistControl::useCommand(verified.endpoint, PolicyManager::currentUserName());
        AuditLogger::logDeviceAction(L"USE COMMAND", verified, L"START", L"Sending USE to dkclient.");
        if (progress) progress(7, 9, L"Подключаем токен");
        const ULONGLONG commandStartedAt = GetTickCount64();
        useCommandSent = true;
        try {
            response = ipc.issueCommand(command, kUseCommandTimeoutMs);
        }
        catch (const std::exception& error) {
            // A timeout can race a successful connection. Only poll DEVICE INFO.
            response = L"ERROR: no USE response (" + widenAscii(error.what()) + L")";
        }
        trace.step(L"Ответ USE за " + std::to_wstring(GetTickCount64() - commandStartedAt) +
            L" мс. Проверяем фактическое состояние через DEVICE INFO.");
        AuditLogger::logDeviceAction(L"USE COMMAND", verified,
            isCommandFailureResponse(response) ? L"ERROR" : L"OK", responseDetails(response));
        const bool useReportedFailure = isCommandFailureResponse(response);
        if (progress) progress(8, 9, L"Подтверждаем подключение и сохраняем таймер");
        try {
            verified = confirmDeviceStateAfterCommand(
                policy, verified, true, !useReportedFailure, trace);
        }
        catch (...) {
            if (useReportedFailure) {
                throwIfCommandFailed(response, "USE");
            }
            throw;
        }
        if (useReportedFailure) {
            trace.step(L"Несмотря на ошибочный ответ USE, DEVICE INFO подтвердил подключение токена.");
            AuditLogger::logDeviceAction(L"USE RECOVERY", verified, L"OK",
                L"The token was connected although USE reported: " + trimResponse(response));
            response = L"OK";
        }
        const bool timerSaved = markDeviceUsedBestEffort(policy, verified, verifiedPublicIp, preparedProfile, trace.id());
        trace.step(L"Токен подключён. Использованный внешний IP: " +
            (verifiedPublicIp.empty() ? L"не определён" : verifiedPublicIp) +
            L". Операция завершена успешно.");
        std::wstring message = timerSaved ? L"Токен подключён. Таймер сохранён на компьютере."
            : L"Токен подключён, но таймер сохранить не удалось. Обратитесь к администратору.";
        if (preparedProfile.name != vpnProfile.name)
            message = L"Основной VPN «" + vpnProfile.name + L"» недоступен. Подключено через VPN - Резерв. " + message;
        AuditLogger::logDeviceAction(L"USE", verified, L"OK",
            L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) +
                L"; profileId=" + preparedProfile.id + L"; profileName=" + preparedProfile.name +
                L"; publicIp=" + (verifiedPublicIp.empty() ? L"unknown" : verifiedPublicIp) + L"; " + message);
        if (progress) progress(9, 9, L"Токен подключён");
        return message;
    }
    catch (const std::exception& error) {
        if (profileResolved && preparedProfile.mode == VpnProfileMode::WindowsVpn && !useCommandSent) {
            try {
                PolicyManager rollbackPolicy;
                IpcClient rollbackIpc(rollbackPolicy.pipeName());
                trace.step(L"Команда USE ещё не отправлялась. Выполняем безопасный откат VPN.");
                disconnectReleasedTokenVpnBestEffort(
                    rollbackPolicy, rollbackIpc, rollbackDevice, trace);
            }
            catch (const std::exception& rollbackError) {
                trace.step(L"Безопасный откат VPN не завершён. Техническая причина: " +
                    widenAscii(rollbackError.what()) + L".");
            }
        }
        trace.step(L"Подключение токена завершилось ошибкой. " + humanErrorDescription(error.what()) + L".");
        AuditLogger::logDeviceAction(L"USE", device, L"ERROR",
            L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) +
                L"; technical=" + widenAscii(error.what()));
        throw;
    }
}

std::wstring DeviceAccessService::stopUsingDevice(const DeviceViewModel& device) const {
    return stopUsingOwnedDevice(device);
}

std::wstring DeviceAccessService::stopUsingOwnedDevice(
    const DeviceViewModel& device,
    const std::wstring& operationId,
    const TokenActionProgressCallback& progress) const {
    HumanOperationTrace trace(L"DISCONNECT", operationId);
    trace.step(L"Пользователь запросил отключение токена «" + device.nickname +
        L"», endpoint=" + device.endpoint + L".");
    try {
        if (progress) progress(1, 5, L"Проверяем выбранный токен и его владельца");
        PolicyManager policy;
        IpcClient ipc(policy.pipeName());
        AuditLogger::logDeviceAction(
            L"STOP OWN VERIFY",
            device,
            L"START",
            L"operationId=" + trace.id() + L"; Checking current token owner before release. " + stateDetails(device));
        trace.step(L"Запрашиваем DEVICE INFO и проверяем, что токен подключён именно текущим пользователем.");
        const ULONGLONG verifyStartedAt = GetTickCount64();
        DeviceViewModel currentView = loadCurrentDevice(ipc, device, 3000);
        const DeviceUsageInfo usage = DeviceParser::parseUsage(currentView.inUseBy, PolicyManager::currentUserName());
        const bool ownedHere = DeviceParser::isLocalUsage(usage, UsageStateStore::currentComputerName());
        currentView.vpnProfileId = device.vpnProfileId;
        currentView.vpnProfileDisplay = device.vpnProfileDisplay;
        trace.step(L"Владелец токена проверен за " +
            std::to_wstring(GetTickCount64() - verifyStartedAt) + L" мс. Текущее состояние: " +
            currentView.statusText + L".");
        AuditLogger::logDeviceAction(
            L"STOP OWN VERIFY",
            currentView,
            ownedHere ? L"OK" : L"DENIED",
            L"Owner check result. " + stateDetails(currentView));
        if (!ownedHere) {
            throw std::runtime_error("The token is not connected by the current user.");
        }

        const DeviceViewModel verified = currentView;
        AuditLogger::logDeviceAction(
            L"STOP OWN COMMAND",
            verified,
            L"START",
            L"Sending STOP USING command to pipe " + policy.pipeName() + L".");
        trace.step(L"Отправляем команду STOP USING в службу dkclient.");
        if (progress) progress(2, 5, L"Отключаем токен от текущего компьютера");
        const ULONGLONG commandStartedAt = GetTickCount64();
        std::wstring response = ipc.issueCommand(
            L"STOP USING," + verified.endpoint, kStopCommandTimeoutMs);
        trace.step(L"Служба dkclient ответила на STOP USING за " +
            std::to_wstring(GetTickCount64() - commandStartedAt) + L" мс: " +
            (trimResponse(response).empty() ? L"пустой ответ" : trimResponse(response)) + L".");
        AuditLogger::logDeviceAction(
            L"STOP OWN COMMAND",
            verified,
            isCommandFailureResponse(response) ? L"ERROR" : L"OK",
            responseDetails(response));
        const bool stopReportedFailure = isCommandFailureResponse(response);
        if (progress) progress(3, 5, L"Подтверждаем отключение и очищаем таймер");
        try {
            confirmDeviceStateAfterCommand(policy, verified, false, !stopReportedFailure, trace);
        }
        catch (...) {
            if (stopReportedFailure) {
                throwIfCommandFailed(response, "STOP USING");
            }
            throw;
        }
        if (stopReportedFailure) {
            trace.step(L"Несмотря на ошибочный ответ STOP USING, DEVICE INFO подтвердил освобождение токена.");
            response = L"OK";
        }
        markDeviceReleasedBestEffort(policy, verified, trace.id());
        trace.step(L"Служба подтвердила освобождение токена. Обновление общего таймера выполняется в фоне.");
        if (progress) progress(4, 5, L"Отключаем VPN, который больше не нужен");
        const std::wstring vpnStatus = disconnectReleasedTokenVpnBestEffort(policy, ipc, verified, trace);
        const std::wstring message = response.empty()
            ? L"Команда STOP USING отправлена: " + verified.endpoint
            : response;
        AuditLogger::logDeviceAction(L"STOP USING OWN", verified, L"OK",
            L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) + L"; " + message + vpnStatus);
        if (progress) progress(5, 5, L"Токен отключён");
        return message + vpnStatus;
    }
    catch (const std::exception& error) {
        trace.step(L"Отключение токена завершилось ошибкой. " + humanErrorDescription(error.what()) + L".");
        AuditLogger::logDeviceAction(L"STOP USING OWN", device, L"ERROR",
            L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) +
                L"; technical=" + widenAscii(error.what()));
        throw;
    }
}

#if defined(DISKCONTROL_OPERATOR) || defined(DISKCONTROL_TESTING)
std::wstring DeviceAccessService::stopUsingOtherDevice(const DeviceViewModel& device,
    const std::wstring& operationId, const TokenActionProgressCallback& progress) const {
    HumanOperationTrace trace(L"OPERATOR-STOP", operationId);
    DeviceViewModel verified = device;
    try {
        if (progress) progress(1, 3, L"Проверяем токен, владельца и разрешение доступа");
        // Never trust allowed/product/serial from the displayed or queued row.
        verified = enrichAndVerify(device);
        if ((!device.product.empty() && !equalsIgnoreCase(device.product, verified.product)) ||
            (!device.serial.empty() && !equalsIgnoreCase(device.serial, verified.serial))) {
            throw std::runtime_error("Device identity changed before token release. Refresh the list and retry.");
        }
        PolicyManager policy;
        if (!policy.isAllowed(toParsedDevice(verified))) throw std::runtime_error("Device is not allowed by policy.");
        const DeviceUsageInfo previous = DeviceParser::parseUsage(verified.inUseBy, PolicyManager::currentUserName());
        if (previous.isFree) return L"Токен уже свободен.";
        const std::wstring displayedOwner = device.infoInUseBy.empty() ? device.inUseBy : device.infoInUseBy;
        if (!displayedOwner.empty()) {
            const auto expectedOwner = DeviceParser::parseUsage(displayedOwner, PolicyManager::currentUserName());
            if (!expectedOwner.isFree && (!equalsIgnoreCase(expectedOwner.userText, previous.userText) ||
                !equalsIgnoreCase(expectedOwner.locationText, previous.locationText))) {
                throw std::runtime_error("Token owner changed before release. Refresh the list and retry.");
            }
        }
        if (DeviceParser::isLocalUsage(previous, UsageStateStore::currentComputerName()))
            return stopUsingOwnedDevice(verified, trace.id(), progress);

        const std::wstring details = L"operationId=" + trace.id() + L"; actor=" + PolicyManager::currentUserName() +
            L"; previousOwner=" + previous.userText + L"; previousLocation=" + previous.locationText +
            L"; rawOwner=" + verified.inUseBy;
        AuditLogger::logDeviceAction(L"OPERATOR STOP OTHER", verified, L"START", details);
        if (progress) progress(2, 3, L"Отключаем выбранный токен у другого пользователя");
        IpcClient ipc(policy.pipeName());
        // Exactly one port. Never use STOP USING ALL, and never automatically USE.
        std::wstring response;
        std::string commandError;
        try { response = ipc.issueCommand(L"STOP USING," + verified.endpoint, kStopCommandTimeoutMs); }
        catch (const std::exception& error) {
            commandError = error.what();
            trace.step(L"Ответ команды отключения не получен. Проверяем фактическое состояние без повторной команды.");
        }
        const bool reportedFailure = isCommandFailureResponse(response);
        const ULONGLONG startedAt = GetTickCount64();
#ifdef DISKCONTROL_TESTING
        const ULONGLONG limitMs = kFailedCommandConfirmationMs;
#else
        const ULONGLONG limitMs = (reportedFailure || !commandError.empty()) ? kFailedCommandConfirmationMs : kCommandConfirmationTimeoutMs;
#endif
        if (progress) progress(2, 3, L"Ждём подтверждения освобождения токена от хаба");
        std::string verificationError;
        while (true) {
            DeviceViewModel current;
            bool stateLoaded = false;
            try { current = loadCurrentDevice(ipc, verified, 3000); stateLoaded = true; }
            catch (const std::exception& error) { verificationError = error.what(); }
            if (stateLoaded) {
                if ((!verified.serial.empty() && !equalsIgnoreCase(verified.serial, current.serial)) ||
                    !equalsIgnoreCase(verified.product, current.product)) {
                    throw std::runtime_error("Device identity changed while verifying token release.");
                }
                const auto observedOwner = DeviceParser::parseUsage(current.inUseBy, PolicyManager::currentUserName());
                // 'Not owned by me' is not proof that a foreign token is free.
                if (observedOwner.isFree) {
                    AuditLogger::logDeviceAction(L"OPERATOR STOP OTHER", verified, L"OK", details + L"; " +
                        responseDetails(response) + L"; commandError=" + widenAscii(commandError.c_str()));
                    if (progress) progress(3, 3, L"Хаб подтвердил освобождение токена");
                    // Do not rewrite foreign timers or disconnect the operator's VPN.
                    return L"Токен отключён у другого пользователя и свободен.";
                }
                if (!equalsIgnoreCase(observedOwner.userText, previous.userText) ||
                    !equalsIgnoreCase(observedOwner.locationText, previous.locationText)) {
                    AuditLogger::logDeviceAction(L"OPERATOR STOP VERIFY", current, L"WARNING",
                        details + L"; observedOwner=" + current.inUseBy);
                    throw std::runtime_error("Token owner changed during release verification. Refresh the list and retry.");
                }
            }
            if (GetTickCount64() - startedAt >= limitMs) break;
            Sleep(250);
        }
        if (reportedFailure) throwIfCommandFailed(response, "STOP USING");
        throw std::runtime_error("DistKontrol did not confirm token release. " + commandError + " " + verificationError);
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(L"OPERATOR STOP OTHER", verified, L"ERROR",
            L"operationId=" + trace.id() + L"; actor=" + PolicyManager::currentUserName() +
            L"; rawOwner=" + verified.inUseBy + L"; technical=" + widenAscii(error.what()));
        throw;
    }
}
#endif

std::wstring DeviceAccessService::forceDisconnectLocalTokens(const std::wstring& userName) const {
    if (userName.empty()) {
        throw std::runtime_error("The target user is not specified for forced disconnect.");
    }

    const std::wstring operationId = AuditLogger::createOperationId(L"CENTRAL-FORCE-STOP");
    PolicyManager policy;
    IpcClient ipc(policy.pipeName());
    const std::wstring currentComputer = UsageStateStore::currentComputerName();
    const std::wstring listResponse = ipc.issueCommand(L"LIST", kVpnRecoveryCommandTimeoutMs);
    throwIfCommandFailed(listResponse, "LIST");
    const std::vector<ParsedDevice> listed = DeviceParser::parseList(listResponse);
    if (listed.empty()) {
        throw std::runtime_error("DistKontrol device catalog is temporarily empty.");
    }

    std::vector<ParsedDevice> candidates;
    for (const ParsedDevice& device : listed) {
        const DeviceUsageInfo usage = DeviceParser::parseUsage(device.inUseBy, userName);
        if (usage.isUsedByCurrentUser &&
            (usage.locationText.empty() || equalsIgnoreCase(usage.locationText, currentComputer))) {
            candidates.push_back(device);
        }
    }
    try {
        for (const UsageStateRecord& record : UsageStateSync(policy.usageStatePath()).snapshot()) {
            if (!equalsIgnoreCase(record.user, userName) ||
                (!record.computer.empty() && !equalsIgnoreCase(record.computer, currentComputer))) {
                continue;
            }
            if (std::none_of(candidates.begin(), candidates.end(), [&record](const ParsedDevice& item) {
                return equalsIgnoreCase(item.endpoint, record.endpoint);
            })) {
                ParsedDevice candidate;
                candidate.endpoint = record.endpoint;
                candidate.nickname = record.nickname;
                candidate.product = record.product;
                candidates.push_back(std::move(candidate));
            }
        }
    }
    catch (const std::exception& error) {
        AuditLogger::trace(operationId,
            L"Локальный журнал токенов прочитать не удалось: " + humanErrorDescription(error.what()) + L".");
    }

    size_t released = 0;
    size_t failures = 0;
    for (const ParsedDevice& candidate : candidates) {
        DeviceViewModel current = toViewModel(candidate, policy.isAllowed(candidate));
        try {
            current = loadCurrentDevice(ipc, current, kActiveTokenScanCommandTimeoutMs);
        }
        catch (const std::exception& error) {
            ++failures;
            AuditLogger::trace(operationId, L"Токен «" + candidate.nickname +
                L"» проверить не удалось: " + humanErrorDescription(error.what()) + L".");
            continue;
        }

        const DeviceUsageInfo usage = DeviceParser::parseUsage(current.inUseBy, userName);
        if (!usage.isUsedByCurrentUser ||
            (!usage.locationText.empty() && !equalsIgnoreCase(usage.locationText, currentComputer))) {
            continue;
        }

        try {
            std::wstring response = ipc.issueCommand(L"STOP USING," + current.endpoint, kStopCommandTimeoutMs);
            const bool reportedFailure = isCommandFailureResponse(response);
            confirmDeviceStateAfterCommand(policy, current, false, !reportedFailure,
                HumanOperationTrace(L"CENTRAL-FORCE-STOP", operationId), userName);
            markDeviceReleasedBestEffort(policy, current, operationId, userName);
            AuditLogger::logDeviceAction(L"CENTRAL FORCE STOP", current, L"OK",
                L"Команда отправлена администратором через центральный сервер.");
            ++released;
        }
        catch (const std::exception& error) {
            ++failures;
            AuditLogger::logDeviceAction(L"CENTRAL FORCE STOP", current, L"ERROR",
                humanErrorDescription(error.what()));
        }
    }

    if (failures > 0) {
        throw std::runtime_error("Some local tokens could not be verified or disconnected. Released: " +
            std::to_string(released) + ", errors: " + std::to_string(failures) + ".");
    }
    const std::wstring verificationResponse = ipc.issueCommand(L"LIST", kVpnRecoveryCommandTimeoutMs);
    throwIfCommandFailed(verificationResponse, "LIST");
    size_t stillActive = 0;
    for (const ParsedDevice& device : DeviceParser::parseList(verificationResponse)) {
        const DeviceUsageInfo usage = DeviceParser::parseUsage(device.inUseBy, userName);
        if (usage.isUsedByCurrentUser &&
            (usage.locationText.empty() || equalsIgnoreCase(usage.locationText, currentComputer))) {
            ++stillActive;
        }
    }
    if (stillActive > 0) {
        throw std::runtime_error("Forced disconnect verification failed. Active local tokens remaining: " +
            std::to_string(stillActive) + ".");
    }
    return released == 0
        ? L"Активных токенов этого пользователя на компьютере не найдено."
        : L"Принудительно отключено токенов: " + std::to_wstring(released) + L".";
}

UsageStateRecord DeviceAccessService::refreshUsageTimer(const DeviceViewModel& device) const {
    try {
        PolicyManager policy;
        UsageStateSync sync(policy.usageStatePath());
        IpcClient ipc(policy.pipeName());
        const auto verified = loadCurrentDevice(ipc, device, 3000);
        const auto user = PolicyManager::currentUserName();
        if (!DeviceParser::isLocalUsage(DeviceParser::parseUsage(verified.inUseBy, user),
            UsageStateStore::currentComputerName()))
            throw std::runtime_error("Token session owner is no longer confirmed.");
        const auto record = sync.markUsed(toParsedDevice(verified), user, {}, {}, {}, {}, true,
            device.usageConnectionId, device.usageStartedFileTime);
        sync.requestBackgroundSync(policy.pipeName());
        AuditLogger::logDeviceAction(L"USAGE TIMER", device, L"OK", L"Таймер обновлён на компьютере; общая папка синхронизируется в фоне.");
        return record;
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(L"USAGE TIMER", device, L"ERROR", widenAscii(error.what()));
        throw;
    }
}

void DeviceAccessService::requestUsageStateSync() const {
    PolicyManager policy;
    UsageStateSync(policy.usageStatePath()).requestBackgroundSync(policy.pipeName(), true);
}

size_t DeviceAccessService::pendingUsageSyncCount() const {
    PolicyManager policy;
    return UsageStateSync(policy.usageStatePath()).pendingCount();
}

std::wstring DeviceAccessService::assignDeviceToCurrentUser(const DeviceViewModel& device) const {
    ParsedDevice parsed = toParsedDevice(device);
    PolicyManager policy;
    policy.assignDeviceToCurrentUser(parsed);
    const std::wstring message = L"Устройство назначено текущему пользователю: " + parsed.endpoint;
    AuditLogger::logDeviceAction(L"ASSIGN", device, L"OK", message);
    return message;
}

std::wstring DeviceAccessService::assignDeviceToUser(const DeviceViewModel& device, const std::wstring& userName) const {
    try {
        ParsedDevice parsed = toParsedDevice(device);
        PolicyManager policy;
        policy.assignDeviceToUser(parsed, userName);
        const std::wstring message = L"Устройство назначено пользователю " + userName + L": " + parsed.endpoint;
        AuditLogger::logDeviceAction(L"ASSIGN USER", device, L"OK", message);
        return message;
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(L"ASSIGN USER", device, L"ERROR", widenAscii(error.what()));
        throw;
    }
}

std::wstring DeviceAccessService::removeDeviceFromUser(const DeviceViewModel& device, const std::wstring& userName) const {
    try {
        ParsedDevice parsed = toParsedDevice(device);
        PolicyManager policy;
        policy.removeDeviceFromUser(parsed, userName);
        const std::wstring message = L"Доступ пользователю " + userName + L" снят: " + parsed.endpoint;
        AuditLogger::logDeviceAction(L"REVOKE USER", device, L"OK", message);
        return message;
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(L"REVOKE USER", device, L"ERROR", widenAscii(error.what()));
        throw;
    }
}

std::wstring DeviceAccessService::setDevicesForUser(const std::vector<DeviceViewModel>& devices, const std::wstring& userName) const {
    try {
        std::vector<ParsedDevice> parsedDevices;
        parsedDevices.reserve(devices.size());
        for (const DeviceViewModel& device : devices) {
            parsedDevices.push_back(toParsedDevice(device));
        }

        PolicyManager policy;
        policy.setDevicesForUser(parsedDevices, userName);
        const std::wstring message = L"Сохранён доступ пользователя " + userName +
            L": токенов " + std::to_wstring(parsedDevices.size());
        AuditEvent event;
        event.action = L"SAVE USER POLICY";
        event.result = L"OK";
        event.details = message;
        AuditLogger::log(event);
        return message;
    }
    catch (const std::exception& error) {
        AuditEvent event;
        event.action = L"SAVE USER POLICY";
        event.result = L"ERROR";
        event.details = widenAscii(error.what());
        AuditLogger::log(event);
        throw;
    }
}

std::wstring DeviceAccessService::applyDeviceAccessChanges(
    const std::vector<DeviceViewModel>& addedDevices,
    const std::vector<DeviceViewModel>& removedDevices,
    const std::wstring& userName,
    const std::wstring& expectedRevision) const {
    try {
        std::vector<ParsedDevice> added;
        std::vector<ParsedDevice> removed;
        added.reserve(addedDevices.size());
        removed.reserve(removedDevices.size());
        for (const DeviceViewModel& device : addedDevices) {
            added.push_back(toParsedDevice(device));
        }
        for (const DeviceViewModel& device : removedDevices) {
            removed.push_back(toParsedDevice(device));
        }

        PolicyManager policy;
        const std::wstring revision = policy.applyDeviceAccessChanges(
            added, removed, userName, expectedRevision);
        AuditEvent event;
        event.action = L"PATCH USER POLICY";
        event.result = L"OK";
        event.details = L"user=" + userName + L"; config=" + policy.configPath() +
            L"; added=" + std::to_wstring(added.size()) +
            L"; removed=" + std::to_wstring(removed.size()) +
            L"; addedEndpoints=" + endpointListForAudit(addedDevices) +
            L"; removedEndpoints=" + endpointListForAudit(removedDevices) +
            L"; oldRevision=" + expectedRevision + L"; newRevision=" + revision;
        AuditLogger::log(event);
        return revision;
    }
    catch (const std::exception& error) {
        AuditEvent event;
        event.action = L"PATCH USER POLICY";
        event.result = L"ERROR";
        event.details = L"user=" + userName + L"; technical=" + widenAscii(error.what());
        AuditLogger::log(event);
        throw;
    }
}

std::wstring DeviceAccessService::verifyVpnForDevice(const DeviceViewModel& device, bool* switched) const {
    try {
        PolicyManager policy;
        VpnProfile profile;
        if (!policy.tryGetVpnProfileForDevice(toParsedDevice(device), profile)) {
            throw std::runtime_error("Network profile is not assigned to the token.");
        }
        const auto actual = VpnManager::sessionProfile(profile);
        if (profile.name != actual.name && std::any_of(policy.vpnProfiles().begin(), policy.vpnProfiles().end(),
                [&](const auto& item) { return !item.enabled && equalsIgnoreCase(item.name, actual.name); }))
            throw std::runtime_error("VPN profile is disabled by policy.");
        const bool dropped = actual.mode == VpnProfileMode::WindowsVpn && actual.enabled &&
            !VpnManager::isConnected(actual) && VpnManager::activeConnections().empty() &&
            DeviceParser::isLocalUsage(DeviceParser::parseUsage(device.inUseBy, PolicyManager::currentUserName()),
                UsageStateStore::currentComputerName());
        const VpnVerificationResult result = dropped
            ? VpnManager::connectWithReserve(profile, policy.vpnProfiles(), true)
            : VpnManager::verifyConnected(actual);
        if (dropped && switched) *switched = true;
        AuditLogger::logDeviceAction(
            L"VPN WATCHDOG", device, L"OK",
            L"profileId=" + profile.id + L"; profileName=" + result.profileName +
                L"; publicIp=" + result.publicIp +
                L"; preservedLocalRoutes=" + std::to_wstring(result.preservedLocalRouteCount));
        return result.publicIp;
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(
            L"VPN WATCHDOG", device, L"ERROR", L"technical=" + widenAscii(error.what()));
        throw;
    }
}

std::wstring DeviceAccessService::setVpnProfileForDevice(
    const DeviceViewModel& device,
    const std::wstring& userName,
    const std::wstring& vpnProfileId) const {
    try {
        PolicyManager policy;
        policy.setVpnProfileForDevice(toParsedDevice(device), userName, vpnProfileId);
        const std::wstring message = vpnProfileId.empty()
            ? L"VPN-профиль снят с токена " + device.endpoint
            : L"Токен " + device.endpoint + L" назначен VPN-профилю " + vpnProfileId;
        AuditLogger::logDeviceAction(L"SET VPN PROFILE", device, L"OK", message + L"; user=" + userName);
        return message;
    }
    catch (const std::exception& error) {
        AuditLogger::logDeviceAction(L"SET VPN PROFILE", device, L"ERROR", widenAscii(error.what()));
        throw;
    }
}

std::vector<VpnProfile> DeviceAccessService::vpnProfiles() const {
    PolicyManager policy;
    return policy.vpnProfiles();
}

std::wstring DeviceAccessService::saveVpnProfileForDevices(
    const VpnProfile& profile,
    const std::vector<DeviceViewModel>& devices,
    const std::wstring& userName,
    const std::wstring& expectedRevision) const {
    std::vector<ParsedDevice> parsed;
    parsed.reserve(devices.size());
    for (const DeviceViewModel& device : devices) {
        parsed.push_back(toParsedDevice(device));
    }

    PolicyManager policy;
    const std::wstring revision = policy.saveVpnProfileForDevices(
        profile, parsed, userName, expectedRevision);
    AuditEvent event;
    event.action = L"SAVE AND ASSIGN VPN PROFILE";
    event.result = L"OK";
    event.details = L"user=" + userName + L"; config=" + policy.configPath() +
        L"; id=" + profile.id + L"; name=" + profile.name +
        L"; tokens=" + std::to_wstring(devices.size()) +
        L"; endpoints=" + endpointListForAudit(devices) +
        L"; oldRevision=" + expectedRevision + L"; newRevision=" + revision;
    AuditLogger::log(event);
    return revision;
}

std::wstring DeviceAccessService::clearVpnProfileForDevices(
    const std::vector<DeviceViewModel>& devices,
    const std::wstring& userName,
    const std::wstring& expectedRevision) const {
    std::vector<ParsedDevice> parsed;
    parsed.reserve(devices.size());
    for (const DeviceViewModel& device : devices) {
        parsed.push_back(toParsedDevice(device));
    }

    PolicyManager policy;
    const std::wstring revision = policy.clearVpnProfileForDevices(
        parsed, userName, expectedRevision);
    AuditEvent event;
    event.action = L"CLEAR VPN PROFILE";
    event.result = L"OK";
    event.details = L"user=" + userName + L"; config=" + policy.configPath() +
        L"; tokens=" + std::to_wstring(devices.size()) +
        L"; endpoints=" + endpointListForAudit(devices) +
        L"; oldRevision=" + expectedRevision + L"; newRevision=" + revision;
    AuditLogger::log(event);
    return revision;
}

std::wstring DeviceAccessService::saveVpnAssignmentsForDevices(
    const std::vector<VpnProfile>& profiles,
    const std::vector<DeviceViewModel>& devices,
    const std::wstring& userName,
    const std::wstring& expectedRevision) const {
    std::vector<DeviceRule> assignments;
    assignments.reserve(devices.size());
    for (const DeviceViewModel& device : devices) {
        DeviceRule assignment;
        assignment.endpoint = device.endpoint;
        assignment.nickname = device.nickname;
        assignment.product = device.product;
        assignment.serial = device.serial;
        assignment.hubIp = device.serverAddress;
        assignment.vpnProfileId = device.vpnProfileId;
        assignments.push_back(std::move(assignment));
    }

    PolicyManager policy;
    const std::wstring revision = policy.saveVpnAssignmentsForDevices(
        profiles, assignments, userName, expectedRevision);
    AuditEvent event;
    event.action = L"SAVE VPN MAPPINGS";
    event.result = L"OK";
    event.details = L"user=" + userName + L"; config=" + policy.configPath() +
        L"; tokens=" + std::to_wstring(devices.size()) +
        L"; oldRevision=" + expectedRevision + L"; newRevision=" + revision;
    AuditLogger::log(event);
    return revision;
}

void DeviceAccessService::upsertVpnProfile(const VpnProfile& profile) const {
    PolicyManager policy;
    policy.upsertVpnProfile(profile);
    AuditEvent event;
    event.action = L"SAVE VPN PROFILE";
    event.result = L"OK";
    event.details = L"id=" + profile.id + L"; name=" + profile.name + L"; server=" + profile.serverAddress;
    AuditLogger::log(event);
}

void DeviceAccessService::removeVpnProfile(const std::wstring& profileId) const {
    PolicyManager policy;
    policy.removeVpnProfile(profileId);
    AuditEvent event;
    event.action = L"REMOVE VPN PROFILE";
    event.result = L"OK";
    event.details = L"id=" + profileId;
    AuditLogger::log(event);
}

std::wstring DeviceAccessService::removeVpnProfileChecked(
    const std::wstring& profileId,
    const std::wstring& expectedRevision) const {
    PolicyManager policy;
    const std::wstring revision = policy.removeVpnProfileChecked(profileId, expectedRevision);
    AuditEvent event;
    event.action = L"REMOVE VPN PROFILE";
    event.result = L"OK";
    event.details = L"config=" + policy.configPath() + L"; id=" + profileId +
        L"; oldRevision=" + expectedRevision + L"; newRevision=" + revision;
    AuditLogger::log(event);
    return revision;
}

std::wstring DeviceAccessService::updateAccessForUser(
    std::vector<DeviceViewModel>& devices,
    const std::wstring& userName) const {
    PolicyManager policy;
    const std::vector<DeviceRule> rules = policy.rulesForUser(userName);
    for (DeviceViewModel& device : devices) {
        const ParsedDevice parsed = toParsedDevice(device);
        device.allowed = PolicyManager::isAllowedByRules(parsed, rules);
        applyAccessEvaluation(device, parsed, rules, userName);
        device.vpnProfileId = vpnProfileIdForDevice(parsed, rules);
        device.vpnProfileDisplay = vpnProfileDisplayName(device.vpnProfileId, policy.vpnProfiles());
    }
    return policy.revision();
}

std::wstring DeviceAccessService::currentUserSummary() const {
    return L"Пользователь: " + PolicyManager::currentUserName();
}

std::wstring DeviceAccessService::currentPolicyPath() const {
    PolicyManager policy;
    return policy.configPath();
}

std::wstring DeviceAccessService::updateNicknamesFromHub(const std::vector<DeviceViewModel>& devices,
    const std::wstring& expectedRevision) const {
    std::vector<ParsedDevice> parsed;
    for (const auto& device : devices) {
        // An empty listLine means DEVICE INFO was not successfully read.
        if (!device.listLine.empty()) parsed.push_back(toParsedDevice(device));
    }
    return PolicyManager().updateNicknamesFromHub(parsed, expectedRevision);
}

std::vector<DeviceViewModel> DeviceAccessService::listDevices(
    bool includeDenied,
    const std::wstring& policyUser,
    const DeviceListProgressCallback& progress,
    std::wstring* policyRevision,
    const std::vector<DeviceViewModel>* previous) const {
    // Quick background refreshes run every few seconds and stay out of the
    // human-readable trace; errors are still written to the audit log.
    const bool quick = previous != nullptr;
    HumanOperationTrace trace(L"REFRESH", {}, !quick);
    trace.step(includeDenied
        ? L"Начато обновление полного списка токенов для админской утилиты."
        : L"Начато обновление разрешённого списка токенов пользователя.");
    try {
        PolicyManager policy;
        if (policyRevision) {
            *policyRevision = policy.revision();
        }
        IpcClient ipc(policy.pipeName());
        UsageStateStore usageState(policy.usageStatePath());
        trace.step(L"Конфигурация прочитана. Pipe=" + policy.pipeName() +
            L", файл таймеров=" + policy.usageStatePath() + L".");
        const ULONGLONG listStartedAt = GetTickCount64();
        trace.step(L"Отправляем команду LIST в службу dkclient.");
        const std::wstring listResponse = ipc.issueCommand(L"LIST");
        throwIfCommandFailed(listResponse, "LIST");
        std::vector<ParsedDevice> devices = DeviceParser::parseList(listResponse);
        trace.step(L"LIST получен за " + std::to_wstring(GetTickCount64() - listStartedAt) +
            L" мс. Распознано устройств: " + std::to_wstring(devices.size()) + L".");
        if (devices.empty()) {
            throw std::runtime_error("DistKontrol device catalog is temporarily empty.");
        }
        std::map<std::wstring, std::wstring> serverAddresses;
        // An old hostname may now point to another hub. Resolve once per fresh catalog.
        for (const ParsedDevice& device : devices) {
            if (!device.serverName.empty() && !device.serverAddress.empty()) {
                serverAddresses.emplace(device.serverName, device.serverAddress);
            }
        }
        for (ParsedDevice& device : devices) {
            if (device.serverName.empty()) continue;
            const std::wstring key = device.serverName;
            const auto cached = serverAddresses.find(key);
            if (cached != serverAddresses.end()) {
                device.serverAddress = cached->second;
                continue;
            }
            try {
                const std::wstring serverInfo =
                    ipc.issueCommand(L"SERVER INFO," + device.serverName, 1000);
                throwIfCommandFailed(serverInfo, "SERVER INFO");
                const std::wstring address = DeviceParser::parseServerAddress(serverInfo);
                if (!address.empty()) {
                    serverAddresses.emplace(key, address);
                    device.serverAddress = address;
                }
            }
            catch (const std::exception&) {
                serverAddresses.emplace(key, L"");
            }
        }
        for (ParsedDevice& device : devices) {
            if (device.serverAddress.empty() && !device.serverName.empty()) {
                const auto address = serverAddresses.find(device.serverName);
                if (address != serverAddresses.end()) device.serverAddress = address->second;
            }
        }
        if (progress) {
            progress(0, devices.size());
        }
        std::vector<DeviceViewModel> result;
        const std::vector<DeviceRule> policyUserRules = policyUser.empty()
            ? std::vector<DeviceRule>{}
            : policy.rulesForUser(policyUser);
        const std::vector<DeviceRule>& activeRules = policyUser.empty()
            ? policy.effectiveRules()
            : policyUserRules;
        std::vector<UsageStateRecord> usageRecords;
        try {
            usageRecords = UsageStateSync(policy.usageStatePath()).snapshot();
            trace.step(L"Локальные таймеры и копия общих данных прочитаны. Активных записей: " +
                std::to_wstring(usageRecords.size()) + L".");
        }
        catch (const std::exception& error) {
            logUsageStateWarning(error.what());
            trace.step(L"Не удалось прочитать локальную копию таймеров. Список продолжит загружаться. " +
                humanErrorDescription(error.what()) + L".");
        }

        constexpr DWORD deviceInfoTimeoutMs = 750;
        constexpr ULONGLONG enrichmentBudgetMs = 15ULL * 1000ULL;
        const ULONGLONG enrichmentStartedAt = GetTickCount64();
        bool enrichmentBudgetWarningLogged = false;
        size_t deviceInfoWarnings = 0;

        size_t processed = 0;
        for (ParsedDevice& device : devices) {
            bool deviceInfoLoaded = false;
            const DeviceViewModel* unchanged = nullptr;
            if (previous) {
                for (const DeviceViewModel& candidate : *previous) {
                    if (canReuseDeviceInfo(device, candidate)) {
                        unchanged = &candidate;
                        break;
                    }
                }
            }
            if (unchanged) {
                device.nickname = unchanged->nickname;
                device.product = unchanged->product;
                device.serial = unchanged->serial;
                device.inUseBy = unchanged->infoInUseBy;
                deviceInfoLoaded = true;
            }
            else if (GetTickCount64() - enrichmentStartedAt < enrichmentBudgetMs) {
                try {
                    const std::wstring infoResponse =
                        ipc.issueCommand(L"DEVICE INFO," + device.endpoint, deviceInfoTimeoutMs);
                    throwIfCommandFailed(infoResponse, "DEVICE INFO");
                    DeviceParser::applyDeviceInfo(device, infoResponse);
                    deviceInfoLoaded = true;
                }
                catch (const std::exception& error) {
                    ++deviceInfoWarnings;
                    AuditLogger::logDeviceAction(L"DEVICE INFO", toViewModel(device, true), L"WARNING", widenAscii(error.what()));
                }
            }
            else if (!enrichmentBudgetWarningLogged) {
                AuditEvent event;
                event.action = L"DEVICE INFO";
                event.result = L"WARNING";
                event.details = L"Device enrichment time budget was reached; LIST data is used for remaining devices.";
                AuditLogger::log(event);
                enrichmentBudgetWarningLogged = true;
            }

            const std::wstring infoInUseBy = device.inUseBy;
            UsageStateRecord usageRecord;
            std::wstring usageStartedAt;
            unsigned long long usageStartedFileTime = 0;
            try {
                usageState.applyRecordedUsage(device, usageRecords);
                if (usageState.tryGetRecord(device, usageRecord, usageRecords)) {
                    auto owner = DeviceParser::parseUsage(device.inUseBy, usageRecord.user);
                    const auto computer = UsageStateStore::currentComputerName();
                    const bool confirmed = owner.locationText.empty()
                        ? equalsIgnoreCase(device.inUseBy, L"YOU") &&
                          equalsIgnoreCase(usageRecord.computer, computer) &&
                          equalsIgnoreCase(usageRecord.user, PolicyManager::currentUserName())
                        : DeviceParser::isLocalUsage(owner, usageRecord.computer);
                    if (confirmed) {
                        if (!includeDenied && policyUser.empty() && equalsIgnoreCase(usageRecord.computer, computer) &&
                            equalsIgnoreCase(usageRecord.user, PolicyManager::currentUserName())) {
                            try {
                                UsageStateSync(policy.usageStatePath()).applyTimerCommand(usageRecord,
                                    [&](const UsageStateRecord& record) {
                                        const auto live = loadCurrentDevice(ipc, toViewModel(device, true), 3000);
                                        const auto usage = DeviceParser::parseUsage(live.inUseBy, record.user);
                                        return live.product == record.product && usage.isUsedByCurrentUser &&
                                            DeviceParser::isLocalUsage(usage, computer);
                                    });
                            } catch (const std::exception& error) { logUsageStateWarning(error.what()); }
                        }
                        usageStartedAt = usageRecord.updatedAt;
                        usageStartedFileTime = usageRecord.eventFileTime;
                    } else {
                        usageRecord = {};
                    }
                }
            }
            catch (const std::exception& error) {
                logUsageStateWarning(error.what());
            }
            const bool allowed = deviceInfoLoaded
                ? PolicyManager::isAllowedByRules(device, activeRules)
                : isPotentiallyAllowedByRules(device, activeRules);
            const auto evaluation = deviceInfoLoaded
                ? PolicyManager::evaluateByRules(device, activeRules) : DeviceAccessEvaluation{};
            const bool connectedByCurrentUser =
                DeviceParser::parseUsage(device.inUseBy, PolicyManager::currentUserName()).isUsedByCurrentUser;
            if (allowed || includeDenied || connectedByCurrentUser || evaluation.deviceMismatch) {
                DeviceViewModel view = toViewModel(device, allowed, usageStartedAt);
                if (deviceInfoLoaded) applyAccessEvaluation(view, device, activeRules,
                    policyUser.empty() ? PolicyManager::currentUserName() : policyUser);
                view.usageStartedFileTime = usageStartedFileTime;
                view.usageConnectionId = usageRecord.connectionId;
                view.periodMs = usageRecord.periodMs;
                view.timerLimitMinutes = usageRecord.timerLimitMinutes;
                if (equalsIgnoreCase(usageRecord.computer, UsageStateStore::currentComputerName())) {
                    view.usageClock = usageRecord.clock;
                }
                view.listLine = deviceInfoLoaded ? device.listLine : std::wstring{};
                view.infoInUseBy = infoInUseBy;
                view.vpnProfileId = vpnProfileIdForDevice(device, activeRules);
                view.vpnProfileDisplay = vpnProfileDisplayName(view.vpnProfileId, policy.vpnProfiles());
                if (connectedByCurrentUser && policyUser.empty()) {
                    for (const auto& assigned : policy.vpnProfiles()) {
                        if (equalsIgnoreCase(assigned.id, view.vpnProfileId) &&
                            VpnManager::sessionProfile(assigned).name != assigned.name) {
                            view.vpnProfileDisplay = L"VPN - Резерв (недоступен: " + assigned.name + L")";
                            break;
                        }
                    }
                }
                result.push_back(std::move(view));
            }
            ++processed;
            if (processed == devices.size() || processed % 10 == 0) {
                trace.step(L"Обработано DEVICE INFO: " + std::to_wstring(processed) + L" из " +
                    std::to_wstring(devices.size()) + L"; предупреждений: " +
                    std::to_wstring(deviceInfoWarnings) + L".");
            }
            if (progress) {
                progress(processed, devices.size());
            }
        }

        if (!quick) {
            AuditEvent event;
            event.action = includeDenied ? L"LIST DIAGNOSTICS" : L"LIST";
            event.result = L"OK";
            event.details = L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) +
                L"; visible=" + std::to_wstring(result.size()) + L", total=" + std::to_wstring(devices.size());
            AuditLogger::log(event);
        }
        trace.step(L"Обновление списка завершено успешно. Показано токенов: " +
            std::to_wstring(result.size()) + L" из " + std::to_wstring(devices.size()) + L".");
        return result;
    }
    catch (const std::exception& error) {
        AuditEvent event;
        event.action = includeDenied ? L"LIST DIAGNOSTICS" : L"LIST";
        event.result = L"ERROR";
        event.details = L"operationId=" + trace.id() + L"; elapsedMs=" + std::to_wstring(trace.elapsedMs()) +
            L"; technical=" + widenAscii(error.what());
        AuditLogger::log(event);
        trace.step(L"Обновление списка завершилось ошибкой. " + humanErrorDescription(error.what()) + L".");
        throw;
    }
}

DeviceViewModel DeviceAccessService::enrichAndVerify(const DeviceViewModel& device) const {
    PolicyManager policy;
    IpcClient ipc(policy.pipeName());

    const DeviceViewModel loaded = loadCurrentDevice(ipc, device, 3000);
    ParsedDevice current = toParsedDevice(loaded);
    for (const auto& rule : policy.effectiveRules()) {
        if (rule.hubIp.empty() || !rule.serial.empty() || rule.hubIp != current.serverAddress) continue;
        const auto dot = current.endpoint.rfind(L'.');
        if (dot == std::wstring::npos) throw std::runtime_error("Invalid USB endpoint.");
        const auto info = ipc.issueCommand(L"SERVER INFO," + current.endpoint.substr(0, dot), 3000);
        throwIfCommandFailed(info, "SERVER INFO");
        if (DeviceParser::parseServerAddress(info) != current.serverAddress)
            throw std::runtime_error("USB hub address changed or unavailable. Refresh devices.");
        break;
    }
    DeviceViewModel evaluated = toViewModel(current, false);
    applyAccessEvaluation(evaluated, current, policy.effectiveRules(), PolicyManager::currentUserName());
    if (!policy.isAllowed(current)) {
        AuditLogger::logDeviceAction(L"DENY", toViewModel(current, false), L"DENIED", L"Device is not allowed by policy.");
        if (evaluated.deviceMismatch) throw std::runtime_error(
            "DEVICE MISMATCH: " + narrowAsciiForError(current.endpoint) + ". Device is not allowed by policy.");
        throw std::runtime_error("Device is not allowed by policy.");
    }

    DeviceViewModel verified = toViewModel(current, true);
    verified.vpnProfileId = vpnProfileIdForDevice(current, policy.effectiveRules());
    verified.vpnProfileDisplay = vpnProfileDisplayName(verified.vpnProfileId, policy.vpnProfiles());
    return verified;
}
