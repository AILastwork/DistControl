#include "AuditLogger.h"
#include "DeviceAccessService.h"
#include "DeviceParser.h"
#include "IpcClient.h"
#include "UseCommand.h"
#include "PolicyManager.h"
#include "UsageStateStore.h"
#include "UsageStateSync.h"
#include "UsageEventLog.h"
#include "UsageReport.h"
#include "VpnManager.h"
#include "WindowsProfileLookup.h"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void testWmiProfileLookup() {
    for (const auto* sid : {L"S-1-5-18", L"S-1-5-19", L"S-1-5-20", L"S-1-5-21-1-2-3-1001.bak"}) {
        require(!WindowsProfileLookup::isUserProfileSid(sid), "System and invalid SIDs must be excluded from profile selection.");
    }
    require(WindowsProfileLookup::isUserProfileSid(L"S-1-5-21-1-2-3-1001"),
        "A Windows user SID must be available to the administrator.");
    std::wstring path = L"invalid";
    HRESULT result = WindowsProfileLookup::readWmiProfilePath(L".", L"S-1-5-18' OR FALSE", path);
    require(result == E_INVALIDARG && path.empty(), "Reject an invalid SID before querying WMI.");

    result = WindowsProfileLookup::readWmiProfilePath(L".", L"S-1-5-21-1-2-3-4294967294", path);
    if (result != WBEM_E_NOT_FOUND) {
        std::cerr << "Unexpected result from local WMI profile query: 0x" << std::hex
            << static_cast<unsigned long>(result) << std::dec << '\n';
    }
    require(result == WBEM_E_NOT_FOUND && path.empty(), "An absent SID must never resolve to another Windows profile.");
}

void testShareProfileLookup() {
    const std::wstring sid = PolicyManager::currentUserSid();
    PSID owner = nullptr;
    require(ConvertStringSidToSidW(sid.c_str(), &owner), "Resolve test account SID.");
    const std::unique_ptr<void, decltype(&LocalFree)> ownerMemory(owner, LocalFree);
    GUID id{};
    require(SUCCEEDED(CoCreateGuid(&id)), "Allocate profile test folder name.");
    wchar_t name[40]{};
    StringFromGUID2(id, name, static_cast<int>(std::size(name)));
    struct Fixture {
        std::filesystem::path root;
        ~Fixture() { std::error_code error; std::filesystem::remove_all(root, error); }
    } fixture{ std::filesystem::temp_directory_path() / (std::wstring(L"DistControl-share-profiles-") + name) };
    const auto create = [&](const wchar_t* folder) {
        const auto profile = fixture.root / folder;
        std::filesystem::create_directories(profile);
        const auto hive = profile / L"NTUSER.DAT";
        std::ofstream(hive).put('x');
        for (auto path : { profile.wstring(), hive.wstring() })
            require(SetNamedSecurityInfoW(path.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                owner, nullptr, nullptr, nullptr) == ERROR_SUCCESS, "Set ownership of disposable profile fixture.");
        return profile.wstring();
    };
    const auto expected = create(L"Renamed.Profile");
    std::filesystem::create_directories(fixture.root / L"FolderWithoutProfileHive");
    std::wstring actual;
    require(WindowsProfileLookup::findOwnedProfileDirectory(fixture.root.wstring(), sid, actual) == ERROR_SUCCESS &&
        actual == expected, "Find the profile by SID regardless of its directory name.");
    require(WindowsProfileLookup::findOwnedProfileDirectory(fixture.root.wstring(),
        L"S-1-5-21-1-2-3-4294967294", actual) == ERROR_NOT_FOUND && actual.empty(),
        "Never return another user's folder for a missing SID.");
    create(L"Second.Profile");
    require(WindowsProfileLookup::findOwnedProfileDirectory(fixture.root.wstring(), sid, actual) == ERROR_DUP_NAME &&
        actual.empty(), "Require an unambiguous profile when reading an administrative share.");
}

class StubbedNetworkOperationsGuard {
public:
    StubbedNetworkOperationsGuard() {
        VpnManager::setNetworkOperationsStubbedForTests(true);
    }

    ~StubbedNetworkOperationsGuard() {
        VpnManager::setNetworkOperationsStubbedForTests(false);
    }
};

bool removeFirstMatch(const char* pattern) {
    WIN32_FIND_DATAA data{};
    HANDLE find = FindFirstFileA(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool removed = false;
    do {
        std::remove(data.cFileName);
        removed = true;
    } while (FindNextFileA(find, &data));
    FindClose(find);
    return removed;
}

std::wstring testPipeName(const wchar_t* suffix) {
    return L"DistControl.Tests." + std::to_wstring(GetCurrentProcessId()) + L"." + suffix;
}

std::string narrowAscii(const std::wstring& value) {
    std::string result;
    result.reserve(value.size());
    for (wchar_t ch : value) {
        result.push_back(static_cast<char>(ch));
    }
    return result;
}

std::string expectedUse(const std::string& endpoint) {
    wchar_t user[512]{};
    DWORD size = 512;
    require(GetUserNameW(user, &size) != FALSE, "Cannot read current Windows login.");
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, user, -1, nullptr, 0, nullptr, nullptr);
    std::string login(bytes, '\0');
    WideCharToMultiByte(CP_UTF8, 0, user, -1, login.data(), bytes, nullptr, nullptr);
    login.pop_back();
    return "USE," + endpoint + "," + login + "\\";
}

void testUseCommandOwner() {
    const std::wstring endpoint = L"distkontrolusb64-3-Gr-01-Gr-01.7144";
    for (const auto* name : {L"OSNOVA\\a.nikitin", L"a.nikitin"}) {
        require(DistControl::useCommand(endpoint, name) ==
            L"USE,distkontrolusb64-3-Gr-01-Gr-01.7144,a.nikitin\\", "D07: wrong wire format");
    }
    for (const auto* invalid : {L"", L"DOMAIN\\", L"a,b", L"a\nb", L"d\\a\\b"}) {
        bool rejected = false;
        try { DistControl::useCommand(endpoint, invalid); }
        catch (const std::runtime_error&) { rejected = true; }
        require(rejected, "D07: malformed owner accepted");
    }
}

HANDLE createTestPipe(const std::wstring& name) {
    return CreateNamedPipeW(
        (L"\\\\.\\pipe\\" + name).c_str(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1,
        4096,
        4096,
        0,
        nullptr);
}

bool connectTestPipe(HANDLE pipe) {
    return ConnectNamedPipe(pipe, nullptr) != FALSE || GetLastError() == ERROR_PIPE_CONNECTED;
}

void testIpcRoundTrip() {
    const std::wstring pipeName = testPipeName(L"roundtrip");
    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Test named pipe could not be created.");

    std::atomic_bool serverOk = false;
    std::thread server([pipe, &serverOk]() {
        char request[64]{};
        DWORD read = 0;
        if (connectTestPipe(pipe) && ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
            const std::string response = u8"Ответ: 148 токенов";
            DWORD written = 0;
            serverOk = WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) &&
                written == response.size() && std::string(request, request + read) == "LIST";
            FlushFileBuffers(pipe);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });

    IpcClient client(pipeName);
    std::wstring response;
    try {
        response = client.issueCommand(L"LIST", 1000);
    }
    catch (...) {
        server.join();
        throw;
    }
    server.join();
    require(serverOk, "Named pipe test server did not receive/write the expected payload.");
    require(response == L"Ответ: 148 токенов", "Named pipe UTF-8 response mismatch.");
}

void testIpcReadTimeout() {
    const std::wstring pipeName = testPipeName(L"timeout");
    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Timeout test named pipe could not be created.");

    std::thread server([pipe]() {
        char request[64]{};
        DWORD read = 0;
        if (connectTestPipe(pipe)) {
            const BOOL readOk = ReadFile(pipe, request, sizeof(request), &read, nullptr);
            if (readOk) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });

    bool timedOut = false;
    try {
        IpcClient(pipeName).issueCommand(L"LIST", 50);
    }
    catch (const std::exception& error) {
        timedOut = std::string(error.what()).find("timed out") != std::string::npos;
    }
    server.join();
    require(timedOut, "Named pipe read timeout should cancel the pending operation.");
}

void testIpcRetriesBusyPipe() {
    const std::wstring pipeName = testPipeName(L"busy-retry");
    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Busy retry test named pipe could not be created.");

    HANDLE blocker = CreateFileW(
        (L"\\\\.\\pipe\\" + pipeName).c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    require(blocker != INVALID_HANDLE_VALUE, "Busy retry test could not occupy the pipe instance.");

    std::atomic_bool serverOk = false;
    std::thread server([pipe, &serverOk]() {
        connectTestPipe(pipe);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        DisconnectNamedPipe(pipe);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));

        char request[64]{};
        DWORD read = 0;
        if (connectTestPipe(pipe) && ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
            const std::string response = "OK";
            DWORD written = 0;
            serverOk = std::string(request, request + read) == "LIST" &&
                WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) &&
                written == response.size();
            FlushFileBuffers(pipe);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });

    std::wstring response;
    try {
        response = IpcClient(pipeName).issueCommand(L"LIST", 2000);
    }
    catch (...) {
        CloseHandle(blocker);
        server.join();
        throw;
    }
    CloseHandle(blocker);
    server.join();
    require(serverOk && response == L"OK", "IPC client should retry while every pipe instance is busy.");
}

void testDeviceInfoErrorKeepsAllowedListEntry() {
    const char* policyFile = "policy-info-error-list-test.json";
    const std::wstring pipeName = testPipeName(L"info-error-list");
    std::remove(policyFile);
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"" << narrowAscii(pipeName) << "\",\n"
            << "  \"usageStatePath\": \"usage-info-error-list-test.json\",\n"
            << "  \"userAssignments\": [{\"users\": [\""
            << narrowAscii(PolicyManager::currentUserSid())
            << "\"], \"groups\": [], \"allowedDevices\": [{\"endpoint\": \"OFFICE-HUB-Gr-1.3\", "
            << "\"nickname\": \"Allowed Key\", \"product\": \"Rutoken\"}]}]\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "DEVICE INFO error test pipe could not be created.");
    std::atomic_bool serverOk = true;
    std::thread server([pipe, &serverOk]() {
        for (int requestIndex = 0; requestIndex < 2; ++requestIndex) {
            char request[256]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }
            const std::string command(request, request + read);
            const std::string response = command == "LIST"
                ? "--> Allowed Key (OFFICE-HUB-Gr-1.3)\n"
                : "ERROR: Invalid address";
            if (command != "LIST" && command != "DEVICE INFO,OFFICE-HUB-Gr-1.3") {
                serverOk = false;
            }
            DWORD written = 0;
            if (!WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) ||
                written != response.size()) {
                serverOk = false;
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });

    try {
        PolicyManager::setConfigPathOverride(L"policy-info-error-list-test.json");
        std::vector<std::pair<size_t, size_t>> progressUpdates;
        const std::vector<DeviceViewModel> devices = DeviceAccessService().listVisibleDevices(
            [&progressUpdates](size_t processed, size_t total) {
                progressUpdates.emplace_back(processed, total);
            });
        require(devices.size() == 1 && devices[0].endpoint == L"OFFICE-HUB-Gr-1.3",
            "A transient DEVICE INFO error must not hide an allowed LIST entry.");
        require(progressUpdates.size() == 2 && progressUpdates.front() == std::pair<size_t, size_t>{0, 1} &&
                progressUpdates.back() == std::pair<size_t, size_t>{1, 1},
            "Device list progress should report the catalog size and every processed device.");
    }
    catch (...) {
        server.join();
        PolicyManager::setConfigPathOverride(L"");
        std::remove(policyFile);
        throw;
    }
    server.join();
    PolicyManager::setConfigPathOverride(L"");
    require(serverOk, "DEVICE INFO error test pipe server failed.");
    std::remove(policyFile);
}

void testEmptyDeviceCatalogIsTransientError() {
    const char* policyFile = "policy-empty-list-test.json";
    const std::wstring pipeName = testPipeName(L"empty-list");
    std::remove(policyFile);
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"" << narrowAscii(pipeName) << "\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Empty LIST test pipe could not be created.");
    std::thread server([pipe]() {
        char request[64]{};
        DWORD read = 0;
        if (connectTestPipe(pipe) && ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
            const std::string response = "DistKontrolUSB Client IPC, below are the available devices:\n";
            DWORD written = 0;
            WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr);
            FlushFileBuffers(pipe);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });

    bool rejected = false;
    try {
        PolicyManager::setConfigPathOverride(L"policy-empty-list-test.json");
        DeviceAccessService().listVisibleDevices();
    }
    catch (const std::exception& error) {
        rejected = std::string(error.what()).find("temporarily empty") != std::string::npos;
    }
    server.join();
    PolicyManager::setConfigPathOverride(L"");
    std::remove(policyFile);
    require(rejected, "An empty DistKontrol catalog must be reported as a transient error.");
}

void testUseDeviceAllowsSlowUseResponse() {
    const char* policyFile = "policy-slow-use-test.json";
    const char* usageFile = "usage-slow-use-test.json";
    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-slow-use-test.json.lock");
    removeFirstMatch("usage-slow-use-test.json.tmp-*");

    const std::wstring pipeName = testPipeName(L"slow-use");
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"" << narrowAscii(pipeName) << "\",\n"
            << "  \"usageStatePath\": \"" << usageFile << "\",\n"
            << "  \"vpnProfiles\": [{\"id\": \"test-direct\", \"mode\": \"direct\", \"enabled\": true}],\n"
            << "  \"userAssignments\": [\n"
            << "    {\n"
            << "      \"users\": [\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],\n"
            << "      \"groups\": [],\n"
            << "      \"allowedDevices\": [\n"
            << "        { \"endpoint\": \"OFFICE-HUB-Gr-1.3\", \"nickname\": \"Slow Key\", "
            << "\"product\": \"Rutoken\", \"vpnProfile\": \"test-direct\" }\n"
            << "      ]\n"
            << "    }\n"
            << "  ]\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Slow USE test named pipe could not be created.");

    std::vector<std::string> commands;
    std::atomic_bool serverOk = true;
    std::thread server([pipe, &commands, &serverOk]() {
        bool useReceived = false;
        for (int requestIndex = 0; requestIndex < 7; ++requestIndex) {
            char request[256]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }

            const std::string command(request, request + read);
            commands.push_back(command);
            std::string response;
            if (command == "DEVICE INFO,OFFICE-HUB-Gr-1.3") {
                response = useReceived
                    ? "NICKNAME: Slow Key\r\nPRODUCT: Rutoken\r\nIN USE BY: YOU\r\n"
                    : "NICKNAME: Slow Key\r\nPRODUCT: Rutoken\r\nIN USE BY: NO ONE\r\n";
            }
            else if (command == "LIST") {
                response = "--> Slow Key (OFFICE-HUB-Gr-1.3)\n";
            }
            else if (command == "SERVER INFO,OFFICE-HUB-Gr-1") {
                response = "STATE: Logged in\r\n";
            }
            else if (command == expectedUse("OFFICE-HUB-Gr-1.3")) {
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
                useReceived = true;
                response = "OK";
            }
            else {
                serverOk = false;
                response = "ERROR";
            }

            DWORD written = 0;
            if (!WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) ||
                written != response.size()) {
                serverOk = false;
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });

    try {
        PolicyManager::setConfigPathOverride(L"policy-slow-use-test.json");
        StubbedNetworkOperationsGuard networkGuard;
        DeviceAccessService service;
        DeviceViewModel device;
        device.endpoint = L"OFFICE-HUB-Gr-1.3";
        device.nickname = L"Slow Key";
        device.product = L"Rutoken";
        device.inUseBy = L"NO ONE";
        device.allowed = true;

        require(service.useDevice(device).find(L"Токен подключён") != std::wstring::npos,
            "Slow USE response should be accepted.");
    }
    catch (...) {
        server.join();
        PolicyManager::setConfigPathOverride(L"");
        std::remove(policyFile);
        std::remove(usageFile);
        std::remove("usage-slow-use-test.json.lock");
        removeFirstMatch("usage-slow-use-test.json.tmp-*");
        throw;
    }

    server.join();
    PolicyManager::setConfigPathOverride(L"");
    require(serverOk, "Slow USE test pipe server failed.");
    const std::vector<std::string> expectedCommands{
        "DEVICE INFO,OFFICE-HUB-Gr-1.3",
        "LIST",
        "LIST",
        "SERVER INFO,OFFICE-HUB-Gr-1",
        "DEVICE INFO,OFFICE-HUB-Gr-1.3",
        expectedUse("OFFICE-HUB-Gr-1.3"),
        "DEVICE INFO,OFFICE-HUB-Gr-1.3"
    };
    require(commands == expectedCommands,
        "Slow USE test should prepare the network and verify ownership before and after USE.");

    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-slow-use-test.json.lock");
    removeFirstMatch("usage-slow-use-test.json.tmp-*");
}

void testUseDeviceFailedResponseIsError() {
    const char* policyFile = "policy-failed-use-test.json";
    const char* usageFile = "usage-failed-use-test.json";
    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-failed-use-test.json.lock");
    removeFirstMatch("usage-failed-use-test.json.tmp-*");

    const std::wstring pipeName = testPipeName(L"failed-use");
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"" << narrowAscii(pipeName) << "\",\n"
            << "  \"usageStatePath\": \"" << usageFile << "\",\n"
            << "  \"vpnProfiles\": [{\"id\": \"test-direct\", \"mode\": \"direct\", \"enabled\": true}],\n"
            << "  \"userAssignments\": [\n"
            << "    {\n"
            << "      \"users\": [\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],\n"
            << "      \"groups\": [],\n"
            << "      \"allowedDevices\": [\n"
            << "        { \"endpoint\": \"OFFICE-HUB-Gr-1.3\", \"nickname\": \"Failed Key\", "
            << "\"product\": \"Rutoken\", \"vpnProfile\": \"test-direct\" }\n"
            << "      ]\n"
            << "    }\n"
            << "  ]\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Failed USE test named pipe could not be created.");

    std::atomic_bool serverOk = true;
    std::thread server([pipe, &serverOk]() {
        int sent = 0;
        int confirmations = 0;
        while (true) {
            char request[256]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }

            const std::string command(request, request + read);
            if (command == "QUIT") {
                if (sent != 1 || confirmations == 0) serverOk = false;
                DisconnectNamedPipe(pipe);
                break;
            }
            if (command == expectedUse("OFFICE-HUB-Gr-1.3")) ++sent;
            if (sent && command == "DEVICE INFO,OFFICE-HUB-Gr-1.3") ++confirmations;
            std::string response;
            if (command == "DEVICE INFO,OFFICE-HUB-Gr-1.3") {
                response = "NICKNAME: Failed Key\r\nPRODUCT: Rutoken\r\nIN USE BY: NO ONE\r\n";
            }
            else if (command == "LIST") {
                response = "--> Failed Key (OFFICE-HUB-Gr-1.3)\n";
            }
            else if (command == "SERVER INFO,OFFICE-HUB-Gr-1") {
                response = "STATE: Logged in\r\n";
            }
            else if (command == expectedUse("OFFICE-HUB-Gr-1.3")) {
                response = "FAILED";
            }
            else {
                serverOk = false;
                response = "ERROR";
            }

            DWORD written = 0;
            if (!WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) ||
                written != response.size()) {
                serverOk = false;
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });

    bool failed = false;
    try {
        PolicyManager::setConfigPathOverride(L"policy-failed-use-test.json");
        StubbedNetworkOperationsGuard networkGuard;
        DeviceAccessService service;
        DeviceViewModel device;
        device.endpoint = L"OFFICE-HUB-Gr-1.3";
        device.nickname = L"Failed Key";
        device.product = L"Rutoken";
        device.inUseBy = L"NO ONE";
        device.allowed = true;

        service.useDevice(device);
    }
    catch (const std::exception& error) {
        failed = std::string(error.what()).find("FAILED") != std::string::npos;
    }

    try { IpcClient(pipeName).issueCommand(L"QUIT", 1000); }
    catch (const std::exception&) {}
    server.join();
    PolicyManager::setConfigPathOverride(L"");
    require(serverOk, "Failed USE test pipe server failed.");
    require(failed, "FAILED USE response should be treated as an error.");
    require(GetFileAttributesA(usageFile) == INVALID_FILE_ATTRIBUTES,
        "Failed USE response must not create usage timer state.");

    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-failed-use-test.json.lock");
    removeFirstMatch("usage-failed-use-test.json.tmp-*");
}

void testUseDeviceRecoversWhenTokenConnectsAfterFailure() {
    const char* policyFile = "policy-late-use-test.json";
    const char* usageFile = "usage-late-use-test.json";
    std::remove(policyFile);
    std::remove(usageFile);

    const std::wstring pipeName = testPipeName(L"late-use");
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"" << narrowAscii(pipeName) << "\",\n"
            << "  \"usageStatePath\": \"" << usageFile << "\",\n"
            << "  \"vpnProfiles\": [{\"id\": \"test-direct\", \"mode\": \"direct\", \"enabled\": true}],\n"
            << "  \"userAssignments\": [\n"
            << "    {\n"
            << "      \"users\": [\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],\n"
            << "      \"groups\": [],\n"
            << "      \"allowedDevices\": [\n"
            << "        { \"endpoint\": \"OFFICE-HUB-Gr-1.4\", \"nickname\": \"Late Key\", "
            << "\"product\": \"Rutoken\", \"vpnProfile\": \"test-direct\" }\n"
            << "      ]\n"
            << "    }\n"
            << "  ]\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Late USE test named pipe could not be created.");

    // Every USE answers FAILED. After the last attempt the first DEVICE INFO
    // still shows the token as free and the next one shows it connected.
    std::atomic_bool serverOk = true;
    std::thread server([pipe, &serverOk]() {
        int useCount = 0;
        int infoAfterLastUse = 0;
        while (true) {
            char request[256]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }
            const std::string command(request, request + read);
            if (command == "QUIT") {
                DisconnectNamedPipe(pipe);
                break;
            }
            std::string response;
            if (command == "DEVICE INFO,OFFICE-HUB-Gr-1.4") {
                const bool connected = useCount == 1 && ++infoAfterLastUse >= 2;
                response = connected
                    ? "NICKNAME: Late Key\r\nPRODUCT: Rutoken\r\nIN USE BY: YOU\r\n"
                    : "NICKNAME: Late Key\r\nPRODUCT: Rutoken\r\nIN USE BY: NO ONE\r\n";
            }
            else if (command == "LIST") {
                response = "Late Key (OFFICE-HUB-Gr-1.4)\n";
            }
            else if (command == "SERVER INFO,OFFICE-HUB-Gr-1") {
                response = "STATE: Logged in\r\n";
            }
            else if (command == expectedUse("OFFICE-HUB-Gr-1.4")) {
                if (++useCount > 1) serverOk = false;
                response = "FAILED";
            }
            else {
                serverOk = false;
                response = "ERROR";
            }
            DWORD written = 0;
            if (!WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) ||
                written != response.size()) {
                serverOk = false;
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });

    std::wstring message;
    std::string failure;
    try {
        PolicyManager::setConfigPathOverride(L"policy-late-use-test.json");
        StubbedNetworkOperationsGuard networkGuard;
        DeviceAccessService service;
        DeviceViewModel device;
        device.endpoint = L"OFFICE-HUB-Gr-1.4";
        device.nickname = L"Late Key";
        device.product = L"Rutoken";
        device.inUseBy = L"NO ONE";
        device.allowed = true;
        message = service.useDevice(device);
    }
    catch (const std::exception& error) {
        failure = error.what();
    }
    try {
        IpcClient(pipeName).issueCommand(L"QUIT", 1000);
    }
    catch (const std::exception&) {
    }
    server.join();

    size_t pending = 0;
    try {
        pending = UsageStateSync(L"usage-late-use-test.json").pendingCount();
    }
    catch (const std::exception&) {
    }
    PolicyManager::setConfigPathOverride(L"");
    require(serverOk, "Late USE test pipe server failed.");
    require(failure.empty(), ("A token connected after a FAILED answer must not be reported as an error: " + failure).c_str());
    require(message.rfind(L"Токен подключён", 0) == 0, "A late connection must be reported as success.");
    require(pending == 1, "A late connection must start the usage timer like a normal one.");

    std::remove(policyFile);
    std::remove(usageFile);
}

void testRevokedActiveTokenCanBeStopped() {
    const char* policyFile = "policy-revoked-active-test.json";
    const char* usageFile = "usage-revoked-active-test.json";
    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-revoked-active-test.json.lock");

    const std::wstring pipeName = testPipeName(L"revoked-active");
    {
        std::ofstream stream(policyFile, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"";
        const std::wstring widePipeName = pipeName;
        for (wchar_t ch : widePipeName) {
            stream << static_cast<char>(ch);
        }
        stream << "\",\n"
            << "  \"usageStatePath\": \"usage-revoked-active-test.json\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Revoked token test pipe could not be created.");
    std::vector<std::string> commands;
    std::atomic_bool serverOk = true;
    std::thread server([pipe, &commands, &serverOk]() {
        for (int requestIndex = 0; requestIndex < 5; ++requestIndex) {
            char request[256]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }

            const std::string command(request, request + read);
            commands.push_back(command);
            std::string response;
            if (command == "LIST") {
                response = "--> Revoked Key (OFFICE-HUB-Gr-1.3) (In-use by:YOU)\n";
            }
            else if (command == "DEVICE INFO,OFFICE-HUB-Gr-1.3") {
                response = requestIndex < 4
                    ? "NICKNAME: Revoked Key\r\nPRODUCT: Rutoken\r\nIN USE BY: YOU\r\n"
                    : "NICKNAME: Revoked Key\r\nPRODUCT: Rutoken\r\nIN USE BY: NO ONE\r\n";
            }
            else if (command == "STOP USING,OFFICE-HUB-Gr-1.3") {
                response = "OK";
            }
            else {
                serverOk = false;
                response = "ERROR";
            }

            DWORD written = 0;
            if (!WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr) ||
                written != response.size()) {
                serverOk = false;
            }
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });

    try {
        PolicyManager::setConfigPathOverride(L"policy-revoked-active-test.json");
        DeviceAccessService service;
        const std::vector<DeviceViewModel> devices = service.listVisibleDevices();
        require(devices.size() == 1, "A revoked token connected by the current user must remain visible.");
        require(!devices[0].allowed, "The visible revoked token must remain denied for new connections.");
        require(DeviceParser::parseUsage(devices[0].inUseBy, PolicyManager::currentUserName()).isUsedByCurrentUser,
            "The revoked token should still be recognized as connected by the current user.");
        require(service.stopUsingOwnedDevice(devices[0]) == L"OK",
            "A revoked token connected by the current user should still be releasable.");
    }
    catch (...) {
        server.join();
        PolicyManager::setConfigPathOverride(L"");
        std::remove(policyFile);
        std::remove(usageFile);
        std::remove("usage-revoked-active-test.json.lock");
        throw;
    }

    server.join();
    PolicyManager::setConfigPathOverride(L"");
    require(serverOk, "Revoked token test pipe server failed.");
    require(commands.size() == 5 && commands[3] == "STOP USING,OFFICE-HUB-Gr-1.3" &&
        commands.back() == "DEVICE INFO,OFFICE-HUB-Gr-1.3",
        "Revoked token cleanup must verify release after STOP USING.");
    std::remove(policyFile);
    std::remove(usageFile);
    std::remove("usage-revoked-active-test.json.lock");
}

void testParseList() {
    const std::wstring sample =
        L"OFFICE-HUB-Gr-1 (192.168.1.10:7575)\n"
        L"KeyOne (OFFICE-HUB-Gr-1.3)\n"
        L"KeyTwo (OFFICE-HUB-Gr-1.4)\n"
        L"KeyOne duplicate (OFFICE-HUB-Gr-1.3)\n";

    const auto devices = DeviceParser::parseList(sample);
    require(devices.size() == 2, "parseList should return unique endpoints.");
    require(devices[0].endpoint == L"OFFICE-HUB-Gr-1.3", "Unexpected first endpoint.");
    require(devices[0].nickname == L"KeyOne", "LIST nickname should be parsed without DEVICE INFO.");
    require(devices[0].serverAddress == L"192.168.1.10",
        "USB server IPv4 address should be associated with its tokens.");
    require(devices[1].endpoint == L"OFFICE-HUB-Gr-1.4", "Unexpected second endpoint.");
    require(devices[1].serverAddress == L"192.168.1.10",
        "All tokens in a USB server group should keep its IPv4 address.");
    require(DeviceParser::parseServerAddress(
        L"NAME: OFFICE-HUB-Gr-1\r\nADDRESS: 10.14.0.71 (10.14.0.71)\r\nPORT: 6565\r\n") ==
        L"10.14.0.71", "SERVER INFO address should be parsed for admin grouping.");
    const auto namedServerDevices = DeviceParser::parseList(
        L"distkontrolusb64-1-Gr-01 (distkontrolusb64-1-Gr-01:6565)\r\n"
        L"--> Token (distkontrolusb64-1-Gr-01.1111)\r\n");
    require(namedServerDevices.size() == 1 &&
        namedServerDevices[0].serverName == L"distkontrolusb64-1-Gr-01" &&
        namedServerDevices[0].serverAddress.empty(),
        "LIST server name should be retained for the follow-up SERVER INFO request.");

    const std::wstring occupiedSample =
        L"--> Token A (OFFICE-HUB-Gr-1.5) (In-use by:d.karev (d.karev) at 10.14.32.148 (WRK-114))\n";

    const auto occupiedDevices = DeviceParser::parseList(occupiedSample);
    require(occupiedDevices.size() == 1, "parseList should keep occupied endpoint.");
    require(occupiedDevices[0].endpoint == L"OFFICE-HUB-Gr-1.5", "Occupied endpoint was not parsed.");
    require(occupiedDevices[0].nickname == L"Token A", "Occupied LIST nickname should be parsed.");
    require(occupiedDevices[0].inUseBy == L"d.karev (d.karev) at 10.14.32.148 (WRK-114)",
        "LIST In-use by value should be preserved.");

    const auto ownDevices = DeviceParser::parseList(
        L"--> Own token (OFFICE-HUB-Gr-1.6) (In-use by you)\r\n");
    require(ownDevices.size() == 1 && ownDevices[0].inUseBy == L"you" &&
        DeviceParser::parseUsage(ownDevices[0].inUseBy, L"OSNOVA\\a.nikitin").isUsedByCurrentUser,
        "LIST 'In-use by you' form should be recognized for forced disconnect.");

    const auto autoUseDevices = DeviceParser::parseList(
        L"* --> Auto Key (OFFICE-HUB-Gr-1.7)\n");
    require(autoUseDevices.size() == 1 && autoUseDevices[0].nickname == L"Auto Key",
        "LIST auto-use markers should not become part of the nickname.");

    std::wstring largeList;
    for (int i = 0; i < 148; ++i) {
        largeList += L"--> Token " + std::to_wstring(i) +
            L" (OFFICE-HUB-Gr-1." + std::to_wstring(1000 + i) + L")\n";
    }
    const auto largeDevices = DeviceParser::parseList(largeList);
    require(largeDevices.size() == 148, "LIST parser should handle 148 unique tokens.");
    require(largeDevices.back().nickname == L"Token 147", "Large LIST nickname mismatch.");
}

void testApplyDeviceInfo() {
    ParsedDevice device;
    device.endpoint = L"OFFICE-HUB-Gr-1.3";

    DeviceParser::applyDeviceInfo(
        device,
        L"NICKNAME: BANK-KEY-01\r\n"
        L"PRODUCT: Rutoken\r\n"
        L"IN USE BY: NO ONE\r\n");

    require(device.nickname == L"BANK-KEY-01", "NICKNAME was not parsed.");
    require(device.product == L"Rutoken", "PRODUCT was not parsed.");
    require(device.inUseBy == L"NO ONE", "IN USE BY was not parsed.");

    ParsedDevice occupied;
    occupied.endpoint = L"OFFICE-HUB-Gr-1.5";
    occupied.inUseBy = L"d.karev (d.karev) at 10.14.32.148 (WRK-114)";

    DeviceParser::applyDeviceInfo(
        occupied,
        L"NICKNAME: BANK-KEY-02\r\n"
        L"PRODUCT: Rutoken\r\n"
        L"IN USE BY: SYSTEM AT WRK-220\r\n");

    require(occupied.nickname == L"BANK-KEY-02", "Occupied NICKNAME was not parsed.");
    require(occupied.product == L"Rutoken", "Occupied PRODUCT was not parsed.");
    require(occupied.inUseBy == L"d.karev (d.karev) at 10.14.32.148 (WRK-114)",
        "Human LIST usage should not be overwritten by SYSTEM from DEVICE INFO.");

    ParsedDevice partial;
    partial.endpoint = L"OFFICE-HUB-Gr-1.6";
    partial.nickname = L"LIST-NAME";
    DeviceParser::applyDeviceInfo(partial, L"PRODUCT: Rutoken\r\nIN USE BY: NO ONE\r\n");
    require(partial.nickname == L"LIST-NAME",
        "Missing DEVICE INFO nickname must not erase the nickname parsed from LIST.");
}

void testPolicyMatching() {
    const std::vector<DeviceRule> rules = {
        { L"OFFICE-HUB-Gr-1.3", L"BANK-KEY-01", L"Rutoken" },
        { L"OFFICE-HUB-Gr-2.4", L"REPORT-KEY-01", L"" }
    };

    ParsedDevice allowed{ L"office-hub-Gr-1.3", L"BANK-KEY-01", L"Rutoken", L"NO ONE" };
    require(PolicyManager::isAllowedByRules(allowed, rules), "Expected matching device to be allowed.");
    DeviceRule bound = rules.front();
    bound.hubIp = L"10.14.0.74";
    ParsedDevice moved = allowed;
    moved.endpoint = L"renamed-Gr-01-Gr-01.3";
    moved.serverAddress = bound.hubIp;
    require(PolicyManager::isAllowedByRules(moved, { bound }), "Hub rename must preserve access.");
    require(!PolicyManager::isAllowedByRules(moved, rules), "Legacy rules must not guess hub identity.");
    moved.endpoint = L"renamed-Gr-01-Gr-01.4";
    require(!PolicyManager::isAllowedByRules(moved, { bound }), "Different USB port.");
    moved.endpoint = allowed.endpoint;
    moved.serverAddress = L"10.14.0.73";
    require(!PolicyManager::isAllowedByRules(moved, { bound }), "Reused hostname on another hub.");
    moved.serverAddress.clear();
    require(!PolicyManager::isAllowedByRules(moved, { bound }), "No fallback when hub IP is unknown.");

    ParsedDevice wrongName = allowed;
    wrongName.nickname = L"OTHER-KEY";
    require(PolicyManager::isAllowedByRules(wrongName, rules), "Nickname changes must preserve access.");
    const auto renamed = PolicyManager::evaluateByRules(wrongName, rules);
    require(renamed.nicknameChanged && renamed.previousNickname == allowed.nickname,
        "A matching identity must report the old nickname for audit and display.");

    ParsedDevice replacement = allowed;
    replacement.product = L"Another model";
    require(!PolicyManager::isAllowedByRules(replacement, rules) &&
        PolicyManager::evaluateByRules(replacement, rules).deviceMismatch,
        "A replacement product on an assigned port must be denied and reported.");

    DeviceRule serialRule = rules[0];
    serialRule.serial = L"SERIAL-1";
    moved = wrongName;
    moved.serial = L"SERIAL-1";
    moved.endpoint = L"OFFICE-HUB-Gr-8.8";
    require(PolicyManager::isAllowedByRules(moved, { serialRule }), "Serial must allow moving a token to another port.");
    moved.endpoint = allowed.endpoint;
    moved.nickname = allowed.nickname;
    moved.serial = L"SERIAL-2";
    require(!PolicyManager::isAllowedByRules(moved, { serialRule }), "Wrong serial must deny despite all other fields matching.");
    moved.serial.clear();
    require(!PolicyManager::isAllowedByRules(moved, { serialRule }), "A missing serial must never fall back to the endpoint.");
    DeviceRule strictRule = rules[0];
    strictRule.strictNickname = true;
    require(!PolicyManager::isAllowedByRules(wrongName, { strictRule }), "Strict nickname mode must keep the old behavior.");
    require(PolicyManager::isAllowedByRules(allowed, { strictRule }), "Strict mode must allow the original nickname.");
    require(PolicyManager::isAllowedByRules(allowed, { serialRule, rules[0] }),
        "A separate matching grant must not be vetoed by an unrelated serial rule.");

    ParsedDevice optionalProduct{ L"OFFICE-HUB-Gr-2.4", L"REPORT-KEY-01", L"Any Product", L"NO ONE" };
    require(PolicyManager::isAllowedByRules(optionalProduct, rules), "Empty product rule should not restrict product.");

    ParsedDevice unknown{ L"OFFICE-HUB-Gr-9.9", L"BANK-KEY-01", L"Rutoken", L"NO ONE" };
    require(!PolicyManager::isAllowedByRules(unknown, rules), "Unknown endpoint must deny access.");

    require(!PolicyManager::isAllowedByRules(allowed, {}), "Empty rules must deny access.");
}

std::string identityTestUtf8(const std::wstring& value) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

void testSerialParsing() {
    ParsedDevice device;
    // Fields observed on the working hub on 2026-11-19. Neither USB ID is unique.
    DeviceParser::applyDeviceInfo(device,
        L"ADDRESS: distkontrolusb32-1-Gr-01.1114\nVENDOR: Aktiv\nVENDOR ID: 0x0a89\n"
        L"PRODUCT: Rutoken lite\nPRODUCT ID: 0x0025\nNICKNAME: БЛЕСК-СЕРВИС ООО\nIN USE BY: NO ONE\n");
    require(device.serial.empty(), "Model IDs must not be mistaken for a physical serial.");
    for (const auto* field : { L"SERIAL", L"serial number", L"SERIALNUMBER", L"SERIAL_NUMBER" }) {
        DeviceParser::applyDeviceInfo(device, std::wstring(field) + L":  UNIQUE-123  \r\n");
        require(device.serial == L"UNIQUE-123", "Explicit serial fields must be parsed and trimmed.");
    }
    DeviceParser::applyDeviceInfo(device, L"PRODUCT: Rutoken lite\n");
    require(device.serial.empty(), "A fresh response without serial must erase an old cached serial.");
}

void testIdentityPolicyStorage() {
    const char* path = "policy-identity-storage-test.json";
    {
        std::ofstream out(path, std::ios::binary);
        out << "{\"strictNickname\":true,\"custom\":\"keep\",\"userAssignments\":["
            "{\"users\":[\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],\"groups\":[],\"allowedDevices\":["
            "{\"endpoint\":\"HUB-Gr-1.1\",\"product\":\"Rutoken\",\"nickname\":\"OLD\",\"serial\":\"S1\","
            "\"strictNickname\":false,\"vpnProfile\":\"direct\",\"customRule\":\"keep\"},"
            "{\"endpoint\":\"HUB-Gr-1.2\",\"product\":\"Rutoken\",\"nickname\":\"STRICT\"}]},"
            "{\"users\":[],\"groups\":[\"unused-test-group\"],\"allowedDevices\":["
            "{\"endpoint\":\"HUB-Gr-1.1\",\"product\":\"Rutoken\",\"nickname\":\"OLD\",\"serial\":\"S1\"}]}]}";
    }
    PolicyManager policy(L"policy-identity-storage-test.json");
    ParsedDevice device{ L"HUB-Gr-9.9", L"NEW", L"Rutoken", L"NO ONE" };
    device.serial = L"S1";
    require(policy.isAllowed(device), "Per-rule false must override file-level strict nickname true.");
    ParsedDevice strict{ L"HUB-Gr-1.2", L"RENAMED", L"Rutoken", L"NO ONE" };
    require(!policy.isAllowed(strict), "File-level strict mode must apply to rules without an override.");
    const auto rules = policy.rulesForUser(PolicyManager::currentUserSid());
    require(rules.size() == 2 && rules[0].serial == L"S1" && !rules[0].strictNickname && rules[1].strictNickname,
        "Admin and user loaders must parse serial and strict mode consistently.");

    const std::wstring revision = policy.updateNicknamesFromHub({ device }, policy.revision());
    PolicyManager updated(L"policy-identity-storage-test.json");
    const auto afterRename = updated.rulesForUser(PolicyManager::currentUserSid());
    require(afterRename.size() == 2 && afterRename[0].nickname == L"NEW" && afterRename[0].serial == L"S1" &&
        afterRename[0].vpnProfileId == L"direct" && !afterRename[0].strictNickname,
        "Name refresh must preserve identity, access, strict overrides, and VPN mappings.");
    require(revision == updated.revision(), "Name refresh must return the saved revision.");
    bool staleDenied = false;
    try { updated.updateNicknamesFromHub({ device }, policy.revision()); }
    catch (const std::exception&) { staleDenied = true; }
    require(staleDenied, "Name refresh must reject concurrent policy changes.");

    // Re-assigning a renamed and moved serial-bound token must not create a duplicate.
    updated.assignDeviceToUser(device, PolicyManager::currentUserSid());
    PolicyManager saved(L"policy-identity-storage-test.json");
    require(saved.rulesForUser(PolicyManager::currentUserSid()).size() == 2,
        "Admin save after rename/move must not duplicate the rule.");
    saved.setDevicesForUser({ device }, PolicyManager::currentUserSid());
    PolicyManager setSaved(L"policy-identity-storage-test.json");
    require(setSaved.rulesForUser(PolicyManager::currentUserSid()).size() == 1 &&
        !setSaved.rulesForUser(PolicyManager::currentUserSid())[0].strictNickname,
        "Full admin save must preserve per-rule strict overrides.");
    std::ifstream input(path, std::ios::binary);
    const std::string contents((std::istreambuf_iterator<char>(input)), {});
    require(contents.find("customRule") != std::string::npos && contents.find("unused-test-group") != std::string::npos,
        "Name and access updates must preserve unrelated administrator data.");
    input.close();
    std::remove(path);
    std::remove("policy-identity-storage-test.json.lock");
}

class IdentityTestHub {
public:
    std::wstring pipeName = testPipeName(L"identity");
    const std::wstring endpoint = L"distkontrolusb32-1-Gr-01.1114";
    std::atomic_int useCommands{ 0 };
    std::atomic_int stopCommands{ 0 };
    std::atomic_int unexpectedCommands{ 0 };

    IdentityTestHub() {
        pipe_ = createTestPipe(pipeName);
        require(pipe_ != INVALID_HANDLE_VALUE, "Identity test pipe must be created.");
        server_ = std::thread([this] {
            for (;;) {
                char request[512]{};
                DWORD count = 0;
                if (!connectTestPipe(pipe_) || !ReadFile(pipe_, request, sizeof(request), &count, nullptr)) break;
                const std::string command(request, count);
                const bool stop = command == "__TEST_STOP__";
                bool dropReply = false;
                std::wstring response;
                {
                    const std::lock_guard<std::mutex> guard(mutex_);
                    if (command == "LIST") {
                        response = nickname_ + L" (" + endpoint + L")";
                        if (used_ || owner_ != L"NO ONE") response += L" (In-use by:" + (used_ ? L"YOU" : owner_) + L")";
                        response += L"\n";
                    }
                    else if (command.rfind("SERVER INFO,", 0) == 0) response = L"STATE: Logged in\n";
                    else if (command == "DEVICE INFO," + narrowAscii(endpoint)) {
                        if (replaceOnSecondInfo_ && ++infoReads_ == 2) product_ = L"Different physical model";
                        response = L"PRODUCT: " + product_ + L"\nNICKNAME: " + nickname_ + L"\nIN USE BY: " +
                            (used_ ? L"YOU" : owner_.c_str()) + L"\n";
                        if (!serial_.empty()) response += L"SERIAL: " + serial_ + L"\n";
                        if (infoOverrideEnabled_) response = infoOverride_;
                        else if (stopObserved_ && postStopInfoFailures_ > 0) {
                            --postStopInfoFailures_;
                            response = L"ERROR temporary communication failure";
                        }
                        else if (stopObserved_ && incompleteAfterStop_) response = L"PRODUCT: Rutoken lite\n";
                    }
                    else if (command == expectedUse(narrowAscii(endpoint))) {
                        ++useCommands;
                        used_ = true;
                        response = L"OK";
                    }
                    else if (command == "STOP USING," + narrowAscii(endpoint)) {
                        ++stopCommands;
                        stopObserved_ = true;
                        if (releaseOnStop_) { used_ = false; owner_ = L"NO ONE"; }
                        if (!reoccupiedBy_.empty()) owner_ = reoccupiedBy_;
                        if (!serialAfterStop_.empty()) serial_ = serialAfterStop_;
                        response = stopResponse_;
                        dropReply = dropStopReply_;
                    }
                    else {
                        if (!stop) ++unexpectedCommands;
                        response = stop ? L"OK" : L"ERROR";
                    }
                }
                const std::string bytes = identityTestUtf8(response);
                DWORD written = 0;
                if (!dropReply) {
                    WriteFile(pipe_, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
                    FlushFileBuffers(pipe_);
                }
                DisconnectNamedPipe(pipe_);
                if (stop) break;
            }
            CloseHandle(pipe_);
        });
    }

    void configure(const std::wstring& product, const std::wstring& serial = {}) {
        const std::lock_guard<std::mutex> guard(mutex_);
        product_ = product;
        serial_ = serial;
        used_ = false;
        owner_ = L"NO ONE";
        replaceOnSecondInfo_ = false;
        infoReads_ = 0;
    }

    void replaceDuringNetworkPreparation() {
        const std::lock_guard<std::mutex> guard(mutex_);
        product_ = L"Rutoken lite";
        used_ = false;
        infoReads_ = 0;
        replaceOnSecondInfo_ = true;
    }

    void occupy(const std::wstring& owner, bool releaseOnStop = true, const std::wstring& response = L"OK") {
        const std::lock_guard<std::mutex> guard(mutex_);
        used_ = false;
        owner_ = owner;
        releaseOnStop_ = releaseOnStop;
        stopResponse_ = response;
        infoOverrideEnabled_ = false;
        stopObserved_ = false;
        postStopInfoFailures_ = 0;
        incompleteAfterStop_ = false;
        dropStopReply_ = false;
        reoccupiedBy_.clear();
        serialAfterStop_.clear();
    }

    void overrideInfo(const std::wstring& response) {
        const std::lock_guard<std::mutex> guard(mutex_);
        infoOverrideEnabled_ = true;
        infoOverride_ = response;
    }

    void setStopVerification(int transientErrors, bool incomplete = false, bool loseReply = false,
        const std::wstring& nextOwner = {}, const std::wstring& nextSerial = {}) {
        const std::lock_guard<std::mutex> guard(mutex_);
        postStopInfoFailures_ = transientErrors;
        incompleteAfterStop_ = incomplete;
        dropStopReply_ = loseReply;
        reoccupiedBy_ = nextOwner;
        serialAfterStop_ = nextSerial;
    }

    ~IdentityTestHub() {
        try { IpcClient(pipeName).issueCommand(L"__TEST_STOP__", 2000); } catch (...) {}
        server_.join();
        PolicyManager::setConfigPathOverride(L"");
    }

private:
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    std::thread server_;
    std::mutex mutex_;
    std::wstring nickname_ = L"БЛЕСК-СЕРВИС ООО";
    std::wstring product_ = L"Rutoken lite";
    std::wstring serial_;
    std::wstring owner_ = L"NO ONE";
    bool releaseOnStop_ = true;
    std::wstring stopResponse_ = L"OK";
    bool infoOverrideEnabled_ = false;
    std::wstring infoOverride_;
    bool stopObserved_ = false;
    int postStopInfoFailures_ = 0;
    bool incompleteAfterStop_ = false;
    bool dropStopReply_ = false;
    std::wstring reoccupiedBy_;
    std::wstring serialAfterStop_;
    bool used_ = false;
    bool replaceOnSecondInfo_ = false;
    int infoReads_ = 0;
};

std::vector<AuditRecord> identityTestAuditRecords() {
    std::vector<AuditRecord> records;
    for (const auto& entry : std::filesystem::directory_iterator("audit-test-logs")) {
        if (entry.path().extension() != L".csv") continue;
        std::ifstream input(entry.path(), std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(input)), {});
        const auto parsed = parseAuditCsv(text);
        records.insert(records.end(), parsed.begin(), parsed.end());
    }
    return records;
}

void testIncidentRenameAndReplacement() {
    IdentityTestHub hub;
    StubbedNetworkOperationsGuard networkGuard;
    const char* path = "policy-incident-identity-test.json";
    const auto writePolicy = [&](const char* extra = "") {
        std::ofstream output(path, std::ios::binary);
        output << "{\"pipeName\":\"" << narrowAscii(hub.pipeName) << "\","
            "\"usageStatePath\":\"usage-incident-identity-test.json\","
            "\"vpnProfiles\":[{\"id\":\"direct\",\"mode\":\"direct\",\"enabled\":true}],"
            "\"userAssignments\":[{\"users\":[\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],"
            "\"groups\":[],\"allowedDevices\":[{\"endpoint\":\"" << narrowAscii(hub.endpoint) << "\","
            u8"\"nickname\":\"БЛЕСК-СЕРВИС ООО (СМЕНА ГД)\",\"product\":\"Rutoken lite\",\"vpnProfile\":\"direct\""
            << extra << "}]}]}";
    };
    writePolicy();
    PolicyManager::setConfigPathOverride(L"policy-incident-identity-test.json");
    std::remove("audit-test-logs/identity-observations.txt");
    const auto countAction = [&](const wchar_t* action) {
        size_t count = 0;
        for (const auto& record : identityTestAuditRecords()) {
            if (record.action == action && record.endpoint == hub.endpoint) ++count;
        }
        return count;
    };
    std::filesystem::create_directories("audit-test-logs");
    const size_t beforeRename = countAction(L"NICKNAME CHANGED");
    DeviceAccessService service;
    const std::string original = [&] { std::ifstream in(path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {}); }();
    auto devices = service.listVisibleDevices();
    require(devices.size() == 1 && devices[0].allowed && devices[0].nicknameChanged &&
        devices[0].previousNickname == L"БЛЕСК-СЕРВИС ООО (СМЕНА ГД)",
        "Incident token must remain visible and accessible, with a rename warning.");
    service.listVisibleDevicesQuick(devices);
    service.listVisibleDevices();
    require(countAction(L"NICKNAME CHANGED") == beforeRename + 1,
        "Repeated and quick refreshes must audit a rename only once.");
    require(service.useDevice(devices[0]).find(L"Токен подключён") != std::wstring::npos && hub.useCommands == 1,
        "Incident token must pass USE through the complete access service.");
    { std::ifstream in(path, std::ios::binary);
        require(std::string((std::istreambuf_iterator<char>(in)), {}) == original,
            "User LIST and USE must never rewrite allow.json."); }

    const size_t beforeMismatch = countAction(L"DEVICE MISMATCH");
    hub.configure(L"Different physical model");
    devices = service.listVisibleDevicesQuick(devices);
    require(devices.size() == 1 && !devices[0].allowed && devices[0].deviceMismatch &&
        devices[0].statusText.find(L"теперь другой токен, обратитесь к администратору") != std::wstring::npos,
        "Replacement must be inaccessible and show a clear port warning.");
    bool useDenied = false;
    try { service.useDevice(devices[0]); } catch (const std::exception&) { useDenied = true; }
    require(useDenied && hub.useCommands == 1 && countAction(L"DEVICE MISMATCH") == beforeMismatch + 1,
        "Replacement must produce DEVICE MISMATCH without sending USE.");
    hub.replaceDuringNetworkPreparation();
    bool lateReplacementDenied = false;
    try { service.useDevice(devices[0]); }
    catch (const std::exception& error) {
        lateReplacementDenied = std::string(error.what()).find("DEVICE MISMATCH:") != std::string::npos;
    }
    require(lateReplacementDenied && hub.useCommands == 1,
        "Replacement after the first access check must abort USE with a clear mismatch error.");

    hub.configure(L"Rutoken lite", L"WRONG-SERIAL");
    writePolicy(",\"serial\":\"EXPECTED-SERIAL\"");
    devices = service.listVisibleDevices();
    require(devices.size() == 1 && !devices[0].allowed && devices[0].deviceMismatch,
        "Same-model serial replacement must also be denied in the service.");
    hub.configure(L"Rutoken lite", L"EXPECTED-SERIAL");
    devices = service.listVisibleDevices();
    require(devices.size() == 1 && devices[0].allowed && devices[0].serial == L"EXPECTED-SERIAL",
        "Matching serial must survive parser/view conversions and policy checks.");

    // Audit details must name the affected user and both incident names.
    bool detailedRename = false;
    for (const auto& record : identityTestAuditRecords()) {
        if (record.action == L"NICKNAME CHANGED" && record.endpoint == hub.endpoint &&
            record.details.find(L"oldNickname=БЛЕСК-СЕРВИС ООО (СМЕНА ГД)") != std::wstring::npos &&
            record.details.find(L"newNickname=БЛЕСК-СЕРВИС ООО") != std::wstring::npos &&
            record.details.find(L"user=" + PolicyManager::currentUserName()) != std::wstring::npos) detailedRename = true;
    }
    require(detailedRename, "Rename audit must include endpoint, old/new names, and affected user.");
    writePolicy(",\"strictNickname\":true");
    hub.configure(L"Rutoken lite");
    require(service.listVisibleDevices().empty(), "Strict nickname must still hide a renamed token from a user.");
    auto adminDevices = service.listAllDevicesForUser(PolicyManager::currentUserSid());
    require(adminDevices.size() == 1 && adminDevices[0].nicknameChanged && !adminDevices[0].allowed,
        "Admin must see renamed tokens even under strict mode.");
    PolicyManager admin;
    ParsedDevice renamed{ hub.endpoint, L"БЛЕСК-СЕРВИС ООО", L"Rutoken lite", L"NO ONE" };
    admin.assignDeviceToUser(renamed, PolicyManager::currentUserSid());
    require(PolicyManager().rulesForUser(PolicyManager::currentUserSid()).size() == 1,
        "Saving a renamed legacy token must not create a second grant.");
    service.updateNicknamesFromHub(adminDevices, PolicyManager().revision());
    const auto updatedRules = PolicyManager().rulesForUser(PolicyManager::currentUserSid());
    require(updatedRules.size() == 1 && updatedRules[0].nickname == renamed.nickname && updatedRules[0].strictNickname &&
        updatedRules[0].vpnProfileId == L"direct",
        "Admin name refresh must update the legacy rule without changing strict mode or VPN.");
    require(service.listVisibleDevices().size() == 1,
        "Strict mode token must become visible after the explicit admin name refresh.");
    std::remove(path);
    std::remove("usage-incident-identity-test.json");
    std::remove("usage-incident-identity-test.json.lock");
}

void testOperatorDisconnect() {
    IdentityTestHub hub;
    const char* fileName = "policy-operator-disconnect-test.json";
    const auto writePolicy = [&](const std::string& product, const std::string& serial, bool grant = true) {
        std::ofstream out(fileName, std::ios::binary);
        out << "{\"pipeName\":\"" << narrowAscii(hub.pipeName) << "\",\"userAssignments\":[";
        if (grant) out << "{\"users\":[\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"],"
            "\"groups\":[],\"allowedDevices\":[{\"endpoint\":\"" << narrowAscii(hub.endpoint) <<
            "\",\"nickname\":\"Old name\",\"product\":\"" << product << "\",\"serial\":\"" << serial << "\"}]}";
        out << "]}";
    };
    writePolicy("Rutoken lite", "SERIAL-1");
    PolicyManager::setConfigPathOverride(L"policy-operator-disconnect-test.json");
    hub.configure(L"Rutoken lite", L"SERIAL-1");
    const std::wstring owner = L"DOMAIN\\other AT 10.0.0.2 (WRK-2)";
    hub.occupy(owner);
    DeviceViewModel selected;
    selected.endpoint = hub.endpoint;
    selected.product = L"Rutoken lite";
    selected.nickname = L"Old name";
    selected.serial = L"SERIAL-1";
    selected.allowed = true;
    DeviceAccessService service;
    bool ordinaryDenied = false;
    try { service.stopUsingOwnedDevice(selected); }
    catch (const std::exception&) { ordinaryDenied = true; }
    require(ordinaryDenied && hub.stopCommands == 0, "Ordinary disconnect must still reject a foreign owner.");

    const std::string original = [&] { std::ifstream in(fileName, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), {}); }();
    require(service.stopUsingOtherDevice(selected, L"operator-test-success").find(L"свободен") != std::wstring::npos &&
        hub.stopCommands == 1 && hub.useCommands == 0 && hub.unexpectedCommands == 0,
        "Operator must send one STOP USING for the allowed port, verify release, and never connect or stop all tokens.");
    require(service.stopUsingOtherDevice(selected).find(L"уже свободен") != std::wstring::npos && hub.stopCommands == 1,
        "Already free token must not receive another STOP command.");
    { std::ifstream in(fileName, std::ios::binary);
        require(std::string((std::istreambuf_iterator<char>(in)), {}) == original, "Operator must not rewrite allow.json."); }

    // Policy is re-read for every action; a stale 'allowed' row grants nothing.
    const auto requireDenied = [&] {
        const int before = hub.stopCommands;
        bool denied = false;
        try { service.stopUsingOtherDevice(selected); } catch (const std::exception&) { denied = true; }
        require(denied && hub.stopCommands == before, "Policy/identity mismatch must prevent STOP USING entirely.");
    };
    hub.occupy(owner);
    writePolicy("Different model", "SERIAL-1");
    requireDenied();
    writePolicy("Rutoken lite", "WRONG-SERIAL");
    requireDenied();
    writePolicy("Rutoken lite", "SERIAL-1", false);
    requireDenied();
    writePolicy("Rutoken lite", "SERIAL-1");

    // OK alone is not proof of release: a foreign owner still connected must fail.
    hub.occupy(owner, false);
    bool noTransitionDenied = false;
    try { service.stopUsingOtherDevice(selected, L"operator-test-no-transition"); }
    catch (const std::exception& error) {
        noTransitionDenied = std::string(error.what()).find("did not confirm token release") != std::string::npos;
    }
    require(noTransitionDenied && hub.stopCommands == 2, "Unchanged foreign owner must never be reported as disconnected.");
    hub.occupy(owner, false, L"FAILED access denied");
    bool failedDenied = false;
    try { service.stopUsingOtherDevice(selected); } catch (const std::exception&) { failedDenied = true; }
    require(failedDenied && hub.stopCommands == 3, "Hub rejection must be reported without repeating STOP.");
    hub.occupy(owner, true, L"FAILED late reply");
    require(service.stopUsingOtherDevice(selected).find(L"свободен") != std::wstring::npos && hub.stopCommands == 4,
        "Observed release may confirm success even after an erroneous failure reply.");

    // A truncated reply must never be merged with the previously displayed state.
    for (const auto* badInfo : { L"OK", L"PRODUCT: Rutoken lite\n", L"IN USE BY: NO ONE\n",
        L"PRODUCT:\nIN USE BY: NO ONE\n" }) {
        hub.occupy(owner);
        hub.overrideInfo(std::wstring(badInfo) + L"SERIAL: SERIAL-1\n");
        requireDenied();
    }
    hub.occupy(owner);
    hub.setStopVerification(1);
    int before = hub.stopCommands;
    require(service.stopUsingOtherDevice(selected).find(L"свободен") != std::wstring::npos && hub.stopCommands == before + 1,
        "A transient INFO error must be retried without repeating STOP USING.");
    hub.occupy(owner);
    hub.setStopVerification(0, false, true);
    before = hub.stopCommands;
    require(service.stopUsingOtherDevice(selected).find(L"свободен") != std::wstring::npos && hub.stopCommands == before + 1,
        "Lost command acknowledgement must be reconciled from fresh INFO, without a second STOP.");

    const auto requireUnconfirmed = [&] {
        const int count = hub.stopCommands;
        bool failed = false;
        try { service.stopUsingOtherDevice(selected); } catch (const std::exception&) { failed = true; }
        require(failed && hub.stopCommands == count + 1, "Unverified release must fail after exactly one STOP command.");
    };
    hub.occupy(owner);
    hub.setStopVerification(0, true);
    requireUnconfirmed();
    hub.occupy(owner);
    hub.setStopVerification(0, false, false, L"DOMAIN\\third AT WRK-3");
    requireUnconfirmed();
    hub.occupy(owner);
    hub.setStopVerification(0, false, false, {}, L"NEW-PHYSICAL-TOKEN");
    requireUnconfirmed();
    hub.configure(L"Rutoken lite", L"SERIAL-1");
    hub.occupy(L"DOMAIN\\third AT WRK-3");
    selected.infoInUseBy = owner;
    requireDenied();
    selected.infoInUseBy.clear();

    // SYSTEM placeholders must be resolved from a fresh LIST, not UI history.
    hub.occupy(L"DOMAIN\\third AT WRK-3");
    hub.overrideInfo(L"PRODUCT: Rutoken lite\nSERIAL: SERIAL-1\nIN USE BY: SYSTEM AT WRK-SERVICE\n");
    selected.infoInUseBy = owner;
    requireDenied();
    selected.infoInUseBy.clear();

    // The same Windows account on another PC is a foreign connection: no own
    // timer/VPN cleanup and no ordinary-client release is permitted.
    hub.occupy(PolicyManager::currentUserName() + L" AT 10.0.0.3 (ANOTHER-PC)");
    before = hub.stopCommands;
    bool remoteAccountDenied = false;
    try { service.stopUsingOwnedDevice(selected); } catch (const std::exception&) { remoteAccountDenied = true; }
    require(remoteAccountDenied && hub.stopCommands == before, "Same account on another computer is not locally owned.");
    bool remoteUseDenied = false;
    try { service.useDevice(selected); } catch (const std::exception&) { remoteUseDenied = true; }
    require(remoteUseDenied && hub.useCommands == 0, "A token used by the same account on another PC must not be reported as locally connected.");
    size_t observedSteps = 0;
    require(service.stopUsingOtherDevice(selected, L"operator-test-same-account",
        [&](size_t, size_t total, const std::wstring&) { observedSteps = total; }).find(L"свободен") != std::wstring::npos &&
        observedSteps == 3 && hub.stopCommands == before + 1,
        "Same account on another PC must use the foreign-owner path, without local VPN/timer cleanup.");

    bool successAudit = false;
    bool failureAudit = false;
    for (const auto& record : identityTestAuditRecords()) {
        if (record.action != L"OPERATOR STOP OTHER" || record.endpoint != hub.endpoint) continue;
        if (record.details.find(L"operator-test-success") != std::wstring::npos && record.result == L"OK" &&
            record.details.find(L"previousOwner=DOMAIN\\other") != std::wstring::npos &&
            record.details.find(L"actor=" + PolicyManager::currentUserName()) != std::wstring::npos) successAudit = true;
        if (record.details.find(L"operator-test-no-transition") != std::wstring::npos && record.result == L"ERROR") failureAudit = true;
        require(record.details.find(L"operator-test-no-transition") == std::wstring::npos || record.result != L"OK",
            "No successful audit event may be written without confirmed release.");
    }
    require(successAudit && failureAudit, "Operator audit must record actor, former owner, endpoint, and outcome.");
    std::remove(fileName);
}

void testUsageParsing() {
    DeviceUsageInfo freeUsage = DeviceParser::parseUsage(L"NO ONE", L"DOMAIN\\ivanov");
    require(freeUsage.statusText == L"Свободен", "NO ONE should be shown as free.");
    require(freeUsage.isFree, "NO ONE should set isFree.");

    DeviceUsageInfo ownUsage = DeviceParser::parseUsage(L"YOU", L"DOMAIN\\ivanov");
    require(ownUsage.statusText == L"Подключён вами", "YOU should be shown as used by current user.");
    require(ownUsage.isUsedByCurrentUser, "YOU should set isUsedByCurrentUser.");
    require(DeviceParser::isLocalUsage(ownUsage, L"WRK-1"), "YOU must be a local connection.");
    const auto otherPc = DeviceParser::parseUsage(L"DOMAIN\\ivanov AT 10.0.0.2 (WRK-2)", L"DOMAIN\\ivanov");
    require(!DeviceParser::isLocalUsage(otherPc, L"WRK-1") && DeviceParser::isLocalUsage(otherPc, L"wrk-2"),
        "Local ownership must consider the computer, not only the account name.");

    DeviceUsageInfo remoteUsage = DeviceParser::parseUsage(L"DOMAIN\\petrov (session) AT 10.10.10.5", L"DOMAIN\\ivanov");
    require(remoteUsage.statusText == L"Занят", "Remote user should be shown as busy.");
    require(remoteUsage.userText == L"DOMAIN\\petrov (session)", "Remote user should be extracted.");
    require(remoteUsage.locationText == L"10.10.10.5", "Remote location should be extracted.");
    require(!remoteUsage.isUsedByCurrentUser, "Remote user should not match current user.");

    DeviceUsageInfo similarLoginUsage = DeviceParser::parseUsage(L"ivanov AT WRK-2", L"DOMAIN\\ivan");
    require(!similarLoginUsage.isUsedByCurrentUser,
        "A login that only contains the current login must not be treated as the same user.");

    DeviceUsageInfo otherDomainUsage = DeviceParser::parseUsage(L"OTHER\\ivan AT WRK-3", L"DOMAIN\\ivan");
    require(!otherDomainUsage.isUsedByCurrentUser,
        "Equal short logins from different domains must not be treated as the same user.");

    DeviceUsageInfo compactUserUsage = DeviceParser::parseUsage(L"d.karev (d.karev) AT 10.14.32.148 (WRK-114)", L"DOMAIN\\ivanov");
    require(compactUserUsage.userText == L"d.karev", "Repeated login should be shown once.");
    require(compactUserUsage.locationText == L"10.14.32.148 (WRK-114)", "Workstation should stay in location.");

    DeviceUsageInfo systemUsage = DeviceParser::parseUsage(L"SYSTEM AT WRK-220", L"DOMAIN\\ivanov");
    require(systemUsage.statusText == L"Владелец не подтверждён" && !systemUsage.isUsedByCurrentUser &&
        !systemUsage.isFree, "T008: SYSTEM is not proof of ownership or release.");
    require(systemUsage.userText.empty(), "SYSTEM should not be shown as token user.");
    require(systemUsage.locationText == L"WRK-220", "SYSTEM workstation should stay in location.");

    DeviceUsageInfo russianSystemUsage = DeviceParser::parseUsage(L"СИСТЕМА НА 10.14.32.179 (WRK-406)", L"DOMAIN\\ivanov");
    require(russianSystemUsage.userText.empty(), "Russian SYSTEM should not be shown as token user.");
    require(russianSystemUsage.locationText == L"10.14.32.179 (WRK-406)",
        "Russian SYSTEM workstation should stay in location.");
}

void testUsageStateStore() {
    const char* fileName = "usage-state-test.json";
    std::remove(fileName);
    removeFirstMatch("usage-state-test.json.tmp-*");

    UsageStateStore store(L"usage-state-test.json");
    ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"BANK-KEY-01", L"Rutoken", L"SYSTEM AT WRK-220" };
    store.markUsed(device, L"DOMAIN\\ivanov");

    const std::vector<UsageStateRecord> snapshot = store.snapshot();
    require(snapshot.size() == 1, "Usage state snapshot should contain the active device.");
    require(snapshot[0].endpoint == device.endpoint, "Usage state snapshot endpoint mismatch.");

    ParsedDevice busyFromService = device;
    busyFromService.inUseBy = L"SYSTEM AT " + snapshot[0].computer;
    require(!store.applyRecordedUsage(busyFromService), "A legacy timer without a session ID is not a confirmed owner.");
    auto confirmed = snapshot;
    confirmed[0].connectionId = L"confirmed-session";
    ParsedDevice otherComputer = device;
    otherComputer.inUseBy = L"SYSTEM AT " + snapshot[0].computer + L"-other";
    require(!store.applyRecordedUsage(otherComputer, confirmed), "T008: SYSTEM on another workstation must stay unconfirmed.");
    auto ambiguous = confirmed;
    ambiguous.push_back(confirmed[0]);
    ambiguous[1].connectionId = L"another-session";
    ambiguous[1].user = L"DOMAIN\\bob";
    require(!store.applyRecordedUsage(busyFromService, ambiguous), "T008: conflicting sessions must not identify an owner.");
    require(store.applyRecordedUsage(busyFromService, confirmed), "SYSTEM usage should match the confirmed session.");
    require(busyFromService.inUseBy.find(L"DOMAIN\\ivanov") != std::wstring::npos,
        "Recorded user should be shown for the matching workstation.");

    ParsedDevice russianBusyFromService = device;
    russianBusyFromService.inUseBy = L"СИСТЕМА НА 192.0.2.1 (" + snapshot[0].computer + L")";
    require(store.applyRecordedUsage(russianBusyFromService, confirmed),
        "SYSTEM with a matching workstation in parentheses should be recognized.");

    ParsedDevice freeFromService = device;
    freeFromService.inUseBy = L"NO ONE";
    require(!store.applyRecordedUsage(freeFromService), "Free device should not use stale recorded owner.");
    require(freeFromService.inUseBy == L"NO ONE", "Free device usage text should stay unchanged.");

    ParsedDevice ownFromService = device;
    ownFromService.inUseBy = L"YOU";
    require(!store.applyRecordedUsage(ownFromService), "Own device should not be replaced by recorded owner.");
    require(ownFromService.inUseBy == L"YOU", "Own usage text should stay unchanged.");

    store.markReleased(device);
    ParsedDevice releasedFromService = device;
    releasedFromService.inUseBy = L"SYSTEM AT WRK-220";
    require(!store.applyRecordedUsage(releasedFromService), "Released device should not have recorded owner.");

    std::remove(fileName);
    removeFirstMatch("usage-state-test.json.tmp-*");
}

class UsageSyncFixture {
public:
    explicit UsageSyncFixture(const wchar_t* name)
        : sharedPath(L"usage-sync-case-" + std::to_wstring(GetCurrentProcessId()) + L"-" + name + L"-shared.json"),
          localPath(L"usage-sync-case-" + std::to_wstring(GetCurrentProcessId()) + L"-" + name + L"-local.json"),
          sync(sharedPath, localPath), shared(sharedPath) {
        cleanup();
    }
    ~UsageSyncFixture() { cleanup(); }
    std::wstring sharedPath;
    std::wstring localPath;
    UsageStateSync sync;
    UsageStateStore shared;
    ParsedDevice device{L"SYNC-HUB-Gr-1.1", L"Тестовый токен", L"Rutoken", L"YOU"};
    std::wstring user = L"DOMAIN\\test";
private:
    void cleanup() {
        for (const std::wstring& path : {sharedPath, localPath}) {
            DeleteFileW(path.c_str());
            DeleteFileW((path + L".lock").c_str());
            DeleteFileW((path + L".sync.lock").c_str());
            removeFirstMatch((narrowAscii(path) + ".tmp-*").c_str());
            removeFirstMatch((narrowAscii(path) + ".corrupt-*").c_str());
        }
    }
};

void testUsageSyncOfflinePersistenceAndMetadata() {
    UsageSyncFixture f(L"metadata");
    f.device.serverAddress = L"10.14.0.74";
    const UsageStateRecord original = f.sync.markUsed(f.device, f.user, L"203.0.113.10",
        L"vpn-one", L"VPN - Компания", L"CONNECT-TEST");
    require(f.shared.snapshot().empty(), "Connecting must not synchronously write the shared file.");
    require(f.sync.pendingCount() == 1, "Connecting must durably queue one change.");
    UsageStateSync reopened(f.sharedPath, f.localPath);
    require(reopened.snapshot().size() == 1 && reopened.pendingCount() == 1,
        "The queue and local timer must survive restarting the application.");
    require(reopened.synchronize([](const UsageStateRecord&) { return true; }), "Synchronization should succeed.");
    const UsageStateRecord sent = f.shared.snapshot().at(0);
    require(sent.hubIp == f.device.serverAddress, "Timer must preserve hub IP.");
    require(sent.updatedAt == original.updatedAt && sent.eventFileTime == original.eventFileTime &&
        sent.publicIp == original.publicIp && sent.vpnProfileId == original.vpnProfileId &&
        sent.vpnProfileName == original.vpnProfileName && sent.connectionId == original.connectionId &&
        sent.operationId == original.operationId, "Synchronization must preserve the original time, IP and session.");
    require(reopened.pendingCount() == 0, "A synchronized change must leave the queue.");
    const UsageStateRecord extended = reopened.markUsed(f.device, f.user, {}, {}, {}, L"EXTEND", true);
    require(extended.connectionId == original.connectionId && extended.publicIp == original.publicIp &&
        extended.vpnProfileName == original.vpnProfileName, "Extending the timer must preserve its IP and session.");
    reopened.markReleased(f.device, f.user, L"DISCONNECT-TEST");
    require(reopened.snapshot().empty(), "A local release must hide the old cached timer immediately.");
    require(reopened.synchronize([](const UsageStateRecord&) { return false; }), "Release should synchronize.");
    require(f.shared.snapshot().empty() && reopened.snapshot().empty() && reopened.pendingCount() == 0,
        "A released timer must disappear from both the shared file and local cache.");
}

void testUsageSyncSharedFileUnavailable() {
    UsageSyncFixture f(L"offline");
    f.sync.markUsed(f.device, f.user);
    require(f.sync.synchronize([](const UsageStateRecord&) { return true; }), "Initial synchronization should succeed.");
    HANDLE unavailable = CreateFileW(f.sharedPath.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    require(unavailable != INVALID_HANDLE_VALUE, "Test must exclusively hold the shared file.");
    bool fast = false;
    bool retryable = false;
    try {
        const ULONGLONG started = GetTickCount64();
        f.sync.markUsed(f.device, f.user, L"203.0.113.20");
        fast = f.sync.snapshot().at(0).publicIp == L"203.0.113.20" && GetTickCount64() - started < 1000;
        retryable = !f.sync.synchronize([](const UsageStateRecord&) { return true; }) && f.sync.pendingCount() == 1;
    }
    catch (...) {
        CloseHandle(unavailable);
        throw;
    }
    CloseHandle(unavailable);
    require(fast, "Local writes and reads must remain fast when the shared file is inaccessible.");
    require(retryable, "An inaccessible shared file must leave the change queued, not erase shared records.");
    require(f.sync.synchronize([](const UsageStateRecord&) { return true; }) &&
        f.shared.snapshot().at(0).publicIp == L"203.0.113.20", "Retry must send the queued original IP.");
}

void testUsageSyncCoalescingAndStaleRelease() {
    UsageSyncFixture f(L"stale");
    UsageStateRecord old = f.sync.markUsed(f.device, f.user, L"203.0.113.1");
    f.sync.markReleased(f.device, f.user);
    const UsageStateRecord current = f.sync.markUsed(f.device, f.user, L"203.0.113.2");
    require(f.sync.pendingCount() == 1 && current.connectionId != old.connectionId,
        "Fast reconnects should keep only the latest state with a new session ID.");
    require(f.sync.synchronize([](const UsageStateRecord&) { return true; }), "Latest session should synchronize.");
    old.eventFileTime = current.eventFileTime + 100;
    f.shared.applyReleasedRecord(old);
    require(f.shared.snapshot().at(0).connectionId == current.connectionId,
        "An old session release must not delete a newer session, even with a later timestamp.");
    f.sync.markReleased(f.device, f.user);
    UsageStateRecord other = current;
    other.user = L"DOMAIN\\other";
    other.computer = L"OTHER-PC";
    other.connectionId = L"OTHER-SESSION";
    other.eventFileTime += 1000;
    f.shared.applyUsedRecord(other);
    require(f.sync.synchronize([](const UsageStateRecord&) { return false; }) &&
        f.shared.snapshot().at(0).user == other.user, "A queued release must not delete another user's timer.");
    f.shared.applyUsedRecord(current);
    require(f.shared.snapshot().at(0).user == other.user, "A delayed old use must not replace a newer shared record.");
}

void testUsageSyncConcurrentChangesRemainQueued() {
    UsageSyncFixture f(L"concurrent");
    f.sync.markUsed(f.device, f.user, L"203.0.113.1");
    std::atomic_bool waiting = false;
    std::atomic_bool proceed = false;
    bool result = false;
    int checks = 0;
    std::thread background([&]() {
        result = f.sync.synchronize([&](const UsageStateRecord&) {
            if (++checks == 2) {
                waiting = true;
                while (!proceed) Sleep(1);
            }
            return true;
        });
    });
    const ULONGLONG started = GetTickCount64();
    while (!waiting && GetTickCount64() - started < 2000) Sleep(1);
    const bool didWait = waiting;
    UsageStateRecord latest;
    bool localStayedFast = false;
    try {
        const ULONGLONG beforeWrite = GetTickCount64();
        f.sync.markReleased(f.device, f.user);
        latest = f.sync.markUsed(f.device, f.user, L"203.0.113.2");
        localStayedFast = GetTickCount64() - beforeWrite < 1000;
    }
    catch (...) {
        proceed = true;
        background.join();
        throw;
    }
    proceed = true;
    background.join();
    require(didWait && result && localStayedFast, "A background service/network wait must not hold the local journal lock.");
    require(f.sync.pendingCount() == 1 && f.sync.snapshot().at(0).connectionId == latest.connectionId,
        "Acknowledging an older change must not discard a concurrent reconnect.");
    require(f.sync.synchronize([](const UsageStateRecord&) { return true; }) &&
        f.shared.snapshot().at(0).publicIp == L"203.0.113.2", "The next run must synchronize the newest session.");
}

void testUsageSyncReconciliationAndInvalidFiles() {
    {
        UsageSyncFixture split(L"partial");
        auto other = split.device;
        other.endpoint += L"2";
        split.sync.markUsed(split.device, split.user);
        split.sync.markUsed(other, split.user);
        require(!split.sync.synchronize([&](const UsageStateRecord& r) {
            if (r.endpoint == split.device.endpoint) throw std::runtime_error("Unavailable");
            return true;
        }), "Unresolved timer must be retried.");
        require(split.sync.pendingCount() == 1 && split.shared.snapshot().size() == 1 &&
            split.shared.snapshot().front().endpoint == other.endpoint, "One unavailable hub must not block another.");
    }
    UsageSyncFixture f(L"recovery");
    f.sync.markUsed(f.device, f.user);
    require(f.sync.synchronize([](const UsageStateRecord&) { return true; }), "Initial timer should synchronize.");
    UsageStateSync restarted(f.sharedPath, f.localPath);
    require(restarted.synchronize([](const UsageStateRecord&) { return false; }) &&
        restarted.snapshot().empty() && f.shared.snapshot().empty(),
        "Restart recovery must reconcile a token that was released while the application was closed.");
    f.sync.markUsed(f.device, f.user);
    {
        std::ofstream stream(narrowAscii(f.sharedPath), std::ios::binary);
        stream << "{broken shared state";
    }
    require(!f.sync.synchronize([](const UsageStateRecord&) { return true; }) && f.sync.pendingCount() == 1,
        "Invalid shared JSON must not be overwritten or acknowledged.");
    {
        std::ifstream stream(narrowAscii(f.sharedPath), std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text == "{broken shared state", "Invalid shared contents must remain intact.");
    }
    {
        std::ofstream stream(narrowAscii(f.localPath), std::ios::binary);
        stream << "{broken local state";
    }
    f.sync.markReleased(f.device, f.user);
    WIN32_FIND_DATAA quarantined{};
    HANDLE find = FindFirstFileA((narrowAscii(f.localPath) + ".corrupt-*").c_str(), &quarantined);
    require(find != INVALID_HANDLE_VALUE, "A damaged local timer file must be kept aside for investigation.");
    FindClose(find);
    {
        std::ifstream stream(quarantined.cFileName, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text == "{broken local state", "The set-aside file must keep the damaged contents unchanged.");
    }
    require(f.sync.pendingCount() == 1,
        "After recovery the timer must keep working with a new local queue.");
}

void testUsageElapsedUsesUtcAndLegacyText() {
    FILETIME nowFileTime{};
    GetSystemTimeAsFileTime(&nowFileTime);
    ULARGE_INTEGER now{};
    now.LowPart = nowFileTime.dwLowDateTime;
    now.HighPart = nowFileTime.dwHighDateTime;

    unsigned long long elapsed = 0;
    require(usageElapsedMs(L"", now.QuadPart - 90ULL * 10000000ULL, now.QuadPart, elapsed) && elapsed == 90000,
        "Usage time must be measured from the UTC event time.");
    require(usageElapsedMs(L"2000-01-01T00:00:00", now.QuadPart - 5ULL * 10000000ULL, now.QuadPart, elapsed) &&
        elapsed == 5000, "The UTC event time must win over the local text.");
    require(usageElapsedMs(L"", now.QuadPart + 10000000ULL, now.QuadPart, elapsed) && elapsed == 0,
        "A start time slightly in the future must not underflow.");

    SYSTEMTIME local{};
    GetLocalTime(&local);
    wchar_t text[32]{};
    swprintf_s(text, L"%04u-%02u-%02uT%02u:%02u:%02u",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond);
    require(usageElapsedMs(text, 0, now.QuadPart, elapsed) && elapsed < 3000,
        "Records of older versions must still be read from local time text.");
    require(!usageElapsedMs(L"not a time", 0, now.QuadPart, elapsed) && !usageElapsedMs(L"", 0, now.QuadPart, elapsed),
        "Unknown start time must be reported as unknown.");
}

void testTimerClockAndSessionRestart() {
    unsigned long long elapsed = 0;
    const UsageClockAnchor anchor{L"this-boot", 60000};
    for (auto utcNow : {1000000ULL, 999999999999ULL}) {
        require(usageElapsedMs(L"", 10000000, anchor, L"this-boot", 360000, utcNow, elapsed) &&
            elapsed == 300000, "T010: elapsed time on this boot must ignore wall-clock changes.");
    }
    require(usageElapsedMs(L"", 10000000, anchor, L"another-boot", 360000, 50000000, elapsed) &&
        elapsed == 4000, "A different boot must use stored UTC rather than an unrelated tick counter.");

    UsageSyncFixture f(L"timer-session");
    const auto first = f.sync.markUsed(f.device, f.user);
    UsageStateSync reopened(f.sharedPath, f.localPath);
    auto snapshot = reopened.snapshot();
    require(!usageBootId().empty() && snapshot.size() == 1 &&
        snapshot[0].clock.bootId == first.clock.bootId &&
        snapshot[0].clock.startTickMs == first.clock.startTickMs &&
        snapshot[0].connectionId == first.connectionId, "T010: clock anchor was lost after rereading disk.");
    reopened.markReleased(f.device, f.user);
    const auto second = reopened.markUsed(f.device, f.user);
    bool rejected = false;
    try {
        reopened.markUsed(f.device, f.user, {}, {}, {}, {}, true, first.connectionId, first.eventFileTime);
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    require(rejected && reopened.snapshot().at(0).connectionId == second.connectionId,
        "T020: a stale renewal must not modify the new session.");
    const auto renewed = reopened.markUsed(f.device, f.user, {}, {}, {}, {}, true,
        second.connectionId, second.eventFileTime);
    require(renewed.connectionId == second.connectionId && renewed.clock.bootId == second.clock.bootId &&
        renewed.clock.startTickMs >= second.clock.startTickMs,
        "Renewal must keep the current session and update its clock anchor.");
    auto beforeClockChange = second;
    beforeClockChange.eventFileTime = 10000000;
    beforeClockChange.clock.startTickMs = 1000;
    auto afterClockChange = renewed;
    afterClockChange.eventFileTime = 100;
    afterClockChange.clock.startTickMs = 2000;
    f.shared.applyUsedRecord(beforeClockChange);
    f.shared.applyUsedRecord(afterClockChange);
    f.shared.applyReleasedRecord(beforeClockChange);
    require(f.shared.snapshot().at(0).clock.startTickMs == 2000,
        "A wall-clock change must not discard the new interval or let an old release remove it.");
    f.shared.applyReleasedRecord(afterClockChange);
    require(f.shared.snapshot().empty(), "The current interval can still be released.");

}

void testSqliteTimerQueue() {
    UsageSyncFixture f(L"sqlite-timer");
    const auto started = f.sync.markUsed(f.device, f.user, {}, {}, {}, {}, false, {}, 0, 7);
    UsageStateSync reopened(f.sharedPath, f.localPath);
    require(reopened.snapshot().at(0).timerLimitMinutes == 7, "Timer limit lost on restart.");
    const auto renewed = reopened.markUsed(f.device, f.user, {}, {}, {}, {}, true,
        started.connectionId, started.eventFileTime, 99);
    require(renewed.timerLimitMinutes == 7 && renewed.serverSessionId == started.serverSessionId &&
        renewed.serverSequence == 2, "Renewal must preserve the original limit and server session.");
    auto observed = renewed;
    {
        std::ofstream command(std::filesystem::path(f.localPath + L".command"));
        command << R"({"Id":"12345678901234567890123456789012","SessionId":")" << narrowAscii(renewed.serverSessionId)
            << R"(","IntervalSequence":2,"Type":"SET_TIMER","Minutes":3,"ExpiresFileTime":"200000000000000000"})";
    }
    reopened.applyTimerCommand(observed, [](const auto&) { return false; });
    require(observed.serverSequence == 2, "Unconfirmed owner received a timer command.");
    reopened.applyTimerCommand(observed, [](const auto&) { return true; });
    require(observed.periodMs == 180000 && observed.timerLimitMinutes == 7 && observed.serverSequence == 3,
        "Command changed the original session limit.");
    auto stale = renewed;
    reopened.applyTimerCommand(stale, [](const auto&) { return true; });
    require(reopened.snapshot().at(0).serverSequence == 3, "Repeated timer command.");
    auto sendAdd = [&](const char* expiry, unsigned int minutes) {
        std::ofstream command(std::filesystem::path(f.localPath + L".command"));
        command << R"({"Id":"12345678901234567890123456789013","SessionId":")" << narrowAscii(observed.serverSessionId)
            << R"(","IntervalSequence":3,"Type":"ADD_TIMER","Minutes":)" << minutes << R"(,"ExpiresFileTime":")" << expiry << R"("})";
        command.close();
        reopened.applyTimerCommand(observed, [](const auto&) { return true; });
    };
    sendAdd("1", 1);
    sendAdd("200000000000000000", 480);
    require(observed.serverSequence == 3, "Expired or oversized command accepted.");
    sendAdd("200000000000000000", 2);
    require(observed.serverSequence == 4 && observed.periodMs > 240000 && observed.periodMs <= 300000,
        "Extension lost time remaining in the active interval.");
    const auto reset = reopened.markUsed(f.device, f.user, {}, {}, {}, {}, true, observed.connectionId, observed.eventFileTime);
    require(reset.periodMs == 0 && reset.timerLimitMinutes == 7, "User renewal did not restore the session limit.");
    DeleteFileW((f.localPath + L".command").c_str());
    reopened.markReleased(f.device, f.user);
    std::ifstream file(std::filesystem::path(f.localPath), std::ios::binary);
    const std::string json((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    require(json.find("serverEvents") != std::string::npos &&
        json.find("\"start\"") < json.find("\"extend\"") && json.find("\"extend\"") < json.find("\"stop\""),
        "Start, extend and stop must be queued in delivery order.");
}

void testBackgroundSyncSchedule() {
    require(UsageStateSync::isBackgroundSyncDue(0, 1000, 0), "The first synchronization must start at once.");
    require(!UsageStateSync::isBackgroundSyncDue(0, 20000, 1000),
        "Without own changes other timers are refreshed only every 30 seconds.");
    require(UsageStateSync::isBackgroundSyncDue(0, 31000, 1000), "Periodic refresh must start after 30 seconds.");
    require(UsageStateSync::isBackgroundSyncDue(2, 6000, 1000), "Unsent own changes must be retried after 5 seconds.");
    require(!UsageStateSync::isBackgroundSyncDue(2, 3000, 1000), "Retries must not start more often than every 5 seconds.");
}

void testSharedVpnDetection() {
    std::vector<VpnProfile> profiles(4);
    profiles[0].id = L"vpn-facility";
    profiles[0].name = L"VPN - Фасилити менеджмент АО";
    profiles[1].id = L"vpn-facility-2";
    profiles[1].name = L"vpn - фасилити менеджмент ао";
    profiles[2].id = L"vpn-salut";
    profiles[2].name = L"VPN - Салют УК ООО";
    profiles[3].id = L"direct";
    profiles[3].name = L"Без VPN";
    profiles[3].mode = VpnProfileMode::Direct;

    require(usesSameVpn(L"vpn-facility", L"VPN-FACILITY", profiles),
        "Tokens with the same network profile share one VPN.");
    require(usesSameVpn(L"vpn-facility", L"vpn-facility-2", profiles),
        "Profiles that point to the same Windows VPN must be treated as one VPN.");
    require(!usesSameVpn(L"vpn-facility", L"vpn-salut", profiles),
        "Different Windows VPN connections must not keep each other alive.");
    require(!usesSameVpn(L"vpn-facility", L"", profiles) && !usesSameVpn(L"", L"", profiles),
        "Tokens without a network profile never share a VPN.");
    require(!usesSameVpn(L"direct", L"vpn-facility", profiles),
        "The direct mode is not a VPN.");
}

void testQuickRefreshReusesUnchangedDeviceInfo() {
    const auto devices = DeviceParser::parseList(
        L"Key One (OFFICE-HUB-Gr-1.3)\n"
        L"--> Key Two (OFFICE-HUB-Gr-1.4)\n");
    require(devices.size() == 2 && devices[1].listLine == L"--> Key Two (OFFICE-HUB-Gr-1.4)",
        "LIST lines must be kept to detect changes.");

    DeviceViewModel previous;
    previous.endpoint = L"OFFICE-HUB-Gr-1.3";
    previous.listLine = L"Key One (OFFICE-HUB-Gr-1.3)";
    require(canReuseDeviceInfo(devices[0], previous), "An unchanged LIST line must reuse DEVICE INFO.");
    previous.allowed = true;
    require(!canReuseDeviceInfo(devices[0], previous), "Granted identities must be rechecked even when LIST is unchanged.");
    previous.allowed = false;
    previous.serial = L"SERIAL-1";
    require(!canReuseDeviceInfo(devices[0], previous), "Serial-bound entries must never reuse stale identity data.");
    previous.serial.clear();

    previous.listLine = L"--> Key One (OFFICE-HUB-Gr-1.3)";
    require(!canReuseDeviceInfo(devices[0], previous), "A changed usage marker must trigger DEVICE INFO.");

    previous.listLine.clear();
    require(!canReuseDeviceInfo(devices[0], previous),
        "A token whose DEVICE INFO was not loaded before must be read again.");

    previous.endpoint = L"OFFICE-HUB-Gr-1.4";
    previous.listLine = devices[1].listLine;
    require(!canReuseDeviceInfo(devices[0], previous), "Data of another token must never be reused.");
    require(canReuseDeviceInfo(devices[1], previous), "Matching token with unchanged line must be reused.");
}

void testUsageSyncProductionOwnerValidation() {
    UsageSyncFixture f(L"owner");
    f.sync.markUsed(f.device, f.user, L"203.0.113.10");
    const std::wstring pipeName = testPipeName(L"usage-sync");
    HANDLE pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Usage sync test pipe must be created.");
    bool serverOk = true;
    std::thread server([&]() {
        for (int i = 0; i < 2; ++i) {
            char request[4096]{};
            DWORD read = 0;
            if (!connectTestPipe(pipe) || !ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
                serverOk = false;
                break;
            }
            serverOk = serverOk && std::string(request, read) == "DEVICE INFO,SYNC-HUB-Gr-1.1";
            const std::string response = "IN USE BY: DOMAIN\\test AT 10.14.32.100 (" +
                narrowAscii(UsageStateStore::currentComputerName()) + ")\r\n";
            DWORD written = 0;
            serverOk = serverOk && WriteFile(pipe, response.data(), static_cast<DWORD>(response.size()), &written, nullptr);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    });
    const int result = UsageStateSync::runBackgroundSync(f.sharedPath, f.localPath, pipeName);
    server.join();
    require(serverOk && result == 0 && f.shared.snapshot().size() == 1,
        "Background owner validation must recognize the workstation in an IP (COMPUTER) location.");
    f.sync.markUsed(f.device, f.user);
    pipe = createTestPipe(pipeName);
    require(pipe != INVALID_HANDLE_VALUE, "Invalid owner test pipe must be created.");
    std::thread invalidServer([pipe]() {
        char request[4096]{};
        DWORD read = 0;
        if (connectTestPipe(pipe) && ReadFile(pipe, request, sizeof(request), &read, nullptr)) {
            const char* response = "NICKNAME: incomplete response\r\n";
            DWORD written = 0;
            WriteFile(pipe, response, static_cast<DWORD>(strlen(response)), &written, nullptr);
            FlushFileBuffers(pipe);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });
    const int invalidResult = UsageStateSync::runBackgroundSync(f.sharedPath, f.localPath, pipeName);
    invalidServer.join();
    require(invalidResult == 1 && f.sync.pendingCount() == 1 && f.sync.snapshot().size() == 1,
        "An incomplete owner response must retain the queue, not treat a token as released.");
}

void testIndependentHubRecovery() {
    UsageSyncFixture f(L"independent-hubs");
    ParsedDevice second = f.device;
    second.endpoint = L"OTHER-HUB-Gr-1.2";
    second.nickname = L"Second";
    const auto firstSession = f.sync.markUsed(f.device, f.user, {}, L"vpn-1");
    const auto secondSession = f.sync.markUsed(second, f.user);
    const auto owned = [](const UsageStateRecord&) { return true; };
    const auto offline = [&](const UsageStateRecord& r) {
        if (r.endpoint == f.device.endpoint) throw std::runtime_error("hub unavailable");
        return true;
    };
    require(!f.sync.synchronize(offline) && f.sync.pendingCount() == 1,
        "T026: an unavailable hub must retain only its own pending change.");
    require(f.shared.snapshot().size() == 1 && f.shared.snapshot().front().connectionId == secondSession.connectionId,
        "T026: the second hub must synchronize independently.");

    UsageStateSync restarted(f.sharedPath, f.localPath);
    require(restarted.synchronize(owned) && restarted.synchronize(owned) &&
        restarted.pendingCount() == 0 && f.shared.snapshot().size() == 2,
        "T022/T027: restart and replay must publish exactly two sessions.");
    restarted.markReleased(second, f.user);
    require(restarted.synchronize(owned), "T028: failed to synchronize release.");
    const auto active = f.shared.snapshot();
    require(active.size() == 1 && active[0].connectionId == firstSession.connectionId &&
        active[0].updatedAt == firstSession.updatedAt && active[0].vpnProfileId == L"vpn-1",
        "T010/T028: releasing another endpoint must preserve session start and VPN.");
    const auto freeDevice = [](const UsageStateRecord&) { return false; };
    require(restarted.synchronize(freeDevice) && restarted.synchronize(freeDevice) &&
        restarted.snapshot().empty() && f.shared.snapshot().empty(),
        "T023: a confirmed free endpoint must not reappear from cache.");
}

void testUsageSyncLargeQueueAndEscaping() {
    UsageSyncFixture f(L"large");
    f.device.nickname = L"Токен «Компания» \\\"\n" + std::wstring(1, L'\x01');
    for (int i = 0; i < 150; ++i) {
        f.device.endpoint = L"SYNC-HUB-Gr-1." + std::to_wstring(i);
        f.sync.markUsed(f.device, f.user);
    }
    for (int i = 0; i < 20; ++i) f.sync.markUsed(f.device, f.user);
    require(f.sync.pendingCount() == 150 && f.sync.snapshot().size() == 150,
        "Offline repeated operations must coalesce instead of growing the queue indefinitely.");
    require(f.sync.snapshot().at(0).nickname == f.device.nickname, "Russian names and JSON escapes must round-trip.");
}

void testAuditCsvEscaping() {
    require(AuditLogger::csvEscapeForTest(L"plain") == "plain", "Plain CSV value should not be quoted.");
    require(AuditLogger::csvEscapeForTest(L"a,b") == "\"a,b\"", "Comma CSV value should be quoted.");
    require(AuditLogger::csvEscapeForTest(L"a\"b") == "\"a\"\"b\"", "Quote CSV value should be escaped.");

    const std::wstring firstOperation = AuditLogger::createOperationId(L"TEST");
    const std::wstring secondOperation = AuditLogger::createOperationId(L"TEST");
    require(firstOperation.rfind(L"TEST-", 0) == 0, "Operation ID should contain the requested prefix.");
    require(firstOperation != secondOperation, "Operation IDs should be unique within the process.");
}

void testAssignDeviceToUser() {
    const char* fileName = "policy-assign-test.json";
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"BANK-KEY-01", L"Rutoken", L"NO ONE" };
    PolicyManager policy(L"policy-assign-test.json");
    policy.assignDeviceToUser(device, L"DOMAIN\\petrov");

    {
        std::ifstream stream(fileName, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text.find("DOMAIN\\\\petrov") != std::string::npos, "Assigned user should be written to policy.");
        require(text.find("OFFICE-HUB-Gr-1.3") != std::string::npos, "Assigned endpoint should be written to policy.");
    }

    std::remove(fileName);
}

void testRemoveDeviceFromUser() {
    const char* fileName = "policy-remove-test.json";
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"BANK-KEY-01", L"Rutoken", L"NO ONE" };
    PolicyManager policy(L"policy-remove-test.json");
    policy.assignDeviceToUser(device, L"DOMAIN\\petrov");
    policy.removeDeviceFromUser(device, L"DOMAIN\\petrov");

    {
        std::ifstream stream(fileName, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text.find("DOMAIN\\\\petrov") != std::string::npos, "User block should remain after revoke.");
        require(text.find("OFFICE-HUB-Gr-1.3") == std::string::npos, "Revoked endpoint should be removed from policy.");
    }

    std::remove(fileName);
}

void testSetDevicesForUser() {
    const char* fileName = "policy-set-user-test.json";
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"userAssignments\": [\n"
            << "    {\n"
            << "      \"users\": [\"DOMAIN\\\\petrov\"],\n"
            << "      \"groups\": [],\n"
            << "      \"allowedDevices\": [\n"
            << "        {\"endpoint\": \"OFFICE-HUB-Gr-1.3\", \"nickname\": \"OLD-KEY\", \"product\": \"Rutoken\"}\n"
            << "      ]\n"
            << "    },\n"
            << "    {\n"
            << "      \"users\": [\"DOMAIN\\\\sidorov\"],\n"
            << "      \"groups\": [],\n"
            << "      \"allowedDevices\": [\n"
            << "        {\"endpoint\": \"OFFICE-HUB-Gr-9.9\", \"nickname\": \"OTHER-KEY\", \"product\": \"Rutoken\"}\n"
            << "      ]\n"
            << "    }\n"
            << "  ]\n"
            << "}\n";
    }

    ParsedDevice newDevice{ L"OFFICE-HUB-Gr-2.4", L"NEW-KEY", L"Rutoken", L"NO ONE" };
    ParsedDevice oldDevice{ L"OFFICE-HUB-Gr-1.3", L"OLD-KEY", L"Rutoken", L"NO ONE" };
    ParsedDevice otherUserDevice{ L"OFFICE-HUB-Gr-9.9", L"OTHER-KEY", L"Rutoken", L"NO ONE" };

    PolicyManager policy(L"policy-set-user-test.json");
    policy.setDevicesForUser({ newDevice }, L"petrov");

    require(policy.isAllowedForUser(newDevice, L"DOMAIN\\petrov"), "New device should be allowed for target user.");
    require(!policy.isAllowedForUser(oldDevice, L"petrov"), "Old target user device should be replaced.");
    require(policy.isAllowedForUser(otherUserDevice, L"sidorov"), "Other user assignment should remain.");

    {
        std::ifstream stream(fileName, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text.find("DOMAIN\\\\petrov") != std::string::npos, "Existing DOMAIN user block should remain.");
        require(text.find("OFFICE-HUB-Gr-2.4") != std::string::npos, "Saved endpoint should be written.");
        require(text.find("OFFICE-HUB-Gr-1.3") == std::string::npos, "Replaced endpoint should be removed.");
    }

    std::remove(fileName);
}

void testPolicyPatchPreservesUnseenDevicesAndRejectsStaleRevision() {
    const char* fileName = "policy-patch-test.json";
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [],\n"
            << "  \"userAssignments\": [{\n"
            << "    \"users\": [\"DOMAIN\\\\petrov\"],\n"
            << "    \"groups\": [],\n"
            << "    \"allowedDevices\": [\n"
            << "      {\"endpoint\": \"HUB-Gr-1.1\", \"nickname\": \"VISIBLE\", \"product\": \"Rutoken\"},\n"
            << "      {\"endpoint\": \"HUB-Gr-9.9\", \"nickname\": \"OFFLINE\", \"product\": \"Rutoken\", \"vpnProfile\": \"legacy\"}\n"
            << "    ]\n"
            << "  }]\n"
            << "}\n";
    }

    ParsedDevice visible{ L"HUB-Gr-1.1", L"VISIBLE", L"Rutoken", L"NO ONE" };
    ParsedDevice offline{ L"HUB-Gr-9.9", L"OFFLINE", L"Rutoken", L"NO ONE" };
    ParsedDevice added{ L"HUB-Gr-2.2", L"ADDED", L"Rutoken", L"NO ONE" };
    PolicyManager policy(L"policy-patch-test.json");
    const std::wstring originalRevision = policy.revision();
    const std::wstring updatedRevision = policy.applyDeviceAccessChanges(
        { added }, { visible }, L"petrov", originalRevision);

    require(updatedRevision != originalRevision, "Policy patch should change the revision.");
    PolicyManager updated(L"policy-patch-test.json");
    require(!updated.isAllowedForUser(visible, L"petrov"), "Explicitly removed device should be revoked.");
    require(updated.isAllowedForUser(added, L"petrov"), "Explicitly added device should be allowed.");
    require(updated.isAllowedForUser(offline, L"petrov"),
        "A policy-only device missing from the live catalog must be preserved.");

    bool conflictDetected = false;
    try {
        policy.applyDeviceAccessChanges({ visible }, {}, L"petrov", originalRevision);
    }
    catch (const std::exception& error) {
        conflictDetected = std::string(error.what()).find("Policy changed since it was loaded") != std::string::npos;
    }
    require(conflictDetected, "A stale policy revision must be rejected.");
    std::remove(fileName);
}

void testAddedTokensDefaultToDirectNetwork() {
    const char* fileName = "policy-default-direct-test.json";
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [{\"id\": \"vpn-office\", \"name\": \"VPN - Office\", \"mode\": \"windowsVpn\"}],\n"
            << "  \"userAssignments\": [{\n"
            << "    \"users\": [\"DOMAIN\\\\petrov\"],\n"
            << "    \"groups\": [],\n"
            << "    \"allowedDevices\": [\n"
            << "      {\"endpoint\": \"HUB-Gr-1.1\", \"nickname\": \"WITH-VPN\", \"product\": \"Rutoken\", \"vpnProfile\": \"vpn-office\"},\n"
            << "      {\"endpoint\": \"HUB-Gr-1.2\", \"nickname\": \"LEGACY\", \"product\": \"Rutoken\"}\n"
            << "    ]\n"
            << "  }]\n"
            << "}\n";
    }

    ParsedDevice withVpn{ L"HUB-Gr-1.1", L"WITH-VPN", L"Rutoken", L"NO ONE" };
    ParsedDevice legacy{ L"HUB-Gr-1.2", L"LEGACY", L"Rutoken", L"NO ONE" };
    ParsedDevice added{ L"HUB-Gr-2.2", L"ADDED", L"Rutoken", L"NO ONE" };
    {
        PolicyManager policy(L"policy-default-direct-test.json");
        policy.applyDeviceAccessChanges({ added, withVpn }, {}, L"petrov", policy.revision());
    }

    PolicyManager updated(L"policy-default-direct-test.json");
    std::wstring directId;
    size_t directProfiles = 0;
    for (const VpnProfile& profile : updated.vpnProfiles()) {
        if (profile.mode == VpnProfileMode::Direct) {
            directId = profile.id;
            ++directProfiles;
        }
    }
    require(directProfiles == 1 && !directId.empty(), "A missing direct profile must be created once.");

    std::wstring addedVpn;
    std::wstring keptVpn;
    std::wstring legacyVpn = L"<missing>";
    for (const DeviceRule& rule : updated.rulesForUser(L"petrov")) {
        if (rule.endpoint == added.endpoint) addedVpn = rule.vpnProfileId;
        if (rule.endpoint == withVpn.endpoint) keptVpn = rule.vpnProfileId;
        if (rule.endpoint == legacy.endpoint) legacyVpn = rule.vpnProfileId;
    }
    require(addedVpn == directId, "A newly added token must default to the direct network.");
    require(keptVpn == L"vpn-office", "An existing VPN assignment must not be replaced.");
    require(legacyVpn.empty(), "Tokens that were not added keep their missing network setting.");

    {
        PolicyManager policy(L"policy-default-direct-test.json");
        policy.applyDeviceAccessChanges({ legacy }, {}, L"petrov", policy.revision());
    }
    PolicyManager second(L"policy-default-direct-test.json");
    size_t directAfterSecond = 0;
    for (const VpnProfile& profile : second.vpnProfiles()) {
        if (profile.mode == VpnProfileMode::Direct) ++directAfterSecond;
    }
    for (const DeviceRule& rule : second.rulesForUser(L"petrov")) {
        if (rule.endpoint == legacy.endpoint) legacyVpn = rule.vpnProfileId;
    }
    require(legacyVpn == directId && directAfterSecond == 1,
        "Re-adding an unconfigured token must reuse the existing direct profile.");
    std::remove(fileName);
}

void testPolicyWriteReportsAccessDenied() {
    const char* fileName = "policy-readonly-test.json";
    std::remove(fileName);
    removeFirstMatch("policy-readonly-test.json.tmp-*");

    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    SetFileAttributesA(fileName, FILE_ATTRIBUTE_READONLY);

    bool caught = false;
    try {
        ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"BANK-KEY-01", L"Rutoken", L"NO ONE" };
        PolicyManager policy(L"policy-readonly-test.json");
        policy.assignDeviceToUser(device, L"DOMAIN\\petrov");
    }
    catch (const std::exception& error) {
        caught = true;
        const std::string message = error.what();
        require(message.find("Access denied") != std::string::npos ||
            message.find("Win32 error 5") != std::string::npos,
            "Read-only policy write should report access denied.");
    }

    SetFileAttributesA(fileName, FILE_ATTRIBUTE_NORMAL);
    std::remove(fileName);
    removeFirstMatch("policy-readonly-test.json.tmp-*");
    require(caught, "Read-only policy write should fail.");
}

void testInvalidPolicyFileIsNotOverwritten() {
    const char* fileName = "policy-invalid-test.json";
    std::remove(fileName);
    removeFirstMatch("policy-invalid-test.json.invalid-*.bak");

    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{ broken json";
    }

    bool rejected = false;
    try {
        PolicyManager::ensureEditableConfig(L"policy-invalid-test.json");
    }
    catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "Invalid policy file should be rejected.");

    {
        std::ifstream stream(fileName, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        require(text == "{ broken json", "Invalid policy file must remain unchanged.");
    }

    require(!removeFirstMatch("policy-invalid-test.json.invalid-*.bak"),
        "Reading an invalid policy should not create a replacement backup.");
    std::remove(fileName);
}

void testPolicyUsageStatePath() {
    const char* fileName = "policy-usage-path-test.json";
    std::remove(fileName);

    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"usageStatePath\": \"\\\\\\\\srv\\\\share\\\\DiskControl\\\\usage.json\",\n"
            << "  \"userAssignments\": []\n"
            << "}\n";
    }

    PolicyManager policy(L"policy-usage-path-test.json");
    require(policy.usageStatePath() == L"\\\\srv\\share\\DiskControl\\usage.json",
        "Custom usageStatePath should be read from policy.");

    std::remove(fileName);
}

void testVpnPolicyRoundTrip() {
    const char* fileName = "policy-vpn-test.json";
    std::remove(fileName);

    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [\n"
            << "    {\"id\": \"salut\", \"name\": \"Salut\", \"serverAddress\": \"89.108.64.96\", "
            << "\"tunnelType\": \"L2TP\", "
            << "\"ipCheckUrl\": \"https://api.ipify.org\", \"mode\": \"windowsVpn\", "
            << "\"phonebookScope\": \"allUsers\", \"fullTunnel\": false, \"enabled\": true},\n"
            << "    {\"id\": \"backup\", \"name\": \"Direct network\", \"mode\": \"direct\", "
            << "\"ipCheckUrl\": \"https://api.ipify.org\", \"enabled\": true}\n"
            << "  ],\n"
            << "  \"userAssignments\": [\n"
            << "    {\"users\": [\"" << narrowAscii(PolicyManager::currentUserSid()) << "\"], \"groups\": [], "
            << "\"allowedDevices\": [{\"endpoint\": \"OFFICE-HUB-Gr-1.3\", \"nickname\": \"VPN Key\", "
            << "\"product\": \"Rutoken\", \"vpnProfile\": \"salut\"}, "
            << "{\"endpoint\": \"OFFICE-HUB-Gr-2.4\", \"nickname\": \"Backup Key\", "
            << "\"product\": \"Rutoken\", \"vpnProfile\": \"backup\"}]}\n"
            << "  ]\n"
            << "}\n";
    }

    ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"VPN Key", L"Rutoken", L"NO ONE" };
    ParsedDevice backupDevice{ L"OFFICE-HUB-Gr-2.4", L"Backup Key", L"Rutoken", L"NO ONE" };
    {
        PolicyManager policy(L"policy-vpn-test.json");
        require(policy.vpnProfiles().size() == 2, "Multiple VPN profiles should be parsed.");
        const VpnProfile& profile = policy.vpnProfiles()[0];
        require(profile.id == L"salut" && profile.name == L"Salut", "VPN profile identity mismatch.");
        require(profile.mode == VpnProfileMode::WindowsVpn &&
            profile.phonebookScope == VpnPhonebookScope::AllUsers,
            "Windows VPN mode and phonebook scope should be parsed.");
        require(profile.serverAddress == L"89.108.64.96", "VPN server should be parsed.");
        require(profile.enabled, "VPN enabled setting should be parsed.");

        VpnProfile matched;
        require(policy.tryGetVpnProfileForDevice(device, matched), "Token should resolve its VPN profile.");
        require(matched.id == L"salut", "Resolved VPN profile mismatch.");
        require(policy.tryGetVpnProfileForDevice(backupDevice, matched),
            "A second token should resolve its independent VPN profile.");
        require(matched.id == L"backup" && matched.mode == VpnProfileMode::Direct,
            "Direct network profile mapping mismatch.");

        policy.setDevicesForUser({ device, backupDevice }, PolicyManager::currentUserSid());
    }

    {
        PolicyManager policy(L"policy-vpn-test.json");
        VpnProfile matched;
        require(policy.tryGetVpnProfileForDevice(device, matched),
            "Saving the user token list must preserve its VPN mapping.");

        VpnProfile updated = policy.vpnProfiles()[0];
        updated.enabled = false;
        policy.upsertVpnProfile(updated);
    }

    {
        PolicyManager policy(L"policy-vpn-test.json");
        require(policy.vpnProfiles().size() == 2 &&
            !policy.vpnProfiles()[0].enabled,
            "A VPN profile without an allowed IP list should be written and updated.");
        {
            std::ifstream stream(fileName, std::ios::binary);
            const std::string saved((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
            require(saved.find("fullTunnel") == std::string::npos,
                "Legacy fullTunnel setting should be removed when VPN policy is saved.");
            require(saved.find("expectedPublicIps") == std::string::npos,
                "The removed allowed IP setting should not be written.");
            require(saved.find("\"mode\": \"windowsVpn\"") != std::string::npos &&
                saved.find("\"mode\": \"direct\"") != std::string::npos &&
                saved.find("\"phonebookScope\": \"allUsers\"") != std::string::npos,
                "Network mode and Windows phonebook scope should be persisted.");
        }
        policy.removeVpnProfile(L"salut");
    }

    {
        PolicyManager policy(L"policy-vpn-test.json");
        VpnProfile matched;
        require(policy.vpnProfiles().size() == 1 && policy.vpnProfiles()[0].id == L"backup",
            "Removing one VPN profile must preserve other profiles.");
        require(!policy.tryGetVpnProfileForDevice(device, matched),
            "Removing a VPN profile must remove token references to it.");
        require(policy.tryGetVpnProfileForDevice(backupDevice, matched) && matched.id == L"backup",
            "Removing one VPN profile must preserve other token mappings.");
    }

    std::remove(fileName);
}

void testAtomicVpnAssignmentForMultipleDevices() {
    const char* fileName = "policy-vpn-atomic-test.json";
    const std::wstring currentUser = PolicyManager::currentUserSid();
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [],\n"
            << "  \"userAssignments\": [{\n"
            << "    \"users\": [\"" << narrowAscii(currentUser) << "\"],\n"
            << "    \"groups\": [],\n"
            << "    \"allowedDevices\": [\n"
            << "      {\"endpoint\": \"HUB-Gr-1.1\", \"nickname\": \"ONE\", \"product\": \"Rutoken\"},\n"
            << "      {\"endpoint\": \"HUB-Gr-1.2\", \"nickname\": \"TWO\", \"product\": \"Rutoken\"}\n"
            << "    ]\n"
            << "  }]\n"
            << "}\n";
    }

    ParsedDevice first{ L"HUB-Gr-1.1", L"ONE", L"Rutoken", L"NO ONE" };
    ParsedDevice second{ L"HUB-Gr-1.2", L"TWO", L"Rutoken", L"NO ONE" };
    VpnProfile profile;
    profile.id = L"windows-user:VPN Test";
    profile.name = L"VPN Test";
    profile.serverAddress = L"192.0.2.10";

    PolicyManager policy(L"policy-vpn-atomic-test.json");
    const std::wstring revision = policy.saveVpnProfileForDevices(
        profile, { first, second }, currentUser, policy.revision());
    require(!revision.empty(), "Atomic VPN assignment should return the new revision.");

    PolicyManager updated(L"policy-vpn-atomic-test.json");
    VpnProfile resolved;
    require(updated.tryGetVpnProfileForDevice(first, resolved) && resolved.id == profile.id,
        "The first token should receive the VPN profile.");
    require(updated.tryGetVpnProfileForDevice(second, resolved) && resolved.id == profile.id,
        "The second token should receive the VPN profile in the same write.");

    const std::wstring clearedRevision = updated.clearVpnProfileForDevices(
        { first, second }, currentUser, updated.revision());
    PolicyManager cleared(L"policy-vpn-atomic-test.json");
    require(!clearedRevision.empty() && !cleared.tryGetVpnProfileForDevice(first, resolved) &&
        !cleared.tryGetVpnProfileForDevice(second, resolved),
        "Bulk VPN unassignment should clear both token mappings.");
    std::remove(fileName);
}

void testAtomicDifferentVpnMappingsForMultipleDevices() {
    const char* fileName = "policy-vpn-mappings-test.json";
    const std::wstring currentUser = PolicyManager::currentUserSid();
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [],\n"
            << "  \"userAssignments\": [{\n"
            << "    \"users\": [\"" << narrowAscii(currentUser) << "\"],\n"
            << "    \"groups\": [],\n"
            << "    \"allowedDevices\": [\n"
            << "      {\"endpoint\": \"HUB-Gr-2.1\", \"nickname\": \"ALPHA\", \"product\": \"Rutoken\"},\n"
            << "      {\"endpoint\": \"HUB-Gr-2.2\", \"nickname\": \"BETA\", \"product\": \"Rutoken\"}\n"
            << "    ]\n"
            << "  }]\n"
            << "}\n";
    }

    VpnProfile alphaProfile;
    alphaProfile.id = L"windows-user:VPN Alpha";
    alphaProfile.name = L"VPN Alpha";
    VpnProfile betaProfile;
    betaProfile.id = L"windows-user:VPN Beta";
    betaProfile.name = L"VPN Beta";

    DeviceRule alpha;
    alpha.endpoint = L"HUB-Gr-2.1";
    alpha.hubIp = L"10.14.0.74";
    alpha.product = L"Rutoken";
    alpha.vpnProfileId = alphaProfile.id;
    DeviceRule beta;
    beta.endpoint = L"HUB-Gr-2.2";
    beta.vpnProfileId = betaProfile.id;

    PolicyManager policy(L"policy-vpn-mappings-test.json");
    const std::wstring revision = policy.saveVpnAssignmentsForDevices(
        { alphaProfile, betaProfile }, { alpha, beta }, currentUser, policy.revision());
    require(!revision.empty(), "Bulk VPN mapping should return the new revision.");

    PolicyManager updated(L"policy-vpn-mappings-test.json");
    VpnProfile resolved;
    ParsedDevice alphaDevice{ L"HUB-Gr-2.1", L"ALPHA", L"Rutoken", L"NO ONE" };
    alphaDevice.serverAddress = alpha.hubIp;
    alphaDevice.endpoint = L"RENAMED-Gr-2.1";
    alpha.endpoint = alphaDevice.endpoint;
    ParsedDevice betaDevice{ L"HUB-Gr-2.2", L"BETA", L"Rutoken", L"NO ONE" };
    require(updated.tryGetVpnProfileForDevice(alphaDevice, resolved) &&
        resolved.id == alphaProfile.id,
        "Bulk mapping should assign the first VPN to the first token.");
    require(updated.tryGetVpnProfileForDevice(betaDevice, resolved) &&
        resolved.id == betaProfile.id,
        "Bulk mapping should assign the second VPN to the second token.");

    alpha.vpnProfileId.clear();
    updated.saveVpnAssignmentsForDevices(
        updated.vpnProfiles(), { alpha, beta }, currentUser, updated.revision());
    PolicyManager cleared(L"policy-vpn-mappings-test.json");
    require(!cleared.tryGetVpnProfileForDevice(alphaDevice, resolved),
        "Bulk mapping should clear an individual token mapping.");
    require(cleared.tryGetVpnProfileForDevice(betaDevice, resolved) &&
        resolved.id == betaProfile.id,
        "Clearing one bulk mapping should preserve the other token mapping.");
    std::remove(fileName);
}

void testNetworkStateReportParsing() {
    require(VpnManager::isValidPublicIp(L"89.108.64.96") &&
        VpnManager::isValidPublicIp(L"2001:db8::10") &&
        !VpnManager::isValidPublicIp(L"89.108.64.999"),
        "Network policy should accept only valid IPv4 or IPv6 addresses.");
    const char* fileName = "network-state-test.json";
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"schemaVersion\": 1,\n"
            << "  \"computerName\": \"WRK-406\",\n"
            << "  \"userName\": \"OSNOVA\\\\a.nikitin\",\n"
            << "  \"publicIp\": \"89.108.64.96\",\n"
            << "  \"activeVpnNames\": [\"Salut\"],\n"
            << "  \"updatedAtFileTime\": \"134000000000000000\"\n"
            << "}\n";
    }

    NetworkStateSnapshot state;
    std::wstring error;
    require(PolicyManager::tryReadNetworkState(L"network-state-test.json", state, &error),
        "A valid network state report should be parsed.");
    require(state.computerName == L"WRK-406" && state.userName == L"OSNOVA\\a.nikitin" &&
        state.publicIp == L"89.108.64.96" && state.activeVpnNames.size() == 1 &&
        state.activeVpnNames[0] == L"Salut" && state.updatedAtFileTime == 134000000000000000ULL,
        "Network state report fields mismatch.");

    {
        std::ofstream stream(fileName, std::ios::binary | std::ios::trunc);
        stream << "{\"publicIp\":\"89.108.64.96\",\"activeVpnNames\":[]}";
    }
    require(!PolicyManager::tryReadNetworkState(L"network-state-test.json", state, &error) && !error.empty(),
        "A network state report without a timestamp must be rejected.");
    std::remove(fileName);
}

void testUnknownVpnMappingFailsClosed() {
    const char* fileName = "policy-vpn-missing-profile-test.json";
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [],\n"
            << "  \"userAssignments\": [{\"users\": [\""
            << narrowAscii(PolicyManager::currentUserSid())
            << "\"], \"groups\": [], \"allowedDevices\": [{\"endpoint\": \"OFFICE-HUB-Gr-1.3\", "
            << "\"nickname\": \"VPN Key\", \"product\": \"Rutoken\", \"vpnProfile\": \"missing\"}]}]\n"
            << "}\n";
    }

    bool rejected = false;
    try {
        PolicyManager policy(L"policy-vpn-missing-profile-test.json");
        ParsedDevice device{ L"OFFICE-HUB-Gr-1.3", L"VPN Key", L"Rutoken", L"NO ONE" };
        VpnProfile profile;
        policy.tryGetVpnProfileForDevice(device, profile);
    }
    catch (const std::exception& error) {
        rejected = std::string(error.what()).find("unknown profile") != std::string::npos;
    }
    require(rejected, "A token mapped to a missing VPN profile must fail closed.");
    std::remove(fileName);
}

void testVpnWatchdogRejectsUnmappedToken() {
    const char* fileName = "policy-vpn-unmapped-watchdog-test.json";
    std::remove(fileName);
    {
        std::ofstream stream(fileName, std::ios::binary);
        stream << "{\n"
            << "  \"pipeName\": \"dkclient\",\n"
            << "  \"vpnProfiles\": [],\n"
            << "  \"userAssignments\": [{\"users\": [\""
            << narrowAscii(PolicyManager::currentUserSid())
            << "\"], \"groups\": [], \"allowedDevices\": [{\"endpoint\": \"OFFICE-HUB-Gr-1.3\", "
            << "\"nickname\": \"Unmapped Key\", \"product\": \"Rutoken\"}]}]\n"
            << "}\n";
    }

    bool rejected = false;
    try {
        PolicyManager::setConfigPathOverride(L"policy-vpn-unmapped-watchdog-test.json");
        DeviceViewModel device;
        device.endpoint = L"OFFICE-HUB-Gr-1.3";
        device.nickname = L"Unmapped Key";
        device.product = L"Rutoken";
        DeviceAccessService().verifyVpnForDevice(device);
    }
    catch (const std::exception& error) {
        rejected = std::string(error.what()).find("not assigned") != std::string::npos;
    }
    PolicyManager::setConfigPathOverride(L"");
    std::remove(fileName);
    require(rejected, "VPN watchdog must reject an active token without a network mapping.");
}

void testLocalRouteInspection() {
    const size_t routeCount = VpnManager::localPhysicalRouteCount();
    (void)routeCount;
}

void removeDirectoryWithFiles(const char* directory) {
    WIN32_FIND_DATAA data{};
    HANDLE find = FindFirstFileA((std::string(directory) + "\\*").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                DeleteFileA((std::string(directory) + "\\" + data.cFileName).c_str());
            }
        } while (FindNextFileA(find, &data));
        FindClose(find);
    }
    RemoveDirectoryA(directory);
}

void removeUsageLogArtifacts() {
    removeDirectoryWithFiles("audit-test-logs");
    removeFirstMatch("usage-log-queue-test.csv*");
    removeFirstMatch("usage-log-case-*.csv*");
    removeDirectoryWithFiles("usage-log");
    removeDirectoryWithFiles("usage-log-case-dir");
}

void testUsageEventLogQueueAndFlush() {
    removeUsageLogArtifacts();
    const std::wstring queue = L"usage-log-case-queue.csv";
    const std::wstring folder = L"usage-log-case-dir";
    require(UsageEventLog::isUsageEvent(L"USE", L"OK") && UsageEventLog::isUsageEvent(L"STOP REASON", L"TIMER") &&
        UsageEventLog::isUsageEvent(L"AUTO STOP BEFORE VPN SWITCH", L"OK") && !UsageEventLog::isUsageEvent(L"USE", L"ERROR") &&
        !UsageEventLog::isUsageEvent(L"DEVICE INFO", L"OK"), "Only usage events go to the shared log.");

    UsageLogEvent use{ L"2026-10-05 09:00:00", L"2026-10-05T06:00:00Z", L"PC-1", L"DOMAIN\\ivanov", L"S-1",
        L"USE", L"HUB-Gr-1.1", L"Ключ, \"А\"", L"OK" };
    UsageLogEvent stop = use;
    stop.localTime = L"2026-11-01 08:00:00";
    stop.action = L"STOP USING OWN";
    UsageEventLog::enqueue(queue, use);
    UsageEventLog::enqueue(queue, stop);
    require(UsageEventLog::queuedCount(queue) == 2, "Events must be kept in the local queue.");

    // Unavailable folder: nothing moves, the queue stays.
    require(UsageEventLog::flush(queue, L"usage-log-case-bad<>dir", L"PC-1", L"DOMAIN\\ivanov") == 0 &&
        UsageEventLog::queuedCount(queue) == 2, "Events must stay queued while the shared folder is unavailable.");

    require(UsageEventLog::flush(queue, folder, L"PC-1", L"DOMAIN\\ivanov") == 2 &&
        UsageEventLog::queuedCount(queue) == 0, "Queued events must move to the shared folder.");
    const std::wstring october = folder + L"\\" + UsageEventLog::fileNameFor(L"PC-1", L"DOMAIN\\ivanov", use.localTime);
    const std::wstring november = folder + L"\\" + UsageEventLog::fileNameFor(L"PC-1", L"DOMAIN\\ivanov", stop.localTime);
    require(UsageEventLog::fileNameFor(L"PC-1", L"DOMAIN\\ivanov", use.localTime) == L"PC-1-DOMAIN_ivanov-202610.csv",
        "File name must be computer, user and month.");

    std::ifstream stream(narrowAscii(october), std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    const std::vector<AuditRecord> records = parseAuditCsv(text);
    require(records.size() == 1 && records[0].computer == L"PC-1" && records[0].nickname == L"Ключ, \"А\"" &&
        records[0].action == L"USE", "Shared log records must be readable with quoting preserved.");
    require(GetFileAttributesW(november.c_str()) != INVALID_FILE_ATTRIBUTES, "Each month must use its own file.");

    UsageEventLog::enqueue(queue, use);
    require(UsageEventLog::flush(queue, folder, L"PC-1", L"DOMAIN\\ivanov") == 1, "Later events must be appended.");
    std::ifstream again(narrowAscii(october), std::ios::binary);
    const std::string appended((std::istreambuf_iterator<char>(again)), std::istreambuf_iterator<char>());
    require(parseAuditCsv(appended).size() == 2, "Appending must keep earlier events and a single header.");
    stream.close();
    again.close();
    removeUsageLogArtifacts();
    DeleteFileW(queue.c_str());
    DeleteFileW((queue + L".lock").c_str());
}

void testUsageSessionsFromAuditLog() {
    const std::string csv =
        "\xEF\xBB\xBFtimestamp,user,sid,action,endpoint,nickname,product,result,details\n"
        "2026-10-20 09:00:00,DOMAIN\\a,S,USE,HUB-Gr-1.1,KEY-1,R,OK,\"profile, \"\"x\"\"\"\n"
        "2026-10-20 09:20:00,DOMAIN\\a,S,USAGE TIMER,HUB-Gr-1.1,KEY-1,R,OK,\n"
        "2026-10-20 09:45:00,DOMAIN\\a,S,STOP REASON,HUB-Gr-1.1,KEY-1,R,TIMER,\n"
        "2026-10-20 09:45:05,DOMAIN\\a,S,STOP USING OWN,HUB-Gr-1.1,KEY-1,R,OK,\n"
        "2026-10-20 10:00:00,DOMAIN\\a,S,USE,HUB-Gr-1.2,KEY-2,R,OK,\n"
        "2026-10-20 10:01:00,DOMAIN\\a,S,USE,HUB-Gr-1.2,KEY-2,R,OK,\n"
        "2026-10-20 10:30:00,DOMAIN\\a,S,STOP USING OWN,HUB-Gr-1.2,KEY-2,R,OK,\n"
        "2026-10-20 11:00:00,DOMAIN\\a,S,USE,HUB-Gr-1.3,KEY-3,R,ERROR,\n"
        "2026-10-20 11:05:00,DOMAIN\\a,S,STOP USING OWN,HUB-Gr-1.4,KEY-4,R,OK,\n"
        "2026-10-20 12:00:00,DOMAIN\\a,S,USE,HUB-Gr-1.5,KEY-5,R,OK,\n"
        "2026-10-20 12:10:00,DOMAIN\\a,S,AUTO STOP BEFORE VPN SWITCH,HUB-Gr-1.5,KEY-5,R,OK,\n"
        "2026-10-20 13:00:00,DOMAIN\\a,S,USE,HUB-Gr-1.6,KEY-6,R,OK,\n"
        "broken line\n";
    const std::vector<AuditRecord> records = parseAuditCsv(csv);
    require(records.size() == 12 && records[0].details == L"profile, \"x\"", "Audit CSV must be parsed with quotes and BOM.");

    long long dayStart = 0;
    long long dayEnd = 0;
    require(parseAuditTime(L"2026-10-20 00:00:00", dayStart) && parseAuditTime(L"2026-10-21 00:00:00", dayEnd) &&
        dayEnd - dayStart == 86400, "Audit time must be parsed.");
    const std::vector<UsageSession> sessions = buildUsageSessions(records, L"PC-1", dayStart, dayEnd);
    require(sessions.size() == 4, "Successful USE records must form sessions; failed USE and orphan releases are ignored.");
    require(sessions[0].endReason == SessionEnd::Timer && sessions[0].extensions == 1 &&
        sessionSecondsInPeriod(sessions[0], dayStart, dayEnd) == 45 * 60 + 5 && sessions[0].computer == L"PC-1",
        "Timer release, extension and duration must be recorded.");
    require(sessions[1].endReason == SessionEnd::Manual && sessions[1].start + 30 * 60 == sessions[1].end,
        "A repeated USE must not start a second session.");
    require(sessions[2].endReason == SessionEnd::VpnSwitch, "Release before a VPN switch must be recognised.");
    require(sessions[3].end == 0 && sessions[3].endReason == SessionEnd::Open &&
        sessionSecondsInPeriod(sessions[3], dayStart, dayEnd) == 0, "A session without release stays open.");

    long long clipStart = 0;
    parseAuditTime(L"2026-10-20 09:30:00", clipStart);
    const std::vector<UsageSession> clipped = buildUsageSessions(records, L"PC-1", clipStart, dayEnd);
    require(clipped.size() == 4 && sessionSecondsInPeriod(clipped[0], clipStart, dayEnd) == 15 * 60 + 5,
        "Sessions crossing the period start must be clipped.");

    std::vector<AuditRecord> twoComputers = records;
    for (AuditRecord& record : twoComputers) {
        record.computer = L"PC-2";
        record.endpoint = L"OTHER-" + record.endpoint;
    }
    twoComputers.insert(twoComputers.end(), records.begin(), records.end());
    require(buildUsageSessions(twoComputers, L"PC-1", dayStart, dayEnd).size() == 8,
        "The same user on two computers with different tokens must give separate sessions.");

    require(formatUsageDuration(65 * 60) == L"1 ч 05 мин" && formatUsageDuration(12 * 60) == L"12 мин" &&
        formatUsageDuration(30) == L"менее 1 мин", "Durations must be formatted in Russian.");
    require(formatAuditTime(dayStart + 9 * 3600 + 5 * 60) == L"20.10.2026 09:05", "Time must be formatted for the report.");
}

void testUsageReportOwnerTransitions() {
    std::vector<AuditRecord> records;
    const auto add = [&](const wchar_t* time, const wchar_t* user, const wchar_t* computer,
        const wchar_t* action, const wchar_t* result = L"OK") {
        AuditRecord record;
        require(parseAuditTime(time, record.time), "Transition fixture time must parse.");
        record.timestamp = time; record.user = user; record.computer = computer;
        record.action = action; record.result = result; record.endpoint = L"HUB-Gr-1.1";
        records.push_back(record);
    };
    add(L"2026-11-19 10:48:51", L"A", L"PC-1", L"USE");
    add(L"2026-11-19 10:48:55", L"A", L"PC-1", L"STOP USING OWN");
    add(L"2026-11-24 14:23:50", L"A", L"PC-1", L"USE");
    add(L"2026-11-24 14:44:51", L"A", L"PC-1", L"STOP USING OWN");
    add(L"2026-11-24 16:00:25", L"A", L"PC-1", L"USE");
    add(L"2026-11-24 16:20:27", L"A", L"PC-1", L"USAGE TIMER");
    add(L"2026-11-25 09:02:39", L"B", L"PC-2", L"USE");
    add(L"2026-11-25 09:03:19", L"B", L"PC-2", L"STOP USING OWN");
    add(L"2026-11-25 09:13:39", L"A", L"PC-1", L"USE");
    add(L"2026-11-25 09:33:44", L"A", L"PC-1", L"USAGE TIMER");
    add(L"2026-11-25 10:05:26", L"A", L"PC-1", L"STOP USING OWN");
    long long start = 0, end = 0;
    parseAuditTime(L"2026-11-19 00:00:00", start);
    parseAuditTime(L"2026-11-26 00:00:00", end);
    auto sessions = buildUsageSessions(records, L"", start, end);
    long long known = 0, estimated = 0;
    size_t count = 0;
    for (const auto& session : sessions) {
        if (session.user != L"A") continue;
        ++count;
        if (session.endReason == SessionEnd::OwnerChanged) estimated += sessionSecondsInPeriod(session, start, end);
        else known += sessionSecondsInPeriod(session, start, end);
    }
    require(count == 4 && known == 4372 && estimated == 61334,
        "Overnight fixture must split on another owner's USE, preserve the morning reconnect, and separate upper estimates.");
    records.clear();
    add(L"2026-11-25 09:00:00", L"A", L"PC-1", L"USE");
    add(L"2026-11-25 09:10:00", L"A", L"PC-2", L"USE");
    add(L"2026-11-25 09:20:00", L"A", L"PC-1", L"STOP USING OWN");
    add(L"2026-11-25 09:30:00", L"OPERATOR", L"PC-3", L"OPERATOR STOP OTHER", L"ERROR");
    add(L"2026-11-25 09:40:00", L"OPERATOR", L"PC-3", L"OPERATOR STOP OTHER");
    sessions = buildUsageSessions(records, L"", start, end);
    require(sessions.size() == 2 && sessions[0].endReason == SessionEnd::OwnerChanged &&
        sessionSecondsInPeriod(sessions[0], start, end) == 600 && sessions[1].endReason == SessionEnd::Forced &&
        sessionSecondsInPeriod(sessions[1], start, end) == 1800,
        "Same account on another PC is an owner change; late old STOP and failed operator actions must not close the new session.");
    require(UsageEventLog::isUsageEvent(L"OPERATOR STOP OTHER", L"OK") &&
        !UsageEventLog::isUsageEvent(L"OPERATOR STOP OTHER", L"ERROR"),
        "Only confirmed Operator releases must reach the shared usage log.");
}

void testUsageReportHtmlEscapesData() {
    UsageReportInput input;
    UsageSession session;
    session.endpoint = L"HUB-Gr-1.1";
    session.nickname = L"</script><script>alert(1)</script>";
    session.user = L"DOMAIN\\\"evil\" & <b>";
    session.computer = L"PC-1";
    parseAuditTime(L"2026-10-20 09:00:00", session.start);
    session.end = session.start + 600;
    session.endReason = SessionEnd::Manual;
    input.sessions.push_back(session);
    input.sources.push_back({ L"PC-<1>", L"DOMAIN\\a", L"\\\\server\\share", 1, 3 });
    input.periodStart = session.start - 3600;
    input.periodEnd = session.start + 3600;
    input.generatedAt = input.periodEnd;
    input.periodTitle = L"Сегодня";
    input.sourceNote = L"Общая папка <недоступна>";
    const std::string html = renderUsageReportHtml(input);
    require(html.find("<script>alert(1)") == std::string::npos && html.find("\\u003c/script\\u003e") != std::string::npos,
        "Token names must not be able to close or inject scripts.");
    require(html.find("PC-&lt;1&gt;") != std::string::npos && html.find("&lt;недоступна&gt;") != std::string::npos,
        "Header values must be HTML-escaped.");
    require(html.find("http://") == std::string::npos && html.find("https://") == std::string::npos,
        "The report must not load anything from the network.");
}

void testReserveVpn() {
    StubbedNetworkOperationsGuard guard;
    VpnProfile primary;
    primary.name = L"Office";
    primary.id = L"office";
    require(VpnManager::canUseReserve(primary, 809), "Timeout should allow reserve.");
    require(!VpnManager::canUseReserve(primary, 691), "Bad credentials must not trigger reserve.");
    require(!VpnManager::canUseReserve(primary, 812), "Policy failure must not trigger reserve.");
    primary.mode = VpnProfileMode::Direct;
    require(!VpnManager::canUseReserve(primary, 809), "Direct must stay direct.");
    primary.mode = VpnProfileMode::WindowsVpn;
    primary.enabled = false;
    require(!VpnManager::canUseReserve(primary, 809), "Disabled profile cannot trigger reserve.");
    primary.enabled = true;
    auto result = VpnManager::connectWithReserve(primary, {}, false);
    require(result.profileName == primary.name, "Working primary must win.");
    VpnProfile disabled;
    disabled.name = L"VPN - Резерв";
    disabled.enabled = false;
    bool rejected = false;
    try { VpnManager::connectWithReserve(primary, {disabled}, true); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "Disabled reserve must not be used.");
    result = VpnManager::connectWithReserve(primary, {}, true);
    auto actual = VpnManager::sessionProfile(primary);
    require(result.profileName == disabled.name && actual.name == result.profileName &&
        actual.id == primary.id && primary.name == L"Office", "Use reserve without changing policy.");
    require(!VpnManager::canUseReserve(actual, 809), "Never recurse on reserve.");
    VpnManager::setNetworkOperationsStubbedForTests(true);
    VpnManager::failNextDialForTests(809);
    require(VpnManager::connectWithReserve(primary, {}, false).profileName == disabled.name,
        "Initial network timeout must switch to reserve.");
    require(VpnManager::createUserVpn(L"", L"Test", L"example.com", WindowsVpnProtocol::IkeV2) == ERROR_INVALID_PARAMETER,
        "Missing phonebook must not select the administrator.");
    require(VpnManager::createUserVpn(L"C:\\test\\rasphone.pbk", L"Test", L"https://invalid", WindowsVpnProtocol::Sstp)
        == ERROR_INVALID_PARAMETER, "Reject URLs before writing.");
    require(VpnManager::createUserVpn(L"C:\\test\\rasphone.pbk", L"Test", L"example.com",
        WindowsVpnProtocol::L2tpPsk, L"example-key", L"example-user") == ERROR_INVALID_PARAMETER,
        "Reject an incomplete password before creating the VPN.");
}

void testAutomaticVpnMatch() {
    VpnProfile direct;
    direct.id = L"direct-2";
    direct.mode = VpnProfileMode::Direct;
    VpnProfile assigned;
    assigned.id = L"office";
    assigned.mode = VpnProfileMode::WindowsVpn;
    const std::vector<VpnProfile> profiles{ direct, assigned };
    std::vector<WindowsVpnProfileInfo> installed(1);
    installed[0].name = L"VPN - Эталон УК ООО";
    const auto match = [&](const std::wstring& id) {
        return findAutomaticVpnMatch(L"ЭТАЛОН УК ООО", id, profiles, installed);
    };
    require(match(L"") == &installed[0], "Unassigned tokens must still match.");
    require(match(L"DIRECT-2") == &installed[0], "Direct mode must allow automatic VPN matching.");
    require(!match(L"office"), "Existing Windows VPN must be preserved.");
    require(!match(L"missing"), "Unknown profile must not be overwritten.");
    require(!findAutomaticVpnMatch(L"ЭТАЛОН", direct.id, profiles, installed), "Partial names must not match.");
    installed.push_back(installed.front());
    installed.back().phonebookScope = VpnPhonebookScope::AllUsers;
    require(!match(direct.id), "Ambiguous names must keep direct mode.");
}

void testVpnChoiceNameMatching() {
    const std::vector<std::wstring> names = {
        L"Не назначен",
        L"БЕЗ VPN",
        L"VPN - Фасилити менеджмент АО [пользователь]",
        L"VPN - Салют УК ООО [все пользователи]",
        L"VPN - Салют УК ООО [пользователь]",
        L"VPN - Илария ООО [пользователь]"
    };

    VpnNameMatch match = matchVpnChoiceName(names, L"  vpn -  фасилити МЕНЕДЖМЕНТ ао ");
    require(match.kind == VpnNameMatchKind::Exact && match.index == 2,
        "Pasted VPN name must match exactly ignoring case and extra spaces.");

    match = matchVpnChoiceName(names, L"«VPN - Илария ООО»");
    require(match.kind == VpnNameMatchKind::Exact && match.index == 5,
        "Quotes around a pasted VPN name must be ignored.");

    match = matchVpnChoiceName(names, L"Фасилити");
    require(match.kind == VpnNameMatchKind::Unique && match.index == 2,
        "A fragment contained in a single VPN name must be a unique match.");

    match = matchVpnChoiceName(names, L"VPN - Салют УК ООО");
    require(match.kind == VpnNameMatchKind::Ambiguous && match.candidates.size() == 2,
        "The same VPN name in two phonebooks must not be chosen silently.");

    match = matchVpnChoiceName(names, L"VPN - Салют УК ООО [все пользователи]");
    require(match.kind == VpnNameMatchKind::Exact && match.index == 3,
        "A pasted name with its phonebook suffix must pick that entry.");

    match = matchVpnChoiceName(names, L"без vpn");
    require(match.kind == VpnNameMatchKind::Exact && match.index == 1,
        "The direct option must stay selectable by text.");

    match = matchVpnChoiceName(names, L"ООО");
    require(match.kind == VpnNameMatchKind::Ambiguous && match.candidates.size() == 3,
        "A common fragment must list every candidate.");

    match = matchVpnChoiceName(names, L"Неизвестная сеть");
    require(match.kind == VpnNameMatchKind::None && match.candidates.empty(),
        "Unknown VPN text must not match anything.");

    match = matchVpnChoiceName(names, L"   ");
    require(match.kind == VpnNameMatchKind::None && match.candidates.size() == names.size(),
        "Empty text must keep the full list.");
}
}

// Developer helper: DistControl.Tests.exe --usage-report <shared usage-log folder>
// <local audit log folder> <computer> <user> <days> <output.html> renders a report
// from real logs without running the tests.
int writeSampleUsageReport(int argc, wchar_t** argv) {
    const bool explicitPeriod = std::wstring(argv[1]) == L"--usage-report-period";
    if ((!explicitPeriod && argc != 8) || (explicitPeriod && argc != 10)) {
        std::cerr << "Usage: --usage-report <shared> <local> <computer> <user> <days> <output.html>\n";
        return 2;
    }
    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t text[32]{};
    swprintf_s(text, L"%04u-%02u-%02u %02u:%02u:%02u",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    UsageReportRequest request;
    request.sharedLogDirectory = argv[2];
    request.localLogDirectory = argv[3];
    request.localComputer = argv[4];
    request.localUser = argv[5];
    parseAuditTime(text, request.generatedAt);
    if (explicitPeriod) {
        if (!parseAuditTime(std::wstring(argv[6]) + L" 00:00:00", request.periodStart) ||
            !parseAuditTime(std::wstring(argv[7]) + L" 00:00:00", request.periodEnd) || request.periodEnd <= request.periodStart)
            throw std::runtime_error("Invalid report period.");
        request.periodTitle = L"Период";
    }
    else {
        request.periodEnd = request.generatedAt;
        request.periodStart = request.generatedAt - std::stoll(argv[6]) * 86400LL;
        request.periodTitle = L"Последние " + std::wstring(argv[6]) + L" дн.";
    }
    auto input = collectUsageReport(request);
    if (explicitPeriod) input.initialUser = argv[8];
    const std::string html = renderUsageReportHtml(input);
    std::ofstream stream(argv[explicitPeriod ? 9 : 7], std::ios::binary);
    stream.write(html.data(), static_cast<std::streamsize>(html.size()));
    return stream ? 0 : 1;
}

int wmain(int argc, wchar_t** argv) {
    if (argc > 1 && (std::wstring(argv[1]) == L"--usage-report" || std::wstring(argv[1]) == L"--usage-report-period")) {
        return writeSampleUsageReport(argc, argv);
    }
    try {
        removeFirstMatch("usage-sync-test-*");
        testIpcRoundTrip();
        testIpcReadTimeout();
        testIpcRetriesBusyPipe();
        testDeviceInfoErrorKeepsAllowedListEntry();
        testEmptyDeviceCatalogIsTransientError();
        testUseDeviceAllowsSlowUseResponse();
        testUseDeviceFailedResponseIsError();
        testUseDeviceRecoversWhenTokenConnectsAfterFailure();
        testRevokedActiveTokenCanBeStopped();
        testUseCommandOwner();
        testParseList();
        testApplyDeviceInfo();
        testWmiProfileLookup();
        testShareProfileLookup();
        testPolicyMatching();
        testSerialParsing();
        testIdentityPolicyStorage();
        testIncidentRenameAndReplacement();
        testOperatorDisconnect();
        testUsageParsing();
        testUsageStateStore();
        testUsageSyncOfflinePersistenceAndMetadata();
        testUsageSyncSharedFileUnavailable();
        testUsageSyncCoalescingAndStaleRelease();
        testUsageSyncConcurrentChangesRemainQueued();
        testUsageSyncReconciliationAndInvalidFiles();
        testUsageSyncProductionOwnerValidation();
        testIndependentHubRecovery();
        testUsageSyncLargeQueueAndEscaping();
        testAuditCsvEscaping();
        testAssignDeviceToUser();
        testRemoveDeviceFromUser();
        testSetDevicesForUser();
        testPolicyPatchPreservesUnseenDevicesAndRejectsStaleRevision();
        testAddedTokensDefaultToDirectNetwork();
        testPolicyWriteReportsAccessDenied();
        testInvalidPolicyFileIsNotOverwritten();
        testPolicyUsageStatePath();
        testVpnPolicyRoundTrip();
        testAtomicVpnAssignmentForMultipleDevices();
        testAtomicDifferentVpnMappingsForMultipleDevices();
        testUnknownVpnMappingFailsClosed();
        testVpnWatchdogRejectsUnmappedToken();
        testNetworkStateReportParsing();
        testLocalRouteInspection();
        testReserveVpn();
        testAutomaticVpnMatch();
        testVpnChoiceNameMatching();
        testUsageEventLogQueueAndFlush();
        testUsageSessionsFromAuditLog();
        testUsageReportOwnerTransitions();
        testUsageReportHtmlEscapesData();
        testUsageElapsedUsesUtcAndLegacyText();
        testTimerClockAndSessionRestart();
        testSqliteTimerQueue();
        testBackgroundSyncSchedule();
        testQuickRefreshReusesUnchangedDeviceInfo();
        testSharedVpnDetection();
        removeFirstMatch("usage-sync-test-*");
        removeUsageLogArtifacts();
        std::cout << "All DistControl C++ tests passed.\n";
        return 0;
    }
    catch (const std::exception& error) {
        std::cerr << "Test failed: " << error.what() << "\n";
        return 1;
    }
}
