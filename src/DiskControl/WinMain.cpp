#include "MainWindow.h"
#include "AuditLogger.h"
#include "DeviceAccessService.h"
#include "PolicyManager.h"
#include "UsageStateSync.h"

#include <shellapi.h>
#include <windows.h>

#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>

#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {
#ifdef DISKCONTROL_ADMIN
constexpr const wchar_t* kAppTitle = L"DistControl Admin";
#elif defined(DISKCONTROL_OPERATOR)
constexpr const wchar_t* kAppTitle = L"DistControl Operator";
#else
constexpr const wchar_t* kAppTitle = L"DistControl";
#endif

#ifndef DISKCONTROL_ADMIN
constexpr const wchar_t* kInteractiveClientMutex = L"Local\\DistControl.InteractiveClient";
constexpr const wchar_t* kClientWindowClass = L"DistControlMainWindow";
#endif

struct CommandLineOptions {
    std::wstring policyPath;
    std::wstring computerName;
    bool addVpn = false;
    bool syncUsage = false;
    std::wstring sharedUsagePath;
    std::wstring localUsagePath;
    std::wstring pipeName;
    bool forceDisconnectAll = false;
    std::wstring targetUser;
    std::wstring resultPath;
};

std::wstring widenAscii(const char* text) {
    std::wstring result;
    while (*text) {
        result.push_back(static_cast<unsigned char>(*text++));
    }
    return result;
}

std::string wideToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }

    const int size = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return {};
    }

    std::string result(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, result.data(), size, nullptr, nullptr) != size) {
        return {};
    }
    result.resize(static_cast<size_t>(size - 1));
    return result;
}

std::wstring timestamp() {
    SYSTEMTIME time{};
    GetLocalTime(&time);

    std::wostringstream stream;
    stream << std::setfill(L'0')
        << time.wYear << L"-"
        << std::setw(2) << time.wMonth << L"-"
        << std::setw(2) << time.wDay << L" "
        << std::setw(2) << time.wHour << L":"
        << std::setw(2) << time.wMinute << L":"
        << std::setw(2) << time.wSecond;
    return stream.str();
}

std::wstring logFileName() {
    SYSTEMTIME time{};
    GetLocalTime(&time);

    std::wostringstream stream;
    stream << std::setfill(L'0')
        << L"startup-"
        << time.wYear
        << std::setw(2) << time.wMonth
        << std::setw(2) << time.wDay
        << L".log";
    return stream.str();
}

std::wstring moduleDirectory() {
    wchar_t modulePath[MAX_PATH]{};
    const DWORD length = GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
    if (length > 0 && length < MAX_PATH) {
        return std::filesystem::path(modulePath).parent_path().wstring();
    }
    return std::filesystem::current_path().wstring();
}

std::wstring localAppDataLogDirectory() {
    const DWORD needed = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (needed == 0) {
        return {};
    }

    std::wstring localAppData(needed, L'\0');
    const DWORD written = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData.data(), needed);
    if (written == 0 || written >= needed) {
        return {};
    }

    localAppData.resize(written);
    return (std::filesystem::path(localAppData) / L"DistControl" / L"logs").wstring();
}

bool tryAppendStartupLog(const std::wstring& directory, const std::wstring& message, std::wstring* writtenPath) {
    try {
        if (directory.empty()) {
            return false;
        }

        std::filesystem::create_directories(directory);
        const std::filesystem::path path = std::filesystem::path(directory) / logFileName();
        const bool newFile = !std::filesystem::exists(path) || std::filesystem::file_size(path) == 0;

        std::ofstream stream(path, std::ios::binary | std::ios::app);
        if (!stream) {
            return false;
        }

        if (newFile) {
            stream << "\xEF\xBB\xBF";
        }

        stream << wideToUtf8(L"[" + timestamp() + L"] " + message + L"\r\n");
        if (writtenPath) {
            *writtenPath = path.wstring();
        }
        return true;
    }
    catch (...) {
        return false;
    }
}

std::wstring appendStartupLog(const std::wstring& message) {
    std::wstring path;
    if (tryAppendStartupLog(localAppDataLogDirectory(), message, &path)) {
        return path;
    }
    tryAppendStartupLog((std::filesystem::path(moduleDirectory()) / L"logs").wstring(), message, &path);
    return path;
}

std::wstring formatHex(ULONG_PTR value) {
    std::wostringstream stream;
    stream << L"0x" << std::hex << std::uppercase << value;
    return stream.str();
}

LONG WINAPI unhandledExceptionFilter(EXCEPTION_POINTERS* exceptionInfo) {
    std::wstring message = L"Unhandled Windows exception";
    if (exceptionInfo && exceptionInfo->ExceptionRecord) {
        message += L": code=" + formatHex(exceptionInfo->ExceptionRecord->ExceptionCode);
        message += L", address=" + formatHex(reinterpret_cast<ULONG_PTR>(exceptionInfo->ExceptionRecord->ExceptionAddress));
    }
    appendStartupLog(message);
    return EXCEPTION_EXECUTE_HANDLER;
}

void showFatalError(const std::wstring& message, const std::wstring& logPath) {
    std::wstring text = message;
    if (!logPath.empty()) {
        text += L"\n\nЛог: " + logPath;
    }
    MessageBoxW(nullptr, text.c_str(), kAppTitle, MB_ICONERROR | MB_OK | MB_SETFOREGROUND);
}

#ifndef DISKCONTROL_ADMIN
void activateExistingClientWindow() {
    // The first process may still be creating its window when the second one
    // observes the mutex, so give it a short moment to become visible.
    for (int attempt = 0; attempt < 20; ++attempt) {
        HWND window = FindWindowW(kClientWindowClass, nullptr);
        if (window) {
            if (IsIconic(window)) {
                ShowWindow(window, SW_RESTORE);
            }
            else {
                ShowWindow(window, SW_SHOW);
            }
            SetForegroundWindow(window);
            return;
        }
        Sleep(100);
    }
}
#endif

CommandLineOptions parseCommandLine() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        return {};
    }

    CommandLineOptions options;
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        const std::wstring prefix = L"--policy=";
        if (arg == L"--sync-usage") {
            options.syncUsage = true;
        }
        else if (arg == L"--shared-usage" && i + 1 < argc) {
            options.sharedUsagePath = argv[++i];
        }
        else if (arg == L"--local-usage" && i + 1 < argc) {
            options.localUsagePath = argv[++i];
        }
        else if (arg == L"--pipe" && i + 1 < argc) {
            options.pipeName = argv[++i];
        }
        else if (arg == L"--force-disconnect-all") {
            options.forceDisconnectAll = true;
        }
        else if (arg == L"--target-user" && i + 1 < argc) {
            options.targetUser = argv[++i];
        }
        else if (arg == L"--add-vpn") {
            options.addVpn = true;
        }
        else if (arg == L"--computer" && i + 1 < argc) {
            options.computerName = argv[++i];
        }
        else if (arg == L"--result" && i + 1 < argc) {
            options.resultPath = argv[++i];
        }
        else if (arg == L"--policy" || arg == L"/policy") {
            if (i + 1 < argc) {
                options.policyPath = argv[++i];
            }
        }
        else if (arg.rfind(prefix, 0) == 0) {
            options.policyPath = arg.substr(prefix.size());
        }
    }

    LocalFree(argv);
    return options;
}

int runApplication(HINSTANCE instance, int showCommand) {
    const CommandLineOptions options = parseCommandLine();
    if (options.syncUsage) {
        return UsageStateSync::runBackgroundSync(
            options.sharedUsagePath, options.localUsagePath, options.pipeName);
    }
#ifdef DISKCONTROL_OPERATOR
    if (!options.policyPath.empty() || !options.computerName.empty() || options.forceDisconnectAll) {
        throw std::runtime_error("Operator client uses the current user's allow.json; policy overrides and bulk commands are disabled.");
    }
#endif
    if (!options.policyPath.empty()) {
        PolicyManager::setConfigPathOverride(options.policyPath);
    }
    if (options.forceDisconnectAll) {
        try {
            const std::wstring result = DeviceAccessService().forceDisconnectLocalTokens(options.targetUser);
            if (!options.resultPath.empty()) {
                std::ofstream output(std::filesystem::path(options.resultPath), std::ios::binary | std::ios::trunc);
                output << wideToUtf8(result);
            }
            appendStartupLog(L"Центральная команда отключения выполнена. " + result);
            return 0;
        }
        catch (const std::exception& error) {
            const std::wstring result = L"Не удалось принудительно отключить токены. " + widenAscii(error.what());
            if (!options.resultPath.empty()) {
                std::ofstream output(std::filesystem::path(options.resultPath), std::ios::binary | std::ios::trunc);
                output << wideToUtf8(result);
            }
            appendStartupLog(result);
            return 2;
        }
    }

#ifndef DISKCONTROL_ADMIN
    HANDLE interactiveClientMutex = CreateMutexW(nullptr, TRUE, kInteractiveClientMutex);
    const DWORD interactiveClientMutexError = GetLastError();
    if ((interactiveClientMutex && interactiveClientMutexError == ERROR_ALREADY_EXISTS) ||
        (!interactiveClientMutex && interactiveClientMutexError == ERROR_ACCESS_DENIED)) {
#ifdef DISKCONTROL_OPERATOR
        HWND existing = FindWindowW(kClientWindowClass, nullptr);
        if (!existing || !GetPropW(existing, L"DistControl.Operator")) {
            MessageBoxW(nullptr, L"Сначала закройте обычный DistControl (в том числе в трее), затем запустите DistControl.Operator.exe.",
                kAppTitle, MB_OK | MB_ICONINFORMATION);
        }
#endif
        activateExistingClientWindow();
        if (interactiveClientMutex) {
            CloseHandle(interactiveClientMutex);
        }
        return 0;
    }
    if (!interactiveClientMutex) {
        throw std::runtime_error(
            "Cannot create the single-instance guard. Windows error " +
            std::to_string(interactiveClientMutexError) + ".");
    }
#endif
    const std::wstring startupOperation = AuditLogger::createOperationId(L"APP");
    AuditLogger::trace(startupOperation,
        std::wstring(L"Запуск приложения «") + kAppTitle + L"». Командная строка: " + GetCommandLineW());
    if (!options.policyPath.empty()) {
        AuditLogger::trace(startupOperation,
            L"Используется явно указанный файл конфигурации: " + options.policyPath + L".");
    }
    else {
        AuditLogger::trace(startupOperation,
            L"Используется основной файл конфигурации из %LOCALAPPDATA%\\DistControl\\allow.json.");
    }

    appendStartupLog(std::wstring(kAppTitle) + L" start. CommandLine=" + GetCommandLineW());

    MainWindow window;
    if (!options.computerName.empty()) {
        std::wstring profileError;
        if (!window.setPolicyEditContext(options.computerName, options.targetUser, profileError)) {
            const std::wstring message = L"Не удалось открыть профиль на " + options.computerName +
                L".\n\n" + profileError;
            const std::wstring logPath = appendStartupLog(message);
            showFatalError(message, logPath);
            return 1;
        }
    }
#ifdef DISKCONTROL_ADMIN
    if (options.addVpn) return window.createVpnForBoundProfile();
#endif
    if (!window.create(instance, showCommand)) {
        AuditLogger::trace(startupOperation,
            L"Главное окно создать не удалось. GetLastError=" + std::to_wstring(GetLastError()) + L".");
        const std::wstring logPath = appendStartupLog(std::wstring(kAppTitle) + L" failed to create main window. GetLastError=" + std::to_wstring(GetLastError()));
        showFatalError(L"Не удалось открыть окно DistControl. Перезапустите приложение, а если ошибка повторится, отправьте администратору файл журнала.", logPath);
#ifndef DISKCONTROL_ADMIN
        if (interactiveClientMutex) {
            CloseHandle(interactiveClientMutex);
        }
#endif
        return 1;
    }
    AuditLogger::trace(startupOperation,
        L"Главное окно создано. Запущена первичная загрузка списка токенов.");

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    const int exitCode = static_cast<int>(message.wParam);
    AuditLogger::trace(startupOperation,
        L"Приложение завершает работу. Код выхода: " + std::to_wstring(exitCode) + L".");
#ifndef DISKCONTROL_ADMIN
    if (interactiveClientMutex) {
        CloseHandle(interactiveClientMutex);
    }
#endif
    return exitCode;
}
}

int APIENTRY wWinMain(
    _In_ HINSTANCE instance,
    _In_opt_ HINSTANCE,
    _In_ PWSTR,
    _In_ int showCommand) {
    SetUnhandledExceptionFilter(unhandledExceptionFilter);

    try {
        return runApplication(instance, showCommand);
    }
    catch (const std::exception& error) {
        const std::wstring message = std::wstring(kAppTitle) + L" fatal error: " + widenAscii(error.what());
        const std::wstring logPath = appendStartupLog(message);
        showFatalError(L"DistControl не смог запуститься. Попробуйте запустить приложение ещё раз или переустановить DistControl.\n\nТехническая причина: " + widenAscii(error.what()), logPath);
        return 1;
    }
    catch (...) {
        const std::wstring message = std::wstring(kAppTitle) + L" fatal error: unknown exception";
        const std::wstring logPath = appendStartupLog(message);
        showFatalError(L"DistControl не смог запуститься из-за неизвестной ошибки. Отправьте администратору файл журнала.", logPath);
        return 1;
    }
}
