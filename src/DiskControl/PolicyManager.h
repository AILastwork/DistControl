#pragma once

#include "DeviceParser.h"

#include <cstdint>
#include <string>
#include <vector>

struct DeviceRule {
    std::wstring endpoint;
    std::wstring nickname;
    std::wstring product;
    std::wstring vpnProfileId;
    std::wstring serial;
    bool strictNickname = false;
    std::wstring hubIp;
};

struct DeviceAccessEvaluation {
    bool allowed = false;
    bool nicknameChanged = false;
    bool deviceMismatch = false;
    std::wstring previousNickname;
};

enum class VpnProfileMode {
    WindowsVpn,
    Direct
};

enum class VpnPhonebookScope {
    CurrentUser,
    AllUsers
};

struct VpnProfile {
    std::wstring id;
    std::wstring name;
    std::wstring serverAddress;
    std::wstring tunnelType = L"L2TP";
    std::wstring ipCheckUrl = L"https://api.ipify.org";
    VpnProfileMode mode = VpnProfileMode::WindowsVpn;
    VpnPhonebookScope phonebookScope = VpnPhonebookScope::CurrentUser;
    bool enabled = true;
};

struct NetworkStateSnapshot {
    std::wstring computerName;
    std::wstring userName;
    std::wstring publicIp;
    std::vector<std::wstring> activeVpnNames;
    std::uint64_t updatedAtFileTime = 0;
};

class PolicyManager {
public:
    PolicyManager();
    explicit PolicyManager(std::wstring configPath);

    bool isAllowed(const ParsedDevice& device) const;
    bool isAllowedForUser(const ParsedDevice& device, const std::wstring& userName) const;
    void assignDeviceToCurrentUser(const ParsedDevice& device) const;
    void assignDeviceToUser(const ParsedDevice& device, const std::wstring& userName) const;
    void removeDeviceFromUser(const ParsedDevice& device, const std::wstring& userName) const;
    void setDevicesForUser(const std::vector<ParsedDevice>& devices, const std::wstring& userName) const;
    std::wstring applyDeviceAccessChanges(
        const std::vector<ParsedDevice>& addedDevices,
        const std::vector<ParsedDevice>& removedDevices,
        const std::wstring& userName,
        const std::wstring& expectedRevision) const;
    void setVpnProfileForDevice(
        const ParsedDevice& device,
        const std::wstring& userName,
        const std::wstring& vpnProfileId) const;
    std::wstring saveVpnProfileForDevices(
        const VpnProfile& profile,
        const std::vector<ParsedDevice>& devices,
        const std::wstring& userName,
        const std::wstring& expectedRevision) const;
    std::wstring clearVpnProfileForDevices(
        const std::vector<ParsedDevice>& devices,
        const std::wstring& userName,
        const std::wstring& expectedRevision) const;
    std::wstring saveVpnAssignmentsForDevices(
        const std::vector<VpnProfile>& profiles,
        const std::vector<DeviceRule>& assignments,
        const std::wstring& userName,
        const std::wstring& expectedRevision) const;
    void upsertVpnProfile(const VpnProfile& profile) const;
    void removeVpnProfile(const std::wstring& profileId) const;
    std::wstring removeVpnProfileChecked(
        const std::wstring& profileId,
        const std::wstring& expectedRevision) const;
    static bool isAllowedByRules(const ParsedDevice& device, const std::vector<DeviceRule>& rules);
    static DeviceAccessEvaluation evaluateByRules(const ParsedDevice& device, const std::vector<DeviceRule>& rules);
    std::wstring updateNicknamesFromHub(const std::vector<ParsedDevice>& devices,
        const std::wstring& expectedRevision) const;
    static void setConfigPathOverride(std::wstring configPath);
    static void bindEditorProfile(const std::wstring& path, const std::wstring& sid, const std::wstring& account);
    static bool ensureEditableConfig(std::wstring configPath);
    static std::wstring currentUserName();
    static std::wstring currentUserSid();
    static std::wstring currentNetworkStatePath();
    static void writeNetworkState(const NetworkStateSnapshot& state);
    static bool tryReadNetworkState(
        const std::wstring& path,
        NetworkStateSnapshot& state,
        std::wstring* errorMessage = nullptr);
    std::vector<DeviceRule> rulesForUser(const std::wstring& userName) const;
    bool tryGetVpnProfileForDevice(const ParsedDevice& device, VpnProfile& profile) const;
    const std::vector<DeviceRule>& effectiveRules() const;
    const std::vector<VpnProfile>& vpnProfiles() const;
    const std::wstring& pipeName() const;
    const std::wstring& usageStatePath() const;
    // Automatic token list refresh period from "refreshSeconds", 2..300 s.
    unsigned int refreshSeconds() const;
    unsigned int timerLimitMinutes() const { return timerLimitMinutes_; }
    const std::wstring& configPath() const;
    const std::wstring& revision() const;

private:
    void load();

    std::wstring configPath_;
    std::wstring pipeName_ = L"dkclient";
    std::wstring usageStatePath_;
    unsigned int timerLimitMinutes_ = 20;
    unsigned int refreshSeconds_ = 5;
    std::wstring revision_;
    std::vector<DeviceRule> effectiveRules_;
    std::vector<VpnProfile> vpnProfiles_;
};
