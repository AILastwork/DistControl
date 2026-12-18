#pragma once

#include <initializer_list>
#include <stdexcept>
#include <string>

namespace DistControl {
inline std::wstring useCommand(const std::wstring& endpoint, const std::wstring& samName) {
    const auto separator = samName.find(L'\\');
    const auto login = separator == std::wstring::npos ? samName : samName.substr(separator + 1);
    // The last separator is required even though the password field is empty.
    for (const auto* field : {&endpoint, &login}) {
        if (field->empty() || field->find_first_of(L",\\") != std::wstring::npos) {
            throw std::runtime_error("Invalid dkclient USE endpoint or Windows login.");
        }
        for (wchar_t ch : *field) {
            if (ch < 32) throw std::runtime_error("Invalid control character in dkclient command.");
        }
    }
    if (login.find_first_not_of(L' ') == std::wstring::npos)
        throw std::runtime_error("Missing Windows login.");
    return L"USE," + endpoint + L"," + login + L"\\";
}
}
