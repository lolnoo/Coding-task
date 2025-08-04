#include <iostream>
#include <windows.h>
#include <tlhelp32.h>
#include <vector>
#include <string>

// Function to get the Process ID by process name
DWORD GetProcessIdByName(const std::wstring& processName) {
    PROCESSENTRY32W entry;
    entry.dwSize = sizeof(PROCESSENTRY32W);

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL);
    if (snapshot == INVALID_HANDLE_VALUE) {
        std::cerr << "Failed to create snapshot." << std::endl;
        return 0;
    }

    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (processName.compare(entry.szExeFile) == 0) {
                CloseHandle(snapshot);
                return entry.th32ProcessID;
            }
        } while (Process32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return 0;
}

// Helper function to compare memory with pattern and mask
bool Compare(const BYTE* pData, const BYTE* bMask, const char* szMask) {
    for (; *szMask; ++szMask, ++pData, ++bMask) {
        if (*szMask == 'x' && *pData != *bMask) {
            return false;
        }
    }
    return (*szMask) == NULL;
}

// Function to scan for a byte pattern
uintptr_t PatternScan(DWORD processId, const char* pattern, const char* mask) {
    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, processId);
    if (hProcess == NULL) {
        std::cerr << "Failed to open process. Error: " << GetLastError() << std::endl;
        return 0;
    }

    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);
    uintptr_t startAddress = (uintptr_t)sysInfo.lpMinimumApplicationAddress;
    uintptr_t endAddress = (uintptr_t)sysInfo.lpMaximumApplicationAddress;

    MEMORY_BASIC_INFORMATION mbi;
    std::vector<char> buffer;

    for (uintptr_t currentAddress = startAddress; currentAddress < endAddress; currentAddress += mbi.RegionSize) {
        if (VirtualQueryEx(hProcess, (LPCVOID)currentAddress, &mbi, sizeof(mbi)) == 0) {
            continue;
        }

        if (mbi.State == MEM_COMMIT && (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_READONLY || mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_READWRITE)) {
            buffer.resize(mbi.RegionSize);
            SIZE_T bytesRead;
            if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {
                for (size_t i = 0; i < (bytesRead - strlen(mask)); ++i) {
                    if (Compare((const BYTE*)(buffer.data() + i), (const BYTE*)pattern, mask)) {
                        CloseHandle(hProcess);
                        return (uintptr_t)mbi.BaseAddress + i;
                    }
                }
            }
        }
    }

    CloseHandle(hProcess);
    return 0;
}

// Helper to enable SeDebugPrivilege
BOOL EnableDebugPrivilege() {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return FALSE;
    }

    LUID luid;
    if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        CloseHandle(hToken);
        return FALSE;
    }

    CloseHandle(hToken);
    return TRUE;
}


int main() {
    if (!EnableDebugPrivilege()) {
        std::cout << "Failed to enable SeDebugPrivilege. Please run as administrator." << std::endl;
    }

    const std::wstring processName = L"notepad.exe";
    DWORD processId = GetProcessIdByName(processName);

    if (processId == 0) {
        std::wcout << L"Process '" << processName << L"' not found. Please start it." << std::endl;
        return 1;
    }

    std::cout << "Found " << processName.c_str() << " with PID: " << processId << std::endl;

    // A common function prologue: push ebp; mov ebp, esp
    const char pattern[] = "\x55\x8B\xEC";
    const char mask[] = "xxx";

    std::cout << "Scanning for pattern..." << std::endl;

    uintptr_t address = PatternScan(processId, pattern, mask);

    if (address != 0) {
        std::cout << "Pattern found at address: 0x" << std::hex << address << std::endl;
    } else {
        std::cout << "Pattern not found." << std::endl;
    }

    return 0;
}
