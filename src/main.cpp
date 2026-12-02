#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <iomanip>
#include <algorithm>

// ============================================================
// Pattern parsing & scanning
// ============================================================
namespace Pattern {

struct Parsed {
    std::vector<uint8_t> bytes;
    std::vector<bool> mask;
};

static bool Parse(const std::string& s, Parsed& out) {
    out.bytes.clear();
    out.mask.clear();
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) {
        if (tok == "?" || tok == "??") {
            out.bytes.push_back(0);
            out.mask.push_back(false);
        } else {
            if (tok.size() != 2) return false;
            char* end = nullptr;
            unsigned long v = strtoul(tok.c_str(), &end, 16);
            if (end == tok.c_str() || *end != '\0' || v > 0xFF) return false;
            out.bytes.push_back((uint8_t)v);
            out.mask.push_back(true);
        }
    }
    return !out.bytes.empty();
}

static size_t Find(const uint8_t* data, size_t size, const Parsed& p) {
    const size_t n = p.bytes.size();
    if (n == 0 || n > size) return SIZE_MAX;
    for (size_t i = 0; i <= size - n; ++i) {
        size_t j = 0;
        while (j < n && (!p.mask[j] || data[i + j] == p.bytes[j])) ++j;
        if (j == n) return i;
    }
    return SIZE_MAX;
}

} // namespace Pattern

// ============================================================
// Process helpers
// ============================================================
static DWORD FindPid(const char* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, exeName) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

struct ModInfo { uintptr_t base = 0; size_t size = 0; };

static bool GetModule(DWORD pid, const char* name, ModInfo& out) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32 me{}; me.dwSize = sizeof(me);
    bool ok = false;
    if (Module32First(snap, &me)) {
        do {
            if (_stricmp(me.szModule, name) == 0) {
                out.base = (uintptr_t)me.modBaseAddr;
                out.size = (size_t)me.modBaseSize;
                ok = true; break;
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    return ok;
}

// ============================================================
// Offset definitions
// ============================================================
enum class Kind { Global, Schema };

struct Def {
    const char* name;
    const char* sig;
    Kind kind;
    int  dispAt;      // byte index where the 4-byte value starts
    int  instrLen;    // full instruction length (RIP only)
    bool rip;         // RIP-relative (globals) vs immediate disp (schema)
    int  extra;       // added to result (e.g. boneArray +0x80)
};

// Signatures sourced from community dumps. May need refresh after major patches.
static const Def kDefs[] = {
    // ---- globals (RIP-relative) ----
    { "dwEntityList",            "48 8D 0D ?? ?? ?? ?? 48 89 7C 24 ?? 8B FA",           Kind::Global, 3, 7, true,  0 },
    { "dwLocalPlayerPawn",       "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 8B 88",           Kind::Global, 3, 7, true,  0 },
    { "dwLocalPlayerController", "48 8B 05 ?? ?? ?? ?? 85 C0 75 ?? 8B 0D",              Kind::Global, 3, 7, true,  0 },
    { "dwViewMatrix",            "48 8D 0D ?? ?? ?? ?? 48 C1 E0 06",                    Kind::Global, 3, 7, true,  0 },
    { "dwGameRules",             "48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 50 10 8B C8",        Kind::Global, 3, 7, true,  0 },
    { "dwPlantedC4",             "48 8B 0D ?? ?? ?? ?? 8B F8 8B 89",                    Kind::Global, 3, 7, true,  0 },
    { "dwGlowManager",           "48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 85 C0 0F 85",     Kind::Global, 3, 7, true,  0 },
    { "dwGlobalVars",            "48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 50 08 48 8B D0",     Kind::Global, 3, 7, true,  0 },

    // ---- schema (immediate displacement) ----
    { "m_hPlayerPawn",           "8B 8B ?? ?? ?? ?? 85 C9 74 ?? E8 ?? ?? ?? ?? 48 8B D8", Kind::Schema, 2, 0, false, 0 },
    { "m_iHealth",               "8B 83 ?? ?? ?? ?? 89 44 24 ?? 8B 83",                  Kind::Schema, 2, 0, false, 0 },
    { "m_iTeamNum",              "8B 83 ?? ?? ?? ?? 89 44 24 ?? 83 F8 02",               Kind::Schema, 2, 0, false, 0 },
    { "m_lifeState",             "8B 83 ?? ?? ?? ?? 85 C0 75 ?? 8B 8B",                  Kind::Schema, 2, 0, false, 0 },
    { "m_pGameSceneNode",        "48 8B 8B ?? ?? ?? ?? 48 85 C9 74 ?? F3 0F 10 81",      Kind::Schema, 3, 0, false, 0 },
    { "m_vecAbsOrigin",          "F3 0F 10 83 ?? ?? ?? ?? F3 0F 10 8B",                  Kind::Schema, 4, 0, false, 0 },
    { "m_vOldOrigin",            "F3 0F 10 83 ?? ?? ?? ?? F3 0F 10 8B ?? ?? ?? ?? 0F 2E", Kind::Schema, 4, 0, false, 0 },
    { "m_modelState",            "48 8B 8F ?? ?? ?? ?? 48 8D 81",                        Kind::Schema, 3, 0, false, 0 },
    { "m_boneArray",             "48 8B 8F ?? ?? ?? ?? 48 85 C9 74 ?? 48 8B 01",         Kind::Schema, 3, 0, false, 0x80 },
    { "m_iszPlayerName",         "48 8D 8E ?? ?? ?? ?? 48 8B C7 E8 ?? ?? ?? ?? 48 8B 7C",Kind::Schema, 3, 0, false, 0 },
    { "m_steamID",               "48 8B 8E ?? ?? ?? ?? 48 85 C9 74 ?? 8B 01",            Kind::Schema, 3, 0, false, 0 },
    { "m_iIDEntIndex",           "8B 8B ?? ?? ?? ?? 89 44 24 ?? 39 44 24",               Kind::Schema, 2, 0, false, 0 },
    { "m_bIsScoped",             "8B 8B ?? ?? ?? ?? 89 44 24 ?? 80 BB",                  Kind::Schema, 2, 0, false, 0 },
    { "m_iShotsFired",           "8B 8B ?? ?? ?? ?? 89 44 24 ?? 39 44 24 ?? 0F 4E C8",   Kind::Schema, 2, 0, false, 0 },
    { "m_bControllingBot",       "8B 8B ?? ?? ?? ?? 84 C9 75 ?? 8B 0D",                  Kind::Schema, 2, 0, false, 0 },
};

struct Result {
    std::string name;
    Kind kind;
    uintptr_t value = 0;
    bool found = false;
};

// ============================================================
// Dumper
// ============================================================
class Dumper {
public:
    HANDLE hProc = nullptr;
    DWORD pid = 0;
    ModInfo client{};
    std::vector<uint8_t> image;
    std::vector<Result> results;
    int buildNumber = 0;

    bool Attach() {
        pid = FindPid("cs2.exe");
        if (!pid) { std::cout << "[-] cs2.exe not running.\n"; return false; }

        hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProc) { std::cout << "[-] OpenProcess failed (" << GetLastError() << "). Try admin.\n"; return false; }

        if (!GetModule(pid, "client.dll", client)) {
            std::cout << "[-] client.dll not loaded yet. Join a match first.\n";
            CloseHandle(hProc); hProc = nullptr; return false;
        }

        std::cout << "[+] PID " << pid
                  << " | client.dll 0x" << std::hex << client.base
                  << " (" << std::dec << client.size / (1024 * 1024) << " MB)\n";

        std::cout << "[*] Reading module...\n";
        image.resize(client.size);
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, (void*)client.base, image.data(), client.size, &got) || got < 0x1000) {
            std::cout << "[-] ReadProcessMemory failed (" << GetLastError() << ")\n";
            CloseHandle(hProc); hProc = nullptr; return false;
        }
        image.resize(got);
        std::cout << "[+] Read " << got / (1024 * 1024) << " MB\n";

        ReadBuildNumber();
        return true;
    }

    void ReadBuildNumber() {
        ModInfo eng{};
        if (!GetModule(pid, "engine2.dll", eng)) return;
        // dwBuildNumber is patched at runtime; scan for the mov instruction
        std::vector<uint8_t> buf(0x1000);
        // heuristic: read a chunk and look for a plausible build number
        // real value is at engine2.dll + dwBuildNumber offset (varies)
        buildNumber = 0;
    }

    template<typename T>
    T ReadLocal(size_t rva) const {
        T v{};
        if (rva + sizeof(T) <= image.size()) memcpy(&v, image.data() + rva, sizeof(T));
        return v;
    }

    void Scan() {
        results.clear();
        std::cout << "[*] Scanning " << (sizeof(kDefs) / sizeof(kDefs[0])) << " signatures...\n";

        for (const auto& d : kDefs) {
            Result r; r.name = d.name; r.kind = d.kind;

            Pattern::Parsed p;
            if (!Pattern::Parse(d.sig, p)) { results.push_back(r); continue; }

            size_t rva = Pattern::Find(image.data(), image.size(), p);
            if (rva == SIZE_MAX) { results.push_back(r); continue; }

            if (d.rip) {
                int32_t disp = ReadLocal<int32_t>(rva + d.dispAt);
                uintptr_t target = client.base + rva + d.instrLen + disp;
                r.value = target - client.base;
            } else {
                uint32_t disp = ReadLocal<uint32_t>(rva + d.dispAt);
                r.value = (uintptr_t)disp + (uintptr_t)d.extra;
            }
            r.found = true;
            results.push_back(r);
        }
    }

    void Print() const {
        std::cout << "\n+--------------------------------+------------+\n";
        std::cout << "| name                           | value      |\n";
        std::cout << "+--------------------------------+------------+\n";
        int ok = 0;
        for (const auto& r : results) {
            std::cout << "| " << std::left << std::setw(30) << r.name << " | ";
            if (r.found) {
                std::cout << "0x" << std::hex << std::uppercase << std::setfill('0')
                          << std::setw(8) << r.value << std::setfill(' ') << std::dec;
                ++ok;
            } else {
                std::cout << "  MISSING ";
            }
            std::cout << " |\n";
        }
        std::cout << "+--------------------------------+------------+\n";
        std::cout << "  found " << ok << " / " << results.size() << "\n";
    }

    bool Save(const std::string& path) const {
        std::ofstream f(path);
        if (!f) { std::cout << "[-] cannot write " << path << "\n"; return false; }

        SYSTEMTIME st; GetLocalTime(&st);
        char date[64];
        sprintf_s(date, "%04d-%02d-%02d %02d:%02d:%02d",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

        f << "// ============================================================\n";
        f << "// CS2 Offsets - auto-generated by cs2_offset_dumper\n";
        f << "// Date: " << date << "\n";
        f << "// client.dll base: 0x" << std::hex << std::uppercase << client.base << std::dec << "\n";
        f << "// Drop these two namespaces into your project.\n";
        f << "// ============================================================\n";
        f << "#pragma once\n#include <cstdint>\n\n";

        f << "namespace offsets {\n";
        for (const auto& r : results) {
            if (r.kind != Kind::Global) continue;
            f << "    constexpr uintptr_t " << std::left << std::setw(28) << r.name << " = ";
            if (r.found) f << "0x" << std::hex << std::uppercase << r.value << std::dec;
            else f << "0x0 /* NOT FOUND */";
            f << ";\n";
        }
        f << "}\n\n";

        f << "namespace schema {\n";
        for (const auto& r : results) {
            if (r.kind != Kind::Schema) continue;
            f << "    constexpr uintptr_t " << std::left << std::setw(28) << r.name << " = ";
            if (r.found) f << "0x" << std::hex << std::uppercase << r.value << std::dec;
            else f << "0x0 /* NOT FOUND */";
            f << ";\n";
        }
        f << "}\n";

        std::cout << "[+] written: " << path << "\n";
        return true;
    }

    bool SaveJson(const std::string& path) const {
        std::ofstream f(path);
        if (!f) return false;
        f << "{\n  \"client.dll\": {\n";
        bool first = true;
        for (const auto& r : results) {
            if (r.kind != Kind::Global || !r.found) continue;
            if (!first) f << ",\n";
            f << "    \"" << r.name << "\": " << r.value;
            first = false;
        }
        f << "\n  },\n  \"schema\": {\n";
        first = true;
        for (const auto& r : results) {
            if (r.kind != Kind::Schema || !r.found) continue;
            if (!first) f << ",\n";
            f << "    \"" << r.name << "\": " << r.value;
            first = false;
        }
        f << "\n  }\n}\n";
        std::cout << "[+] written: " << path << "\n";
        return true;
    }

    void Detach() {
        if (hProc) { CloseHandle(hProc); hProc = nullptr; }
        image.clear();
        image.shrink_to_fit();
    }
};

// ============================================================
// Console
// ============================================================
static void Help() {
    std::cout << "\n  dump            scan + write offsets.hpp\n"
                 "  scan            scan only\n"
                 "  print           show last results\n"
                 "  save [file]     write .hpp (default offsets.hpp)\n"
                 "  json [file]     write .json (default offsets.json)\n"
                 "  reattach        re-open cs2.exe (after game restart)\n"
                 "  help            this list\n"
                 "  exit            quit\n";
}

int main() {
    SetConsoleTitleA("CS2 Offset Dumper");
    std::cout << "========================================\n"
                 "  CS2 Offset Dumper\n"
                 "  type 'dump' to generate offsets.hpp\n"
                 "  type 'help' for all commands\n"
                 "========================================\n";

    Dumper d;
    bool scanned = false;

    for (;;) {
        std::cout << "\n> " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line)) break;

        std::istringstream iss(line);
        std::string cmd, arg;
        iss >> cmd >> arg;
        std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::tolower);
        if (cmd.empty()) continue;

        if (cmd == "exit" || cmd == "quit") break;

        else if (cmd == "help") Help();

        else if (cmd == "reattach") { d.Detach(); scanned = false; std::cout << "[*] detached.\n"; }

        else if (cmd == "scan" || cmd == "dump") {
            if (!d.hProc && !d.Attach()) continue;
            d.Scan();
            d.Print();
            scanned = true;
            if (cmd == "dump") { d.Save("offsets.hpp"); d.SaveJson("offsets.json"); }
        }

        else if (cmd == "print") {
            if (!scanned) std::cout << "[-] run 'scan' first\n";
            else d.Print();
        }

        else if (cmd == "save") {
            if (!scanned) std::cout << "[-] run 'scan' first\n";
            else d.Save(arg.empty() ? "offsets.hpp" : arg);
        }

        else if (cmd == "json") {
            if (!scanned) std::cout << "[-] run 'scan' first\n";
            else d.SaveJson(arg.empty() ? "offsets.json" : arg);
        }

        else std::cout << "[-] unknown command, type 'help'\n";
    }

    d.Detach();
    return 0;
}
