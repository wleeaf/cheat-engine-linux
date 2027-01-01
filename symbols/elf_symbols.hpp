#pragma once
/// ELF symbol resolver — parses .dynsym/.symtab from ELF files to resolve addresses to names.

#include "platform/process_api.hpp"
#include <string>
#include <vector>
#include <map>
#include <unordered_map>

namespace ce {

struct Symbol {
    std::string name;
    uintptr_t   address;    // Absolute address in process memory
    size_t      size;
    std::string module;     // Module short name (e.g., "libc.so.6")
};

class SymbolResolver {
public:
    SymbolResolver() = default;

    /// Load symbols for all modules of a process.
    void loadProcess(ProcessHandle& proc);

    /// Load symbols from a single ELF file mapped at baseAddr.
    void loadModule(const std::string& path, const std::string& moduleName, uintptr_t baseAddr);

    /// Add JIT code names from a perf map ("START SIZE name" per line), as
    /// written by HotSpot, CoreCLR, V8/Node and LuaJIT. loadProcess() reads
    /// the target's /tmp/perf-<pid>.map automatically.
    void loadPerfMap(const std::string& path);

    /// Clear all loaded symbols.
    void clear();

    /// Resolve an address to a symbol string like "libc.so!printf+0x12"
    std::string resolve(uintptr_t address) const;

    /// Resolve a symbol name to an address. Returns 0 if not found.
    uintptr_t lookup(const std::string& name) const;

    /// User-defined labels. These take priority over module symbols in
    /// resolve() (like Cheat Engine's user-defined symbols).
    void addUserSymbol(uintptr_t address, const std::string& name);
    void removeUserSymbol(uintptr_t address);          // with every name it has
    void removeUserSymbol(const std::string& name);    // one address can have several
    /// All user-defined labels (address -> name), for persistence/enumeration.
    const std::map<uintptr_t, std::string>& userSymbols() const { return userSymbols_; }

    /// Get all symbols (for listing).
    const std::vector<Symbol>& symbols() const { return symbols_; }

    /// Every loaded symbol whose name in its file is `raw`: a C name, or a
    /// mangled C++ name ("_ZN6Player12UpdateHealthEi") that symbols() lists
    /// demangled.
    std::vector<const Symbol*> symbolsByRawName(const std::string& raw) const;

    /// Number of loaded symbols.
    size_t count() const { return symbols_.size(); }

private:
    // followDebugLink: when a stripped binary (no .symtab) is found, look up its
    // separate debug file via build-id / .gnu_debuglink and load that too. Set
    // false when recursing into the debug file to avoid loops.
    void parseElfSymbols(const std::string& path, const std::string& moduleName,
                         uintptr_t baseAddr, bool followDebugLink = true);
    // ELFCLASS32 symbol tables, including verified separate debug files.
    // Only the .dynsym/.symtab population is
    // needed here (to resolve e.g. __libc_dlopen_mode in a 32-bit libc for
    // injection); the PLT/reloc import-naming pass stays 64-bit-only.
    void parseElf32Symbols(const std::string& path, const std::string& moduleName,
                           uintptr_t baseAddr, bool followDebugLink);
    // A PE image (Wine/Proton module) exposes its functions via the export table,
    // not an ELF symtab; load those as symbols so addresses in it symbolicate.
    void parsePeExports(const std::string& path, const std::string& moduleName,
                        uintptr_t baseAddr);

    std::vector<Symbol> symbols_;
    // Sorted by address for binary search in resolve()
    std::map<uintptr_t, size_t> addrIndex_; // address → index into symbols_
    std::unordered_map<std::string, uintptr_t> nameIndex_; // name → address
    // Raw name -> index into symbols_, for the symbols whose name was demangled.
    std::unordered_multimap<std::string, size_t> mangledIndex_;
    std::unordered_map<std::string, uintptr_t> userNameIndex_;
    std::map<uintptr_t, std::string> userSymbols_;         // user-defined labels
};

} // namespace ce
