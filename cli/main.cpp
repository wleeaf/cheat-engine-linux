/// cescan: Cheat Engine CLI for Linux
/// Usage: cescan <command> [args...]

#include "core/secure_exec.hpp"
#include "core/log.hpp"
#include <clocale>
#include "platform/linux/linux_process.hpp"
#include "platform/gdb_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "platform/linux/ceserver_server.hpp"
#include "scanner/memory_scanner.hpp"
#include "arch/disassembler.hpp"
#include "arch/assembler.hpp"
#include "core/autoasm.hpp"
#include "symbols/elf_symbols.hpp"
#include "scanner/pointer_scanner.hpp"
#include "debug/code_finder.hpp"
#include "debug/instruction_access.hpp"
#include "scripting/lua_engine.hpp"
#include "core/simple_address_list.hpp"
#include "core/types.hpp"   // ce::moduleOffsetString
#include "core/target_profile.hpp"
#include "core/target_capabilities.hpp"
#include "arch/target_arch.hpp"
#include "core/guest_view.hpp"
#include "core/value_codec.hpp"
#include "core/value_transform.hpp"
#include "core/value_io.hpp"
#include "core/expression.hpp"
#include "core/ns_attach.hpp"
#include "core/mcp_server.hpp"
#include <type_traits>
#include <utility>
#include "analysis/il2cpp_metadata.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/signature.hpp"
#include "analysis/code_analysis.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <sys/stat.h>
#include <cerrno>
#include <climits>
#include <cmath>
#include <string>
#include <csignal>
#include <ctime>
#include <vector>
#include <algorithm>
#include <getopt.h>
#include <unistd.h>

using namespace ce;
using namespace ce::os;

// ── Helpers ──

static void usage() {
    fprintf(stderr,
        "cescan: Cheat Engine CLI for Linux\n"
        "\n"
        "Usage: cescan <command> [args...]\n"
        "\n"
        "Commands:\n"
        "  list                          List all processes\n"
        "  gdb <host> <port> info|read|write|reg|disasm|scan [args] [--le|--be] [--width 4|8]\n"
        "                                Inspect a stopped GDB/QEMU target. read: addr size;\n"
        "                                write: addr hex-bytes; reg: name [hex-bytes];\n"
        "                                disasm: addr count; scan: addr size aob-pattern.\n"
        "  scan <pid> [options]          Scan process memory\n"
        "                                --byte-order auto|little|big --pointer-width 4|8 --from ADDR --to ADDR\n"
        "  read <pid> <addr> [size] [--type <t>] [--codec <c>] [--be]  Read memory: hex\n"
        "                                dump, or the interpreted value with --type (i32,\n"
        "                                float, pointer, string, ...); size caps a string\n"
        "                                read; --codec shows the decoded value; --be reads\n"
        "                                big-endian\n"
        "  write <pid> <addr> <val> [--type <t>] [--codec <c>] [--be] [--verify[-ms <n>]]\n"
        "        [--find-writer[-secs <s>]]  Write value to address (--codec writes the\n"
        "                                encoded form; --verify re-reads after n ms\n"
        "                                (default 200) to detect a protected/reverted\n"
        "                                value; --find-writer then finds what reverts it)\n"
        "  freeze <pid> <addr> <val> [--type <t>] [--codec <c>] [--be] [--interval <ms>]\n"
        "         [--count <n>] [--mode normal|floor|ceil]  Lock a value: re-write it until Ctrl-C\n"
        "                                (floor = never let it drop, ceil = never rise;\n"
        "                                 --codec locks an obfuscated value by its value;\n"
        "                                 a [pointer]+offset path is followed on every write)\n"
        "  watch <pid> <addr> [--access] [--regs] [--size <n>] [--duration <s>]\n"
        "        [--mode hw|sw|st]       Find what writes (or --access: reads+writes) an\n"
        "                                address: lists the instructions that touch it.\n"
        "                                Wine-safe by default (main-thread hardware watch);\n"
        "                                --regs dumps registers + the base-pointer for a\n"
        "                                pointer path\n"
        "  accessed <pid> <instruction> [--duration <s>]  List the addresses one\n"
        "                                instruction reads or writes, with hit counts\n"
        "                                (shared code: which objects it touches)\n"
        "  disasm <pid> <addr> [count] [--arch x86-32|x86-64|arm32|arm64]  Disassemble\n"
        "                                instructions (arch auto-detected from the target)\n"
        "  asm \"<instr>\" [--arch x86-32|x86-64|arm32|arm64]  Assemble to bytes (no target\n"
        "                                needed; default x86-64; newline-separate for several)\n"
        "        [--origin <address>]     Address where the assembled code will execute\n"
        "  autoasm <pid> <script.aa> [--disable-after <seconds>]  Execute Auto Assembler\n"
        "                                script, optionally restore it after a delay or Ctrl-C\n"
        "  modules <pid>                 List loaded modules\n"
        "  ceserver [--port <n>]         Serve local processes over the ceserver\n"
        "                                protocol on 127.0.0.1 (default port 52736)\n"
        "  symbols <pid> [name] [--all]  List symbols (ELF tables, debug files);\n"
        "                                a name substring lists every match\n"
        "  regions <pid>                 List memory regions\n"
        "  info <pid>                    Probe the target: arch, Wine/emulator/runtime,\n"
        "                                sandbox, already-traced, and what that limits\n"
        "  tree <pid>                    List a process and its descendants (a sandboxed\n"
        "                                / Electron app's tree), largest RSS first\n"
        "  guest-scan <pid> <value> [--type <t>] [--be] [--align <n>]\n"
        "                                Scan a recognized emulator's guest RAM for a\n"
        "                                value (--be byte-swaps for big-endian consoles)\n"
        "  guest-scan <pid> --unknown [--type <t>] [--be]\n"
        "                                Snapshot guest RAM for an unknown initial value\n"
        "  guest-scan <pid> [<value>] --next|--changed|--unchanged|--increased|--decreased\n"
        "                                Narrow the previous guest scan (--next needs a\n"
        "                                value; the comparisons do not)\n"
        "  guest-write <pid> <guest-addr> <value> [--type <t>] [--be]\n"
        "                                Write a value to a guest address (region/type\n"
        "                                reused from the last guest-scan)\n"
        "  lua <script.lua>|-e <code>|-  Run a Lua script (same API as the GUI console)\n"
        "  lua                           Interactive Lua REPL\n"
        "  mcp [--allow-writes]          Serve AI agents over MCP (stdin/stdout)\n"
        "  il2cpp <global-metadata.dat>|--pid <pid>  Browse a Unity IL2CPP game's classes,\n"
        "                                fields (with byte offsets) and method RVAs. --pid\n"
        "                                resolves a running game directly (auto-locates the\n"
        "                                metadata + GameAssembly, incl. Proton/Flatpak).\n"
        "                                [--class <substr>] [--fields] [--methods] [--object <class>]\n"
        "  signature <pid> <addr> [max]  Generate a unique AOB signature for a code address\n"
        "  pointerscan <pid> <addr> [depth] [max-offset]  Find pointer paths to an address\n"
        "  deref <pid> <module+offset> [off...]  Follow a pointer path (offsets in hex)\n"
        "  analyze <pid> <what> [...]    Static RE toolkit: strings, statics, caves [min],\n"
        "                                functions, xrefs <addr>, asm \"<insn>\"  [--module <name>]\n"
        "\n"
        "Scan options:\n"
        "  --type <type>     byte, i16, i32, i64, pointer, float, double, string, unicode, aob, binary, all, grouped, custom (default: i32)\n"
        "  --value <val>     Value to search for\n"
        "  --value2 <val>    Second value (for 'between')\n"
        "  --encoding <enc>  String encoding/codepage for --type string (e.g. UTF-8, ISO-8859-1, CP1252)\n"
        "  --value-size <n>  Custom value byte size (for --type custom, default: 4)\n"
        "                    grouped --value format: type:value@offset;type:value@offset\n"
        "                    custom --value must be a Lua chunk returning true/false\n"
        "  --compare <cmp>   exact, greater, less, between, changed,\n"
        "                    unchanged, increased, decreased, unknown, samefirst,\n"
        "                    increasedby, decreasedby (--value is the amount)\n"
        "  --previous <dir>  Previous scan result directory (for next scan)\n"
        "  --percent <pct>   Percentage threshold for next-scan compare\n"
        "  --percent2 <pct>  Upper bound for percentage 'between'\n"
        "  --rounding <mode> Float exact mode: exact, rounded, truncated, extreme\n"
        "  --tolerance <n>   Override tolerance for extreme float matching\n"
        "  --align <n>       Scan alignment (default: 4)\n"
        "  --codec <c>       Obfuscated value: search for the encoded form of --value.\n"
        "                    c = xor:0xKEY | add:N | rol:N | ror:N (exact integer scans).\n"
        "                    Pair with `write --codec` / `read --codec` to edit and verify.\n"
        "  --writable        Only scan writable memory (--no-writable for read-only)\n"
        "  --executable      Only scan executable memory (--no-executable to exclude code)\n"
        "\n"
        "Targets accept a PID or an unambiguous process name. Host addresses accept\n"
        "numbers, module+offset, symbols and [pointer]+offset expressions.\n"
        "Read/write/freeze support --encoding; write/freeze --terminate appends a NUL.\n"
        "Unsigned read types: u8, u16, u32, u64. freeze --count 0 runs until Ctrl-C.\n"
        "\n"
        "Write options:\n"
        "  --type <type>     byte, i16, i32, i64, pointer, float, double,\n"
        "                    string, unicode, aob (\"90 90 05\" hex bytes) (default: i32)\n"
    );
}

// Parse a non-negative decimal/hex integer token, validating the whole token
// and rejecting negatives, overflow, and trailing garbage. Bounds to [0, maxVal].
// Errors out (matching parseType/parseCompare idiom) so callers stay simple.
static unsigned long long parseUInt(const char* s, const char* what,
                                    unsigned long long maxVal) {
    if (!s || *s == '\0') {
        fprintf(stderr, "Missing %s argument\n", what);
        exit(1);
    }
    // strtoull silently negates a leading '-' into a huge value; reject it.
    const char* p = s;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p == '-') {
        fprintf(stderr, "Invalid %s '%s': must not be negative\n", what, s);
        exit(1);
    }
    errno = 0;
    char* end = nullptr;
    // 0x is hex, anything else decimal: a leading 0 is not octal ("010" is ten).
    const bool hex = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'));
    unsigned long long v = strtoull(s, &end, hex ? 16 : 10);
    if (end == s || *end != '\0') {
        fprintf(stderr, "Invalid %s '%s': not a number\n", what, s);
        exit(1);
    }
    if (errno == ERANGE || v > maxVal) {
        fprintf(stderr, "Invalid %s '%s': out of range (max %llu)\n", what, s, maxVal);
        exit(1);
    }
    return v;
}

// Parse a PID token: validate numeric and positive (PIDs are > 0).
static pid_t parsePid(const char* s) {
    if (s && *s && !std::all_of(s, s + std::strlen(s), [](unsigned char c) { return std::isdigit(c); })) {
        LinuxProcessEnumerator enumerator;
        std::vector<ProcessInfo> matches;
        for (auto& process : enumerator.list())
            if (process.name == s || std::filesystem::path(process.path).filename() == s) matches.push_back(process);
        if (matches.size() == 1) return matches.front().pid;
        if (matches.empty()) fprintf(stderr, "No process named '%s' was found\n", s);
        else {
            fprintf(stderr, "Process name '%s' is ambiguous; choose a PID:", s);
            for (const auto& process : matches) fprintf(stderr, " %d", process.pid);
            fprintf(stderr, "\n");
        }
        exit(1);
    }
    unsigned long long v = parseUInt(s, "pid", static_cast<unsigned long long>(INT_MAX));
    if (v == 0) { fprintf(stderr, "PID must be positive\n"); exit(1); }
    // Say so instead of printing an empty table and reporting success.
    const auto pid = static_cast<pid_t>(v);
    if (::kill(pid, 0) != 0 && errno == ESRCH) { fprintf(stderr, "No process with PID %d\n", pid); exit(1); }
    if (!ce::processOwnedByCaller(pid)) { fprintf(stderr, "Process %d belongs to another user; only root can open it\n", pid); exit(1); }
    return pid;
}

static uintptr_t parseAddress(const char* target, const char* expression) {
    // 0x is hex and plain digits decimal, as cescan always took them; a leading
    // 0 is the zero-padded hex these listings print, never octal. Anything else
    // goes to the GUI's expression syntax.
    errno = 0; char* end = nullptr;
    const bool prefixed = expression[0] == '0' && (expression[1] == 'x' || expression[1] == 'X');
    const bool zeroPadded = expression[0] == '0' && expression[1] != '\0' && !prefixed;
    unsigned long long numeric = std::strtoull(expression, &end, prefixed || zeroPadded ? 16 : 10);
    if (end != expression && *end == 0 && *expression != '-' && errno != ERANGE && numeric <= UINTPTR_MAX)
        return static_cast<uintptr_t>(numeric);
    LinuxProcessHandle process(parsePid(target));
    if (auto address = ExpressionParser(&process).parse(expression)) return *address;
    SymbolResolver resolver; resolver.loadProcess(process);
    if (auto address = ExpressionParser(&process, &resolver).parse(expression)) return *address;
    fprintf(stderr, "Cannot resolve address '%s'; use a number, module+offset, symbol, or [pointer]+offset\n", expression);
    exit(1);
}

static ValueType parseType(const char* s) {
    if (auto type = ce::parseValueType(s)) return *type;
    fprintf(stderr, "Unknown type: %s\n", s); exit(1);
}

static ScanCompare parseCompare(const char* s) {
    if (!strcmp(s, "exact"))     return ScanCompare::Exact;
    if (!strcmp(s, "greater"))   return ScanCompare::Greater;
    if (!strcmp(s, "less"))      return ScanCompare::Less;
    if (!strcmp(s, "between"))   return ScanCompare::Between;
    if (!strcmp(s, "changed"))   return ScanCompare::Changed;
    if (!strcmp(s, "unchanged")) return ScanCompare::Unchanged;
    if (!strcmp(s, "increased")) return ScanCompare::Increased;
    if (!strcmp(s, "decreased")) return ScanCompare::Decreased;
    if (!strcmp(s, "increasedby") || !strcmp(s, "increased-by")) return ScanCompare::IncreasedBy;
    if (!strcmp(s, "decreasedby") || !strcmp(s, "decreased-by")) return ScanCompare::DecreasedBy;
    if (!strcmp(s, "unknown"))   return ScanCompare::Unknown;
    if (!strcmp(s, "samefirst") || !strcmp(s, "same-as-first") || !strcmp(s, "sameasfirst"))
        return ScanCompare::SameAsFirst;
    fprintf(stderr, "Unknown compare: %s\n", s);
    exit(1);
}

static int parseRounding(const char* s) {
    if (!strcmp(s, "exact")) return 0;
    if (!strcmp(s, "rounded")) return 1;
    if (!strcmp(s, "truncated")) return 2;
    if (!strcmp(s, "extreme")) return 3;
    return -1;
}

static size_t typeSize(ValueType vt) {
    switch (vt) {
        case ValueType::Byte:   return 1;
        case ValueType::Int16:  return 2;
        case ValueType::Int32:  return 4;
        case ValueType::Int64:  return 8;
        case ValueType::Pointer: return sizeof(uintptr_t);
        case ValueType::Float:  return 4;
        case ValueType::Double: return 8;
        default: return 4;
    }
}

// ── Commands ──

static int cmd_list() {
    LinuxProcessEnumerator enumerator;
    auto procs = enumerator.list();
    printf("%-8s  %s\n", "PID", "NAME");
    for (auto& p : procs)
        printf("%-8d  %s\n", p.pid, p.name.c_str());
    printf("\n%zu processes\n", procs.size());
    return 0;
}

static int cmd_regions(pid_t pid) {
    LinuxProcessHandle proc(pid);
    auto regions = proc.queryRegions();
    printf("%-18s  %-18s  %10s  %-4s  %s\n", "START", "END", "SIZE", "PERM", "PATH");
    size_t totalReadable = 0;
    for (auto& r : regions) {
        char perms[4] = "---";
        if (r.protection & MemProt::Read)  perms[0] = 'r';
        if (r.protection & MemProt::Write) perms[1] = 'w';
        if (r.protection & MemProt::Exec)  perms[2] = 'x';
        printf("%018lx  %018lx  %10zu  %s   %s\n",
            r.base, r.base + r.size, r.size, perms, r.path.c_str());
        if (r.protection & MemProt::Read) totalReadable += r.size;
    }
    printf("\n%zu regions, %zu bytes (%.1f MB) readable\n",
        regions.size(), totalReadable, totalReadable / 1048576.0);
    return 0;
}

static int cmd_modules(pid_t pid) {
    LinuxProcessHandle proc(pid);
    auto mods = proc.modules();
    printf("%-18s  %10s  %s\n", "BASE", "SIZE", "NAME");
    for (auto& m : mods)
        printf("%018lx  %10zu  %s\n", m.base, m.size, m.name.c_str());
    printf("\n%zu modules\n", mods.size());
    return 0;
}

static int cmd_read(pid_t pid, uintptr_t addr, size_t size, const char* typeStr = nullptr,
                    ce::ValueCodec codec = {}, bool bigEndian = false, const std::string& encoding = "UTF-8", std::optional<ByteOrder> byteOrder = std::nullopt) {
    LinuxProcessHandle proc(pid);

    if (typeStr) {
        ValueIoOptions options;
        options.size = size; options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.encoding = encoding;
        options.isSigned = !(std::tolower(static_cast<unsigned char>(typeStr[0])) == 'u' && typeStr[1] >= '0' && typeStr[1] <= '9');
        auto value = readTypedValue(proc, addr, parseType(typeStr), options);
        if (!value) { fprintf(stderr, "Read failed: %s\n", value.error().c_str()); return 1; }
        printf("0x%lx: %s\n", addr, value->c_str());
        return 0;
    }

    std::vector<uint8_t> buf(size);
    auto r = proc.read(addr, buf.data(), size);
    if (!r) {
        fprintf(stderr, "Read failed: %s\n", r.error().message().c_str());
        return 1;
    }
    size_t n = *r;
    for (size_t i = 0; i < n; i += 16) {
        printf("%018lx  ", addr + i);
        for (size_t j = 0; j < 16 && i + j < n; ++j)
            printf("%02x ", buf[i + j]);
        for (size_t j = n - i; j < 16; ++j)
            printf("   ");
        printf(" ");
        for (size_t j = 0; j < 16 && i + j < n; ++j) {
            uint8_t c = buf[i + j];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }
        printf("\n");
    }
    return 0;
}

// Forward declaration: write --find-writer chains into find-what-writes after the write.
static int cmd_watch(pid_t pid, uintptr_t addr, bool writesOnly, int watchSize,
                     int durationSec, int modeOverride, bool showRegs = false);

static int cmd_write(pid_t pid, uintptr_t addr, const char* valStr, ValueType vt,
                     ce::ValueCodec codec = {}, int verifyMs = 0, int findWriterSecs = 0,
                     bool bigEndian = false, bool terminate = false, const std::string& encoding = "UTF-8", std::optional<ByteOrder> byteOrder = std::nullopt) {
    LinuxProcessHandle proc(pid);

    ValueIoOptions options;
    options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.terminate = terminate; options.encoding = encoding;
    options.pointerWidth = proc.pointerWidth();
    auto targetOptions = valueOptionsForTarget(proc, addr, vt, options);
    if (!targetOptions) { fprintf(stderr, "Value format: %s\n", targetOptions.error().c_str()); return 1; }
    options = *targetOptions;
    auto bytes = encodeTypedValue(vt, valStr, options);
    if (!bytes) { fprintf(stderr, "Write failed: %s\n", bytes.error().c_str()); return 1; }
    if (findWriterSecs > 0 && bytes->size() != 1 && bytes->size() != 2 && bytes->size() != 4 && bytes->size() != 8) {
        fprintf(stderr, "find-writer needs a 1, 2, 4, or 8-byte value; watch a byte within this value instead\n"); return 1;
    }
    auto written = writeTypedValue(proc, addr, vt, valStr, options);
    if (!written) { fprintf(stderr, "Write failed: %s\n", written.error().c_str()); return 1; }
    printf("Wrote %zu bytes to 0x%lx\n", *written, addr);
    bool changed = false;
    if (verifyMs > 0) {
        const struct timespec delay{verifyMs / 1000, static_cast<long>(verifyMs % 1000) * 1000000L};
        nanosleep(&delay, nullptr);
        std::vector<uint8_t> current(bytes->size());
        auto read = proc.read(addr, current.data(), current.size());
        if (!read || *read != current.size()) { fprintf(stderr, "verify: incomplete memory read\n"); return 1; }
        if (current == *bytes) printf("verify: value held after %d ms\n", verifyMs);
        else { changed = true; printf("verify: value changed after %d ms\n", verifyMs); }
    }
    if (findWriterSecs > 0) {
        const int watched = cmd_watch(pid, addr, true, static_cast<int>(bytes->size()), findWriterSecs, 0);
        return changed ? 1 : watched;   // a reverted value stays a failure
    }
    return changed ? 1 : 0;
}

static volatile sig_atomic_t g_freezeStop = 0;
static void onFreezeSignal(int) { g_freezeStop = 1; }

// Ends a long-running command cleanly, so its cleanup (a breakpoint taken out
// of the game's code, a page guard lifted, enabled scripts disabled) runs
// before cescan exits. A closed terminal or dropped ssh session (SIGHUP) and
// Ctrl-\ (SIGQUIT) must do that too, not only Ctrl-C and SIGTERM.
static constexpr int kStopSignals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
static void catchStopSignals() {
    g_freezeStop = 0;
    for (int sig : kStopSignals) signal(sig, onFreezeSignal);
}

// An ostream target that writes straight to a file descriptor: pipes, sockets
// and files alike.
class FdOutputBuffer : public std::streambuf {
public:
    explicit FdOutputBuffer(int fd) : fd_(fd) {}

protected:
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const char ch = traits_type::to_char_type(c);
        return writeAll(&ch, 1) ? c : traits_type::eof();
    }
    std::streamsize xsputn(const char* data, std::streamsize size) override { return writeAll(data, size) ? size : 0; }

private:
    bool writeAll(const char* data, std::streamsize size) {
        while (size > 0) {
            const ssize_t written = ::write(fd_, data, static_cast<size_t>(size));
            if (written < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            data += written;
            size -= written;
        }
        return true;
    }
    int fd_;
};

// Continuously re-write a value so the game cannot change it (CE's freeze/lock).
// --mode floor/ceil use the directional FreezeMode logic; --codec locks an obfuscated
// value by its logical value. Runs until SIGINT/SIGTERM.
static int cmd_freeze(pid_t pid, uintptr_t addr, const char* valStr, ValueType vt,
                      ce::ValueCodec codec, unsigned intervalMs, ce::FreezeMode mode,
                      bool bigEndian = false, size_t maxCycles = 0, bool terminate = false, const std::string& encoding = "UTF-8", bool isSigned = true, std::optional<ByteOrder> byteOrder = std::nullopt,
                      const char* expression = nullptr) {
    LinuxProcessHandle proc(pid);
    // A pointer path ([[game+0x10]+8]) is followed again before every write, so
    // the freeze keeps up when the game moves the value, as a table record does.
    std::unique_ptr<SymbolResolver> resolver;
    const bool followPointer = expression && std::strchr(expression, '[');
    if (followPointer) { resolver = std::make_unique<SymbolResolver>(); resolver->loadProcess(proc); }
    if (codec.active() && (vt == ValueType::Float || vt == ValueType::Double)) {
        fprintf(stderr, "freeze: --codec applies to integer types only\n"); return 1;
    }
    ValueIoOptions options; options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.terminate = terminate; options.encoding = encoding;
    options.pointerWidth = proc.pointerWidth(); options.isSigned = isSigned;
    auto targetOptions = valueOptionsForTarget(proc, addr, vt, options);
    if (!targetOptions) { fprintf(stderr, "Value format: %s\n", targetOptions.error().c_str()); return 1; }
    options = *targetOptions;
    auto bytes = encodeTypedValue(vt, valStr, options);
    if (!bytes) { fprintf(stderr, "freeze: %s\n", bytes.error().c_str()); return 1; }
    if (mode != FreezeMode::Normal && !scalarWidth(vt)) {
        fprintf(stderr, "freeze: floor and ceil compare numbers; use --mode normal for strings and byte arrays\n"); return 1;
    }

    g_freezeStop = 0;
    catchStopSignals();
    const char* modeStr = mode==ce::FreezeMode::NeverDecrease ? " (floor)"
                        : mode==ce::FreezeMode::NeverIncrease ? " (ceiling)" : "";
    if (followPointer)
        printf("Freezing %s (now 0x%lx) = %s%s%s every %u ms, following the pointer. Ctrl-C to stop.\n", expression, addr,
               valStr, codec.active() ? " [encoded]" : "", modeStr, intervalMs);
    else
        printf("Freezing 0x%lx = %s%s%s every %u ms. Ctrl-C to stop.\n", addr, valStr,
               codec.active() ? " [encoded]" : "", modeStr, intervalMs);
    fflush(stdout);

    unsigned long long writes=0, misses=0; size_t cycles = 0;
    const struct timespec ts{ intervalMs/1000, (long)(intervalMs%1000)*1000000L };
    while (!g_freezeStop && (!maxCycles || cycles < maxCycles)) {
        ++cycles;
        // Writes to a process that is gone only fail: with no cycle limit the
        // loop would spin forever and a script waiting on it would hang.
        if (::kill(proc.pid(), 0) != 0 && errno == ESRCH) {
            printf("\nThe target exited after %llu write(s).\n", writes);
            return 1;
        }
        if (followPointer) {
            auto resolved = ExpressionParser(&proc, resolver.get()).parse(expression);
            if (!resolved) { ++misses; if (maxCycles && cycles >= maxCycles) break; nanosleep(&ts, nullptr); continue; }
            addr = *resolved;
        }
        bool doWrite = true;
        if (mode != ce::FreezeMode::Normal) {
            auto comparison = compareTypedValue(proc, addr, vt, valStr, options);
            if (comparison) doWrite = mode == FreezeMode::NeverDecrease ? *comparison < 0 : *comparison > 0;
            else { ++misses; doWrite = false; }
        }
        if (doWrite) { auto wr = proc.write(addr, bytes->data(), bytes->size()); if (wr && *wr == bytes->size()) ++writes; else ++misses; }
        if (maxCycles && cycles >= maxCycles) break;
        nanosleep(&ts, nullptr);
    }
    printf("\nStopped: %llu write(s)%s.\n", writes,
           misses ? (" (" + std::to_string(misses) + " miss(es))").c_str() : "");
    return misses ? 1 : 0;
}

// Dump the general-purpose registers captured at a writer instruction and, for a
// pointer path, flag any register that holds the target address or a base such that
// target == [reg + offset] (the struct base you would pointer-scan for).
static void dumpWriterRegs(const CpuContext& c, uintptr_t target) {
    struct Reg { std::string n; uint64_t v; };
    std::vector<Reg> gp;
    if (c.hasArmRegisters()) {
        // An ARM stop has no x86 registers: those fields are all zero.
        const int count = c.architecture == CpuArchitecture::Arm64 ? 31 : 13;
        for (int i = 0; i < count; ++i)
            gp.push_back({(c.architecture == CpuArchitecture::Arm64 ? "x" : "r") + std::to_string(i), c.x[i]});
        gp.push_back({"sp", c.sp});
    } else {
        gp = {{"rax",c.rax},{"rbx",c.rbx},{"rcx",c.rcx},{"rdx",c.rdx},
              {"rsi",c.rsi},{"rdi",c.rdi},{"rbp",c.rbp},{"rsp",c.rsp},
              {"r8", c.r8}, {"r9", c.r9}, {"r10",c.r10},{"r11",c.r11},
              {"r12",c.r12},{"r13",c.r13},{"r14",c.r14},{"r15",c.r15}};
    }
    for (size_t i = 0; i < gp.size(); ++i) {
        printf("    %-3s=%016llx%s", gp[i].n.c_str(), (unsigned long long)gp[i].v,
               (i % 4) == 3 || i + 1 == gp.size() ? "\n" : "  ");
    }
    for (const auto& r : gp) {
        if (r.v == target)
            printf("    -> %s holds the target address (a direct pointer to it)\n", r.n.c_str());
        else if (r.v < target && target - r.v <= 0x1000)
            printf("    -> target = [%s + 0x%llx]  (candidate base for a pointer path)\n",
                   r.n.c_str(), (unsigned long long)(target - r.v));
    }
}

// Find what writes/accesses an address (CE's headline feature), exposed for scripting.
// modeOverride: 0=auto (single-thread hardware on Wine, all-thread hardware natively),
// 1=hw all-thread, 2=software page-guard, 3=single-thread hardware.
static int cmd_watch(pid_t pid, uintptr_t addr, bool writesOnly, int watchSize,
                     int durationSec, int modeOverride, bool showRegs) {
    LinuxProcessHandle proc(pid);
    LinuxDebugger dbg;
    CodeFinder finder;

    // Wine-safe backend selection, mirroring the GUI: never seize a Wine game's whole
    // thread group or use the software page-guard (both freeze it); watch a hardware
    // debug register on the main thread only.
    ce::TargetProfile prof = ce::probeTarget(pid);
    bool software = false, singleThread = prof.wine;
    if      (modeOverride == 1) { software = false; singleThread = false; }
    else if (modeOverride == 2) { software = true;  singleThread = false; }
    else if (modeOverride == 3) { software = false; singleThread = true;  }

    const char* backend = software ? "software page-guard"
                        : singleThread ? "single-thread hardware (Wine-safe)" : "hardware";
    printf("Watching 0x%lx for %s via %s watchpoint (size %d) for up to %ds. Ctrl-C to stop.\n",
           addr, writesOnly ? "writes" : "accesses", backend, watchSize, durationSec);

    if (!finder.start(proc, dbg, addr, writesOnly, watchSize, software, singleThread)) {
        auto error = finder.lastError();
        fprintf(stderr, "watch: could not arm the watchpoint: %s\n",
                ce::targetOperationError(proc, software ? ce::TargetFeature::SoftwareWatchpoint
                                                        : ce::TargetFeature::HardwareWatchpoint, error).c_str());
        if (error == std::errc::operation_not_permitted)
            fprintf(stderr, "watch: ptrace needs cap_sys_ptrace or a permissive kernel.yama.ptrace_scope\n");
        return 1;
    }

    g_freezeStop = 0;   // reuse the interrupt flag
    catchStopSignals();
    const struct timespec tick{0, 200 * 1000000L};   // 200 ms
    // The monitor ends on an error or when the target exits: stop waiting then,
    // and say why rather than report a quiet watch.
    for (long long i = 0; i < 5LL * durationSec && !g_freezeStop && finder.running(); ++i) nanosleep(&tick, nullptr);
    finder.stop();
    const auto failure = finder.lastError();
    if (failure) fprintf(stderr, "watch: monitoring ended early: %s\n", failure.message().c_str());

    auto results = finder.results();
    if (results.empty()) {
        if (failure) return 1;
        printf("No %s to 0x%lx observed in %ds.%s\n", writesOnly ? "writes" : "accesses",
               addr, durationSec,
               prof.wine ? " (Wine: only the main thread was watched; if the value is "
                           "written by a background thread, that write is not caught.)" : "");
        return 0;
    }

    // Symbolicate each writer instruction (symbol, else module+offset), like disasm.
    SymbolResolver resolver; resolver.loadProcess(proc);
    auto modules = proc.modules();
    printf("\n%zu instruction(s) %s 0x%lx (most hits first):\n", results.size(),
           writesOnly ? "wrote" : "accessed", addr);
    for (auto& r : results) {
        // For a hardware trap (after the store), recover the exact store from the trap
        // rip; the software page-guard already stops on the faulting instruction.
        uintptr_t insAddr = r.instructionAddress;
        std::string insText = r.instructionText;
        const bool x86 = r.firstContext.architecture == ce::CpuArchitecture::X86_64 ||
                         r.firstContext.architecture == ce::CpuArchitecture::X86_32;
        if (!software && x86) {
            auto rec = ce::recoverStoreInstruction(proc, resolver, r.firstContext.instructionPointer(),
                                                   r.firstContext.architecture == ce::CpuArchitecture::X86_64);
            if (rec.ok) { insAddr = rec.address; insText = rec.text; }
        }
        std::string loc = resolver.resolve(insAddr);
        if (loc.empty()) loc = ce::moduleOffsetString(modules, insAddr);
        printf("  %6llu x  0x%lx  %s%s%s\n", static_cast<unsigned long long>(r.hitCount), (unsigned long)insAddr,
               insText.c_str(), loc.empty() ? "" : "   ; ", loc.c_str());
        if (showRegs) dumpWriterRegs(r.firstContext, addr);
    }
    return failure ? 1 : 0;
}

// Find out what addresses this instruction accesses: break on it each time it
// runs and tally the address its memory operand resolves to.
static int cmd_accessed(pid_t pid, uintptr_t instruction, int durationSec) {
    LinuxProcessHandle proc(pid);
    printf("Watching the instruction at 0x%lx for %ds. Ctrl-C to stop.\n", (unsigned long)instruction, durationSec);
    fflush(stdout);
    // Ctrl-C ends the watch, and the breakpoint comes out of the game's code
    // before cescan exits: left behind it would kill the game the next time
    // the instruction runs.
    g_freezeStop = 0;
    catchStopSignals();
    auto accesses = ce::findInstructionAccesses(proc, instruction, 1 << 20, durationSec * 1000,
                                                [] { return g_freezeStop != 0; });
    if (accesses.empty()) {
        printf("No accesses observed: the instruction did not run, has no memory operand, or could not be traced.\n");
        return 1;
    }
    const auto modules = proc.modules();
    printf("\n%zu address(es) accessed (most hits first):\n", accesses.size());
    for (const auto& access : accesses) {
        std::string loc = ce::moduleOffsetString(modules, access.address);
        printf("  %6d x  0x%lx%s%s\n", access.hitCount, (unsigned long)access.address,
               loc.empty() ? "" : "   ; ", loc.c_str());
    }
    return 0;
}

// Absolute target of a DIRECT branch ("jmp 0x401234"); 0 for register/indirect
// operands ("call rax", "jmp qword ptr [0x...]"). Mirrors the GUI's parseImmediate.
static uintptr_t branchImmTarget(const std::string& operands) {
    if (operands.find('[') != std::string::npos) return 0;
    auto pos = operands.find("0x");
    if (pos == std::string::npos) return 0;
    try { return (uintptr_t)std::stoull(operands.substr(pos + 2), nullptr, 16); }
    catch (...) { return 0; }
}

// Pick the disassembler arch for a target: the ELF/probe architecture, refined by the
// process bitness for x86. WoW64 (64-bit host running 32-bit code) and other ambiguous
// cases are handled by the `--arch` override at the call site.
static std::expected<Arch, std::string> autoDisasmArch(pid_t pid, uintptr_t address) {
    LinuxProcessHandle proc(pid);
    return ce::disassemblerArchFor(proc, address);
}

static const char* archName(Arch a) {
    switch (a) { case Arch::X86_32: return "x86-32"; case Arch::X86_64: return "x86-64";
                 case Arch::ARM32: return "arm32"; case Arch::ARM64: return "arm64";
                 case Arch::ARMThumb: return "thumb";
                 case Arch::ARM32_BE: return "arm32-be";
                 case Arch::ARMThumb_BE: return "thumb-be";
                 case Arch::RISCV32: return "riscv32"; case Arch::RISCV64: return "riscv64";
                 case Arch::PPC64: return "ppc64le"; case Arch::PPC64_BE: return "ppc64";
                 case Arch::S390X: return "s390x"; case Arch::MIPS64: return "mips64el"; case Arch::MIPS64_BE: return "mips64"; }
    return "?";
}

static std::optional<Arch> parseArch(const std::string& s) {
    if (s == "x86" || s == "x86-32" || s == "i386" || s == "32") return Arch::X86_32;
    if (s == "x64" || s == "x86-64" || s == "amd64" || s == "64") return Arch::X86_64;
    if (s == "arm" || s == "arm32") return Arch::ARM32;
    if (s == "arm64" || s == "aarch64") return Arch::ARM64;
    if (s == "thumb") return Arch::ARMThumb;
    if (s == "arm32-be") return Arch::ARM32_BE;
    if (s == "thumb-be") return Arch::ARMThumb_BE;
    if (s == "riscv32" || s == "rv32") return Arch::RISCV32;
    if (s == "riscv64" || s == "rv64") return Arch::RISCV64;
    if (s == "ppc64le") return Arch::PPC64;
    if (s == "ppc64") return Arch::PPC64_BE;
    if (s == "s390x") return Arch::S390X;
    if (s == "mips64el") return Arch::MIPS64;
    if (s == "mips64") return Arch::MIPS64_BE;
    return std::nullopt;
}

static int cmd_disasm(pid_t pid, uintptr_t addr, size_t count, Arch arch) {
    LinuxProcessHandle proc(pid);

    // Load symbols for annotation
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    auto modules = proc.modules();   // for module+offset fallback on unnamed targets

    std::vector<uint8_t> buf(count * 15);
    auto r = proc.read(addr, buf.data(), buf.size());
    if (!r) {
        fprintf(stderr, "Read failed: %s\n", r.error().message().c_str());
        return 1;
    }

    fprintf(stderr, "# arch: %s\n", archName(arch));
    Disassembler dis(arch);
    auto insns = dis.disassemble(addr, {buf.data(), *r}, count);
    for (auto& i : insns) {
        // Resolve the instruction address itself
        auto addrSym = resolver.resolve(i.address);
        if (!addrSym.empty())
            printf("  ; %s\n", addrSym.c_str());
        // Annotate a direct call/jmp target with its symbol, or its module+offset
        // when unnamed (stripped binary), matching the GUI disassembler.
        std::string anno;
        const bool branch = i.mnemonic == "call" || i.mnemonic == "jmp" ||
                            (!i.mnemonic.empty() && i.mnemonic[0] == 'j');
        if (branch) {
            if (uintptr_t target = branchImmTarget(i.operands)) {
                auto sym = resolver.resolve(target);
                if (!sym.empty()) anno = "  ; " + sym;
                else if (i.mnemonic == "call" || i.mnemonic == "jmp") {
                    auto mo = ce::moduleOffsetString(modules, target);
                    if (!mo.empty()) anno = "  ; " + mo;
                }
            }
        }
        // RIP-relative data reference (mov/lea/cmp [rip+x], ...): the operand
        // already shows the absolute effective address; annotate what lives there
        // (symbol, else module+offset), like the GUI's data-ref annotation.
        if (anno.empty() && i.ripTarget) {
            auto sym = resolver.resolve(i.ripTarget);
            if (!sym.empty()) anno = "  ; -> " + sym;
            else if (auto mo = ce::moduleOffsetString(modules, i.ripTarget); !mo.empty())
                anno = "  ; -> " + mo;
        }
        printf("%s%s\n", i.toString().c_str(), anno.c_str());
    }
    printf("\n%zu instructions\n", insns.size());
    return 0;
}

// Standalone inline assembler: assemble one or more instructions (newline-separated) to
// bytes, for any supported arch. No target needed -- useful for crafting AA patches /
// signatures.
static int cmd_asm(const char* code, Arch arch, uintptr_t origin) {
    const auto aa = ce::assemblerArchFor(arch);
    if (!aa) { fprintf(stderr, "asm (%s): %s\n", archName(arch), aa.error().c_str()); return 1; }
    try {
        Assembler as(*aa);   // throws if this Keystone build lacks the arch
        auto r = as.assemble(code, origin);
        if (!r) { fprintf(stderr, "asm (%s): %s\n", archName(arch), r.error().c_str()); return 1; }
        for (size_t i = 0; i < r->size(); ++i) printf("%02x%s", (*r)[i], i + 1 < r->size() ? " " : "");
        printf("\n");
        fprintf(stderr, "# %zu bytes (%s)\n", r->size(), archName(arch));
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "asm (%s): %s (this Keystone build may lack %s support)\n",
                archName(arch), e.what(), archName(arch));
        return 1;
    }
}

// A process's identity across PID reuse: its start time (/proc/<pid>/stat field 22).
static std::string processIdentity(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string text((std::istreambuf_iterator<char>(stat)), {});
    const auto close = text.rfind(')');
    if (close == std::string::npos) return std::to_string(pid);
    std::istringstream fields(text.substr(close + 2));
    std::string field;
    for (int i = 3; i <= 22 && fields >> field; ++i) {}
    return std::to_string(pid) + ":" + field;
}

// Saved next to a scan's results: what they hold and from which process, so a
// later --previous cannot compare float bits as integers or another game's.
static void writeScanMeta(const std::filesystem::path& dir, ValueType type, pid_t pid) {
    std::ofstream meta(dir / "cescan.meta");
    meta << "type=" << static_cast<int>(type) << "\nprocess=" << processIdentity(pid) << "\n";
}

static std::optional<std::pair<int, std::string>> readScanMeta(const std::filesystem::path& dir) {
    std::ifstream meta(dir / "cescan.meta");
    if (!meta) return std::nullopt;
    int type = -1; std::string process;
    for (std::string line; std::getline(meta, line);) {
        if (line.rfind("type=", 0) == 0) type = std::atoi(line.c_str() + 5);
        else if (line.rfind("process=", 0) == 0) process = line.substr(8);
    }
    if (type < 0) return std::nullopt;
    return std::pair{type, process};
}

static int cmd_scan(pid_t pid, int argc, char** argv) {
    ScanConfig config;
    config.valueType = ValueType::Int32;
    config.compareType = ScanCompare::Exact;
    config.alignment = 4;
    const char* previousDir = nullptr;
    const char* valueStr = nullptr;
    const char* value2Str = nullptr;
    const char* percentStr = nullptr;
    const char* percent2Str = nullptr;
    const char* roundingStr = nullptr;
    const char* toleranceStr = nullptr;
    const char* valueSizeStr = nullptr;
    const char* encodingStr = nullptr;
    bool typeGiven = false;
    ce::ValueCodec codec;

    static struct option long_opts[] = {
        {"codec",    required_argument, nullptr, 1003},
        {"byte-order", required_argument, nullptr, 1004},
        {"pointer-width", required_argument, nullptr, 1005},
        {"from", required_argument, nullptr, 1006},
        {"to", required_argument, nullptr, 1007},
        {"type",     required_argument, nullptr, 't'},
        {"value",    required_argument, nullptr, 'v'},
        {"value2",   required_argument, nullptr, '2'},
        {"encoding", required_argument, nullptr, 'e'},
        {"value-size", required_argument, nullptr, 's'},
        {"compare",  required_argument, nullptr, 'c'},
        {"previous", required_argument, nullptr, 'p'},
        {"percent",  required_argument, nullptr, 'P'},
        {"percent2", required_argument, nullptr, 'q'},
        {"rounding", required_argument, nullptr, 'r'},
        {"tolerance", required_argument, nullptr, 'T'},
        {"align",    required_argument, nullptr, 'a'},
        {"writable", no_argument,       nullptr, 'w'},
        {"executable",    no_argument,  nullptr, 'x'},
        {"no-writable",   no_argument,  nullptr, 1001},
        {"no-executable", no_argument,  nullptr, 1002},
        {nullptr, 0, nullptr, 0}
    };

    optind = 1; // reset getopt
    int opt;
    while ((opt = getopt_long(argc, argv, "t:v:2:e:s:c:p:P:q:r:T:a:wx", long_opts, nullptr)) != -1) {
        switch (opt) {
            case 1004:
                if (!std::strcmp(optarg,"auto")) config.byteOrder=ByteOrder::Unknown;
                else if (!std::strcmp(optarg,"little")) config.byteOrder=ByteOrder::Little;
                else if (!std::strcmp(optarg,"big")) config.byteOrder=ByteOrder::Big;
                else {fprintf(stderr,"Scan byte order must be auto, little or big\n");return 1;}
                break;
            case 1005: {
                const auto width=parseUInt(optarg,"scan pointer width",8);
                if (width!=4 && width!=8) {fprintf(stderr,"Scan pointer width must be 4 or 8\n");return 1;}
                config.pointerWidth=static_cast<uint8_t>(width);break;
            }
            case 1006: config.startAddress=parseAddress(std::to_string(pid).c_str(),optarg);break;
            case 1007: config.stopAddress=parseAddress(std::to_string(pid).c_str(),optarg);break;
            case 't': config.valueType = parseType(optarg); typeGiven = true; break;
            case 'v': valueStr = optarg; break;
            case '2': value2Str = optarg; break;
            case 'e': encodingStr = optarg; break;
            case 's': valueSizeStr = optarg; break;
            case 'c': config.compareType = parseCompare(optarg); break;
            case 'p': previousDir = optarg; break;
            case 'P': percentStr = optarg; break;
            case 'q': percent2Str = optarg; break;
            case 'r': roundingStr = optarg; break;
            case 'T': toleranceStr = optarg; break;
            case 'a': config.alignment = std::max<size_t>(1,
                          static_cast<size_t>(parseUInt(optarg, "alignment", SIZE_MAX))); break;
            case 'w': config.writableMatch = ce::ProtMatch::Yes; break;
            case 'x': config.executableMatch = ce::ProtMatch::Yes; break;
            case 1001: config.writableMatch = ce::ProtMatch::No; break;
            case 1002: config.executableMatch = ce::ProtMatch::No; break;
            case 1003: {
                auto c = ce::ValueCodec::parse(optarg);
                if (!c) { fprintf(stderr, "Invalid --codec '%s' (use xor:0xKEY, add:N, rol:N, ror:N)\n", optarg); return 1; }
                codec = *c;
                break;
            }
            default: return 1;
        }
    }
    if (optind!=argc) {fprintf(stderr,"Unexpected scan argument: %s\n",argv[optind]);return 1;}
    if (config.startAddress>config.stopAddress) {fprintf(stderr,"Scan From must not exceed To\n");return 1;}

    if (valueSizeStr)
        config.customValueSize = std::max<size_t>(1, parseUInt(valueSizeStr, "value size", 4096));
    if (encodingStr)
        config.stringEncoding = encodingStr;

    if (percentStr) {
        ScanConfig percentages;
        percentages.compareType = percent2Str ? ScanCompare::Between : ScanCompare::Exact;
        if (!percentages.parseAllValues(percentStr, percent2Str ? percent2Str : "") ||
            !std::isfinite(percentages.floatValue) || (percent2Str && !std::isfinite(percentages.floatValue2))) {
            fprintf(stderr,"Scan percentage values must be finite numbers\n");return 1;
        }
        config.percentageScan = true;
        config.percentageValue = percentages.floatValue;
        config.percentageValue2 = percent2Str ? percentages.floatValue2 : percentages.floatValue;
    } else if (percent2Str) {
        fprintf(stderr,"--percent2 requires --percent\n");return 1;
    }

    if (config.valueType == ValueType::All) {
        if (!config.parseAllValues(valueStr ? valueStr : "", value2Str ? value2Str : "")) {
            fprintf(stderr,"Invalid All scan value or Between upper bound\n");return 1;
        }
    } else if (config.valueType == ValueType::Float || config.valueType == ValueType::Double) {
        if (!config.parseFloatingValues(valueStr ? valueStr : "", value2Str ? value2Str : "")) {
            fprintf(stderr,"Invalid floating scan value or Between upper bound\n");return 1;
        }
    } else if (valueStr) {
        if (config.valueType == ValueType::String || config.valueType == ValueType::UnicodeString) {
            config.stringValue = valueStr;
            config.alignment = 1;
        } else if (config.valueType == ValueType::ByteArray) {
            if (!config.parseAOB(valueStr)) {fprintf(stderr,"Invalid scan byte pattern\n");return 1;}
            config.alignment = 1;
        } else if (config.valueType == ValueType::Binary) {
            if (!config.parseBinary(valueStr)) {fprintf(stderr,"Invalid scan binary pattern\n");return 1;}
            config.alignment = 1;
        } else if (config.valueType == ValueType::Pointer) {
            bool valid=false;config.intValue=parseIntegerScalar(valueStr,false,valid);
            if (!valid) {fprintf(stderr,"Invalid scan pointer\n");return 1;}
            if (value2Str) {config.intValue2=parseIntegerScalar(value2Str,false,valid);if (!valid) {fprintf(stderr,"Invalid second scan pointer\n");return 1;}}
        } else if (config.valueType == ValueType::Grouped) {
            std::string error;
            if (!config.parseGrouped(valueStr, &error)) {
                fprintf(stderr, "Invalid grouped expression: %s\n", error.c_str());
                return 1;
            }
        } else if (config.valueType == ValueType::Custom) {
            config.customFormula = valueStr;
            if (config.compareType == ScanCompare::Exact && config.customFormula.empty()) {
                fprintf(stderr, "Custom scan with exact compare requires a Lua formula in --value\n");
                return 1;
            }
        } else {
            bool valid=false;config.intValue=parseIntegerScalar(valueStr,false,valid);
            if (!valid) {fprintf(stderr,"Invalid scan integer\n");return 1;}
            if (value2Str) {config.intValue2=parseIntegerScalar(value2Str,false,valid);if (!valid) {fprintf(stderr,"Invalid second scan integer\n");return 1;}}
        }
    } else if (config.valueType == ValueType::Grouped) {
        fprintf(stderr, "Grouped scan requires --value expression\n");
        return 1;
    } else if (config.valueType == ValueType::Custom && config.compareType == ScanCompare::Exact) {
        fprintf(stderr, "Custom exact scan requires --value Lua formula\n");
        return 1;
    }
    // A comparison against a value needs one: scanning for 0 instead would
    // quietly narrow to zeros.
    {
        const auto compare = config.compareType;
        const bool takesValue = !config.percentageScan &&
            (compare == ScanCompare::Exact || compare == ScanCompare::Greater || compare == ScanCompare::Less ||
             compare == ScanCompare::Between || compare == ScanCompare::IncreasedBy || compare == ScanCompare::DecreasedBy);
        const bool integer = config.valueType == ValueType::Byte || config.valueType == ValueType::Int16 ||
            config.valueType == ValueType::Int32 || config.valueType == ValueType::Int64 || config.valueType == ValueType::Pointer;
        const bool literal = integer || config.valueType == ValueType::String || config.valueType == ValueType::UnicodeString ||
            config.valueType == ValueType::ByteArray || config.valueType == ValueType::Binary;
        if (takesValue && literal && !valueStr) { fprintf(stderr, "scan: this comparison needs --value\n"); return 1; }
        if (takesValue && integer && compare == ScanCompare::Between && !value2Str) {
            fprintf(stderr, "scan: between needs --value2\n"); return 1;
        }
    }

    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "scan: %s\n", problem->c_str());
        return 1;
    }
    if (codec.active()) {
        // Obfuscated values: search for the ENCODED needle so the user scans by the
        // logical value the game displays. Only exact integer scans make sense (a
        // non-order-preserving codec like xor breaks changed/increased/decreased).
        const bool intType =
            config.valueType == ValueType::Byte  || config.valueType == ValueType::Int16 ||
            config.valueType == ValueType::Int32 || config.valueType == ValueType::Int64 ||
            config.valueType == ValueType::Pointer;
        if (config.compareType != ScanCompare::Exact || !intType || !valueStr) {
            fprintf(stderr, "--codec applies to exact integer scans only "
                            "(byte/i16/i32/i64/pointer, --compare exact, with --value)\n");
            return 1;
        }
        const int wbytes = config.valueType==ValueType::Pointer
            ? (config.pointerWidth ? config.pointerWidth : proc.targetDescription().program.pointerWidth)
            : static_cast<int>(typeSize(config.valueType));
        if (wbytes!=1 && wbytes!=2 && wbytes!=4 && wbytes!=8) {
            fprintf(stderr,"Pointer width is unknown; use --pointer-width 4 or 8\n");return 1;
        }
        const uint64_t stored =
            codec.encode(static_cast<uint64_t>(config.intValue), wbytes);
        config.intValue = static_cast<int64_t>(stored);
        printf("scanning for %s-encoded value (stored bytes = 0x%llx)\n",
               codec.describe().c_str(), (unsigned long long)(stored & ce::ValueCodec::maskFor(wbytes)));
    }

    if (roundingStr) {
        config.roundingType = parseRounding(roundingStr);
        if (config.roundingType<0) {fprintf(stderr,"Invalid scan rounding mode\n");return 1;}
    }
    if (toleranceStr) {
        ScanConfig tolerance;
        if (!tolerance.parseFloatingValues(toleranceStr) || !std::isfinite(tolerance.floatValue) || tolerance.floatValue<0) {
            fprintf(stderr,"Scan tolerance must be a finite nonnegative number\n");return 1;
        }
        config.floatTolerance=tolerance.floatValue;
    }

    MemoryScanner scanner;

    try {
        std::unique_ptr<ScanResult> result;
        if (previousDir) {
            // Opening a directory without results would create an empty one.
            const std::filesystem::path previousPath(previousDir);
            if (!std::filesystem::exists(previousPath / "shards.txt") && !std::filesystem::exists(previousPath / "offsets.bin")) {
                fprintf(stderr, "No scan results in %s\n", previousDir);
                return 1;
            }
            if (auto meta = readScanMeta(previousPath)) {
                if (meta->second != processIdentity(pid)) {
                    fprintf(stderr, "The results in %s are from another process\n", previousDir);
                    return 1;
                }
                if (meta->first != static_cast<int>(config.valueType)) {
                    if (typeGiven) {
                        fprintf(stderr, "The results in %s are %s values, not %s\n", previousDir,
                                ce::valueTypeName(static_cast<ValueType>(meta->first)), ce::valueTypeName(config.valueType));
                        return 1;
                    }
                    fprintf(stderr, "The results in %s are %s values: pass the same --type\n", previousDir,
                            ce::valueTypeName(static_cast<ValueType>(meta->first)));
                    return 1;
                }
            }
            ScanResult previous{previousPath};
            printf("Next scan on %zu previous results...\n",previous.count());
            result=std::make_unique<ScanResult>(scanner.nextScan(proc,config,previous));
        } else {
            // A first scan has nothing to compare with: "increased" etc. would
            // silently compare against 0 and report every non-zero value.
            const auto c = config.compareType;
            if (c != ScanCompare::Exact && c != ScanCompare::Greater && c != ScanCompare::Less &&
                c != ScanCompare::Between && c != ScanCompare::Unknown) {
                fprintf(stderr, "This comparison needs the previous scan: pass --previous <dir>\n");
                return 1;
            }
            printf("Scanning PID %d...\n",pid);
            result=std::make_unique<ScanResult>(scanner.firstScan(proc,config));
        }
        if (result->hasWriteError()) {
            fprintf(stderr,"Incomplete scan result files%s%s\n",result->writeErrorReason().empty() ? "" : ": ",
                    result->writeErrorReason().c_str());
            return 1;
        }
        result->keepFiles();   // for a later --previous scan
        writeScanMeta(result->directory(), config.valueType, pid);
        printf("Found: %zu results\nResults: %s\n",result->count(),result->directory().c_str());
        const size_t size=result->valueSize();
        std::vector<uint8_t> value(size);
        const size_t show=std::min(result->count(),size_t(20));
        for (size_t i=0;i<show;++i) {
            result->value(i,value.data(),size);
            const size_t shownSize=result->hasAllTypeCandidates() ? result->allTypeValueSize(i) : size;
            printf("  0x%lx = ",static_cast<unsigned long>(result->address(i)));
            ValueIoOptions display;display.byteOrder=result->byteOrder();
            display.pointerWidth=result->pointerWidth();display.size=shownSize;display.encoding=config.stringEncoding;
            auto text=decodeTypedValue(config.valueType,{value.data(),shownSize},display);
            if (text) printf("%s",text->c_str());
            else for (size_t j=0;j<shownSize;++j) printf("%02x",value[j]);
            puts("");
        }
        if (result->count()>show) printf("  ... and %zu more\n",result->count()-show);
    } catch (const std::exception& error) {
        fprintf(stderr,"Scan: %s\n",error.what());return 1;
    }
    return 0;
}

// Guest-scan state (candidates + their last value + region/type) is persisted
// per-pid so a later --next / --changed / --increased / --decreased can narrow it
// (cescan is stateless across invocations; the running pid keeps its region base).
//
// The state lives where only this user can create or read it ($XDG_RUNTIME_DIR,
// else a 0700 directory of our own in /tmp), named with the process's start
// time so a reused PID never picks up an older scan.
static std::string guestStateDir() {
    if (const char* runtime = getenv("XDG_RUNTIME_DIR"); runtime && *runtime == '/') return runtime;
    const std::string dir = "/tmp/cescan-" + std::to_string(getuid());
    (void)mkdir(dir.c_str(), 0700);
    struct stat st{};
    if (lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077)) {
        fprintf(stderr, "guest-scan: %s is not a private directory of this user\n", dir.c_str());
        exit(1);
    }
    return dir;
}
static std::string processStartTag(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    std::getline(stat, line);
    const auto close = line.rfind(')');
    if (close == std::string::npos) return "0";
    std::istringstream fields(line.substr(close + 1));
    std::string field;
    for (int i = 0; i < 20 && (fields >> field); ++i) {}   // field 22: start time
    return field.empty() ? "0" : field;
}
static std::string guestResultPath(pid_t pid) {
    return guestStateDir() + "/cescan-guest-" + std::to_string(pid) + "-" + processStartTag(pid);
}

template <class T> static uint64_t valBits(T v) { uint64_t u = 0; std::memcpy(&u, &v, sizeof(T)); return u; }
template <class T> static T bitsVal(uint64_t u) { T v; std::memcpy(&v, &u, sizeof(T)); return v; }
// A guest value: the whole text must be a number that fits the type (either
// sign for integers, as elsewhere), or nothing.
template <class T> static std::optional<T> parseVal(const char* s) {
    if (!s || !*s) return std::nullopt;
    char* end = nullptr;
    errno = 0;
    if constexpr (std::is_floating_point_v<T>) {
        const double v = strtod(s, &end);
        if (*end || errno == ERANGE) return std::nullopt;
        return static_cast<T>(v);
    } else {
        const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
        const long long v = strtoll(s, &end, hex ? 16 : 10);
        if (*end || errno == ERANGE) return std::nullopt;
        using U = std::make_unsigned_t<T>;
        if (v < static_cast<long long>(std::numeric_limits<T>::min()) ||
            (v > 0 && static_cast<unsigned long long>(v) > std::numeric_limits<U>::max()))
            return std::nullopt;
        return static_cast<T>(v);
    }
}

static bool writeGuestResults(pid_t pid, const ce::TargetProfile::GuestRegion& g, bool be,
                              ValueType vt, const std::vector<std::pair<uint64_t, uint64_t>>& hits) {
    FILE* f = fopen(guestResultPath(pid).c_str(), "w");
    if (!f) { fprintf(stderr, "guest-scan: cannot save the results: %s\n", strerror(errno)); return false; }
    fprintf(f, "GUESTSCAN 2 base %lx size %lx be %d type %d gbase %lx\n",
            (unsigned long)g.base, (unsigned long)g.size, be ? 1 : 0, (int)vt,
            (unsigned long)g.guestBase);
    for (const auto& [a, v] : hits)
        fprintf(f, "%llx %llx\n", (unsigned long long)a, (unsigned long long)v);
    if (fclose(f) != 0) { fprintf(stderr, "guest-scan: cannot save the results\n"); return false; }
    return true;
}

enum class GsOp { ExactFirst, UnknownFirst, ExactNext, Compare };

static std::string guestSnapPath(pid_t pid) { return guestResultPath(pid) + ".snap"; }

static int cmd_guest_scan(pid_t pid, const char* valStr, ValueType vt, bool be, size_t align,
                          GsOp op, ce::GuestCompare cmpOp) {
    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "guest-scan: %s\n", problem->c_str());
        return 1;
    }
    ce::TargetProfile::GuestRegion region;
    std::vector<std::pair<uint64_t, uint64_t>> prev;   // (guest addr, value bits)
    std::vector<uint8_t> snapOld;
    bool fromSnapshot = false;

    // Unknown-value first scan: snapshot the whole region, defer picking candidates
    // to the first comparison narrowing.
    if (op == GsOp::UnknownFirst) {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-scan: no guest-RAM region for pid %d (recognized emulator?)\n", pid);
            return 1;
        }
        region = p.guestCandidates.front();
        ce::GuestView gv{ &proc, region.base, region.size, be };
        auto bytes = ce::guestReadRegion(gv);
        // Only report a snapshot that was really saved: the next comparison
        // needs it.
        FILE* sf = fopen(guestSnapPath(pid).c_str(), "wb");
        const bool snapSaved = sf && fwrite(bytes.data(), 1, bytes.size(), sf) == bytes.size();
        if (sf && fclose(sf) != 0 && snapSaved) { fprintf(stderr, "guest-scan: cannot save the snapshot\n"); return 1; }
        if (!snapSaved) { fprintf(stderr, "guest-scan: cannot save the snapshot\n"); return 1; }
        FILE* f = fopen(guestResultPath(pid).c_str(), "w");
        if (!f) { fprintf(stderr, "guest-scan: cannot save the scan state\n"); return 1; }
        fprintf(f, "GUESTSCAN 3 base %lx size %lx be %d type %d gbase %lx\n",
                (unsigned long)region.base, (unsigned long)region.size, be ? 1 : 0, (int)vt,
                (unsigned long)region.guestBase);
        if (fclose(f) != 0) { fprintf(stderr, "guest-scan: cannot save the scan state\n"); return 1; }
        printf("snapshot taken: %zu MB of %s guest RAM (%s-endian). Change the value "
               "in-game, then narrow with:\n"
               "  cescan guest-scan %d --changed | --increased | --decreased | --unchanged\n",
               static_cast<size_t>(bytes.size() >> 20), p.emulator.c_str(), be ? "big" : "little", pid);
        return 0;
    }

    if (op != GsOp::ExactFirst) {
        FILE* f = fopen(guestResultPath(pid).c_str(), "r");
        if (!f) { fprintf(stderr, "guest-scan: no prior scan for pid %d\n", pid); return 1; }
        int ver = 0, beI = 0, typeI = 0; unsigned long base = 0, size = 0, gbase = 0;
        if (fscanf(f, "GUESTSCAN %d base %lx size %lx be %d type %d gbase %lx",
                   &ver, &base, &size, &beI, &typeI, &gbase) < 5) {
            fclose(f); fprintf(stderr, "guest-scan: corrupt state file\n"); return 1;
        }
        region.base = base; region.size = size; be = beI != 0; vt = (ValueType)typeI;  // carry over
        region.guestBase = gbase;
        if (ver >= 3) {
            fclose(f);
            if (op != GsOp::Compare) {
                fprintf(stderr, "guest-scan: after --unknown, narrow first with a comparison "
                                "(--changed/--increased/--decreased/--unchanged)\n");
                return 1;
            }
            fromSnapshot = true;
            FILE* sf = fopen(guestSnapPath(pid).c_str(), "rb");
            if (!sf) { fprintf(stderr, "guest-scan: snapshot missing; re-run --unknown\n"); return 1; }
            fseek(sf, 0, SEEK_END); long n = ftell(sf); fseek(sf, 0, SEEK_SET);
            if (n > 0) { snapOld.resize((size_t)n); snapOld.resize(fread(snapOld.data(), 1, (size_t)n, sf)); }
            fclose(sf);
        } else {
            unsigned long long a, v;
            while (fscanf(f, "%llx %llx", &a, &v) == 2) prev.push_back({a, v});
            fclose(f);
        }
    } else {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-scan: no guest-RAM region for pid %d (recognized emulator? "
                            "try `cescan info %d`)\n", pid, pid);
            return 1;
        }
        region = p.guestCandidates.front();   // largest, already sorted
    }

    ce::GuestView gv{ &proc, region.base, region.size, be };
    const char* verb = op == GsOp::ExactFirst ? "scanning"
                     : op == GsOp::Compare    ? "compare-scanning" : "next-scanning";
    printf("%s %zu MB guest RAM at host 0x%lx (%s-endian)\n", verb,
           static_cast<size_t>(region.size >> 20), static_cast<unsigned long>(region.base),
           be ? "big" : "little");

    std::vector<uint8_t> liveBytes;
    if (fromSnapshot) liveBytes = ce::guestReadRegion(gv);

    std::vector<std::pair<uint64_t, uint64_t>> result;
    bool badValue = false;
    auto run = [&]<class T>() {
        if (op == GsOp::Compare) {
            if (fromSnapshot) {
                for (const auto& h : ce::guestCompareBuffers<T>(snapOld, liveBytes, be, cmpOp,
                                                                align ? align : sizeof(T)))
                    result.emplace_back(h.first, valBits(h.second));
            } else {
                std::vector<std::pair<uint64_t, T>> pairs;
                pairs.reserve(prev.size());
                for (const auto& [a, v] : prev) pairs.emplace_back(a, bitsVal<T>(v));
                for (const auto& h : ce::guestNextCompare<T>(gv, pairs, cmpOp))
                    result.emplace_back(h.first, valBits(h.second));
            }
        } else {
            const auto parsed = parseVal<T>(valStr);
            if (!parsed) { badValue = true; return; }
            const T val = *parsed;
            const uint64_t vb = valBits(val);
            std::vector<uint64_t> hits;
            if (op == GsOp::ExactFirst) {
                hits = ce::guestScanExact<T>(gv, val, align ? align : sizeof(T));
            } else {
                std::vector<uint64_t> addrs; addrs.reserve(prev.size());
                for (const auto& p : prev) addrs.push_back(p.first);
                hits = ce::guestNextExact<T>(gv, addrs, val);
            }
            for (uint64_t h : hits) result.emplace_back(h, vb);
        }
    };
    switch (vt) {
        case ValueType::Byte:   run.template operator()<int8_t>();  break;
        case ValueType::Int16:  run.template operator()<int16_t>(); break;
        case ValueType::Int32:  run.template operator()<int32_t>(); break;
        case ValueType::Int64:  run.template operator()<int64_t>(); break;
        case ValueType::Float:  run.template operator()<float>();   break;
        case ValueType::Double: run.template operator()<double>();  break;
        default: fprintf(stderr, "guest-scan supports byte/i16/i32/i64/float/double\n"); return 1;
    }
    if (badValue) { fprintf(stderr, "guest-scan: '%s' is not a value of this type\n", valStr ? valStr : ""); return 1; }

    if (fromSnapshot) remove(guestSnapPath(pid).c_str());   // now have an explicit set
    if (!writeGuestResults(pid, region, be, vt, result)) return 1;
    printf("%zu match(es):\n", result.size());
    const size_t shown = std::min<size_t>(result.size(), 200);
    for (size_t i = 0; i < shown; ++i)
        printf("  guest 0x%llx  (host 0x%lx)\n",
               (unsigned long long)(region.guestBase + result[i].first),
               (unsigned long)gv.toHost(result[i].first));
    if (result.size() > shown) printf("  ... (%zu more)\n", result.size() - shown);
    return 0;
}

static int cmd_guest_write(pid_t pid, uint64_t guestAddr, const char* valStr,
                           ValueType vt, bool be, bool typeSet, bool beSet) {
    LinuxProcessHandle proc(pid);
    ce::TargetProfile::GuestRegion region{};
    bool haveRegion = false;
    // Reuse the last scan's region/endian/type so `guest-scan` then `guest-write
    // <addr> <val>` just works; explicit --type/--be override.
    if (FILE* f = fopen(guestResultPath(pid).c_str(), "r")) {
        int ver = 0, beI = 0, typeI = 0; unsigned long base = 0, size = 0, gbase = 0;
        const int fields = fscanf(f, "GUESTSCAN %d base %lx size %lx be %d type %d gbase %lx",
                                  &ver, &base, &size, &beI, &typeI, &gbase);
        if (fields >= 5) {
            region.base = base; region.size = size; haveRegion = true;
            if (fields == 6) region.guestBase = gbase;
            if (!beSet) be = beI != 0;
            if (!typeSet) vt = (ValueType)typeI;
        }
        fclose(f);
    }
    if (!haveRegion) {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-write: no guest-RAM region for pid %d (scan first, or "
                            "recognized emulator?)\n", pid);
            return 1;
        }
        region = p.guestCandidates.front();
    }
    // guest-scan prints guest addresses (with the emulator's guest base, such as
    // Dolphin's 0x80000000); the view takes offsets into the region.
    const uint64_t requested = guestAddr;
    if (region.guestBase && guestAddr >= region.guestBase) guestAddr -= region.guestBase;
    ce::GuestView gv{ &proc, region.base, region.size, be };
    bool ok = false, badValue = false;
    auto run = [&]<class T>() {
        const auto value = parseVal<T>(valStr);
        if (!value) { badValue = true; return; }
        ok = gv.write<T>(guestAddr, *value);
    };
    switch (vt) {
        case ValueType::Byte:   run.template operator()<int8_t>();  break;
        case ValueType::Int16:  run.template operator()<int16_t>(); break;
        case ValueType::Int32:  run.template operator()<int32_t>(); break;
        case ValueType::Int64:  run.template operator()<int64_t>(); break;
        case ValueType::Float:  run.template operator()<float>();   break;
        case ValueType::Double: run.template operator()<double>();  break;
        default: fprintf(stderr, "guest-write supports byte/i16/i32/i64/float/double\n"); return 1;
    }
    if (badValue) { fprintf(stderr, "guest-write: '%s' is not a value of this type\n", valStr); return 1; }
    if (ok) printf("wrote %s to guest 0x%llx (host 0x%lx, %s-endian)\n", valStr,
                   (unsigned long long)requested, (unsigned long)gv.toHost(guestAddr), be ? "big" : "little");
    else    fprintf(stderr, "guest-write: failed (guest 0x%llx out of range or unwritable)\n",
                    (unsigned long long)requested);
    return ok ? 0 : 1;
}

// List a process and its descendants (a sandboxed / multi-process app's tree), largest
// RSS first -- the process holding the game state is usually the biggest. Helps pick
// the right renderer/helper of a browser or Electron game.
static int cmd_tree(pid_t root) {
    struct Row { pid_t pid; std::string comm; uint64_t rss; bool sandboxed; };
    auto readRow = [](pid_t p) {
        Row r{ p, {}, 0, ce::isPidNamespaced(p) };
        { std::ifstream f("/proc/" + std::to_string(p) + "/comm"); std::getline(f, r.comm); }
        { std::ifstream f("/proc/" + std::to_string(p) + "/statm"); unsigned long sz = 0, res = 0;
          if (f >> sz >> res) r.rss = (uint64_t)res * (uint64_t)sysconf(_SC_PAGESIZE); }
        return r;
    };
    std::vector<Row> rows;
    rows.push_back(readRow(root));
    for (pid_t d : ce::processDescendants(root)) rows.push_back(readRow(d));
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.rss > b.rss; });
    printf("%zu process(es) in the tree of %d (largest RSS first; the game state is "
           "usually in the largest):\n", rows.size(), root);
    for (const auto& r : rows)
        printf("  %8d  %6llu MB  %s%s\n", r.pid, (unsigned long long)(r.rss >> 20),
               r.comm.c_str(), r.sandboxed ? "  [sandboxed]" : "");
    return 0;
}

static int cmd_info(pid_t pid) {
    ce::TargetProfile p = ce::probeTarget(pid);
    if (!p.valid) { fprintf(stderr, "pid %d: not inspectable (gone, or permission)\n", pid); return 1; }
    printf("pid:      %d\n", pid);
    printf("summary:  %s\n", p.summary().c_str());
    printf("arch:     %s\n", p.archName().c_str());
    printf("wine:     %s\n", p.wine ? "yes" : "no");
    LinuxProcessHandle proc(pid);
    auto target = proc.targetDescription();
    printf("host-abi: %s\n", ce::targetAbiName(target.host.abi));
    if (target.pendingRecovery) printf("recovery: pending syscall restoration/cleanup\n");
    printf("program:  %s (%s, %u-byte pointers, %s)\n",
        ce::cpuArchitectureName(target.program.architecture), ce::targetAbiName(target.program.abi),
        unsigned(target.program.pointerWidth), ce::byteOrderName(target.program.byteOrder));
    printf("\ncapabilities (backend availability; permissions checked at use):\n");
    for (const auto& c : ce::targetCapabilities(target))
        printf("  %-27s %-11s %s\n", ce::targetFeatureName(c.feature),
               ce::capabilityStateName(c.state), c.reason.c_str());
    if (p.tracerPid)      printf("tracer:   %d (already being traced)\n", p.tracerPid);
    if (p.seccomp)        printf("seccomp:  filter active\n");
    if (p.pidNamespaced)  printf("sandbox:  PID namespace (Flatpak/Snap/container)\n");
    if (!p.emulator.empty()) printf("emulator: %s\n", p.emulator.c_str());
    for (const auto& g : p.guestCandidates)
        printf("guest-ram:0x%lx (%zu MB)\n", (unsigned long)g.base, g.size >> 20);
    for (const auto& r : p.runtimes) printf("runtime:  %s\n", r.c_str());
    if (!p.notes.empty()) {
        printf("\nnotes:\n");
        for (const auto& n : p.notes) printf("  - %s\n", n.c_str());
    }
    return 0;
}

// A name filter (substring) lists every match; otherwise the first 200, or
// all of them with --all.
static int cmd_symbols(pid_t pid, const std::string& filter, bool all) {
    LinuxProcessHandle proc(pid);
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    printf("%-18s  %-8s  %-30s  %s\n", "ADDRESS", "SIZE", "NAME", "MODULE");
    size_t shown = 0, matched = 0;
    const bool capped = filter.empty() && !all;
    for (auto& s : resolver.symbols()) {
        if (s.address == 0 || (!filter.empty() && s.name.find(filter) == std::string::npos)) continue;
        ++matched;
        if (capped && shown >= 200) continue;
        printf("%018lx  %8zu  %-30s  %s\n", s.address, s.size, s.name.c_str(), s.module.c_str());
        ++shown;
    }
    if (shown < matched) printf("... and %zu more (filter by name or pass --all)\n", matched - shown);
    if (!filter.empty()) printf("\n%zu of %zu symbols match \"%s\"\n", matched, resolver.count(), filter.c_str());
    else printf("\n%zu symbols loaded\n", resolver.count());
    return 0;
}

static int cmd_pointerscan(pid_t pid, uintptr_t target, int depth, int maxOffset) {
    LinuxProcessHandle proc(pid);
    PointerScanner scanner;
    PointerScanConfig config;
    config.targetAddress = target;
    config.maxDepth = depth;
    config.maxOffset = maxOffset;

    // An unreadable target yields no paths: say so, do not report 0 found.
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "pointerscan: %s\n", problem->c_str());
        return 1;
    }
    printf("Pointer scan: PID %d, target 0x%lx, depth %d, offset %d\n", pid, target, depth, maxOffset);
    printf("Building reverse pointer map...\n");

    auto results = scanner.scan(proc, config);
    sortPointerPaths(results, PointerSortKey::Depth);   // the 50 shown are the shortest
    printf("Found %zu pointer paths:\n\n", results.size());
    switch (scanner.limitReached()) {
        case ce::PointerScanLimit::Results:
            printf("  (the path limit was reached: longer paths may be missing; lower depth or offset)\n\n");
            break;
        case ce::PointerScanLimit::Work:
            printf("  (the work limit was reached: longer paths may be missing; lower depth or offset)\n\n");
            break;
        case ce::PointerScanLimit::MapEntries:
            printf("  (memory held more pointer-like values than the scan keeps: some paths may be missing)\n\n");
            break;
        case ce::PointerScanLimit::None:
            break;
    }
    if (scanner.mapTruncated() && scanner.limitReached() != ce::PointerScanLimit::MapEntries)
        printf("  (memory also held more pointer-like values than the scan keeps)\n\n");

    const auto modules = proc.modules();   // one maps parse for every row
    for (size_t i = 0; i < std::min(results.size(), size_t(50)); ++i) {
        auto& p = results[i];
        auto current = PointerScanner::dereference(proc, modules, p);
        printf("  %s", p.toString().c_str());
        if (current) printf("  -> 0x%lx", current);
        printf("\n");
    }
    if (results.size() > 50) printf("  ... and %zu more\n", results.size() - 50);
    return 0;
}

static int cmd_deref(pid_t pid, int argc, char** argv) {
    // cescan deref <pid> <module+offset> <off1> <off2> ...
    if (argc < 1) { fprintf(stderr, "Usage: cescan deref <pid> <module+offset> [off1] [off2] ...\n"); return 1; }

    LinuxProcessHandle proc(pid);
    PointerPath path;

    // Hex numbers (offsets may be negative); anything else is an error, not 0.
    auto hexNumber = [](const std::string& text, long long& out) {
        errno = 0;
        char* end = nullptr;
        out = std::strtoll(text.c_str(), &end, 16);
        return !text.empty() && end != text.c_str() && *end == '\0' && errno == 0;
    };
    // Parse module+offset; the last '+' splits, so "libstdc++.so.6+10" works.
    std::string base = argv[0];
    auto plus = base.rfind('+');
    long long number = 0;
    if (plus != std::string::npos && plus > 0) {
        path.module = base.substr(0, plus);
        if (!hexNumber(base.substr(plus + 1), number) || number < 0) {
            fprintf(stderr, "deref: bad offset in '%s'\n", argv[0]);
            return 1;
        }
        path.baseOffset = static_cast<uintptr_t>(number);
    } else {
        path.module = base;
        path.baseOffset = 0;
    }

    // Parse offsets
    for (int i = 1; i < argc; ++i) {
        if (!hexNumber(argv[i], number) || number < INT32_MIN || number > INT32_MAX) {
            fprintf(stderr, "deref: '%s' is not a 32-bit hex offset\n", argv[i]);
            return 1;
        }
        path.offsets.push_back(static_cast<int32_t>(number));
    }

    // Find module base
    auto modules = proc.modules();
    for (auto& m : modules) {
        if (m.name == path.module) { path.moduleBase = m.base; break; }
    }

    auto addr = PointerScanner::dereference(proc, path);
    printf("Path: %s\n", path.toString().c_str());
    printf("Result: 0x%lx\n", addr);
    return addr ? 0 : 1;
}

static int cmd_autoasm(pid_t pid, const char* scriptFile, std::optional<unsigned> disableAfter) {
    // Read script
    std::ifstream f(scriptFile);
    if (!f) { fprintf(stderr, "Cannot open: %s\n", scriptFile); return 1; }
    std::string script((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

    LinuxProcessHandle proc(pid);
    SymbolResolver resolver; resolver.loadProcess(proc);
    LuaEngine engine; engine.setProcess(&proc); engine.setResolver(&resolver);
    AutoAssembler autoAsm;
    autoAsm.setLuaEvaluator([&](const std::string& chunk) { return engine.evalToString(chunk); });

    printf("Executing script on PID %d...\n", pid);
    auto result = autoAsm.execute(proc, script);

    for (auto& msg : result.log)
        printf("  %s\n", msg.c_str());

    if (result.success) {
        printf("SUCCESS: %zu patches, %zu allocations\n",
            result.disableInfo.originals.size(), result.disableInfo.allocs.size());
    } else {
        printf("FAILED: %s\n", result.error.c_str());
        return 1;
    }
    if (disableAfter) {
        catchStopSignals();   // the script is disabled after the wait, also on a hang-up
        for (unsigned elapsed = 0; elapsed < *disableAfter && !g_freezeStop; ++elapsed) sleep(1);
        for (int sig : kStopSignals) signal(sig, SIG_DFL);
        auto disabled = autoAsm.disable(proc, script, result.disableInfo);
        if (!disabled.success) { fprintf(stderr, "Disable failed: %s\n", disabled.error.c_str()); return 1; }
        printf("Disabled: original bytes restored and allocations released\n");
    }
    return 0;
}

// ── Main ──

// Headless Lua runner: runs the SAME LuaEngine the GUI's Lua console uses, so
// everything the Lua API can do (open process, scan, read/write, address list,
// auto-assemble, breakpoints, speedhack, ...) is scriptable and testable from the
// terminal. Scripts open their target with openProcess(pid) themselves.
//   cescan lua <script.lua>     run a file
//   cescan lua -e "<code>"      run a one-liner
//   cescan lua -                run a script from stdin
//   cescan lua                  interactive REPL
static int cmd_lua(int argc, char** argv) {
    // Declare the list + resolver BEFORE the engine so they outlive its teardown.
    SimpleAddressList addressList;
    SymbolResolver resolver;
    LuaEngine engine;
    engine.setAddressList(&addressList);
    engine.setResolver(&resolver);
    // print()/output arrives one message per call without a trailing newline
    // (the GUI console adds line breaks itself); terminate each line here.
    engine.setOutputCallback([](const std::string& s) {
        std::fputs(s.c_str(), stdout);
        std::fputc('\n', stdout);
    });

    auto report = [](const std::string& err) -> int {
        if (!err.empty()) { std::fprintf(stderr, "lua: %s\n", err.c_str()); return 1; }
        return 0;
    };

    // argv here is offset so argv[0] == "lua".
    if (argc >= 2 && !std::strcmp(argv[1], "-e")) {
        if (argc < 3) { std::fprintf(stderr, "cescan lua -e needs a code string\n"); return 1; }
        return report(engine.execute(argv[2]));
    }
    if (argc >= 2 && std::strcmp(argv[1], "-") != 0) {
        return report(engine.executeFile(argv[1]));       // script file
    }
    if (argc >= 2 && !std::strcmp(argv[1], "-")) {
        std::string code((std::istreambuf_iterator<char>(std::cin)),
                         std::istreambuf_iterator<char>());
        return report(engine.execute(code));              // stdin as a script
    }

    // Interactive REPL: try each line as an expression (so `getCEVersion()` prints
    // its value), falling back to a statement (`x = 5`).
    std::fprintf(stderr, "cescan lua REPL (Ctrl+D to exit)\n");
    std::string line;
    while (true) {
        std::fputs("lua> ", stderr);
        if (!std::getline(std::cin, line)) { std::fputs("\n", stderr); break; }
        if (line.empty()) continue;
        // Run the line once: as an expression when it is one, else as a
        // statement. Retrying after a runtime error would run it twice.
        if (engine.compiles("return " + line)) {
            auto val = engine.evalToString("return " + line);
            if (!val) std::fprintf(stderr, "error: %s\n", val.error().c_str());
            else if (!val->empty()) std::printf("%s\n", val->c_str());
        } else {
            std::string err = engine.execute(line);
            if (!err.empty()) std::fprintf(stderr, "error: %s\n", err.c_str());
        }
    }
    return 0;
}

// Offline browse of a Unity IL2CPP `global-metadata.dat`: recovers the class
// layout (assembly image -> class namespace.name -> field names) without a live
// process. Field byte OFFSETS and field TYPE names are not in the metadata (they
// live in GameAssembly.so), so this lists names/grouping only. Doubles as the
// harness for validating the version-specific table layout against a real file.
// Try to find the GameAssembly binary next to a metadata file. Layout:
// <Game>/GameAssembly.{so,dll} with metadata at <Game>/<X>_Data/il2cpp_data/
// Metadata/global-metadata.dat, so the game root is three parents up.
static std::string autoLocateGameAssembly(const std::string& metaPath) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path root = fs::path(metaPath).parent_path().parent_path().parent_path().parent_path();
    for (const char* n : {"GameAssembly.so", "GameAssembly.dll", "libil2cpp.so"}) {
        fs::path c = root / n;
        if (fs::is_regular_file(c, ec)) return c.string();
    }
    return {};
}

static int cmd_il2cpp(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: cescan il2cpp <global-metadata.dat> [--class <substr>] "
                        "[--fields] [--methods] [--object <class>] [--binary <GameAssembly>]\n");
        return 1;
    }
    const char* path = nullptr;
    pid_t pidArg = 0;
    std::string filter, binaryPath, objectClass;
    bool showFields = false, showMethods = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--pid") && i + 1 < argc) pidArg = parsePid(argv[++i]);
        else if (!strcmp(argv[i], "--class") && i + 1 < argc) filter = argv[++i];
        else if (!strcmp(argv[i], "--fields")) showFields = true;
        else if (!strcmp(argv[i], "--methods")) showMethods = true;
        else if (!strcmp(argv[i], "--binary") && i + 1 < argc) binaryPath = argv[++i];
        else if (!strcmp(argv[i], "--object") && i + 1 < argc) objectClass = argv[++i];
        else if (argv[i][0] != '-' && !path) path = argv[i];   // positional metadata file
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }   // a typo, not ignored
    }

    // --pid: resolve directly from a running Unity game. Auto-locates the metadata and
    // GameAssembly from its maps (through the sandbox root for Proton/Flatpak), so the
    // user needn't hunt for the files. Offsets are always resolved here.
    if (pidArg > 0) {
        LinuxProcessHandle proc(pidArg);
        ce::Il2CppBinaryLayout layout = ce::resolveIl2CppForProcess(proc);
        if (!layout.ok) { fprintf(stderr, "cescan il2cpp --pid: %s\n", layout.error.c_str()); return 1; }
        printf("IL2CPP resolved from pid %d: %zu classes\n", pidArg, layout.classes.size());

        if (!objectClass.empty()) {
            std::string full;
            for (const auto& c : layout.classes)
                if (c.fullName() == objectClass || c.name == objectClass) { full = c.fullName(); break; }
            if (full.empty())
                for (const auto& c : layout.classes)
                    if (c.fullName().find(objectClass) != std::string::npos) { full = c.fullName(); break; }
            if (full.empty()) { fprintf(stderr, "cescan il2cpp --object: class '%s' not found\n", objectClass.c_str()); return 1; }
            auto fields = ce::il2cppObjectFieldLayout(layout, full);
            printf("\nobject layout of %s (%zu instance fields, incl. inherited):\n", full.c_str(), fields.size());
            for (const auto& f : fields) {
                std::string from = (f.declaringType != full) ? ("  <- " + f.declaringType) : "";
                printf("  +0x%-5x %-24s %s%s\n", f.offset, f.typeName.c_str(), f.name.c_str(), from.c_str());
            }
            return 0;
        }

        size_t matched = 0, printed = 0; const size_t kCap = 200;
        for (const auto& c : layout.classes) {
            std::string full = c.fullName();
            if (!filter.empty() && full.find(filter) == std::string::npos) continue;
            ++matched; if (printed >= kCap) continue;
            printf("  %s  (%zu fields)\n", full.c_str(), c.fields.size());
            if (showFields)
                for (const auto& rf : c.fields) {
                    const char* kind = rf.isConst ? "const" : (rf.isStatic ? "static" : "");
                    printf("      +0x%-5x %-24s %-26s %s\n", rf.offset, rf.typeName.c_str(),
                           rf.name.c_str(), kind);
                }
            if (showMethods)
                for (const auto& m : c.methods)
                    printf("      method +0x%-8lx %s\n", (unsigned long)m.rva, m.name.c_str());
            ++printed;
        }
        if (matched > printed) printf("  ... %zu more (narrow with --class <substr>)\n", matched - printed);
        printf("(%zu matching class%s)\n", matched, matched == 1 ? "" : "es");
        return 0;
    }

    if (!path) { fprintf(stderr, "cescan il2cpp: need a global-metadata.dat path or --pid <pid>\n"); return 1; }
    std::ifstream in(path, std::ios::binary);
    if (!in) { fprintf(stderr, "cescan il2cpp: cannot open %s\n", path); return 1; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
    if (!isIl2CppMetadata(buf.data(), buf.size())) {
        fprintf(stderr, "cescan il2cpp: %s is not a global-metadata.dat (bad magic)\n", path);
        return 1;
    }
    auto md = parseIl2CppMetadata(buf.data(), buf.size());
    if (!md) { fprintf(stderr, "cescan il2cpp: failed to parse %s\n", path); return 1; }

    printf("global-metadata.dat: version %d, %zu names, %zu string literals\n",
           md->version, md->strings.size(), md->stringLiterals.size());
    if (!md->tablesDecoded) {
        printf("type/field tables: not decoded (metadata version %d has no known layout here;\n"
               "supported: 27-31). The names above are still available.\n", md->version);
        if (md->version > 31)
            printf("note: version %d is newer than this build knows; even the names may be "
                   "unreliable (the header layout can differ).\n", md->version);
        return 0;
    }

    printf("type/field tables: %zu types across %zu images\n",
           md->types.size(), md->images.size());

    // Resolve field byte offsets from the GameAssembly binary if we can find one.
    if (binaryPath.empty()) binaryPath = autoLocateGameAssembly(path);
    ce::Il2CppBinaryLayout layout;
    if (!binaryPath.empty()) {
        layout = ce::resolveIl2CppLayout(*md, binaryPath);
        if (layout.ok)
            printf("field offsets: resolved from %s\n", binaryPath.c_str());
        else
            printf("field offsets: unavailable (%s)\n", layout.error.c_str());
    } else {
        printf("field offsets: no GameAssembly binary found (pass --binary <path>)\n");
    }
    const bool haveOffsets = layout.ok && layout.classes.size() == md->types.size();

    // --object: print one class's COMPLETE instance layout (own + inherited).
    if (!objectClass.empty()) {
        if (!haveOffsets) {
            fprintf(stderr, "cescan il2cpp --object: needs the GameAssembly binary (pass --binary)\n");
            return 1;
        }
        std::string full;
        for (const auto& c : layout.classes) if (c.fullName() == objectClass) { full = objectClass; break; }
        if (full.empty())
            for (const auto& c : layout.classes) if (c.name == objectClass) { full = c.fullName(); break; }
        if (full.empty())
            for (const auto& c : layout.classes)
                if (c.fullName().find(objectClass) != std::string::npos) { full = c.fullName(); break; }
        if (full.empty()) { fprintf(stderr, "cescan il2cpp --object: class '%s' not found\n", objectClass.c_str()); return 1; }
        auto fields = ce::il2cppObjectFieldLayout(layout, full);
        printf("\nobject layout of %s (%zu instance fields, incl. inherited):\n", full.c_str(), fields.size());
        for (const auto& f : fields) {
            std::string from = (f.declaringType != full) ? ("  <- " + f.declaringType) : "";
            printf("  +0x%-5x %-24s %s%s\n", f.offset, f.typeName.c_str(), f.name.c_str(), from.c_str());
        }
        return 0;
    }

    printf("\nclasses%s%s:\n",
           filter.empty() ? " (add --class <substr> to filter, --fields to list fields)" : "",
           haveOffsets ? "" : " (offsets need the GameAssembly binary)");
    size_t matched = 0, printed = 0;
    const size_t kCap = 200;
    for (size_t ti = 0; ti < md->types.size(); ++ti) {
        const auto& t = md->types[ti];
        std::string full = t.fullName();
        if (!filter.empty() && full.find(filter) == std::string::npos) continue;
        ++matched;
        if (printed >= kCap) continue;
        printf("  %s  (%zu fields)\n", full.c_str(), t.fields.size());
        if (showFields) {
            for (size_t fi = 0; fi < t.fields.size(); ++fi) {
                if (haveOffsets) {
                    const auto& rf = layout.classes[ti].fields[fi];
                    const char* kind = rf.isConst ? "const" : (rf.isStatic ? "static" : "");
                    printf("      +0x%-5x %-24s %-26s %s\n", rf.offset, rf.typeName.c_str(),
                           rf.name.c_str(), kind);
                } else {
                    printf("      %s\n", t.fields[fi].name.c_str());
                }
            }
        }
        // Methods (resolved from the binary in the same pass as field offsets).
        if (showMethods && haveOffsets) {
            const auto& methods = layout.classes[ti].methods;
            for (const auto& m : methods)
                printf("      method +0x%-8lx %s\n", (unsigned long)m.rva, m.name.c_str());
            if (methods.empty())
                printf("      (no methods with a compiled body)\n");
        }
        ++printed;
    }
    if (matched > printed)
        printf("  ... %zu more (narrow with --class <substr>)\n", matched - printed);
    printf("(%zu matching class%s)\n", matched, matched == 1 ? "" : "es");
    return 0;
}

// Generate a unique AOB signature for a code address (portable across restarts).
static int cmd_signature(pid_t pid, uintptr_t addr, size_t maxBytes) {
    LinuxProcessHandle proc(pid);
    auto sig = ce::makeSignature(proc, addr, maxBytes);
    if (sig.pattern.empty()) {
        fprintf(stderr, "cescan signature: cannot build one at 0x%lx (unreadable/out of range)\n",
                (unsigned long)addr);
        return 1;
    }
    printf("%s\n", sig.pattern.c_str());
    const char* verdict =
        sig.incomplete ? "uniqueness NOT verified (part of the module could not be read)"
        : !sig.unique  ? "NOT unique within maxbytes (raise it)"
        : sig.moduleWide ? "unique in its module (not checked process-wide)"
                         : "unique in its memory region (not checked process-wide)";
    fprintf(stderr, "# %zu bytes, %s\n", sig.length, verdict);
    return 0;
}

// cescan analyze <pid> <what> [args] [--module <name>]
// Surfaces the static reverse-engineering toolkit (the same cecore functions the
// GUI and Lua use) from the shell. `what` is one of: strings, statics, caves
// [minSize], functions, xrefs <addr>, asm "<instruction>".
static int cmd_analyze(pid_t pid, int argc, char** argv) {
    if (argc < 1) {
        fprintf(stderr, "usage: cescan analyze <pid> <strings|statics|caves|functions|"
                        "xrefs <addr>|asm \"<insn>\"> [--module <name>]\n");
        return 1;
    }
    const char* what = argv[0];

    // Pull an optional --module <name> out of the tail; the rest are positionals.
    std::string modName;
    std::vector<const char*> pos;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--module")) {
            if (i + 1 >= argc) { fprintf(stderr, "cescan analyze: --module needs a name\n"); return 1; }
            modName = argv[++i];
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            fprintf(stderr, "cescan analyze: unknown option %s\n", argv[i]); return 1;
        } else pos.push_back(argv[i]);
    }

    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {   // nothing found is not "no strings"
        fprintf(stderr, "cescan analyze: %s\n", problem->c_str());
        return 1;
    }
    auto mods = proc.modules();
    if (mods.empty()) { fprintf(stderr, "cescan analyze: no modules for pid %d\n", pid); return 1; }
    const ce::ModuleInfo* mod = nullptr;
    if (!modName.empty()) {
        for (auto& m : mods) if (m.name == modName) { mod = &m; break; }
        if (!mod) { fprintf(stderr, "cescan analyze: module '%s' not found\n", modName.c_str()); return 1; }
    } else {
        mod = &mods.front();   // main executable is enumerated first
    }

    ce::CodeAnalyzer an(ce::analyzerArchFor(proc, mod->base));
    if (!strcmp(what, "strings")) {
        for (const auto& r : an.findReferencedStrings(proc, *mod))
            printf("0x%lx  %s\n", (unsigned long)r.target, r.text.c_str());
    } else if (!strcmp(what, "statics")) {
        for (const auto& s : an.findStatics(proc, *mod))
            printf("0x%lx  %zu refs\n", (unsigned long)s.address, s.references);
    } else if (!strcmp(what, "caves")) {
        size_t minSize = !pos.empty() ? (size_t)parseUInt(pos[0], "minimum size", 1u << 20) : 16;
        for (const auto& c : an.findCodeCaves(proc, *mod, minSize))
            printf("0x%lx  %zu bytes\n", (unsigned long)c.address, c.size);
    } else if (!strcmp(what, "functions")) {
        for (const auto& f : an.enumerateFunctions(proc, *mod))
            printf("0x%lx  %zu refs\n", (unsigned long)f.address, f.references);
    } else if (!strcmp(what, "xrefs")) {
        if (pos.empty()) { fprintf(stderr, "cescan analyze xrefs: need <addr>\n"); return 1; }
        // Any address form (module+offset too), like every other address argument.
        const std::string target_pid = std::to_string(pid);
        uintptr_t target = parseAddress(target_pid.c_str(), pos[0]);
        for (const auto& r : an.findReferencesTo(proc, *mod, target))
            printf("0x%lx  %s\n", (unsigned long)r.address, r.text.c_str());
    } else if (!strcmp(what, "asm")) {
        if (pos.empty()) { fprintf(stderr, "cescan analyze asm: need \"<instruction>\"\n"); return 1; }
        for (const auto& r : an.findAssemblyPattern(proc, *mod, pos[0]))
            printf("0x%lx  %s\n", (unsigned long)r.address, r.text.c_str());
    } else {
        fprintf(stderr, "cescan analyze: unknown '%s'\n", what);
        return 1;
    }
    fprintf(stderr, "# module %s @ 0x%lx\n", mod->name.c_str(), (unsigned long)mod->base);
    return 0;
}


static int cmd_gdb(int argc,char** argv) {
    if (argc<5) {usage();return 1;}
    const auto port=static_cast<uint16_t>(parseUInt(argv[3],"GDB port",65535));
    if (!port) {fprintf(stderr,"GDB port must be positive\n");return 1;}
    GdbProcessOptions options;std::vector<std::string> args;
    std::optional<ValueType> scanType;
    auto badArguments=[](){fprintf(stderr,"Invalid GDB arguments; use 'cescan gdb --help'\n");return 1;};
    for (int i=4;i<argc;++i) {
        if (!std::strcmp(argv[i],"--le") || !std::strcmp(argv[i],"--be")) {
            const auto order=!std::strcmp(argv[i],"--le") ? ByteOrder::Little : ByteOrder::Big;
            if (options.byteOrder!=ByteOrder::Unknown && options.byteOrder!=order) {fprintf(stderr,"Conflicting byte orders\n");return 1;}
            options.byteOrder=order;
        } else if (!std::strcmp(argv[i],"--width") && i+1<argc) {
            const auto width=static_cast<uint8_t>(parseUInt(argv[++i],"pointer width",8));
            if (width!=4 && width!=8) {fprintf(stderr,"Pointer width must be 4 or 8\n");return 1;}
            if (options.pointerWidth && options.pointerWidth!=width) {fprintf(stderr,"Conflicting pointer widths\n");return 1;}
            options.pointerWidth=width;
        } else if (!std::strcmp(argv[i],"--type") && i+1<argc) {
            if (scanType) return badArguments();
            scanType=parseValueType(argv[++i]);
            if (!scanType) {fprintf(stderr,"Unknown scan type\n");return 1;}
        } else args.emplace_back(argv[i]);
    }
    if (args.empty()) return badArguments();
    const auto& operation=args[0];
    if (scanType && operation!="scan") return badArguments();
    uintptr_t address=0;size_t size=0;ScanConfig config;
    std::vector<uint8_t> bytes;
    if (operation=="info") {if (args.size()!=1) return badArguments();}
    else if (operation=="reg") {if (args.size()!=2 && args.size()!=3) return badArguments();}
    else if (operation=="read" || operation=="disasm") {
        if (args.size()!=3) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"guest address",UINTPTR_MAX));
        size=static_cast<size_t>(parseUInt(args[2].c_str(),"read size or instruction count",operation=="read" ? (16u<<20) : 65536));
    } else if (operation=="write") {
        if (args.size()!=3) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"guest address",UINTPTR_MAX));
    } else if (operation=="scan") {
        if (args.size()!=4) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"scan address",UINTPTR_MAX));
        size=static_cast<size_t>(parseUInt(args[2].c_str(),"scan size",UINTPTR_MAX));
        if (!size || size>UINTPTR_MAX-address) {fprintf(stderr,"Invalid guest scan range\n");return 1;}
        config.valueType=scanType.value_or(ValueType::ByteArray);
        if (config.valueType==ValueType::ByteArray) {
            if (!config.parseAOB(args[3])) {fprintf(stderr,"Invalid guest scan pattern\n");return 1;}
        } else if (config.valueType==ValueType::String || config.valueType==ValueType::UnicodeString) {
            if (args[3].empty()) return badArguments();
            config.stringValue=args[3];
        } else if (config.valueType==ValueType::Float || config.valueType==ValueType::Double) {
            char* end=nullptr;errno=0;config.floatValue=std::strtod(args[3].c_str(),&end);
            if (end==args[3].c_str() || *end || (errno==ERANGE && (config.floatValue==0 || !std::isfinite(config.floatValue)))) {fprintf(stderr,"Invalid guest scan number\n");return 1;}
        } else if (config.valueType==ValueType::Byte || config.valueType==ValueType::Int16 ||
                   config.valueType==ValueType::Int32 || config.valueType==ValueType::Int64 || config.valueType==ValueType::Pointer) {
            bool valid=false;config.intValue=parseIntegerScalar(args[3],false,valid);
            if (!valid) {fprintf(stderr,"Invalid guest scan integer\n");return 1;}
        } else {fprintf(stderr,"Guest CLI scans support numeric, pointer, string, unicode and aob types\n");return 1;}
        options.regions.push_back({address,size,MemProt::ReadWrite,MemType::Private,MemState::Committed,{}});
        config.compareType=ScanCompare::Exact;config.alignment=1;
        config.startAddress=address;config.stopAddress=address+size-1;
    } else {fprintf(stderr,"Unknown GDB operation '%s'\n",operation.c_str());return 1;}
    if (operation=="write" || (operation=="reg" && args.size()==3)) {
        const auto& text=args[2];
        if (text.empty() || text.size()%2 || text.size()>(32u<<20)) {fprintf(stderr,"Expected hexadecimal byte pairs\n");return 1;}
        auto nibble=[](char c)->int {if (c>='0' && c<='9') return c-'0';if (c>='a' && c<='f') return c-'a'+10;if (c>='A' && c<='F') return c-'A'+10;return -1;};
        for (size_t i=0;i<text.size();i+=2) {
            int a=nibble(text[i]),b=nibble(text[i+1]);if (a<0 || b<0) {fprintf(stderr,"Invalid hexadecimal bytes\n");return 1;}
            bytes.push_back(static_cast<uint8_t>((a<<4)|b));
        }
    }
    auto opened=GdbProcessHandle::connect(argv[2],port,options);
    if (!opened) {fprintf(stderr,"GDB: %s\n",opened.error().c_str());return 1;}
    auto& process=**opened;
    if (operation=="info") {
        const auto description=process.targetDescription();const auto& target=process.registerDescription();
        if (!description.live) {fprintf(stderr,"GDB: %s\n",process.lastTransportError().c_str());return 1;}
        printf("transport=GDB architecture=%s pointerWidth=%u byteOrder=%s abi=%s registers=%zu\n",
            target.architecture.c_str(),description.program.pointerWidth,byteOrderName(description.program.byteOrder),
            targetAbiName(description.program.abi),target.registers.size());return 0;
    }
    if (operation=="reg") {
        if (args.size()==3) {auto result=process.writeRegister(args[1],bytes);if (!result) {fprintf(stderr,"%s\n",result.error().c_str());return 1;}}
        auto result=process.readRegister(args[1]);if (!result) {fprintf(stderr,"%s\n",result.error().c_str());return 1;}
        printf("%s=",args[1].c_str());for (uint8_t byte:*result) printf("%02x",byte);puts("");return 0;
    }
    if (operation=="write") {
        auto result=process.write(address,bytes.data(),bytes.size());
        if (!result || *result!=bytes.size()) {fprintf(stderr,"Incomplete GDB write (%zu of %zu bytes): %s\n",result ? *result : 0,bytes.size(),process.lastTransportError().c_str());return 1;}
        printf("Wrote %zu bytes\n",*result);return 0;
    }
    if (operation=="scan") {
        try {
            MemoryScanner scanner(1);auto result=scanner.firstScan(process,config);
            if (result.hasWriteError() || !process.targetDescription().live) {fprintf(stderr,"Guest scan failed or disconnected\n");return 1;}
            printf("Found %zu matches\n",result.count());
            ValueIoOptions display;display.byteOrder=result.byteOrder();display.pointerWidth=result.pointerWidth();
            std::vector<uint8_t> value(result.valueSize());
            for (size_t i=0;i<result.count();++i) {
                printf("0x%lx",static_cast<unsigned long>(result.address(i)));
                if (scanType) {
                    result.value(i,value.data(),value.size());
                    auto text=decodeTypedValue(config.valueType,value,display);
                    printf(" = %s",text ? text->c_str() : "??");
                }
                puts("");
            }
            return 0;
        } catch (const std::exception& error) {fprintf(stderr,"Guest scan: %s\n",error.what());return 1;}
    }
    if (operation=="disasm") {
        auto architecture=disassemblerArchFor(process,address);
        if (!architecture) {fprintf(stderr,"Guest instruction architecture is unavailable\n");return 1;}
        bytes.resize(size*16);auto read=process.read(address,bytes.data(),bytes.size());
        if (!read) {fprintf(stderr,"%s\n",process.lastTransportError().c_str());return 1;}
        Disassembler decoder(*architecture);auto instructions=decoder.disassemble(address,{bytes.data(),*read},size);
        for (const auto& instruction:instructions) printf("0x%lx  %s %s\n",static_cast<unsigned long>(instruction.address),instruction.mnemonic.c_str(),instruction.operands.c_str());
        return instructions.empty() && size ? 1 : 0;
    }
    bytes.resize(size);auto read=process.read(address,bytes.data(),bytes.size());
    if (!read) {fprintf(stderr,"%s\n",process.lastTransportError().c_str());return 1;}
    for (size_t i=0;i<*read;++i) printf("%02x",bytes[i]);
    puts("");
    return *read==size ? 0 : 1;
}

// mcp: the Model Context Protocol server on stdin and stdout.
static int mcpCommand(int argc, char** argv) {
    // Model Context Protocol server on stdin/stdout for AI agents (Claude Code,
    // Claude Desktop, ...). Writes to the game stay off unless asked for.
    ce::AgentSessionOptions options;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--allow-writes")) options.allowWrites = true;
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    options.stopRequested = [] { return g_freezeStop != 0; };   // a running watch ends on SIGTERM
    // stdout carries the protocol. Keep a private copy of it for responses and
    // point the ordinary stdout at stderr, so stray library output can never
    // corrupt the message stream.
    // The copy is written directly: reopening it by path fails when the
    // client's stdio is a socket, as Node-based clients use.
    fflush(stdout);
    const int protocolFd = dup(STDOUT_FILENO);
    if (protocolFd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) { perror("mcp"); return 1; }
    FdOutputBuffer protocolBuffer(protocolFd);
    std::ostream protocol(&protocolBuffer);
    fprintf(stderr, "cescan mcp: serving Cheat Engine tools on stdin/stdout (writes %s)\n",
            options.allowWrites ? "enabled" : "disabled");
    // End cleanly on SIGINT/SIGTERM or when the client goes away, so the
    // session's destructor undoes the scripts it enabled. Without
    // SA_RESTART a signal also ends a read waiting for the next request.
    signal(SIGPIPE, SIG_IGN);
    g_freezeStop = 0;
    struct sigaction stopAction {};
    stopAction.sa_handler = onFreezeSignal;
    sigemptyset(&stopAction.sa_mask);
    for (int sig : kStopSignals) sigaction(sig, &stopAction, nullptr);
    ce::AgentSession session(options);
    return ce::runMcpServer(std::cin, protocol, session, CECORE_VERSION, [] { return g_freezeStop != 0; });
}

// read: read typed values or bytes at an address.
static int readCommand(int argc, char** argv) {
    // Cap the requested size so an adversarial/typo'd argument can't trigger
    // an uncaught std::bad_alloc that terminates the process. 256 MB ceiling.
    constexpr unsigned long long kMaxReadSize = 256ull * 1024 * 1024;
    size_t size = 64;
    const char* typeStr = nullptr;
    ce::ValueCodec codec;
    bool bigEndian = false;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    int i = 4;
    // Optional positional [size] (only if it isn't the --type flag), then --type.
    if (argc >= 5 && argv[4][0] != '-') {
        size = static_cast<size_t>(parseUInt(argv[4], "read size", kMaxReadSize));
        i = 5;
    }
    for (; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) typeStr = argv[++i];
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    return cmd_read(parsePid(argv[2]), parseAddress(argv[2], argv[3]), size, typeStr, codec, bigEndian, encoding, byteOrder);
}

// write: write a typed value, optionally checking it stays.
static int writeCommand(int argc, char** argv) {
    ValueType vt = ValueType::Int32;
    ce::ValueCodec codec;
    bool bigEndian = false, terminate = false;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    int verifyMs = 0, findWriterSecs = 0;
    for (int i = 5; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) vt = parseType(argv[++i]);
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--terminate")) terminate = true;
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else if (!strcmp(argv[i], "--verify")) verifyMs = 200;
        else if (!strcmp(argv[i], "--verify-ms") && i + 1 < argc)
            verifyMs = static_cast<int>(parseUInt(argv[++i], "duration", INT_MAX));
        else if (!strcmp(argv[i], "--find-writer")) findWriterSecs = 5;
        else if (!strcmp(argv[i], "--find-writer-secs") && i + 1 < argc)
            findWriterSecs = static_cast<int>(parseUInt(argv[++i], "duration", 86400));
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    return cmd_write(parsePid(argv[2]), parseAddress(argv[2], argv[3]), argv[4], vt,
                     codec, verifyMs, findWriterSecs, bigEndian, terminate, encoding, byteOrder);
}

// freeze: hold a value at an address for a while.
static int freezeCommand(int argc, char** argv) {
    ValueType vt = ValueType::Int32;
    ce::ValueCodec codec;
    bool bigEndian = false, terminate = false, isSigned = true;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    unsigned interval = 100; size_t maxCycles = 0;
    ce::FreezeMode mode = ce::FreezeMode::Normal;
    for (int i = 5; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) {
            const char* type = argv[++i]; vt = parseType(type);
            isSigned = !(std::tolower(static_cast<unsigned char>(type[0])) == 'u' && std::isdigit(static_cast<unsigned char>(type[1])));
        }
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--terminate")) terminate = true;
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else if (!strcmp(argv[i], "--count") && i + 1 < argc)
            maxCycles = parseUInt(argv[++i], "freeze count", SIZE_MAX);
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc)
            interval = static_cast<unsigned>(parseUInt(argv[++i], "interval", UINT_MAX));
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char* m = argv[++i];
            if (!strcmp(m, "normal")) mode = ce::FreezeMode::Normal;
            else if (!strcmp(m, "floor")) mode = ce::FreezeMode::NeverDecrease;
            else if (!strcmp(m, "ceil"))  mode = ce::FreezeMode::NeverIncrease;
            else { fprintf(stderr, "freeze: --mode must be normal|floor|ceil\n"); return 1; }
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (interval < 1) interval = 1;
    return cmd_freeze(parsePid(argv[2]), parseAddress(argv[2], argv[3]), argv[4], vt, codec, interval, mode, bigEndian, maxCycles, terminate, encoding, isSigned, byteOrder, argv[3]);
}

// watch: report the code that writes (or accesses) an address.
static int watchCommand(int argc, char** argv) {
    bool writesOnly = true, showRegs = false; int watchSize = 4, duration = 10, mode = 0;
    for (int i = 4; i < argc; ++i) {
        if (!strcmp(argv[i], "--access")) writesOnly = false;
        else if (!strcmp(argv[i], "--writes")) writesOnly = true;
        else if (!strcmp(argv[i], "--regs")) showRegs = true;
        else if (!strcmp(argv[i], "--size") && i + 1 < argc) watchSize = (int)parseUInt(argv[++i], "size", 8);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = (int)parseUInt(argv[++i], "duration", 86400);
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char* m = argv[++i];
            if (!strcmp(m, "hw")) mode = 1;
            else if (!strcmp(m, "sw")) mode = 2;
            else if (!strcmp(m, "st")) mode = 3;
            else { fprintf(stderr, "watch: --mode must be hw|sw|st\n"); return 1; }
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (watchSize != 1 && watchSize != 2 && watchSize != 4 && watchSize != 8) {
        fprintf(stderr, "watch: --size must be 1, 2, 4 or 8\n");
        return 1;
    }
    if (duration < 1) duration = 1;
    return cmd_watch(parsePid(argv[2]), parseAddress(argv[2], argv[3]),
                     writesOnly, watchSize, duration, mode, showRegs);
}

int main(int argc, char** argv) {
    ce::scrubSecureEnvironment();   // before anything loads plugins (core/secure_exec.hpp)
    // Force the C locale so atof()/strtod() on scan values always use a '.'
    // decimal separator. cescan never calls setlocale(LC_ALL, "") so it is in the
    // C locale already, but pin it explicitly: this environment runs
    // LC_NUMERIC=tr_TR.UTF-8 (comma decimal), and a future dependency that
    // activates the environment locale would otherwise silently parse "3.14" as 3.
    std::setlocale(LC_ALL, "C");

    // Diagnostics: `CE_LOG=debug cescan …` (or per-category `CE_LOG=ptrace:trace`)
    // and `CE_LOG_FILE=/path` turn on cecore's logging with no rebuild.
    ce::log::initFromEnv();

    if (argc < 2) { usage(); return 1; }

    const char* cmd = argv[1];
    if (argc == 3 && (!std::strcmp(argv[2], "--help") || !std::strcmp(argv[2], "-h"))) { usage(); return 0; }

    if (!strcmp(cmd, "--version") || !strcmp(cmd, "-v") || !strcmp(cmd, "version")) {
        printf("cescan (cheat-engine-linux) %s\n", CECORE_VERSION);
        return 0;
    }

    if (!strcmp(cmd, "gdb")) return cmd_gdb(argc,argv);
    if (!strcmp(cmd, "mcp")) return mcpCommand(argc, argv);
    if (!strcmp(cmd, "ceserver")) {
        // Serve local processes to Cheat Engine (or another cecore) over the
        // ceserver protocol. Loopback only: the protocol grants full memory
        // access, so reach it remotely through an SSH tunnel.
        unsigned port = 52736;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--port") && i + 1 < argc) port = static_cast<unsigned>(parseUInt(argv[++i], "port", 65535));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        ce::os::CeserverServer server;
        const auto bound = server.start(static_cast<uint16_t>(port));
        if (!bound) { fprintf(stderr, "ceserver: could not listen on 127.0.0.1:%u\n", port); return 1; }
        printf("ceserver listening on 127.0.0.1:%u (Ctrl-C to stop)\n", bound);
        fflush(stdout);
        g_freezeStop = 0;
        catchStopSignals();
        const struct timespec tick{0, 200 * 1000000L};
        while (!g_freezeStop && server.running()) nanosleep(&tick, nullptr);
        server.stop();
        return 0;
    }

    if (!strcmp(cmd, "list")) {
        return cmd_list();
    }
    else if (!strcmp(cmd, "regions") && argc >= 3) {
        return cmd_regions(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "modules") && argc >= 3) {
        return cmd_modules(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "symbols") && argc >= 3) {
        std::string filter;
        bool all = false;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--all")) all = true;
            else if (filter.empty() && argv[i][0] != '-') filter = argv[i];
            else { fprintf(stderr, "Unknown or repeated option: %s\n", argv[i]); return 1; }
        }
        return cmd_symbols(parsePid(argv[2]), filter, all);
    }
    else if (!strcmp(cmd, "info") && argc >= 3) {
        return cmd_info(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "tree") && argc >= 3) {
        return cmd_tree(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "guest-scan") && argc >= 4) {
        ValueType vt = ValueType::Int32; bool be = false; size_t align = 0;
        GsOp op = GsOp::ExactFirst; ce::GuestCompare cmp = ce::GuestCompare::Changed;
        const char* val = nullptr;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--type") && i + 1 < argc) vt = parseType(argv[++i]);
            else if (!strcmp(argv[i], "--be")) be = true;
            else if (!strcmp(argv[i], "--align") && i + 1 < argc)
                align = static_cast<size_t>(parseUInt(argv[++i], "alignment", 4096));
            else if (!strcmp(argv[i], "--unknown")) op = GsOp::UnknownFirst;
            else if (!strcmp(argv[i], "--next")) op = GsOp::ExactNext;
            else if (!strcmp(argv[i], "--changed"))   { op = GsOp::Compare; cmp = ce::GuestCompare::Changed; }
            else if (!strcmp(argv[i], "--unchanged")) { op = GsOp::Compare; cmp = ce::GuestCompare::Unchanged; }
            else if (!strcmp(argv[i], "--increased")) { op = GsOp::Compare; cmp = ce::GuestCompare::Increased; }
            else if (!strcmp(argv[i], "--decreased")) { op = GsOp::Compare; cmp = ce::GuestCompare::Decreased; }
            else if (!strncmp(argv[i], "--", 2) || val) {   // an unknown option, or a second value
                fprintf(stderr, "Unknown or extra argument: %s\n", argv[i]); return 1;
            }
            else val = argv[i];   // the one positional after the pid is the value
        }
        if ((op == GsOp::ExactFirst || op == GsOp::ExactNext) && !val) {
            fprintf(stderr, "guest-scan: missing <value>\n"); return 1;
        }
        return cmd_guest_scan(parsePid(argv[2]), val, vt, be, align, op, cmp);
    }
    else if (!strcmp(cmd, "guest-write") && argc >= 5) {
        ValueType vt = ValueType::Int32; bool be = false, typeSet = false, beSet = false;
        for (int i = 5; i < argc; ++i) {
            if (!strcmp(argv[i], "--type") && i + 1 < argc) { vt = parseType(argv[++i]); typeSet = true; }
            else if (!strcmp(argv[i], "--be")) { be = true; beSet = true; }
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_guest_write(parsePid(argv[2]), parseUInt(argv[3], "guest address", UINT64_MAX), argv[4],
                               vt, be, typeSet, beSet);
    }
    else if (!strcmp(cmd, "read") && argc >= 4) return readCommand(argc, argv);
    else if (!strcmp(cmd, "write") && argc >= 5) return writeCommand(argc, argv);
    else if (!strcmp(cmd, "freeze") && argc >= 5) return freezeCommand(argc, argv);
    else if (!strcmp(cmd, "accessed") && argc >= 4) {
        int duration = 4;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = (int)parseUInt(argv[++i], "duration", 600);
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_accessed(parsePid(argv[2]), parseAddress(argv[2], argv[3]), std::max(duration, 1));
    }
    else if (!strcmp(cmd, "watch") && argc >= 4) return watchCommand(argc, argv);
    else if (!strcmp(cmd, "disasm") && argc >= 4) {
        // Bound count before the buffer's count*15 multiply (which would otherwise
        // overflow/throw on huge or negative input).
        constexpr unsigned long long kMaxDisasmCount = 100000;
        const pid_t pid = parsePid(argv[2]);
        const uintptr_t addr = parseAddress(argv[2], argv[3]);
        size_t count = 20;
        const char* archStr = nullptr;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--arch") && i + 1 < argc) archStr = argv[++i];
            else if (argv[i][0] != '-') count = static_cast<size_t>(parseUInt(argv[i], "disasm count", kMaxDisasmCount));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        Arch arch = Arch::X86_64;
        if (archStr) {
            auto a = parseArch(archStr);
            if (!a) { fprintf(stderr, "disasm: --arch must be x86-32|x86-64|arm32|arm64\n"); return 1; }
            arch = *a;
        } else {
            auto detected = autoDisasmArch(pid, addr);
            if (!detected) { fprintf(stderr, "disasm: %s\n", detected.error().c_str()); return 1; }
            arch = *detected;
        }
        return cmd_disasm(pid, addr, count, arch);
    }
    else if (!strcmp(cmd, "asm") && argc >= 3) {
        Arch arch = Arch::X86_64;
        uintptr_t origin = 0;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--arch") && i + 1 < argc) {
                auto a = parseArch(argv[++i]);
                if (!a) { fprintf(stderr, "asm: --arch must be x86-32|x86-64|arm32|arm64\n"); return 1; }
                arch = *a;
            } else if (!strcmp(argv[i], "--origin") && i + 1 < argc) {
                origin = static_cast<uintptr_t>(parseUInt(argv[++i], "assembly origin", UINTPTR_MAX));
            } else {
                fprintf(stderr, "asm: unknown or incomplete option: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_asm(argv[2], arch, origin);
    }
    else if (!strcmp(cmd, "scan") && argc >= 3) {
        pid_t pid = parsePid(argv[2]);
        return cmd_scan(pid, argc - 2, argv + 2);
    }
    else if (!strcmp(cmd, "pointerscan") && argc >= 4) {
        pid_t pid = parsePid(argv[2]);
        uintptr_t target = parseAddress(argv[2], argv[3]);
        // The work grows as fanout^depth: deeper or wider scans do not finish.
        int depth = (argc >= 5) ? static_cast<int>(parseUInt(argv[4], "depth", ce::kPointerScanMaxDepth)) : 4;
        int offset = (argc >= 6) ? static_cast<int>(parseUInt(argv[5], "offset", ce::kPointerScanMaxOffset)) : 2048;
        if (depth < 1) { fprintf(stderr, "pointerscan: depth must be at least 1\n"); return 1; }
        return cmd_pointerscan(pid, target, depth, offset);
    }
    else if (!strcmp(cmd, "deref") && argc >= 4) {
        return cmd_deref(parsePid(argv[2]), argc - 3, argv + 3);
    }
    else if (!strcmp(cmd, "autoasm") && argc >= 4) {
        std::optional<unsigned> disableAfter;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--disable-after") && i + 1 < argc)
                disableAfter = static_cast<unsigned>(parseUInt(argv[++i], "disable delay", UINT_MAX));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_autoasm(parsePid(argv[2]), argv[3], disableAfter);
    }
    else if (!strcmp(cmd, "lua")) {
        return cmd_lua(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "il2cpp") && argc >= 3) {
        return cmd_il2cpp(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "signature") && argc >= 4) {
        size_t maxBytes = (argc >= 5) ? (size_t)parseUInt(argv[4], "maxbytes", 1024) : 64;
        return cmd_signature(parsePid(argv[2]), parseAddress(argv[2], argv[3]), maxBytes);
    }
    else if (!strcmp(cmd, "analyze") && argc >= 4) {
        return cmd_analyze(parsePid(argv[2]), argc - 3, argv + 3);
    }
    else if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage();
        return 0;
    }
    else {
        // A known command that matched no branch is missing arguments.
        static const char* const known[] = {"accessed", "analyze", "asm", "autoasm", "ceserver", "deref", "disasm",
            "freeze", "gdb", "guest-scan", "guest-write", "il2cpp", "info", "list", "lua", "mcp", "modules",
            "pointerscan", "read", "regions", "scan", "signature", "symbols", "tree", "watch", "write"};
        const bool isKnown = std::any_of(std::begin(known), std::end(known), [&](const char* name) { return !strcmp(cmd, name); });
        if (isKnown) fprintf(stderr, "Missing arguments for '%s'; see the usage below.\n", cmd);
        else fprintf(stderr, "Unknown command: %s\n", cmd);
        usage();
        return 1;
    }
}
