#pragma once
/// Multi-threaded memory scanner.
/// Ports the core algorithm from CE's memscan.pas.

#include "core/types.hpp"
#include "platform/process_api.hpp"
#include <functional>
#include <atomic>
#include <filesystem>
#include <memory>
#include <vector>
#include <optional>
#include <string>
#include <string_view>

namespace ce {

/// UTF-8 <-> code-page string conversion (iconv charset name, e.g. "CP1252"), shared by
/// code-page-aware string scanning and result display. `encode` turns UTF-8 text into
/// bytes in `encoding`; `decode` turns `len` bytes in `encoding` back into UTF-8. A
/// UTF-8/empty encoding or an unavailable charset passes the bytes through unchanged;
/// bytes that don't map are skipped rather than throwing.
std::vector<std::uint8_t> encodeStringBytes(const std::string& text, const std::string& encoding);
std::string decodeStringBytes(const std::uint8_t* data, std::size_t len, const std::string& encoding);

/// Remove scan directories under `root` left by a process of this host that is
/// gone, and kept ones a week old. Scans do this once per process on their own;
/// declared here for tests.
void pruneStaleScanDirectories(const std::filesystem::path& root);

/// Tri-state region-protection filter (CE's grey/checked/unchecked boxes):
/// Any = don't care, Yes = region must have the bit, No = must NOT have it.
enum class ProtMatch { Any, Yes, No };

/// Configuration for a memory scan.
struct ScanConfig {
    // Exact integer comparison boundary from a textual All-scan value. Keep
    // decimal fractions and large integers independent of double rounding.
    struct AllIntegerValue {
        uint64_t magnitude = 0;
        bool negative = false, fractional = false, outsideMagnitude = false, unordered = false;
        int compare(int64_t current) const;
    };
    struct GroupedTerm {
        ValueType valueType = ValueType::Int32;
        size_t offset = 0;
        int64_t intValue = 0;
        double floatValue = 0.0;
        std::string stringValue;
        std::vector<uint8_t> byteArray;
        std::vector<uint8_t> byteArrayMask;
        std::vector<uint8_t> byteMask;
    };

    ValueType   valueType    = ValueType::Int32;
    // Unknown/zero means detect the selected program's data format. Explicit
    // values permit scanning a known data encoding independently of its code ISA.
    ByteOrder   byteOrder   = ByteOrder::Unknown;
    uint8_t     pointerWidth = 0;
    ScanCompare compareType  = ScanCompare::Exact;
    size_t      alignment    = 4;        // Scan alignment (1=unaligned, 2, 4, 8)
    uintptr_t   startAddress = 0;
    uintptr_t   stopAddress  = UINTPTR_MAX; // Inclusive last byte, as shown by the GUI To field.
    ProtMatch   writableMatch   = ProtMatch::Any;   // CE "Writable" tri-state box
    ProtMatch   executableMatch = ProtMatch::Any;   // CE "Executable" tri-state box
    bool        scanPrivate = true;
    bool        scanImage   = true;
    bool        scanMapped  = true;
    int         roundingType       = 0;   // 0=exact, 1=rounded, 2=truncated, 3=extreme
    int         floatDecimals      = -1;  // decimal places in the search value (-1=unknown);
                                          // roundingType 1 matches within half the last place
    double      floatTolerance     = 0.0; // Override tolerance for extreme comparisons
    bool        percentageScan     = false;
    double      percentageValue    = 0.0;
    double      percentageValue2   = 0.0; // For percentage "between" comparisons

    // Search values (interpretation depends on valueType + compareType)
    int64_t     intValue     = 0;
    int64_t     intValue2    = 0;  // For "between" comparisons
    double      floatValue   = 0;
    double      floatValue2  = 0;
    std::optional<AllIntegerValue> allIntegerValue, allIntegerValue2;
    std::string stringValue;
    std::string stringEncoding;      // Empty/UTF-8 = raw UTF-8 bytes, otherwise iconv target encoding
    bool        caseSensitive = true; // String/Text scans: false = case-insensitive (ASCII fold)
    std::vector<uint8_t> byteArray;
    std::vector<uint8_t> byteArrayMask; // per-byte AND-mask (0xFF match, 0x00 wildcard, 0xF0/0x0F nibble)
    std::vector<uint8_t> byteMask;   // Bit mask for binary scans: 1 bits must match
    std::string binaryString;        // Binary pattern: "0110??01" (? = wildcard bit)
    std::vector<GroupedTerm> groupedTerms;
    std::string groupedExpression;
    std::string customFormula;
    size_t customValueSize = 4;

    /// Parse an AOB pattern like "7F 45 ?? 46" into byteArray + byteArrayMask
    /// Parse an AOB pattern ("48 8B ?? 05"). Returns false if the pattern is
    /// empty or contains a token that is neither hex nor a wildcard (?/*), so
    /// callers can reject typos instead of silently scanning a wrong pattern.
    bool parseAOB(const std::string& pattern);

    /// Parse a binary pattern like "0110??01" into byteArray + mask. Returns
    /// false when it is empty or has anything but 0, 1, ?, * and spaces.
    bool parseBinary(const std::string& pattern);

    /// Encoded byte length of stringValue for ValueType::String scans.
    size_t stringValueSize() const;

    /// Parse grouped expressions like "i32:100@0;float:1.5@4;byte:7@8".
    bool parseGrouped(const std::string& expression, std::string* error = nullptr);

    /// Strict shared All-number parsing. Between requires both bounds; compares
    /// without a search value ignore these fields. Failure leaves values intact.
    bool parseAllValues(std::string_view first, std::string_view second = {}, bool hex = false);
    /// Floating inputs share strict syntax and exponent-adjusted decimal precision.
    bool parseFloatingValues(std::string_view first, std::string_view second = {});

    /// Size in bytes of one grouped result block.
    size_t groupedValueSize() const;
};

/// Holds scan results on disk. Supports iteration without loading all into memory.
class ScanResult {
public:
    ScanResult() = default;
    ~ScanResult();
    ScanResult(const ScanResult&) = delete;
    ScanResult& operator=(const ScanResult&) = delete;
    ScanResult(ScanResult&& other) noexcept;
    ScanResult& operator=(ScanResult&& other) noexcept;
    /// `storeFirst` controls whether a separate first-scan-value stream is
    /// written. A first scan has firstValue == value for every match, so it
    /// passes false and skips the duplicate stream (a third of the output for a
    /// 4-byte type); firstValue(i) then transparently falls back to value(i). A
    /// next scan keeps them distinct and passes true.
    explicit ScanResult(const std::filesystem::path& dir, bool storeFirst = true);

    size_t count() const { return count_; }
    /// Byte stride of each persisted value record (0 if empty).
    size_t valueSize() const { return valueSize_; }
    bool empty() const { return count_ == 0; }
    /// True if backing files could not be opened, read or fully written, or their
    /// persisted layout is invalid. Consumers must treat the result as unreliable.
    bool hasWriteError() const { return writeError_; }
    /// What failed first ("write values.bin: No space left on device"), or
    /// empty when nothing recorded a cause.
    const std::string& writeErrorReason() const { return writeErrorReason_; }
    bool hasDataFormat() const { return hasDataFormat_; }
    /// All-type candidates: bits 0..5 select Byte, Int16, Int32, Int64,
    /// Float and Double. Each row retains only types surviving every scan.
    bool hasAllTypeCandidates() const { return hasAllTypes_; }
    void enableAllTypeCandidates();
    uint8_t allTypeCandidates(size_t i) const;
    size_t allTypeValueSize(size_t i) const;
    void addAllTypeResult(uintptr_t addr,const void* value,uint8_t candidates);
    void addAllTypeResult(uintptr_t addr,const void* value,const void* firstValue,uint8_t candidates);
    ByteOrder byteOrder() const { return byteOrder_; }
    uint8_t pointerWidth() const { return pointerWidth_; }
    // Persist the sample format without changing their raw target byte layout.
    void setDataFormat(ByteOrder order, uint8_t pointerWidth);
    /// Mark the result truncated/unreliable, keeping the first reason given.
    void markWriteError(const std::string& reason = {}) {
        writeError_ = true;
        if (writeErrorReason_.empty()) writeErrorReason_ = reason;
    }

    /// Read address at index i.
    uintptr_t address(size_t i) const;

    /// Read value bytes at index i.
    void value(size_t i, void* buf, size_t valueSize) const;

    /// Read original first-scan value bytes at index i.
    void firstValue(size_t i, void* buf, size_t valueSize) const;

    /// Iterate all results.
    void forEach(const std::function<void(uintptr_t addr, const void* value, size_t valueSize)>& callback, size_t valueSize) const;

    const std::filesystem::path& directory() const { return dir_; }

    /// A scan's final result owns its scan directory (the results and every
    /// worker shard under it) and deletes it when destroyed, so discarded scans
    /// do not pile up in the temporary directory. A result opened from an
    /// existing directory owns nothing. The result also holds a shared flock on
    /// the directory's .lock file while it lives, so the stale-directory
    /// cleanup of another instance (another host on a shared home) leaves a
    /// scan alone however long it stays open.
    void adoptDirectory(const std::filesystem::path& root);
    /// Leave the files on disk after this object is gone (the CLI prints the
    /// directory for a later --previous scan). Kept directories are marked so
    /// the stale-directory cleanup gives them a week instead of removing them
    /// once this process exits.
    void keepFiles();

    /// Each backing shard's directory and record count, in address order. A scan
    /// splits its output across worker shards and the result references them in
    /// place (via a shards.txt manifest) instead of concatenating into one file,
    /// so there is no merge copy. Consumers that stream the raw record files
    /// (nextScan) iterate these; a single-file result reports one shard.
    struct ShardInfo { std::filesystem::path dir; size_t count; };
    std::vector<ShardInfo> shardLayout() const;

    /// Byte stride of one persisted value record, derived from a shard's
    /// values.bin sizes (0 if empty/invalid). Validates that every nonempty shard
    /// uses the same stride so a next scan can detect truncation or size changes.
    size_t recordStride() const;

    /// Add a result (used during scanning).
    void addResult(uintptr_t addr, const void* value, size_t valueSize);
    void addResult(uintptr_t addr, const void* value, const void* firstValue, size_t valueSize);

    /// Flush buffered results to disk.
    void flush();

    /// Finalize (close files, update count).
    void finalize();

    // Address-encoding helpers (public so the next-scan reader can decode a
    // shard directly). A frame is a (base, start-local-index, count) run;
    // offsets.bin holds one uint32 per match. address = base + offset.
    struct Frame { uint64_t base; size_t start; size_t count; };
    static std::vector<Frame> loadFrames(const std::filesystem::path& dir); // read frames.bin
    static uintptr_t reconstruct(const std::vector<Frame>& frames, size_t local, uint32_t offset);

private:
    std::filesystem::path dir_;
    std::filesystem::path ownedRoot_;
    int lockFd_ = -1;   // the owned directory's .lock, held with LOCK_SH
    size_t count_ = 0;
    size_t valueSize_ = 0;
    bool hasDataFormat_ = false;
    bool hasAllTypes_ = false;
    ByteOrder byteOrder_ = ByteOrder::Unknown;
    uint8_t pointerWidth_ = 0;
    void loadDataFormat();

    bool writeError_ = false;   // a backing-file write was short/failed
    std::string writeErrorReason_;
    void failFile(const char* what, const char* file, int err);
    bool storeFirst_ = true;    // write a separate first_values stream
    bool finalized_ = true;
    void swap(ScanResult& other) noexcept;

    // Addresses are stored compactly as 4-byte offsets from a frame base rather
    // than 8-byte absolutes. A frame is a (base, count) run of consecutive
    // matches within 2^32 of the base; a new frame opens whenever an address is
    // >= 2^32 past the current base (matches arrive in ascending order, so this
    // is rare — usually one frame per region). address(i) = frameBase + offset.
    // This roughly halves the address stream for every scan.
    std::vector<uint32_t> offsetBuf_;
    std::vector<uint8_t> valueBuf_;
    std::vector<uint8_t> firstValueBuf_;
    std::vector<uint8_t> allTypeBuf_;
    int allTypeFd_ = -1;
    int offsetFd_ = -1;
    int valueFd_ = -1;
    int firstValueFd_ = -1;
    uint64_t curFrameBase_ = 0;                       // base of the open frame
    uint64_t curFrameCount_ = 0;                      // matches in the open frame
    bool haveFrame_ = false;
    std::vector<std::pair<uint64_t, uint64_t>> frames_; // completed (base, count)

    // Read-side shard layout. A finalized write result and a single-directory
    // result are one implicit shard (dir_); a scan output assembled from workers
    // lists each worker directory here (loaded from a shards.txt manifest), so
    // reads span the shards without a physical merge. Each shard carries its
    // frame table for address reconstruction.
    struct Shard { std::filesystem::path dir; size_t count; size_t cum; std::vector<Frame> frames; };
    std::vector<Shard> shards_;
    void loadShards();                     // populate shards_ + count_ from dir_
    const Shard* shardAt(size_t i) const;  // shard holding global index i (or null)
};

/// The memory scanner engine.
class MemoryScanner {
public:
    explicit MemoryScanner(int threadCount = 0); // 0 = auto (CPU count)

    /// First scan — searches all readable memory regions for the value.
    ScanResult firstScan(ProcessHandle& proc, const ScanConfig& config);

    /// Next scan — narrows previous results.
    ScanResult nextScan(ProcessHandle& proc, const ScanConfig& config, const ScanResult& previous);

    /// Progress (0.0 to 1.0).
    float progress() const { return progress_.load(std::memory_order_relaxed); }

    /// Cancel a running scan.
    void cancel() { cancelled_.store(true, std::memory_order_relaxed); }

private:
    int threadCount_;
    std::atomic<float> progress_{0};
    std::atomic<bool> cancelled_{false};

    static size_t valueSizeFor(ValueType vt);
};

/// Build a new ScanResult (in a fresh scan directory) holding only the source rows
/// whose index is NOT flagged in `remove` (indices past remove.size() are kept). Each
/// survivor's current value and first-scan value are preserved, so a subsequent Next
/// Scan narrows the pruned set consistently. Backs CE's "remove selected addresses from
/// the list". Reads only the on-disk result (independent of the live process);
/// unit-tested. `valueSize` is the result's per-record value stride.
std::unique_ptr<ScanResult> pruneScanResult(const ScanResult& src, size_t valueSize,
                                             const std::vector<bool>& remove);

} // namespace ce
