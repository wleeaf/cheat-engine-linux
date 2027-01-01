// Native 32-bit engines still need full /proc memory offsets and inode values.
#if defined(__arm__) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif
#include "core/target_capabilities.hpp"
#include "platform/linux/target_syscall.hpp"
#include "platform/linux/memory_image.hpp"
#include "platform/linux/register_image.hpp"
#include "platform/linux/arm64_vector_return.hpp"
#include "core/log.hpp"
#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <cstdio>
#include <string_view>
#include <limits>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <map>
#include <new>
#include <chrono>
#include <tuple>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <elf.h>
#include <dirent.h>
#if defined(__x86_64__) || defined(__i386__)
#include <sys/user.h>
#include "arch/disassembler.hpp"
#elif defined(__aarch64__)
#include <asm/ptrace.h>
#endif

namespace ce::os {
namespace {
std::unexpected<std::error_code> unsupported() {
    return std::unexpected(std::make_error_code(std::errc::not_supported));
}
std::error_code currentError() { return {errno, std::system_category()}; }
std::error_code invalid() { return std::make_error_code(std::errc::invalid_argument); }

// Task birth is independent of executable metadata and uses no heap storage.
std::expected<uint64_t, std::error_code> readTaskBirth(const char* path,char* state=nullptr,bool* exiting=nullptr) {
    char contents[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return std::unexpected(currentError());
    ssize_t count;
    do { count = ::read(fd, contents, sizeof(contents) - 1); } while (count < 0 && errno == EINTR);
    auto error = currentError();
    close(fd);
    if (count < 0) return std::unexpected(error);
    contents[count] = '\0';
    char* field = std::strrchr(contents, ')');
    if (!field) return std::unexpected(invalid());
    ++field;
    if (state) { while (*field==' ') ++field; *state=*field; }
    for (int index = 0; index < 19; ++index) {
        while (*field == ' ') ++field;
        if (exiting && index==6) { // /proc stat field 9: exported task flags.
            char* end=nullptr; errno=0;
            const auto flags=std::strtoull(field,&end,10);
            if (errno || end==field || *end!=' ') return std::unexpected(invalid());
            // PF_POSTCOREDUMP is set on entry to do_exit, before the EXIT stop;
            // PF_EXITING follows before exit_mm. Neither task can return to user code.
            *exiting=(flags&12)!=0;
        }
        while (*field && *field != ' ') ++field;
        if (!*field) return std::unexpected(invalid());
    }
    while (*field == ' ') ++field;
    char* end = nullptr;
    errno = 0;
    uint64_t start = std::strtoull(field, &end, 10);
    if (errno || end == field || (*end != ' ' && *end != '\0') || !start) return std::unexpected(invalid());
    return start;
}
std::expected<uint64_t,std::error_code> taskStartTime(pid_t pid,char* state=nullptr,bool* exiting=nullptr) {
    char path[64];
    std::snprintf(path,sizeof(path),"/proc/%ld/stat",static_cast<long>(pid));
    return readTaskBirth(path,state,exiting);
}
// ESRCH alone also describes a seized task that is running. Confirm release
// using kernel-exported ownership, without allocating during recovery.
Result<pid_t> taskTracer(pid_t tid) {
    char path[64],contents[4096];
    std::snprintf(path,sizeof(path),"/proc/%ld/status",static_cast<long>(tid));
    const int fd=open(path,O_RDONLY|O_CLOEXEC);
    const auto unavailable=std::make_error_code(std::errc::resource_unavailable_try_again);
    if (fd<0) return std::unexpected(unavailable);
    size_t used=0;
    while (used<sizeof(contents)-1) {
        ssize_t count;
        do { count=::read(fd,contents+used,sizeof(contents)-1-used); } while (count<0 && errno==EINTR);
        if (count<=0) break;
        used+=static_cast<size_t>(count);contents[used]='\0';
        const char* field=std::strstr(contents,"\nTracerPid:");
        if (!field) continue;
        field+=11;
        if (!std::strchr(field,'\n')) continue;
        while (*field==' ' || *field=='\t') ++field;
        char* end=nullptr;errno=0;
        const long tracer=std::strtol(field,&end,10);
        const bool valid=!errno && end!=field && *end=='\n' && tracer>=0 &&
            tracer<=std::numeric_limits<pid_t>::max();
        close(fd);
        if (valid) return static_cast<pid_t>(tracer);
        return std::unexpected(unavailable);
    }
    close(fd);
    return std::unexpected(unavailable);
}
} // namespace

std::expected<pid_t,std::error_code> processMemoryTask(pid_t pid) {
    char state=0;
    bool exiting=false;
    auto birth=taskStartTime(pid,&state,&exiting);
    if (!birth) return std::unexpected(birth.error());
    if (!exiting && state!='Z' && state!='X' && state!='x') return pid;
    char path[128];
    std::snprintf(path,sizeof(path),"/proc/%ld/task",static_cast<long>(pid));
    DIR* directory=opendir(path);
    if (!directory) return std::unexpected(currentError());
    struct CloseDirectory { void operator()(DIR* d) const { closedir(d); } };
    std::unique_ptr<DIR,CloseDirectory> owned(directory);
    while (auto* entry=readdir(directory)) {
        char* end=nullptr; errno=0;
        const long candidate=std::strtol(entry->d_name,&end,10);
        if (errno || !*entry->d_name || *end || candidate<=0 || candidate>INT32_MAX || candidate==pid) continue;
        std::snprintf(path,sizeof(path),"/proc/%ld/task/%ld/stat",static_cast<long>(pid),candidate);
        auto member=readTaskBirth(path,&state,&exiting);
        if (!member || exiting || state=='Z' || state=='X' || state=='x') continue;
        // Bind the numeric task used by process_vm/ptrace to this membership.
        auto actual=taskStartTime(static_cast<pid_t>(candidate),&state,&exiting);
        auto parent=taskStartTime(pid);
        if (!parent) return std::unexpected(parent.error());
        if (*parent!=*birth) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
        if (actual && *actual==*member && !exiting && state!='Z' && state!='X' && state!='x') return static_cast<pid_t>(candidate);
    }
    return std::unexpected(std::make_error_code(std::errc::no_such_process));
}

std::expected<TargetProcessIdentity,std::error_code> processMemoryIdentity(pid_t pid) {
    auto birth=taskStartTime(pid);
    if (!birth) return std::unexpected(birth.error());
    auto task=processMemoryTask(pid);
    if (!task) return std::unexpected(task.error());
    auto identity=targetProcessIdentity(*task);
    if (!identity) return std::unexpected(identity.error());
    if (*task!=pid) {
        char path[128];
        std::snprintf(path,sizeof(path),"/proc/%ld/task/%ld/stat",static_cast<long>(pid),static_cast<long>(*task));
        auto member=readTaskBirth(path);
        if (!member || *member!=identity->startTime)
            return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    }
    auto actual=taskStartTime(pid);
    if (!actual) return std::unexpected(actual.error());
    if (*actual!=*birth) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    identity->pid=pid; identity->startTime=*birth;
    return *identity;
}

std::expected<TargetProcessIdentity, std::error_code> targetProcessIdentity(pid_t pid) {
    auto birth=taskStartTime(pid);
    if (!birth) return std::unexpected(birth.error());
    char path[64];
    std::snprintf(path,sizeof(path),"/proc/%ld/exe",static_cast<long>(pid));
    struct stat executable{};
    const int read=stat(path,&executable);
    const auto imageError=read ? currentError() : std::error_code{};
    // Do not combine an old task birth with a replacement task's executable.
    auto actual=taskStartTime(pid);
    if (!actual) return std::unexpected(actual.error());
    if (*actual!=*birth) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    if (imageError) {
        // Missing /proc/pid/exe is not proof of task exit. The task is still
        // present, so callers must retain owned recovery rather than retire it.
        if (imageError==std::errc::no_such_file_or_directory || imageError==std::errc::no_such_process)
            return std::unexpected(std::make_error_code(std::errc::resource_unavailable_try_again));
        return std::unexpected(imageError);
    }
    return TargetProcessIdentity{pid,*birth,static_cast<uint64_t>(executable.st_dev),static_cast<uint64_t>(executable.st_ino)};
}

std::expected<TargetSyscallPlan, std::error_code> targetSyscallPlan(
    const TargetMachine& machine, InstructionMode mode, MemorySyscall operation,
    std::array<uint64_t, 6> arguments) {
    TargetSyscallPlan plan;
    plan.arguments = arguments;
    bool linuxX86 = machine.abi == TargetAbi::LinuxI386 || machine.abi == TargetAbi::LinuxX86_64 ||
                    machine.abi == TargetAbi::LinuxX32;
    if (mode == InstructionMode::X86_32 && machine.isX86() && linuxX86) {
        plan.number = operation == MemorySyscall::Map ? 192 : operation == MemorySyscall::Unmap ? 91 : 125;
        plan.instruction = {0xcd, 0x80}; plan.resultWidth = 4;
    } else if (mode == InstructionMode::X86_64 && machine.architecture == CpuArchitecture::X86_64 &&
               (machine.abi == TargetAbi::LinuxX86_64 || machine.abi == TargetAbi::LinuxX32)) {
        plan.number = operation == MemorySyscall::Map ? 9 : operation == MemorySyscall::Unmap ? 11 : 10;
        if (machine.abi == TargetAbi::LinuxX32) plan.number |= 0x40000000;
        plan.instruction = {0x0f, 0x05}; plan.resultWidth = 8;
    } else if (mode == InstructionMode::Aarch64 && machine.architecture == CpuArchitecture::Arm64 &&
               machine.abi == TargetAbi::LinuxAarch64) {
        plan.number = operation == MemorySyscall::Map ? 222 : operation == MemorySyscall::Unmap ? 215 : 226;
        plan.instruction = {0x01, 0x00, 0x00, 0xd4}; plan.resultWidth = 8;
    } else if ((mode == InstructionMode::Arm || mode == InstructionMode::Thumb) &&
               ((machine.abi == TargetAbi::LinuxArmEabi && machine.architecture == CpuArchitecture::Arm32) ||
                (machine.abi == TargetAbi::LinuxAarch64 && machine.architecture == CpuArchitecture::Arm64))) {
        plan.number = operation == MemorySyscall::Map ? 192 : operation == MemorySyscall::Unmap ? 91 : 125;
        plan.instruction = mode == InstructionMode::Thumb ? std::vector<uint8_t>{0x00, 0xdf}
                                                        : std::vector<uint8_t>{0x00, 0x00, 0x00, 0xef};
        if (machine.instructionByteOrder == ByteOrder::Big) std::reverse(plan.instruction.begin(), plan.instruction.end());
        else if (machine.instructionByteOrder == ByteOrder::Unknown) return unsupported();
        plan.resultWidth = 4;
    } else return unsupported();
    if (plan.resultWidth == 4 || machine.abi == TargetAbi::LinuxX32) {
        // mmap's fd=-1 is a signed sentinel; other pointer/size values must fit.
        for (size_t i = 0; i < plan.arguments.size(); ++i) {
            // x32 uses the common 64-bit mmap syscall: its file offset is
            // 64-bit even though addresses and lengths have four-byte types.
            if (machine.abi==TargetAbi::LinuxX32 && plan.resultWidth==8 &&
                operation==MemorySyscall::Map && i==5) continue;
            if (plan.arguments[i] > UINT32_MAX && !(operation == MemorySyscall::Map && i == 4 && plan.arguments[i] == UINT64_MAX))
                return std::unexpected(invalid());
            plan.arguments[i] = static_cast<uint32_t>(plan.arguments[i]);
        }
    }
    return plan;
}

namespace {
#if defined(__x86_64__)
using Registers = user_regs_struct;
std::expected<Registers, std::error_code> getRegisters(pid_t tid) {
    Registers r{};
    if (ptrace(PTRACE_GETREGS, tid, nullptr, &r) < 0) return std::unexpected(currentError());
    return r;
}
bool setRegisters(pid_t tid, const Registers& r) { return ptrace(PTRACE_SETREGS, tid, nullptr, &r) == 0; }
uintptr_t pc(const Registers& r) { return r.rip; }
void setPc(Registers& r,uintptr_t address) { r.rip=address; }
InstructionMode mode(const Registers& r) { return (r.cs & 0xff) == 0x23 ? InstructionMode::X86_32 : InstructionMode::X86_64; }
void prepare(Registers& r, const TargetSyscallPlan& plan) {
    r.orig_rax = -1; r.rax = plan.number;
    const auto& a = plan.arguments;
    if (mode(r) == InstructionMode::X86_32) { r.rbx=a[0]; r.rcx=a[1]; r.rdx=a[2]; r.rsi=a[3]; r.rdi=a[4]; r.rbp=a[5]; }
    else { r.rdi=a[0]; r.rsi=a[1]; r.rdx=a[2]; r.r10=a[3]; r.r8=a[4]; r.r9=a[5]; }
}
uint64_t result(const Registers& r) { return r.rax; }
#elif defined(__aarch64__) || defined(__arm__)
#if defined(__aarch64__)
struct Registers : user_pt_regs {
    std::array<uint32_t,18> arm{};
    bool compat=false;
};
#else
struct Registers {
    std::array<uint32_t,18> arm{};
    bool compat=true;
};
#endif
std::expected<Registers, std::error_code> getRegisters(pid_t tid) {
    Registers r{};
#if defined(__aarch64__)
    iovec io{static_cast<user_pt_regs*>(&r),sizeof(user_pt_regs)};
#else
    std::array<uint64_t,34> maximum{};
    iovec io{maximum.data(),sizeof(maximum)};
#endif
    if (ptrace(PTRACE_GETREGSET,tid,reinterpret_cast<void*>(NT_PRSTATUS),&io)<0)
        return std::unexpected(currentError());
    if (io.iov_len==sizeof(r.arm)) {
#if defined(__aarch64__)
        std::memcpy(r.arm.data(),static_cast<user_pt_regs*>(&r),sizeof(r.arm));
        *static_cast<user_pt_regs*>(&r)={};
#else
        std::memcpy(r.arm.data(),maximum.data(),sizeof(r.arm));
#endif
        r.compat=true;
        return r;
    }
#if defined(__aarch64__)
    if (io.iov_len==sizeof(user_pt_regs)) return r;
#endif
    return unsupported();
}
bool setRegisters(pid_t tid,const Registers& r) {
    iovec io{const_cast<uint32_t*>(r.arm.data()),sizeof(r.arm)};
#if defined(__aarch64__)
    if (!r.compat) io={const_cast<user_pt_regs*>(static_cast<const user_pt_regs*>(&r)),sizeof(user_pt_regs)};
#endif
    return ptrace(PTRACE_SETREGSET,tid,reinterpret_cast<void*>(NT_PRSTATUS),&io)==0;
}
uintptr_t pc(const Registers& r) {
#if defined(__aarch64__)
    if (!r.compat) return r.pc;
#endif
    return r.arm[15];
}
void setPc(Registers& r,uintptr_t address) {
#if defined(__aarch64__)
    if (!r.compat) { r.pc=address; return; }
#endif
    r.arm[15]=address;
}
InstructionMode mode(const Registers& r) {
    return r.compat ? (r.arm[16]&0x20 ? InstructionMode::Thumb : InstructionMode::Arm) : InstructionMode::Aarch64;
}
void prepare(Registers& r,const TargetSyscallPlan& plan) {
    if (r.compat) {
        std::copy(plan.arguments.begin(),plan.arguments.end(),r.arm.begin());
        r.arm[7]=plan.number; r.arm[17]=UINT32_MAX;
        r.arm[16]&=~uint32_t(0x0600fc00); // Execute outside the original Thumb IT block.
        return;
    }
#if defined(__aarch64__)
    for (size_t i=0;i<plan.arguments.size();++i) r.regs[i]=plan.arguments[i];
    r.regs[8]=plan.number;
#endif
}
uint64_t result(const Registers& r) {
#if defined(__aarch64__)
    if (!r.compat) return r.regs[0];
#endif
    return r.arm[0];
}
bool equalRegisters(const Registers& a,const Registers& b) {
    if (a.compat!=b.compat) return false;
    if (a.compat) return a.arm==b.arm;
#if defined(__aarch64__)
    return std::memcmp(static_cast<const user_pt_regs*>(&a),static_cast<const user_pt_regs*>(&b),sizeof(user_pt_regs))==0;
#else
    return false;
#endif
}

#endif

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
struct SavedWord { uintptr_t address; long original, replacement; unsigned long mask = 0; };
#if defined(__x86_64__)
constexpr uint32_t x86NativeSyscallArch=0xc000003e, x86CompatSyscallArch=0x40000003;
struct X86SyscallInfo {
    uint8_t operation=0,padding[3]{};
    uint32_t architecture=0;
    uint64_t instructionPointer=0,stackPointer=0;
};
Result<X86SyscallInfo> x86SyscallInfo(pid_t tid) {
    X86SyscallInfo info;
    const auto size=ptrace(static_cast<enum __ptrace_request>(0x420e),tid,
        reinterpret_cast<void*>(sizeof(info)),&info);
    if (size<0) return std::unexpected(currentError());
    if (size<static_cast<long>(sizeof(info)) ||
        (info.architecture!=x86NativeSyscallArch && info.architecture!=x86CompatSyscallArch)) return unsupported();
    return info;
}
bool x86RestartError(int64_t value) { return value==-512 || value==-513 || value==-514 || value==-516; }
Result<std::array<uint8_t,2>> x86EntryInstruction(pid_t tid,uintptr_t address) {
    std::array<uint8_t,2> bytes{};
    for (size_t i=0;i<bytes.size();++i) {
        const auto at=address+i,aligned=at-at%sizeof(long);
        errno=0;const long word=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
        if (word==-1 && errno) return std::unexpected(currentError());
        bytes[i]=reinterpret_cast<const uint8_t*>(&word)[at-aligned];
    }
    return bytes;
}
#endif
// Return the last byte needed by the saved instruction only when it might cross
// a page. Read aligned ptrace words and retain a partial x86 window if the next
// page is already absent; a short valid instruction must remain usable there.
std::expected<uintptr_t,std::error_code> returnInstructionLastByte(pid_t tid,const Registers& saved,uintptr_t page) {
    const uintptr_t at=pc(saved),remaining=page-at%page;
    const auto instructionMode=mode(saved);
    const size_t maximum=(instructionMode==InstructionMode::X86_32 || instructionMode==InstructionMode::X86_64) ? 15 : 4;
    if (remaining>=maximum) return at;
    std::array<uint8_t,15> bytes{};size_t count=0;
    while (count<maximum && at<=UINTPTR_MAX-count) {
        const uintptr_t address=at+count,aligned=address-address%sizeof(long);
        errno=0;const long word=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
        if (word==-1 && errno) {
            if (!count) return std::unexpected(currentError());
            break;
        }
        const size_t offset=address-aligned,size=std::min(maximum-count,sizeof(long)-offset);
        std::memcpy(bytes.data()+count,reinterpret_cast<const uint8_t*>(&word)+offset,size);
        count+=size;
    }
    size_t length=4;
    if (instructionMode==InstructionMode::Thumb) {
        if (count<2) return unsupported();
        const uint16_t prefix=uint16_t(bytes[0])|(uint16_t(bytes[1])<<8);
        length=prefix>=0xe800 ? 4 : 2;
    }
#if defined(__x86_64__)
    else if (instructionMode==InstructionMode::X86_32 || instructionMode==InstructionMode::X86_64) {
        Disassembler decoder(instructionMode==InstructionMode::X86_32 ? Arch::X86_32 : Arch::X86_64);
        auto instruction=decoder.disassembleOne(at,{bytes.data(),count});
        if (!instruction || !instruction->size) return unsupported();
        length=instruction->size;
    }
#endif
    if (length-1>UINTPTR_MAX-at) return std::unexpected(invalid());
    return at+length-1;
}
pid_t waitStopped(pid_t tid, int& status) {
    for (StopPoll poll;;)
        if (const pid_t waited = pollTracee(tid, status, poll); waited > 0 || (waited < 0 && errno != EINTR)) return waited;
}

bool peekTarget(pid_t tid,uint64_t address,void* output,size_t size) {
    auto* bytes=static_cast<uint8_t*>(output);
    for (size_t offset=0;offset<size;offset+=sizeof(long)) {
        errno=0;
        long word=ptrace(PTRACE_PEEKDATA,tid,reinterpret_cast<void*>(static_cast<uintptr_t>(address+offset)),nullptr);
        if (word==-1 && errno) return false;
        std::memcpy(bytes+offset,&word,std::min(sizeof(long),size-offset));
    }
    return true;
}
// Running other code on a thread stopped inside an rseq critical section makes
// the kernel clear rseq_cs on the next return to user mode, so the restored PC
// would finish the section without its abort. Kernels before 5.13 cannot report
// the rseq area; then the check is skipped.
Result<void> checkRseqSection(pid_t tid,uintptr_t at) {
    struct {
        uint64_t area=0;
        uint32_t size=0,signature=0,flags=0,pad=0;
    } configuration;
    if (ptrace(static_cast<enum __ptrace_request>(0x420f),tid,reinterpret_cast<void*>(sizeof(configuration)),&configuration)<0 ||
        !configuration.area) return {};
    uint64_t descriptor=0;
    if (!peekTarget(tid,configuration.area+8,&descriptor,sizeof(descriptor)) || !descriptor) return {};
    // struct rseq_cs: version, flags, start_ip, post_commit_offset, abort_ip.
    std::array<uint64_t,3> section{};
    const auto busy=std::make_error_code(std::errc::resource_unavailable_try_again);
    if (!peekTarget(tid,descriptor,section.data(),sizeof(section))) return std::unexpected(busy);
    if (at-section[1]<section[2]) return std::unexpected(busy);
    return {};
}

std::expected<uintptr_t,std::error_code> existingSyscallInstruction(
    pid_t tid,int memoryFd,const TargetSyscallPlan& plan,InstructionMode instructionMode,
    MemorySyscall operation,const std::array<uint64_t,6>& arguments) {
    std::ifstream maps("/proc/"+std::to_string(tid)+"/maps");
    if (!maps) return std::unexpected(errno ? currentError() : std::make_error_code(std::errc::io_error));
    auto nativePageSize=sysconf(_SC_PAGESIZE);
    if (nativePageSize<=0) return std::unexpected(invalid());
    auto pageSize=static_cast<uintptr_t>(nativePageSize);
    // Linux exports the normalized always-native range, including the
    // wraparound complement used for inclusive dispatch. Never alter either
    // the dispatch configuration or the target's selector byte.
    struct { uint64_t mode=0,selector=0,offset=0,length=0; } dispatch;
    auto dispatchRead=ptrace(static_cast<enum __ptrace_request>(0x4211),tid,
        reinterpret_cast<void*>(sizeof(dispatch)),&dispatch);
    if (dispatchRead<0 && errno!=EIO && errno!=EINVAL && errno!=ENOSYS)
        return std::unexpected(currentError());
    if (dispatchRead<0) dispatch={}; // Older kernels do not expose this request.
    if (dispatch.mode>1) return unsupported();
    bool selectorAllows=false;
    if (dispatch.mode && dispatch.selector) {
        uint8_t selector=1;
        ssize_t read;
        do { read=pread(memoryFd,&selector,sizeof(selector),static_cast<off_t>(dispatch.selector)); }
        while (read<0 && errno==EINTR);
        selectorAllows=read==sizeof(selector) && selector==0;
    }
    std::optional<uintptr_t> selectorCandidate;
    std::array<uint8_t,65536> bytes{};
    std::map<std::tuple<unsigned,unsigned,unsigned long long>,TargetMachine> modules;
    std::string line;
    while (std::getline(maps,line)) {
        unsigned long long start=0,end=0;
        unsigned long long offset=0,inode=0;
        unsigned major=0,minor=0;
        char permissions[5]{};
        if (std::sscanf(line.c_str(),"%llx-%llx %4s %llx %x:%x %llu",&start,&end,permissions,&offset,&major,&minor,&inode)!=7 ||
            start>=end || end>UINTPTR_MAX) continue;
        auto key=std::make_tuple(major,minor,inode);
        std::optional<TargetMachine> module;
        if (!offset) {
            std::array<uint8_t,64> header{};
            ssize_t read;
            do { read=pread(memoryFd,header.data(),header.size(),static_cast<off_t>(start)); } while (read<0 && errno==EINTR);
            if (read>0) {
                auto parsed=parseElfTarget({header.data(),static_cast<size_t>(read)});
                if (parsed) {
                    module=*parsed;
                    if (inode) modules.insert_or_assign(key,*parsed);
                }
            }
        } else if (inode) {
            auto found=modules.find(key);
            if (found!=modules.end()) module=found->second;
        }
        // Wine's PE mappings can contain Windows syscall opcodes interpreted
        // by its dispatcher. Use verified Unix ELF code of the execution ISA.
        if (!module || module->instructionMode!=instructionMode ||
            permissions[2]!='x' || permissions[1]=='w') continue;
        if (instructionMode==InstructionMode::X86_32) {
            if (start>UINT32_MAX) continue;
            end=std::min<unsigned long long>(end,UINT64_C(0x100000000));
        }
        for (uintptr_t at=static_cast<uintptr_t>(start);at<end;) {
            auto size=static_cast<size_t>(std::min<uint64_t>(bytes.size(),end-at));
            ssize_t read;
            do { read=pread(memoryFd,bytes.data(),size,static_cast<off_t>(at)); } while (read<0 && errno==EINTR);
            if (read<=0) break;
            auto limit=bytes.begin()+read;
            auto found=bytes.begin();
            while ((found=std::search(found,limit,plan.instruction.begin(),plan.instruction.end()))!=limit) {
                uintptr_t address=at+static_cast<uintptr_t>(found-bytes.begin());
                bool aligned=instructionMode!=InstructionMode::Aarch64 || address%4==0;
                bool destructive=operation==MemorySyscall::Unmap ||
                    (operation==MemorySyscall::Protect && !(arguments[2]&PROT_EXEC)) ||
                    (operation==MemorySyscall::Map && (arguments[3]&MAP_FIXED));
                uintptr_t firstPage=address-address%pageSize;
                uintptr_t last=address+plan.instruction.size()-1;
                uintptr_t lastPage=last-last%pageSize;
                bool affected=destructive && arguments[1] &&
                    firstPage<arguments[0]+arguments[1] &&
                    (lastPage>UINTPTR_MAX-pageSize || lastPage+pageSize>arguments[0]);
                if (aligned && !affected) {
                    // Dispatch compares the PC after the syscall instruction.
                    // Prefer a permanently native site even if the selector
                    // presently allows syscalls from other sites.
                    uint64_t postPc=address+plan.instruction.size();
                    if (!dispatch.mode || postPc-dispatch.offset<dispatch.length) return address;
                    if (selectorAllows && !selectorCandidate) selectorCandidate=address;
                }
                ++found;
            }
            if (static_cast<uint64_t>(read)==end-at) break;
            // Retain enough overlap to find an x86 opcode spanning read chunks.
            if (static_cast<size_t>(read)<plan.instruction.size()) break;
            at+=static_cast<uintptr_t>(read)-plan.instruction.size()+1;
        }
    }
    if (selectorCandidate) return *selectorCandidate;
    return unsupported();
}
#endif
}

struct TargetSyscallRecovery::State {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    pid_t tid = 0, owner = 0;
    pid_t groupLeader=0;
    uint64_t groupBirth=0;
    std::optional<TargetTaskIdentity> replacementTask;
    std::optional<int> groupExecStatus;
    Registers original{};
    NativeExtendedContext extended;
    std::vector<SavedWord> words;
    bool registersChanged = false, done = false, retired = false, deadTask = false;
    bool seized = false, stopped = false, prepared = false;
    bool detach = true;
    bool contextRestored = false, detachAttempted = false;
    Result<void> detachStop(int signal=0) {
        if (!detach) return {};
        detachAttempted=true;
        if (ptrace(PTRACE_DETACH,tid,nullptr,reinterpret_cast<void*>(static_cast<intptr_t>(signal)))<0)
            return std::unexpected(currentError());
        return {};
    }
    int pendingSignal = 0;
    std::optional<siginfo_t> pendingSignalInfo;
    bool pendingStepTrap=false;
    uintptr_t stepEnd=0;
    uint64_t executableDevice = 0, executableInode = 0;
    uint64_t startTime = 0;
    int memoryFd = -1;
    std::shared_ptr<NativeMemoryImage> affinityImage;
    TargetMachine affinityHost;
    uintptr_t affinityAddress=0;
    size_t affinitySize=0;
    std::shared_ptr<TargetSyscallRecovery> affinityRecovery;
    Result<void> cleanupAffinity();
    Result<void> retireDeadTask();
    Result<void> restoreContext();
    void rememberAffinitySignal(const TargetSyscallFailure&);
    bool maskSaved=false;
    uint64_t originalMask=0;
#if defined(__x86_64__)
    struct RestartAbi {
        enum Phase { Begin, Masking, Prepared, Entering, Entered, Interrupt, Resume, Waiting, StopRestore, StopInterrupt, StopResume, StopWait, GroupStop, Listening, Done } phase=Begin;
        uint32_t architecture=0;
        std::array<uint8_t,2> instruction{};
        std::optional<int> stopStatus;
        std::optional<siginfo_t> preparedStopInfo,emulatedStopInfo;
        bool entryResumeFailed=false;
    };
    std::shared_ptr<NativeMemoryImage> restartImage;
    uintptr_t restartScratch=0;
    std::optional<uint8_t> restartProbeOriginal;
    Result<void> verifyRestartImage(bool requireStop=false);
    Result<void> restoreRestartProbe();
    Result<void> restoreDeadPrivateWords();
    std::optional<RestartAbi> restartAbi;
    unsigned restartEvent=0;
    Result<void> progressRestartAbi(pid_t notified,int status);
#endif
    struct Function {
        uintptr_t trap=0,stack=0;
        bool started=false,running=false,interruptRequested=false,returned=false,awaitingSignal=false,compat=false;
        bool drainingInterrupt=false;
        int signal=0,waitMilliseconds=100;
        unsigned event=0;
        std::optional<int> stopStatus;
        std::optional<siginfo_t> info;
        std::optional<uint64_t> value;
    };
    std::optional<Function> function;
    Result<void> progressFunction(pid_t notified,int status);
    Result<pid_t> pollFunction(int& status);
    Result<int> seizeStopped(const TargetProcessIdentity& expected);
    ~State() { if (memoryFd >= 0) close(memoryFd); }
    void rememberStop(int status) {
        stopped=true;
        if ((status>>16)==0) {
            pendingSignal=WSTOPSIG(status);
            siginfo_t info{};
            if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0) pendingSignalInfo=info;
        }
    }
#if defined(__aarch64__)
    int oldSyscall = -1;
    bool syscallChanged = false;
    std::optional<Arm64VectorReturn> vectorReturn;
#endif
#endif
};

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
Result<void> TargetSyscallRecovery::State::restoreContext() {
#if defined(__x86_64__)
    auto image=verifyRestartImage(true);if (!image) return image;
#endif
    bool restored = true;
    for (auto it = words.rbegin(); it != words.rend(); ++it) {
        errno = 0;
        long actual = ptrace(PTRACE_PEEKTEXT, tid, reinterpret_cast<void*>(it->address), nullptr);
        if (actual == -1 && errno) { restored = false; continue; }
        if ((static_cast<unsigned long>(actual) & it->mask) != (static_cast<unsigned long>(it->original) & it->mask)) {
            unsigned long wanted = (static_cast<unsigned long>(actual) & ~it->mask) |
                                   (static_cast<unsigned long>(it->original) & it->mask);
            ptrace(PTRACE_POKETEXT, tid, reinterpret_cast<void*>(it->address), reinterpret_cast<void*>(wanted));
            errno = 0;
            actual = ptrace(PTRACE_PEEKTEXT, tid, reinterpret_cast<void*>(it->address), nullptr);
            if ((actual == -1 && errno) || (static_cast<unsigned long>(actual) & it->mask) != (wanted & it->mask)) restored = false;
        }
    }
    if (registersChanged) {
        setRegisters(tid, original);
        auto actual = getRegisters(tid);
        Registers expected = original;
#if defined(__aarch64__)
        // PSTATE.SS is kernel-owned while ptrace single-step is active.
        expected.pstate &= ~(uint64_t{1} << 21);
        if (actual) actual->pstate &= ~(uint64_t{1} << 21);
#endif
#if defined(__aarch64__) || defined(__arm__)
        if (!actual || !equalRegisters(*actual,expected)) restored=false;
#else
        if (!actual || std::memcmp(&*actual,&expected,sizeof(expected)) != 0) restored=false;
#endif
    }
#if defined(__aarch64__)
    if (syscallChanged) {
        iovec io{&oldSyscall, sizeof(oldSyscall)};
        ptrace(PTRACE_SETREGSET, tid, reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL), &io);
        int actual = -1; io = {&actual, sizeof(actual)};
        if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL), &io) < 0 || actual != oldSyscall) restored = false;
    }
#endif
    auto extendedRestored =
#if defined(__aarch64__)
        vectorReturn ? vectorReturn->restore(tid,memoryFd,original,extended,
            pendingSignal,pendingSignalInfo,pendingStepTrap,stepEnd) :
#endif
        restoreNativeExtendedContext(tid,extended);
    if (!extendedRestored)
        restored = false;
    if (maskSaved) {
        uint64_t actual=0;
        if (ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(actual)),&actual)<0) restored=false;
        else if (actual!=originalMask) {
            if (ptrace(PTRACE_SETSIGMASK,tid,reinterpret_cast<void*>(sizeof(actual)),&originalMask)<0 ||
                ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(actual)),&actual)<0 || actual!=originalMask) restored=false;
        }
    }
    if (!restored) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
    return {};
}
#endif

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
Result<void> TargetSyscallRecovery::State::retireDeadTask() {
    // Task lifetime and mm lifetime differ when a CLONE_VM peer survives.
    // Invalidate the context immediately, retaining any owned cleanup on the
    // original descriptor until it is verified. Never reopen/replay that TID.
    deadTask=true;
#if defined(__x86_64__)
    auto probe=restoreRestartProbe();if (!probe) return probe;
    auto code=restoreDeadPrivateWords();if (!code) return code;
#endif
    done=true;
    return std::unexpected(std::make_error_code(std::errc::no_such_process));
}
#endif

#if defined(__x86_64__)
Result<void> TargetSyscallRecovery::State::restoreDeadPrivateWords() {
    if (!restartImage) return {};
    // restartImage exists only for caller-owned private scratch. Restore its
    // owned bytes in the pinned old mm, never through a dead/reused numeric TID
    // and never by overwriting a whole word containing unowned bytes.
    for (const auto& word:words) for (size_t i=0;i<sizeof(word.original);++i) {
        const uint8_t mask=reinterpret_cast<const uint8_t*>(&word.mask)[i];
        if (!mask) continue;
        const uintptr_t address=word.address+i;
        uint8_t actual=0;auto read=restartImage->read(address,&actual,1);
        if (!read && read.error()==std::errc::operation_canceled) return {};
        if (!read || *read!=1) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        const uint8_t wanted=(actual&~mask)|(reinterpret_cast<const uint8_t*>(&word.original)[i]&mask);
        if (actual==wanted) continue;
        ssize_t written;
        do {written=pwrite(restartImage->fd_,&wanted,1,static_cast<off_t>(address));} while (written<0 && errno==EINTR);
        read=restartImage->read(address,&actual,1);
        if (!read && read.error()==std::errc::operation_canceled) return {};
        if (!read || *read!=1 || (actual&mask)!=(wanted&mask))
            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
    }
    return {};
}

Result<void> TargetSyscallRecovery::State::restoreRestartProbe() {
    if (!restartProbeOriginal) return {};
    uint8_t actual=0;auto read=restartImage->read(restartScratch,&actual,1);
    if (!read && read.error()==std::errc::operation_canceled) {restartProbeOriginal.reset();return {};}
    if (!read || *read!=1) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
    if (actual!=*restartProbeOriginal) {
        ssize_t written;
        do {written=pwrite(restartImage->fd_,&*restartProbeOriginal,1,static_cast<off_t>(restartScratch));} while (written<0 && errno==EINTR);
        read=restartImage->read(restartScratch,&actual,1);
        if (!read && read.error()==std::errc::operation_canceled) {restartProbeOriginal.reset();return {};}
        if (!read || *read!=1 || actual!=*restartProbeOriginal)
            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
    }
    restartProbeOriginal.reset();
    return {};
}

Result<void> TargetSyscallRecovery::State::verifyRestartImage(bool requireStop) {
    if (!restartImage) return {};
    siginfo_t info{};
    if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)<0) {
        // An applied CONT/LISTEN is not a stop. Its next actual wait event must
        // be collected before inspecting or modifying that task's memory.
        if (!requireStop && errno==ESRCH) return {};
        return std::unexpected(currentError());
    }
    char path[64];std::snprintf(path,sizeof(path),"/proc/%ld/mem",static_cast<long>(tid));
    const int fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return std::unexpected(currentError());
    auto current=NativeMemoryImage::retainStoppedFd(fd,restartImage->identity(),nativeTargetMachine());
    close(fd);
    if (!current) return std::unexpected(current.error());
    auto restored=restoreRestartProbe();if (!restored) return restored;
    uint8_t byte=0;auto read=restartImage->read(restartScratch,&byte,1);
    if (!read || *read!=1) return std::unexpected(read ? std::make_error_code(std::errc::io_error) : read.error());
    restartProbeOriginal=byte;
    auto same=(*current)->sharesPrivateBytes(*restartImage,restartScratch,1);
    if (same || same.error()!=std::errc::state_not_recoverable) restartProbeOriginal.reset();
    if (!same && same.error()==std::errc::operation_canceled) {
        // Exec can leave PID, birth, inode and even every byte unchanged while
        // a separate CLONE_VM process retains the old mm. Never restore into
        // the new mm, including when the caller consumed its EXEC event.
        retired=true;
        auto released=detachStop();if (!released) return released;
        done=true;
    }
    return same;
}

Result<void> TargetSyscallRecovery::State::progressRestartAbi(pid_t notified,int status) {
    if (!restartAbi || !registersChanged) return {};
    auto& saved=*restartAbi;
    if (notified==tid && WIFSTOPPED(status)) { saved.stopStatus=status; stopped=true; }
    auto entry=original;
    entry.rip-=2;entry.rax=original.orig_rax;entry.orig_rax=UINT64_MAX;
    auto wait=[&]() -> Result<void> {
        if (saved.stopStatus) return {};
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
        do {
            int observed=0;const auto found=waitpid(tid,&observed,__WALL|__WNOTHREAD|WNOHANG);
            if (found<0 && errno!=EINTR) return std::unexpected(currentError());
            if (found==tid) {
                if (!WIFSTOPPED(observed)) return retireDeadTask();
                saved.stopStatus=observed;stopped=true;return verifyRestartImage(true);
            }
            usleep(1000);
        } while (std::chrono::steady_clock::now()<deadline);
        return std::unexpected(std::make_error_code(std::errc::timed_out));
    };
    auto unexpected=[&]() -> Result<void> {
        const auto observed=*saved.stopStatus;
        restartEvent=static_cast<unsigned>(observed>>16);
        if (restartEvent==PTRACE_EVENT_EXEC) {
            retired=true;
            return std::unexpected(std::make_error_code(std::errc::operation_canceled));
        }
        if (!restartEvent && WSTOPSIG(observed)==SIGSTOP) {
            // Consume this real stop through kernel job control. Do not later
            // synthesize SIGSTOP: SIGCONT may already have canceled it.
            saved.phase=RestartAbi::StopRestore;
        } else if (!restartEvent) rememberStop(observed);
        return std::unexpected(std::make_error_code(std::errc::interrupted));
    };
    if (saved.phase==RestartAbi::StopRestore) {
        auto restored=restoreContext();if (!restored) return restored;
        saved.phase=RestartAbi::StopInterrupt;
    }
    if (saved.phase==RestartAbi::StopInterrupt) {
        // Guard the transition even if a concurrent SIGCONT cancels SIGSTOP.
        // No application instruction may run with the borrowed kernel ABI.
        if (ptrace(PTRACE_INTERRUPT,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
        saved.stopStatus.reset();saved.phase=RestartAbi::StopResume;
    }
    if (saved.phase==RestartAbi::StopResume) {
        if (!saved.stopStatus) {
            auto actual=getRegisters(tid);
            if (!actual) return std::unexpected(actual.error());
            if (std::memcmp(&*actual,&original,sizeof(original)) != 0)
                return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
            saved.phase=RestartAbi::StopWait;stopped=false;
            if (ptrace(PTRACE_CONT,tid,nullptr,reinterpret_cast<void*>(SIGSTOP))<0)
                return std::unexpected(currentError());
        } else saved.phase=RestartAbi::StopWait;
    }
    if (saved.phase==RestartAbi::StopWait) {
        if (!saved.stopStatus) {
            auto actual=getRegisters(tid);
            // A before-application failure still owns the delivery stop.
            siginfo_t info{};
            if (actual && !std::memcmp(&*actual,&original,sizeof(original)) &&
                ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0 && info.si_signo==SIGSTOP &&
                (info.si_code>>8)!=PTRACE_EVENT_STOP) {
                if (ptrace(PTRACE_CONT,tid,nullptr,reinterpret_cast<void*>(SIGSTOP))<0)
                    return std::unexpected(currentError());
                stopped=false;
            }
        }
        auto observed=wait();if (!observed) return observed;
        if ((*saved.stopStatus>>16)!=PTRACE_EVENT_STOP) return unexpected();
        if (WSTOPSIG(*saved.stopStatus)==SIGSTOP) {
            saved.phase=RestartAbi::GroupStop;restartEvent=PTRACE_EVENT_STOP;
        }
        else if (WSTOPSIG(*saved.stopStatus)==SIGTRAP) {
            // The real SIGCONT canceled the stop while its delivery was held.
            saved.phase=RestartAbi::Begin;restartEvent=0;
        } else return unexpected();
    }
    if (saved.phase==RestartAbi::GroupStop) {
        saved.phase=RestartAbi::Listening;saved.stopStatus.reset();stopped=false;
        if (ptrace(PTRACE_LISTEN,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
    }
    if (saved.phase==RestartAbi::Listening) {
        if (!saved.stopStatus) {
            siginfo_t info{};
            if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0) {
                // An error before LISTEN applied leaves the actual group stop
                // owned. An applied LISTEN cannot be queried until notification.
                if ((info.si_code>>8)==PTRACE_EVENT_STOP && info.si_signo==SIGSTOP &&
                    ptrace(PTRACE_LISTEN,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
                // SIGCONT may already have produced the next real interrupt
                // stop after the outer wait poll. Collect its wait notification.
            } else if (errno!=ESRCH) return std::unexpected(currentError());
        }
        auto observed=wait();if (!observed) return observed;
        if ((*saved.stopStatus>>16)!=PTRACE_EVENT_STOP || WSTOPSIG(*saved.stopStatus)!=SIGTRAP) return unexpected();
        auto actual=getRegisters(tid);
        if (!actual) return std::unexpected(actual.error());
        if (std::memcmp(&*actual,&original,sizeof(original)) != 0)
            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.phase=RestartAbi::Begin;restartEvent=0;
    }
    if (saved.phase==RestartAbi::Begin) {
        auto actual=x86SyscallInfo(tid);
        if (!actual) return std::unexpected(actual.error());
        if (actual->architecture==saved.architecture) { restartAbi.reset();return {}; }
        auto instruction=x86EntryInstruction(tid,entry.rip);
        if (!instruction) return std::unexpected(instruction.error());
        if (*instruction!=saved.instruction) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.stopStatus.reset();saved.phase=RestartAbi::Masking;
    }
    if (saved.phase==RestartAbi::Masking) {
        if (!maskSaved) {
            if (ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(originalMask)),&originalMask)<0)
                return std::unexpected(currentError());
            // Record ownership before the first write, including an error
            // reported after the kernel has applied the new mask.
            maskSaved=true;
        }
        uint64_t deferred=UINT64_MAX;
        // Forced synchronous faults must remain deliverable: blocking one can
        // cause Linux to unblock it and reset the application's disposition.
        // Job-control stops require their own recovery decision as well.
        for (const int signal : {SIGKILL,SIGSTOP,SIGTRAP,SIGSYS,SIGILL,SIGFPE,SIGSEGV,SIGBUS})
            deferred&=~(uint64_t{1}<<(signal-1));
        const uint64_t wanted=originalMask|deferred;
        uint64_t actual=0;
        if (ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(actual)),&actual)<0)
            return std::unexpected(currentError());
        if (actual!=wanted && ptrace(PTRACE_SETSIGMASK,tid,reinterpret_cast<void*>(sizeof(wanted)),&wanted)<0)
            return std::unexpected(currentError());
        if (ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(actual)),&actual)<0)
            return std::unexpected(currentError());
        if (actual!=wanted) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.phase=RestartAbi::Prepared;
    }
    if (saved.phase==RestartAbi::Prepared) {
        siginfo_t info{};
        if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)<0) return std::unexpected(currentError());
        saved.preparedStopInfo=info;
        if (!setRegisters(tid,entry)) return std::unexpected(currentError());
        auto actual=getRegisters(tid);
        if (!actual) return std::unexpected(actual.error());
        if (std::memcmp(&*actual,&entry,sizeof(entry)) != 0) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.phase=RestartAbi::Entering;
        stopped=false;
        // SYSEMU enters the original kernel ABI without executing the syscall
        // or replacing its hidden restart_block with a fresh timer/read.
        saved.entryResumeFailed=true;
        if (ptrace(static_cast<enum __ptrace_request>(31),tid,nullptr,nullptr)<0) return std::unexpected(currentError());
        saved.entryResumeFailed=false;
    }
    if (saved.phase==RestartAbi::Entering) {
        if (!saved.stopStatus && saved.entryResumeFailed) {
            // An applied resume can stop at a real signal before executing the
            // emulated entry. Its GP bank still equals 'entry'. Replaying
            // SYSEMU there would suppress that signal and lose its wait event.
            // Retry only an ambiguous failed request at our actual original
            // prepared stop, never merely because the registers match.
            auto actual=getRegisters(tid);siginfo_t info{};
            if (actual && !std::memcmp(&*actual,&entry,sizeof(entry)) && saved.preparedStopInfo &&
                ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0 &&
                info.si_signo==saved.preparedStopInfo->si_signo && info.si_code==saved.preparedStopInfo->si_code &&
                info.si_pid==saved.preparedStopInfo->si_pid && info.si_uid==saved.preparedStopInfo->si_uid &&
                info.si_addr==saved.preparedStopInfo->si_addr) {
                stopped=false;
                if (ptrace(static_cast<enum __ptrace_request>(31),tid,nullptr,nullptr)<0) return std::unexpected(currentError());
                saved.entryResumeFailed=false;
            }
        }
        auto observed=wait();if (!observed) return observed;
        const int event=*saved.stopStatus;
        if ((event>>16)!=0 || (WSTOPSIG(event)!=SIGTRAP && WSTOPSIG(event)!=(SIGTRAP|0x80))) return unexpected();
        auto actual=getRegisters(tid);auto info=x86SyscallInfo(tid);
        if (!actual) return std::unexpected(actual.error());
        if (!info) return std::unexpected(info.error());
        if (actual->rip!=original.rip || static_cast<uint32_t>(actual->orig_rax)!=static_cast<uint32_t>(original.orig_rax) ||
            static_cast<int64_t>(actual->rax)!=-ENOSYS || info->architecture!=saved.architecture)
            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        siginfo_t trap{};
        if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&trap)<0) return std::unexpected(currentError());
        if (trap.si_code!=SIGTRAP && trap.si_code!=(SIGTRAP|0x80)) return unexpected();
        saved.emulatedStopInfo=trap;
        saved.phase=RestartAbi::Entered;
    }
    if (saved.phase==RestartAbi::Entered) {
        if (!setRegisters(tid,original)) return std::unexpected(currentError());
        auto actual=getRegisters(tid);
        if (!actual) return std::unexpected(actual.error());
        if (std::memcmp(&*actual,&original,sizeof(original)) != 0) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.phase=RestartAbi::Interrupt;
    }
    if (saved.phase==RestartAbi::Interrupt) {
        // The emulated entry alone does not arrange arch_do_signal_or_restart.
        // Obtain an owned interrupt stop before handing the original bank back.
        if (ptrace(PTRACE_INTERRUPT,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
        saved.stopStatus.reset();saved.phase=RestartAbi::Resume;
    }
    if (saved.phase==RestartAbi::Resume) {
        if (!saved.stopStatus) {
            auto actual=getRegisters(tid);
            if (!actual) return std::unexpected(actual.error());
            if (std::memcmp(&*actual,&original,sizeof(original)) != 0) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
            saved.phase=RestartAbi::Waiting;stopped=false;
            if (ptrace(PTRACE_CONT,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
        }
        saved.phase=RestartAbi::Waiting;
    }
    if (saved.phase==RestartAbi::Waiting) {
        if (!saved.stopStatus) {
            siginfo_t info{};
            if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0 && saved.emulatedStopInfo &&
                info.si_signo==saved.emulatedStopInfo->si_signo && info.si_code==saved.emulatedStopInfo->si_code &&
                info.si_pid==saved.emulatedStopInfo->si_pid && info.si_uid==saved.emulatedStopInfo->si_uid) {
                auto actual=getRegisters(tid);
                if (!actual) return std::unexpected(actual.error());
                if (std::memcmp(&*actual,&original,sizeof(original)) != 0)
                    return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
                if (ptrace(PTRACE_CONT,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
                stopped=false;
            }
        }
        auto observed=wait();if (!observed) return observed;
        if ((*saved.stopStatus>>16)!=PTRACE_EVENT_STOP || WSTOPSIG(*saved.stopStatus)!=SIGTRAP) return unexpected();
        auto actual=getRegisters(tid);
        if (!actual) return std::unexpected(actual.error());
        if (std::memcmp(&*actual,&original,sizeof(original)) != 0) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        saved.phase=RestartAbi::Done;
    }
    auto info=x86SyscallInfo(tid);
    if (!info) return std::unexpected(info.error());
    if (info->architecture!=saved.architecture)
        return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
    return {};
}
#endif

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
Result<int> TargetSyscallRecovery::State::seizeStopped(const TargetProcessIdentity& expected) {
    if (ce::seizeIfOwned(tid,PTRACE_O_TRACEEXEC) < 0)
        return std::unexpected(currentError());
    seized = true;
    // Until binding succeeds, cleanup must release the task actually seized,
    // even if the requested numeric TID was reused before SEIZE.
    startTime = 0;
    auto birth = taskStartTime(tid);
    if (!birth) return std::unexpected(birth.error());
    startTime = *birth;
    auto actual = targetProcessIdentity(tid);
    if (!actual) return std::unexpected(actual.error());
    if (*actual != expected) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    if (ptrace(PTRACE_INTERRUPT,tid,nullptr,nullptr) < 0) {
        auto error = currentError();
        if (error == std::errc::no_such_process) done = true;
        return std::unexpected(error);
    }
    int status = 0;
    if (waitStopped(tid,status) != tid) return std::unexpected(currentError());
    if (!WIFSTOPPED(status)) {
        if (WIFEXITED(status) || WIFSIGNALED(status)) done = true;
        return std::unexpected(std::make_error_code(std::errc::no_such_process));
    }
    rememberStop(status);
    if ((status >> 16) != PTRACE_EVENT_STOP || WSTOPSIG(status) != SIGTRAP)
        return std::unexpected(std::make_error_code(std::errc::interrupted));
    actual = targetProcessIdentity(tid);
    if (!actual) return std::unexpected(actual.error());
    if (*actual != expected) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    return status;
}

Result<void> TargetSyscallRecovery::State::progressFunction(pid_t notified,int status) {
#if defined(__arm__)
    (void)notified; (void)status; return unsupported();
#else
    auto& call=*function;
    if (!call.started || call.returned) return {};
    if (call.awaitingSignal) return std::unexpected(std::make_error_code(std::errc::interrupted));
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(call.waitMilliseconds);
    bool interruptDeadline=false;
    for (;;) {
        if (notified==tid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) return retireDeadTask();
            if (!WIFSTOPPED(status)) return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
            call.stopStatus=status;
        }
        if (call.stopStatus) {
            status=*call.stopStatus;
            call.running=false; stopped=true;
            if ((status>>16)==PTRACE_EVENT_EXEC) {
                call.event=PTRACE_EVENT_EXEC;
                replacementTask=TargetTaskIdentity{tid,startTime};
                retired=true;
                done=true;
                return std::unexpected(std::make_error_code(std::errc::operation_canceled));
            }
            if ((status>>16)==0) {
                siginfo_t info{};
                if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)<0) return std::unexpected(currentError());
                auto actual=getRegisters(tid);
                if (!actual) return std::unexpected(actual.error());
#if defined(__x86_64__)
                bool atTrap=(pc(*actual)==call.trap+1 || (call.value && call.interruptRequested && pc(*actual)==call.trap)) && actual->rsp==call.stack;
                bool ownSignal=info.si_code==TRAP_BRKPT || info.si_code==SI_KERNEL;
#else
                bool atTrap=pc(*actual)==call.trap && actual->sp==call.stack;
                bool ownSignal=info.si_code==TRAP_BRKPT && reinterpret_cast<uintptr_t>(info.si_addr)==call.trap;
#endif
                errno=0;
                uintptr_t aligned=call.trap&~uintptr_t(sizeof(long)-1);
                long instruction=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
                if (instruction==-1 && errno) return std::unexpected(currentError());
                bool opcode=true;
#if defined(__x86_64__)
                opcode=opcode && reinterpret_cast<const uint8_t*>(&instruction)[call.trap-aligned]==0xcc;
#else
                uint32_t brk=0;
                std::memcpy(&brk,reinterpret_cast<const uint8_t*>(&instruction)+call.trap-aligned,4);
                opcode=opcode && brk==0xd4200000;
#endif
                if (WSTOPSIG(status)==SIGTRAP && info.si_signo==SIGTRAP && atTrap && ownSignal && opcode) {
                    if (!call.value) call.value=call.compat ? static_cast<uint32_t>(result(*actual)) : result(*actual);
                    if (call.interruptRequested && !call.drainingInterrupt) {
                        // INTERRUPT can race an already queued return trap.
                        // Drain its job-control notification in private code
                        // before handing the original stop back to the caller.
                        // Repeating only the return trap also proves that no
                        // interrupt remains queued if the kernel coalesced it.
#if defined(__x86_64__)
                        setPc(*actual,call.trap);
                        if (!setRegisters(tid,*actual)) return std::unexpected(currentError());
                        auto rewound=getRegisters(tid);
                        if (!rewound) return std::unexpected(rewound.error());
                        if (pc(*rewound)!=call.trap || rewound->rsp!=call.stack)
                            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
#endif
                        call.drainingInterrupt=true;
                        call.stopStatus.reset();
                        notified=0;
                        deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
                        interruptDeadline=true;
                        continue;
                    }
                    call.interruptRequested=false;
                    call.returned=true;
                    call.stopStatus.reset();
                    return {};
                }
                call.signal=WSTOPSIG(status); call.info=info; call.awaitingSignal=true;
                call.stopStatus.reset();
                return std::unexpected(std::make_error_code(std::errc::interrupted));
            }
            unsigned event=static_cast<unsigned>(status>>16);
            bool ownInterrupt=event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP && call.interruptRequested;
            call.stopStatus.reset();
            if (!ownInterrupt) {
                call.event=event; call.awaitingSignal=true;
                return std::unexpected(std::make_error_code(std::errc::interrupted));
            }
            call.interruptRequested=false;
            if (call.drainingInterrupt) { call.returned=true; return {}; }
            if (interruptDeadline) return std::unexpected(std::make_error_code(std::errc::timed_out));
        }
        if (!call.running) {
            // A stopped callee may have executed an exec even when the caller
            // did not request TRACEEXEC. Never resume the private frame in a
            // replacement image, including a same-file exec.
            auto identity=targetProcessIdentity(tid);
            if (!identity) return std::unexpected(identity.error());
            uint8_t byte=0;
            auto read=pread(memoryFd,&byte,1,static_cast<off_t>(pc(original)));
            if (identity->startTime!=startTime || identity->executableDevice!=static_cast<uint64_t>(executableDevice) ||
                identity->executableInode!=static_cast<uint64_t>(executableInode) || read==0) {
                retired=true;
                done=true;
                return std::unexpected(std::make_error_code(std::errc::operation_canceled));
            }
            if (read<0 && errno!=EIO && errno!=EFAULT) return std::unexpected(currentError());
            if (call.info && call.signal && ptrace(PTRACE_SETSIGINFO,tid,nullptr,&*call.info)<0)
                return std::unexpected(currentError());
            if (ptrace(PTRACE_CONT,tid,nullptr,reinterpret_cast<void*>(static_cast<intptr_t>(call.signal)))<0)
                return std::unexpected(currentError());
            call.running=true; stopped=false; call.signal=0; call.info.reset();
        }
        auto polled=pollFunction(status);
        if (!polled) return std::unexpected(polled.error());
        notified=*polled;
        if (notified==tid) continue;
        if (std::chrono::steady_clock::now()>=deadline) {
            if (interruptDeadline || call.interruptRequested)
                return std::unexpected(std::make_error_code(std::errc::timed_out));
            if (ptrace(PTRACE_INTERRUPT,tid,nullptr,nullptr)<0) return std::unexpected(currentError());
            call.interruptRequested=true; interruptDeadline=true;
            // Even an uninterruptible kernel wait must not hang the owner.
            deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
        }
        usleep(1000);
    }
#endif
}
Result<pid_t> TargetSyscallRecovery::State::pollFunction(int& status) {
    auto adoptExec=[&]() -> Result<pid_t> {
        unsigned long former=0;
        if (ptrace(PTRACE_GETEVENTMSG,groupLeader,nullptr,&former)<0) {
            auto error=currentError();
            // ESRCH can mean the consumed EXEC stop is not yet inspectable.
            // It cannot prove the old selected TID's whole process is gone.
            if (error==std::errc::no_such_process)
                error=std::make_error_code(std::errc::resource_unavailable_try_again);
            return std::unexpected(error);
        }
        auto birth=taskStartTime(groupLeader);
        if (!birth) return std::unexpected(birth.error());
        if (*birth!=groupBirth) return std::unexpected(std::make_error_code(std::errc::no_such_process));
        // Any exec in this original group retires the saved callee context.
        // In the callee-exec case GETEVENTMSG names exactly the original tid;
        // a sibling exec destroys it instead. Both release this actual stop.
        tid=groupLeader;startTime=*birth;status=*groupExecStatus;
        groupExecStatus.reset();stopped=true;retired=true;
        replacementTask=TargetTaskIdentity{tid,startTime};
        function->event=PTRACE_EVENT_EXEC;
        return tid;
    };
    if (groupExecStatus) return adoptExec();
    pid_t notified;
    do { notified=waitpid(tid,&status,__WALL|__WNOTHREAD|WNOHANG); } while (notified<0 && errno==EINTR);
    auto error=notified<0 ? currentError() : std::error_code{};
    if (function && groupLeader!=tid && notified==groupLeader &&
        WIFSTOPPED(status) && (status>>16)==PTRACE_EVENT_EXEC) {
        groupExecStatus=status;
        return adoptExec();
    }
    if (notified>0 || !function || !groupLeader || groupLeader==tid)
        return notified<0 ? Result<pid_t>(std::unexpected(error)) : Result<pid_t>(notified);

    // Peek only the original group leader, leaving other child/debugger stops
    // queued. Linux rejects ptrace inspection of a changed TID until the EXEC
    // notification has been consumed, so retain that actual status before
    // inspecting GETEVENTMSG; failed inspection must never replay old context.
    siginfo_t event{};
    int peek;
    do { peek=waitid(P_PID,groupLeader,&event,__WALL|__WNOTHREAD|WSTOPPED|WNOHANG|WNOWAIT); }
    while (peek<0 && errno==EINTR);
    if (peek==0 && event.si_pid==groupLeader && event.si_code==CLD_TRAPPED &&
        event.si_status==(SIGTRAP|(PTRACE_EVENT_EXEC<<8))) {
        auto birth=taskStartTime(groupLeader);
        if (!birth) return std::unexpected(birth.error());
        if (*birth==groupBirth) {
            do { notified=waitpid(groupLeader,&status,__WALL|__WNOTHREAD|WNOHANG); } while (notified<0 && errno==EINTR);
            if (notified<0) return std::unexpected(currentError());
            if (notified==groupLeader && WIFSTOPPED(status) && (status>>16)==PTRACE_EVENT_EXEC) {
                groupExecStatus=status;
                return adoptExec();
            }
            return std::unexpected(std::make_error_code(std::errc::state_not_recoverable));
        }
    }
    if (error==std::errc::no_child_process) {
        auto birth=taskStartTime(groupLeader);
        if (birth && *birth==groupBirth) return 0;
    }
    return error ? Result<pid_t>(std::unexpected(error)) : Result<pid_t>(0);
}
#endif

std::optional<uint64_t> TargetSyscallRecovery::functionResult() const {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    return state_->function ? state_->function->value : std::nullopt;
#else
    return std::nullopt;
#endif
}
bool TargetSyscallRecovery::imageRetired() const {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    return state_->retired;
#else
    return false;
#endif
}
std::optional<TargetTaskIdentity> TargetSyscallRecovery::replacementTask() const {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    return state_->replacementTask;
#else
    return std::nullopt;
#endif
}
Result<void> TargetSyscallRecovery::resumeFunction(bool deliverSignal) {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    if (syscall(SYS_gettid)!=state_->owner) return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
    if (state_->retired) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    if (!state_->function || !state_->function->awaitingSignal) return std::unexpected(invalid());
    if (state_->function->event && deliverSignal) return std::unexpected(invalid());
    if (!deliverSignal) { state_->function->signal=0; state_->function->info.reset(); }
    state_->function->event=0;
    state_->function->awaitingSignal=false;
    return retry();
#else
    return unsupported();
#endif
}

std::expected<void, std::error_code> TargetSyscallRecovery::checkImage() const {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    if (state_->deadTask || state_->retired || state_->groupExecStatus) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    uint8_t byte = 0;
    ssize_t read = pread(state_->memoryFd, &byte, 1, static_cast<off_t>(pc(state_->original)));
    if (read == 0) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    // An unmapped sample gives EIO while the old mm remains live. A dead mm
    // returns zero before memory access, regardless of the sample address.
    if (read < 0 && errno != EIO && errno != EFAULT) return std::unexpected(currentError());
    return {};
#else
    return unsupported();
#endif
}

std::expected<std::shared_ptr<NativeMemoryImage>,std::error_code> TargetSyscallRecovery::retainImage(const TargetMachine& host) const {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    // Retain the original descriptor, including its original access mode.
    // Context death/exec does not destroy an mm held by another CLONE_VM task;
    // affinity must be proved against the actual destination of the operation.
    return NativeMemoryImage::retainStoppedFd(state_->memoryFd,
        {state_->tid,state_->startTime,state_->executableDevice,state_->executableInode},host);
#else
    (void)host;return unsupported();
#endif
}

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
void TargetSyscallRecovery::State::rememberAffinitySignal(const TargetSyscallFailure& failure) {
    if (!failure.pendingSignal) return;
    pendingSignal=failure.pendingSignal;
    if (failure.recovery && failure.recovery->state_->pendingSignalInfo) {
        pendingSignalInfo=failure.recovery->state_->pendingSignalInfo;
    } else {
        siginfo_t info{};
        if (ptrace(PTRACE_GETSIGINFO,tid,nullptr,&info)==0 && info.si_signo==pendingSignal)
            pendingSignalInfo=info;
    }
}
Result<void> TargetSyscallRecovery::State::cleanupAffinity() {
    // The nested syscall owns the currently borrowed context. Drain it before
    // this outer owner consumes events or releases its ptrace relationship.
    if (affinityRecovery) {
        auto restored=affinityRecovery->retry();
        if (affinityRecovery->state_->pendingSignal) {
            pendingSignal=affinityRecovery->state_->pendingSignal;
            pendingSignalInfo=affinityRecovery->state_->pendingSignalInfo;
        }
        if (!restored) return restored;
        affinityRecovery.reset();
    }
    if (!affinityAddress) return {};
    char status=0;bool exiting=false;
    auto birth=taskStartTime(tid,&status,&exiting);
    if ((!birth && (birth.error()==std::errc::no_such_process || birth.error()==std::errc::no_such_file_or_directory)) ||
        (birth && ((startTime && *birth!=startTime) || exiting || status=='Z' || status=='X' || status=='x'))) {
        affinityAddress=0;
        affinityImage.reset();
        return retireDeadTask();
    }
    if (!birth) return std::unexpected(birth.error());
    auto identity=processMemoryIdentity(tid);
    if (!identity) return std::unexpected(identity.error());
    auto current=NativeMemoryImage::capture(*identity,affinityHost);
    if (!current) return std::unexpected(current.error());
    auto same=(*current)->sharesPrivateMapping(*affinityImage,affinityAddress);
    if (!same) {
        if (same.error()==std::errc::operation_canceled) {
            // A replacement must never unmap the old private page. Its original
            // mm still owns it until its remaining users exit.
            affinityAddress=0;
            affinityImage.reset();
        }
        return same;
    }
    auto released=executeOwnedMemorySyscall(tid,affinityHost,MemorySyscall::Unmap,
        {affinityAddress,affinitySize,0,0,0,0});
    if (!released) {
        rememberAffinitySignal(released.error());
        affinityRecovery=released.error().recovery;
        if (released.error().completedValue) affinityAddress=0;
        return std::unexpected(released.error().code);
    }
    affinityAddress=0;
    affinityImage.reset();
    return {};
}
#endif

std::expected<void, std::error_code> TargetSyscallRecovery::retry() {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    auto& state = *state_;
    if (state.done) return {};
    if (syscall(SYS_gettid) != state.owner)
        return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
    if (state.deadTask) return state.retireDeadTask();
    if (!state.retired) {
        auto affinity=state.cleanupAffinity();
        if (!affinity) return affinity;
    }
    int observed = 0;
    pid_t notified;
    std::error_code pollError;
    if (state.function) {
        auto polled=state.pollFunction(observed);
        if (!polled) {
            // Another waiter can consume a real terminal report while the
            // parent's unreaped child still has its original /proc birth.
            // ECHILD alone cannot prove death: inspect that actual lifetime.
            if (polled.error()!=std::errc::no_child_process) return std::unexpected(polled.error());
            pollError=polled.error();notified=0;
        } else notified=*polled;
    } else {
        do { notified = waitpid(state.tid, &observed, __WALL | __WNOTHREAD | WNOHANG); } while (notified < 0 && errno == EINTR);
    }
    if (notified == state.tid && (WIFEXITED(observed) || WIFSIGNALED(observed))) return state.retireDeadTask();
    char taskState=0;
    auto birth=taskStartTime(state.tid,&taskState);
    if (!birth) {
        if (birth.error()==std::errc::no_such_process || birth.error()==std::errc::no_such_file_or_directory) {
            if (!pollError && state.function && state.function->running && state.groupLeader!=state.tid)
                return state.progressFunction(notified,observed);
            return state.retireDeadTask();
        }
        return std::unexpected(birth.error());
    }
    if (state.startTime && *birth!=state.startTime) return state.retireDeadTask();
    if (!state.startTime) state.startTime=*birth;
    if (taskState=='Z' || taskState=='X' || taskState=='x') {
        // Numeric task lifetime outlasts executable context for unreaped exit.
        // Preserve the existing nonleader EXEC adoption path when its original
        // group still has a possible notification; never replay dead registers.
        if (!pollError && state.function && state.function->running && state.groupLeader!=state.tid)
            return state.progressFunction(notified,observed);
        return state.retireDeadTask();
    }
    if (pollError) return std::unexpected(pollError);
    if (state.detachAttempted && (!state.prepared || state.contextRestored || state.retired)) {
        siginfo_t info{};
        if (ptrace(PTRACE_GETSIGINFO,state.tid,nullptr,&info)<0) {
            const auto error=currentError();
            if (error!=std::errc::no_such_process) return std::unexpected(error);
            auto tracer=taskTracer(state.tid);
            if (!tracer) return std::unexpected(tracer.error());
            if (*tracer) return std::unexpected(std::make_error_code(std::errc::resource_unavailable_try_again));
            // Restoration was independently verified before our detach attempt.
            // A live untraced task has resumed ownership of its own context.
            state.seized=false;state.stopped=false;state.done=true;
            if (state.retired) return std::unexpected(std::make_error_code(std::errc::operation_canceled));
            return {};
        }
    }
    if (state.retired) {
        // The actual EXEC stop belongs to the replacement. Failed detach must
        // remain retryable without replaying any context from the old image.
        auto released=state.detachStop();if (!released) return released;
        state.done=true;
        return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    }
    if (!state.prepared) {
        // No target bytes or registers have changed yet. A failed interrupt
        // can leave a seized task running; obtain a real stop before detach.
        // Never replay the default/unfinished register snapshot on this path.
        if (notified==state.tid && WIFSTOPPED(observed)) state.rememberStop(observed);
        if (!state.stopped) {
            if (ptrace(PTRACE_INTERRUPT,state.tid,nullptr,nullptr)<0) {
                auto error=currentError();
                if (error==std::errc::no_such_process) state.done=true;
                return std::unexpected(error);
            }
            if (waitStopped(state.tid,observed)!=state.tid) return std::unexpected(currentError());
            if (!WIFSTOPPED(observed)) {
                state.done=true;
                return std::unexpected(std::make_error_code(std::errc::no_such_process));
            }
            state.rememberStop(observed);
        }
        if (state.pendingSignal && state.pendingSignalInfo &&
            ptrace(PTRACE_SETSIGINFO,state.tid,nullptr,&*state.pendingSignalInfo)<0) return std::unexpected(currentError());
        auto released=state.detachStop(state.pendingSignal);if (!released) return released;
        state.done=true;
        return {};
    }
    if (notified == state.tid && WIFSTOPPED(observed) && (observed >> 16) == PTRACE_EVENT_EXEC) {
        state.retired=true;
        state.stopped=true;
        if (state.function) state.function->event=PTRACE_EVENT_EXEC;
        auto released=state.detachStop();if (!released) return released;
        state.done = true;
        return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    }
    struct stat executable{};
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%ld/exe", static_cast<long>(state.tid));
    if (stat(path, &executable) != 0) {
        // The lifetime probe above proved this task still exists. Missing
        // image metadata must keep restoration owned and retryable.
        const auto error=currentError();
        if (error==std::errc::no_such_file_or_directory || error==std::errc::no_such_process)
            return std::unexpected(std::make_error_code(std::errc::resource_unavailable_try_again));
        return std::unexpected(error);
    }
    uint8_t originalByte = 0;
    ssize_t originalImage = pread(state.memoryFd, &originalByte, 1, static_cast<off_t>(pc(state.original)));
    if (executable.st_dev != state.executableDevice || executable.st_ino != state.executableInode || originalImage == 0) {
        state.retired=true;
        auto released=state.detachStop();if (!released) return released;
        state.done = true;
        return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    }
#if defined(__x86_64__)
    auto image=state.verifyRestartImage();if (!image) return image;
#endif
    if (state.function) {
        auto progressed=state.progressFunction(notified,observed);
        if (!progressed) return progressed;
    }
    while (state.pendingStepTrap) {
        auto ownTrap=[&](const siginfo_t& info) {
            return info.si_signo==SIGTRAP &&
                (((info.si_code==TRAP_BRKPT || info.si_code==TRAP_TRACE) &&
                  reinterpret_cast<uintptr_t>(info.si_addr)==state.stepEnd) ||
                 (nativeTargetMachine().architecture==CpuArchitecture::Arm64 && info.si_code==SI_USER &&
                  !info.si_pid && !info.si_uid));
        };
        bool queued=false;
        struct { uint64_t offset; uint32_t flags; int32_t count; } peek{0,0,32};
        std::array<siginfo_t,32> pending{};
        for (;;) {
            auto count=ptrace(PTRACE_PEEKSIGINFO,state.tid,&peek,pending.data());
            if (count<0) return std::unexpected(currentError());
            if (std::any_of(pending.begin(),pending.begin()+count,ownTrap)) { queued=true; break; }
            if (!count) break;
            peek.offset+=static_cast<uint64_t>(count);
        }
        if (!queued) { state.pendingStepTrap=false; break; }
        // A syscall-denial signal can precede the step trap already queued by
        // syscall exit. Consume that owned trap before restoring and detaching;
        // the queued synchronous trap stops us before another user instruction.
        if (ptrace(PTRACE_CONT,state.tid,nullptr,nullptr)<0) return std::unexpected(currentError());
        int status=0;
        if (waitStopped(state.tid,status)!=state.tid || !WIFSTOPPED(status)) {
            state.done=true;
            return std::unexpected(std::make_error_code(std::errc::no_such_process));
        }
        if ((status>>16)==PTRACE_EVENT_EXEC) {
            state.retired=true;
            state.stopped=true;
            auto released=state.detachStop();if (!released) return released;
            state.done=true;
            return std::unexpected(std::make_error_code(std::errc::operation_canceled));
        }
        if ((status>>16)!=0) continue;
        siginfo_t info{};
        if (ptrace(PTRACE_GETSIGINFO,state.tid,nullptr,&info)<0) return std::unexpected(currentError());
        if (ownTrap(info)) state.pendingStepTrap=false;
        else {
            state.pendingSignal=WSTOPSIG(status);
            state.pendingSignalInfo=info;
        }
    }
#if defined(__x86_64__)
    auto restart=state.progressRestartAbi(notified,observed);
    if (!restart) return restart;
#endif
    auto context=state.restoreContext();
    if (!context) return context;
    if (state.pendingSignalInfo && ptrace(PTRACE_SETSIGINFO,state.tid,nullptr,&*state.pendingSignalInfo)<0)
        return std::unexpected(currentError());
    state.contextRestored=true;
    auto released=state.detachStop(state.pendingSignal);if (!released) return released;
    state.done = true;
    return {};
#else
    return unsupported();
#endif
}

#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
// The steps of executeMemorySyscallInternal that use the recovery owner's
// private state; TargetSyscallRecovery names this struct a friend.
struct MemorySyscallSteps {
    static std::expected<void, TargetSyscallFailure> checkImageAffinity(pid_t tid, const TargetMachine& host,
    const TargetSyscallRecovery* expectedImage, const NativeMemoryImage* savedImage,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState);
#if defined(__x86_64__)
    static std::expected<void, TargetSyscallFailure> prepareRestartAbi(pid_t tid, const TargetMachine& host,
    const Registers& registers, const std::optional<X86SyscallInfo>& originalEntry, InstructionMode executionMode,
    bool alreadyStopped, uintptr_t scratch, bool existingOnly, uintptr_t address,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState);
#endif
    static std::expected<uint64_t, TargetSyscallFailure> runMemorySyscall(
    pid_t tid, const TargetMachine& host, MemorySyscall operation, std::array<uint64_t, 6>& arguments,
    const TargetProcessIdentity* expectedIdentity, const TargetSyscallRecovery* expectedImage,
    bool alreadyStopped, uintptr_t scratch, bool existingOnly, const NativeMemoryImage* savedImage, bool checkOnly,
    const std::expected<TargetProcessIdentity, std::error_code>& initialIdentity,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState, std::shared_ptr<TargetSyscallRecovery>& recovery);
};

#if defined(__x86_64__)
// The entry ABI of a system call the thread is stopped in, when the kernel
// would restart it and it was not entered through the thread's own mode.
static std::expected<std::optional<X86SyscallInfo>, TargetSyscallFailure> interruptedSyscallEntry(
    pid_t tid, const Registers& registers, InstructionMode executionMode) {
    const Registers* original = &registers;
    std::optional<X86SyscallInfo> originalEntry;
    if (static_cast<int32_t>(original->orig_rax)!=-1 &&
        (x86RestartError(static_cast<int64_t>(original->rax)) || x86RestartError(static_cast<int32_t>(original->rax)))) {
        auto info=x86SyscallInfo(tid);
        // A user-mode i386 stop can report the native audit architecture
        // after TS_COMPAT was cleared on return to userspace. Its CS still
        // selects the compat restart path; only a 64-bit code segment needs
        // the hidden entry-ABI adapter for INT 80.
        if (info) {if (executionMode!=InstructionMode::X86_32) originalEntry=*info;}
        else if (info.error()!=std::errc::io_error && info.error()!=std::errc::invalid_argument && info.error()!=std::errc::function_not_supported)
            return std::unexpected(info.error());
        else if (executionMode==InstructionMode::X86_64 && pc(*original)>=2) {
            auto instruction=x86EntryInstruction(tid,pc(*original)-2);
            if (!instruction) return std::unexpected(instruction.error());
            if (*instruction==std::array<uint8_t,2>{0xcd,0x80}) return unsupported();
        }
    }
    return originalEntry;
}
#endif

// A thread that is not stopped for us, or may only use existing code, runs the
// system call at an instruction the process already maps. A WoW64 Unix loader
// can need the native mode for it.
static std::expected<void, TargetSyscallFailure> useExistingSyscall(pid_t tid, [[maybe_unused]] const TargetMachine& host,
    int memoryFd, MemorySyscall operation, const std::array<uint64_t, 6>& arguments, InstructionMode& executionMode,
    std::expected<TargetSyscallPlan, std::error_code>& plan, uintptr_t& address) {
    auto existing=existingSyscallInstruction(tid,memoryFd,*plan,executionMode,operation,arguments);
#if defined(__x86_64__)
    // New WoW64 has PE32 code but an ELF64 Unix loader. It need not map
    // any ELF32 syscall site. Execute one native loader syscall in long
    // mode and restore the entire saved Windows context before detach.
    if (!existing && existing.error() == std::errc::not_supported &&
        executionMode == InstructionMode::X86_32 && host.abi == TargetAbi::LinuxX86_64) {
        executionMode = InstructionMode::X86_64;
        plan = targetSyscallPlan(host, executionMode, operation, arguments);
        if (!plan) return std::unexpected(plan.error());
        existing = existingSyscallInstruction(tid,memoryFd,*plan,executionMode,operation,arguments);
    }
#endif
    if (!existing) return std::unexpected(existing.error());
    address=*existing;
    return {};
}

#if defined(__x86_64__)
// A restartable system call entered through the other ABI than the thread's
// mode: keep what its restart needs (the entry instruction and an image proving
// the address space), on a private site only.
std::expected<void, TargetSyscallFailure> MemorySyscallSteps::prepareRestartAbi(pid_t tid, const TargetMachine& host,
    const Registers& registers, const std::optional<X86SyscallInfo>& originalEntry, InstructionMode executionMode,
    bool alreadyStopped, uintptr_t scratch, bool existingOnly, uintptr_t address,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState) {
    const Registers* original = &registers;
    if (originalEntry && originalEntry->architecture!=(executionMode==InstructionMode::X86_32 ? x86CompatSyscallArch : x86NativeSyscallArch)) {
        if (pc(*original)<2) return std::unexpected(invalid());
        auto instruction=x86EntryInstruction(tid,pc(*original)-2);
        if (!instruction) return std::unexpected(instruction.error());
        const std::array<uint8_t,2> wanted=originalEntry->architecture==x86CompatSyscallArch ?
            std::array<uint8_t,2>{0xcd,0x80} : std::array<uint8_t,2>{0x0f,0x05};
        if (*instruction!=wanted) return unsupported();
        // A fresh private site proves mm affinity without touching code
        // another CLONE_VM process could execute. Borrowed/quiesced sites
        // need their own private proof owner before this adapter is safe.
        if (!alreadyStopped || !scratch || existingOnly) return unsupported();
        auto memoryIdentity=processMemoryIdentity(tid);
        if (!memoryIdentity) return std::unexpected(memoryIdentity.error());
        auto image=NativeMemoryImage::capture(*memoryIdentity,host);
        if (!image) return std::unexpected(image.error());
        recoveryState->restartImage=std::move(*image);
        recoveryState->restartScratch=address;
        recoveryState->restartAbi.emplace();
        recoveryState->restartAbi->architecture=originalEntry->architecture;
        recoveryState->restartAbi->instruction=*instruction;
    }
    return {};
}
#endif

// The words that hold the syscall instruction at address, with the bytes it
// replaces, for patching the thread's own code in place.
static std::expected<std::vector<SavedWord>, TargetSyscallFailure> instructionWords(pid_t tid, uintptr_t address,
                                                                                   const TargetSyscallPlan& plan) {
    std::vector<SavedWord> words;
    for (size_t i = 0; i < plan.instruction.size(); ++i) {
        uintptr_t at = address + i, aligned = at & ~uintptr_t(sizeof(long) - 1);
        if (words.empty() || words.back().address != aligned) {
            errno = 0;
            long value = ptrace(PTRACE_PEEKTEXT, tid, reinterpret_cast<void*>(aligned), nullptr);
            if (value == -1 && errno) return std::unexpected(currentError());
            words.push_back({aligned, value, value, 0});
        }
        auto* bytes = reinterpret_cast<uint8_t*>(&words.back().replacement);
        bytes[at - aligned] = plan.instruction[i];
        reinterpret_cast<uint8_t*>(&words.back().mask)[at - aligned] = 0xff;
    }
    return words;
}

// The address space a saved image or a recovery ticket describes must still be
// the thread's: proven by mapping a private page and finding it in both.
std::expected<void, TargetSyscallFailure> MemorySyscallSteps::checkImageAffinity(pid_t tid, const TargetMachine& host,
    const TargetSyscallRecovery* expectedImage, const NativeMemoryImage* savedImage,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState) {
    std::shared_ptr<NativeMemoryImage> ticketImage;
    if (expectedImage) {
        auto retained=expectedImage->retainImage(host);
        if (!retained) return std::unexpected(retained.error());
        ticketImage=std::move(*retained);
    }
    const std::array<const NativeMemoryImage*,2> images{savedImage,ticketImage.get()};
    for (const auto* image:images) {
        if (!image) continue;
        auto checked=image->check();if (!checked) return std::unexpected(checked.error());
        auto currentIdentity=processMemoryIdentity(tid);
        if (!currentIdentity) return std::unexpected(currentIdentity.error());
        auto current=NativeMemoryImage::capture(*currentIdentity,host);
        if (!current) return std::unexpected(current.error());
        const long page=sysconf(_SC_PAGESIZE);
        if (page<=0) return std::unexpected(invalid());
        recoveryState->affinityImage=std::move(*current);
        recoveryState->affinityHost=host;
        recoveryState->affinitySize=static_cast<size_t>(page);
        auto mapped=executeOwnedMemorySyscall(tid,host,MemorySyscall::Map,
            {0,static_cast<uint64_t>(page),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,UINT64_MAX,0});
        if (!mapped) {
            recoveryState->rememberAffinitySignal(mapped.error());
            recoveryState->affinityRecovery=mapped.error().recovery;
            if (mapped.error().completedValue) recoveryState->affinityAddress=*mapped.error().completedValue;
            return std::unexpected(mapped.error().code);
        }
        recoveryState->affinityAddress=*mapped;
        auto same=image->sharesPrivateMapping(*recoveryState->affinityImage,*mapped);
        if (!same) return std::unexpected(same.error());
        auto released=recoveryState->cleanupAffinity();
        if (!released) return std::unexpected(released.error());
    }
    return {};
}

// A system call that unmaps, makes non-executable or maps over memory must leave
// the thread's own code alone: the instruction it returns to, a syscall the
// kernel would restart, and the page holding the injected instruction.
static std::expected<void, TargetSyscallFailure> checkDestructiveRange(pid_t tid, MemorySyscall operation,
    const std::array<uint64_t, 6>& arguments, const Registers& registers, uintptr_t address, size_t instructionSize
#if defined(__x86_64__)
    , const std::optional<X86SyscallInfo>& originalEntry
#endif
    ) {
    const Registers* original = &registers;
    // The original return instruction must remain executable and mapped. The
    // selected syscall instruction is checked separately below.
    bool destructive = operation == MemorySyscall::Unmap ||
        (operation == MemorySyscall::Protect && !(arguments[2] & PROT_EXEC)) ||
        (operation == MemorySyscall::Map && (arguments[3] & MAP_FIXED));
    if (destructive && arguments[1]) {
        auto pageSize = sysconf(_SC_PAGESIZE);
        if (pageSize <= 0 || arguments[0] > UINTPTR_MAX || arguments[1] > UINTPTR_MAX - arguments[0])
            return std::unexpected(invalid());
        uintptr_t start = static_cast<uintptr_t>(arguments[0]);
        uintptr_t end = start + static_cast<uintptr_t>(arguments[1]);
        auto page = static_cast<uintptr_t>(pageSize);
        const uintptr_t originalPage=pc(*original)-pc(*original)%page;
#if defined(__x86_64__)
        // A syscall-interrupt stop exposes the PC after SYSCALL/INT 80.
        // The kernel rewinds it by two bytes when the saved error requests
        // restart. Protect that instruction even when it is on the previous
        // page, while allowing completed syscalls to release unused code.
        const int64_t savedError=(originalEntry && originalEntry->architecture==x86CompatSyscallArch) || mode(*original)==InstructionMode::X86_32 ?
            static_cast<int32_t>(original->rax) : static_cast<int64_t>(original->rax);
        if (static_cast<int32_t>(original->orig_rax)!=-1 &&
            (savedError==-512 || savedError==-513 || savedError==-514 || savedError==-516)) {
            if (pc(*original)<2) return std::unexpected(invalid());
            const uintptr_t restartPage=(pc(*original)-2)-(pc(*original)-2)%page;
            if ((originalPage>UINTPTR_MAX-page || start<originalPage+page) && end>restartPage)
                return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
        }
#endif
        if ((originalPage>UINTPTR_MAX-page || start<originalPage+page) && end>originalPage)
            return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
        const uintptr_t nextPage=originalPage+page;
        if (nextPage>originalPage && end>nextPage && (nextPage>UINTPTR_MAX-page || start<nextPage+page)) {
            auto originalLast=returnInstructionLastByte(tid,*original,page);
            if (!originalLast) return std::unexpected(originalLast.error());
            const uintptr_t originalLastPage=*originalLast-*originalLast%page;
            if ((originalLastPage>UINTPTR_MAX-page || start<originalLastPage+page) && end>originalPage)
                return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
        }
        uintptr_t pcPage = address - address % page;
        uintptr_t lastByte = address + instructionSize - 1;
        uintptr_t lastPage = lastByte - lastByte % page;
        // Kernel memory syscalls round the length up to a page boundary.
        if ((lastPage > UINTPTR_MAX - page || start < lastPage + page) && end > pcPage)
            return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
    }
    return {};
}

// executeMemorySyscallInternal's work once its recovery owner exists: seize the
// thread, check the image, save and redirect it, run the system call and
// restore. The caller retries the recovery after a failure here.
std::expected<uint64_t, TargetSyscallFailure> MemorySyscallSteps::runMemorySyscall(
    pid_t tid, const TargetMachine& host, MemorySyscall operation, std::array<uint64_t, 6>& arguments,
    const TargetProcessIdentity* expectedIdentity, const TargetSyscallRecovery* expectedImage,
    bool alreadyStopped, uintptr_t scratch, bool existingOnly, const NativeMemoryImage* savedImage, bool checkOnly,
    const std::expected<TargetProcessIdentity, std::error_code>& initialIdentity,
    std::shared_ptr<TargetSyscallRecovery::State>& recoveryState, std::shared_ptr<TargetSyscallRecovery>& recovery) {
    int status=(SIGTRAP|(PTRACE_EVENT_STOP<<8))<<8|0x7f;
    if (!alreadyStopped) {
        auto stopped = recoveryState->seizeStopped(*initialIdentity);
        if (!stopped) return std::unexpected(stopped.error());
        status = *stopped;
    } else {
        recoveryState->seized=true;
        recoveryState->stopped=true;
    }
    if (WSTOPSIG(status) != SIGTRAP)
        return std::unexpected(std::make_error_code(std::errc::interrupted));
    auto identity = targetProcessIdentity(tid);
    if (!identity) return std::unexpected(identity.error());
    if (expectedIdentity && *identity != *expectedIdentity)
        return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    if (!alreadyStopped) {
        // Nothing is changed yet; the caller can retry once the section ends.
        auto stoppedAt=getRegisters(tid);
        if (!stoppedAt) return std::unexpected(stoppedAt.error());
        auto outside=checkRseqSection(tid,pc(*stoppedAt));
        if (!outside) return std::unexpected(outside.error());
    }
    if (auto checked = checkImageAffinity(tid, host, expectedImage, savedImage, recoveryState); !checked)
        return std::unexpected(checked.error());
    if (checkOnly) return uint64_t{0};
    struct stat executable{};
    auto executablePath = "/proc/" + std::to_string(tid) + "/exe";
    if (stat(executablePath.c_str(), &executable) != 0) {
        return std::unexpected(currentError());
    }
    auto original = getRegisters(tid);
    if (!original) return std::unexpected(original.error());
    auto executionMode = mode(*original);
#if defined(__x86_64__)
    auto entry = interruptedSyscallEntry(tid, *original, executionMode);
    if (!entry) return std::unexpected(entry.error());
    const std::optional<X86SyscallInfo> originalEntry = *entry;
#endif
    const bool arm32=executionMode==InstructionMode::Arm || executionMode==InstructionMode::Thumb;
    if (arm32) {
        // Full borrowed-site and parked-syscall adapters remain separate.
        // This path executes only in caller-owned private scratch code.
        if (!alreadyStopped || !scratch || existingOnly || host.architecture!=CpuArchitecture::Arm32 ||
            host.abi!=TargetAbi::LinuxArmEabi || host.byteOrder!=ByteOrder::Little ||
            host.instructionByteOrder!=ByteOrder::Little) return unsupported();
#if defined(__aarch64__) || defined(__arm__)
        const int32_t value=static_cast<int32_t>(original->arm[0]);
        if (value==-512 || value==-513 || value==-514 || value==-516) return unsupported();
#endif
    }
    auto plan = targetSyscallPlan(host, executionMode, operation, arguments);
#if defined(__x86_64__)
    // A WoW64 operation on its Unix loader can have 64-bit addresses even
    // while Windows code runs in compat mode. Validate against the Unix ABI
    // before rejecting arguments that do not fit an i386 syscall.
    if (!plan && plan.error() == std::errc::invalid_argument &&
        executionMode == InstructionMode::X86_32 && host.abi == TargetAbi::LinuxX86_64) {
        executionMode = InstructionMode::X86_64;
        plan = targetSyscallPlan(host, executionMode, operation, arguments);
    }
#endif
    if (!plan) return std::unexpected(plan.error());
    const auto syscallSize=plan->instruction.size();
    if (arm32) {
        const std::vector<uint8_t> trap=executionMode==InstructionMode::Thumb ?
            std::vector<uint8_t>{0x01,0xde} : std::vector<uint8_t>{0xf0,0x01,0xf0,0xe7};
        plan->instruction.insert(plan->instruction.end(),trap.begin(),trap.end());
    }
    uintptr_t address = pc(*original);
    if (alreadyStopped && scratch) {
        if (scratch>UINTPTR_MAX-16) return std::unexpected(invalid());
        address=scratch+(mode(*original)==InstructionMode::X86_32 ? 16 : 0);
        if (mode(*original)==InstructionMode::X86_32 && address>UINT32_MAX) return std::unexpected(invalid());
    }
    if (arm32 && (address>UINT32_MAX || address%(executionMode==InstructionMode::Thumb ? 2 : 4)))
        return std::unexpected(invalid());
    if (plan->instruction.size() > UINTPTR_MAX - address) return std::unexpected(invalid());
    if (auto checked = checkDestructiveRange(tid, operation, arguments, *original, address, plan->instruction.size()
#if defined(__x86_64__)
                                             , originalEntry
#endif
                                             ); !checked)
        return std::unexpected(checked.error());
    recoveryState->original = *original;
    recoveryState->detach=!alreadyStopped;
    recoveryState->executableDevice = executable.st_dev;
    recoveryState->executableInode = executable.st_ino;
    recoveryState->startTime = identity->startTime;
    char memoryPath[64];
    std::snprintf(memoryPath, sizeof(memoryPath), "/proc/%ld/mem", static_cast<long>(tid));
#if defined(__aarch64__)
    // A pinned writable mm permits bounded bulk signal-frame restoration.
    // Read-only proc mounts can still use the ptrace word fallback.
    recoveryState->memoryFd = open(memoryPath, O_RDWR | O_CLOEXEC);
    if (recoveryState->memoryFd < 0)
#endif
    recoveryState->memoryFd = open(memoryPath, O_RDONLY | O_CLOEXEC);
    if (recoveryState->memoryFd < 0) return std::unexpected(currentError());
    if (!alreadyStopped || existingOnly) {
        if (auto found = useExistingSyscall(tid, host, recoveryState->memoryFd, operation, arguments, executionMode, plan, address); !found)
            return std::unexpected(found.error());
    }
#if defined(__x86_64__)
    if (auto prepared = prepareRestartAbi(tid, host, *original, originalEntry, executionMode, alreadyStopped, scratch,
                                          existingOnly, address, recoveryState); !prepared)
        return std::unexpected(prepared.error());
#endif
    std::vector<SavedWord> words;
    if (alreadyStopped && !existingOnly) {
        auto planned = instructionWords(tid, address, *plan);
        if (!planned) return std::unexpected(planned.error());
        words = std::move(*planned);
    }
    std::error_code error;
    uint64_t rawResult = 0;
    size_t changed = 0;
    bool registersChanged = false;
    bool haveResult = false;
#if defined(__aarch64__)
    int oldSyscall = -1;
    iovec syscallIo{&oldSyscall, sizeof(oldSyscall)};
    if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL), &syscallIo) < 0 || syscallIo.iov_len != sizeof(oldSyscall)) {
        error = currentError(); if (!error) error=invalid();
    }
    bool syscallChanged = false;
#endif
    // Allocate recovery ownership before the first mutation. No heap allocation
    // is needed while the thread contains injected instructions or registers.
    recoveryState->words = words;
    auto extended = captureNativeExtendedContext(tid);
    if (!extended) return std::unexpected(extended.error());
    recoveryState->extended = std::move(*extended);
#if defined(__aarch64__)
    if (!error && !arm32) {
        auto returned=Arm64VectorReturn::prepare(tid,recoveryState->memoryFd,address,*original,oldSyscall,
            recoveryState->extended,operation,plan->arguments);
        if (!returned) return std::unexpected(returned.error());
        if (*returned && alreadyStopped) {
            // Private/quiesced syscall patches have already been removed by
            // recovery before vector restoration. Borrow a permanent SVC site
            // for rt_sigreturn instead of executing restored application code.
            auto returnSite=existingSyscallInstruction(tid,recoveryState->memoryFd,*plan,executionMode,operation,arguments);
            if (!returnSite) return std::unexpected(returnSite.error());
            (*returned)->syscallAddress=*returnSite;
        }
        recoveryState->vectorReturn=std::move(*returned);
    }
#endif
#if defined(__aarch64__)
    recoveryState->oldSyscall=oldSyscall;
#endif
    recoveryState->prepared=true;
    ce::log::debug(ce::log::Cat::Ptrace,
        "memory syscall tid={} nr={} pc={:#x} addr={:#x} size={:#x} prot={:#x} flags={:#x}",
        tid, plan->number, address, plan->arguments[0], plan->arguments[1], plan->arguments[2], plan->arguments[3]);
    if (!error) for (const auto& word : words) {
        errno = 0;
        long current = ptrace(PTRACE_PEEKTEXT, tid, reinterpret_cast<void*>(word.address), nullptr);
        if (current == -1 && errno) { error=currentError(); break; }
        unsigned long replacement = (static_cast<unsigned long>(current) & ~word.mask) |
                                    (static_cast<unsigned long>(word.replacement) & word.mask);
        ++changed;
        if (ptrace(PTRACE_POKETEXT, tid, reinterpret_cast<void*>(word.address), reinterpret_cast<void*>(replacement)) < 0) { error=currentError(); break; }
        errno=0;
        const long verified=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(word.address),nullptr);
        if ((verified==-1 && errno) || (static_cast<unsigned long>(verified)&word.mask)!=(replacement&word.mask)) {
            error=(verified==-1 && errno) ? currentError() : std::make_error_code(std::errc::io_error);
            break;
        }
    }
    Registers injected = *original;
#if defined(__x86_64__)
    if (executionMode != mode(*original)) injected.cs = 0x33; // Linux __USER_CS.
#endif
    prepare(injected, *plan);
    setPc(injected,address);
#if defined(__aarch64__)
    if (!error) {
        int noSyscall = -1; iovec io{&noSyscall, sizeof(noSyscall)};
        syscallChanged = true;
        recoveryState->syscallChanged=true;
        if (ptrace(PTRACE_SETREGSET, tid, reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL), &io) < 0) error=currentError();
    }
#endif
    if (!error) {
        // SETREGS can reject a later field after updating earlier ones.
        registersChanged = true;
        recoveryState->registersChanged=true;
        if (!setRegisters(tid, injected)) error = currentError();
    }
    int pendingSignal = 0;
    if (!error) {
        if (ptrace(arm32 ? PTRACE_CONT : PTRACE_SINGLESTEP,tid,nullptr,nullptr)<0) error=currentError();
        else if (waitStopped(tid, status) != tid || !WIFSTOPPED(status)) error=std::make_error_code(std::errc::no_such_process);
        else if ((status >> 16) == 0) {
            siginfo_t signalInfo{};
            if (ptrace(PTRACE_GETSIGINFO, tid, nullptr, &signalInfo) < 0) error=currentError();
            bool kernelSyscallStep = false;
#if defined(__aarch64__)
            // Linux user_single_step_report() uses SI_USER with zero sender
            // for an ARM64 syscall pseudo-step. A genuine kill/tgkill sender
            // is retained and delivered below. Completion still requires PC.
            kernelSyscallStep = signalInfo.si_code == SI_USER && signalInfo.si_pid == 0 && signalInfo.si_uid == 0;
#endif
            const bool privateTrap=arm32 && signalInfo.si_signo==SIGTRAP && signalInfo.si_code==TRAP_BRKPT &&
                reinterpret_cast<uintptr_t>(signalInfo.si_addr)==address+syscallSize;
            if (WSTOPSIG(status)!=SIGTRAP || (arm32 ? !privateTrap : (signalInfo.si_code<=0 && !kernelSyscallStep))) {
                pendingSignal=WSTOPSIG(status); error=std::make_error_code(std::errc::interrupted);
                if (signalInfo.si_signo==WSTOPSIG(status)) recoveryState->pendingSignalInfo=signalInfo;
            }
            auto completed = getRegisters(tid);
            if (!completed) error=completed.error();
            else if (pc(*completed) != address + syscallSize) error=std::make_error_code(std::errc::interrupted);
            // Seccomp and syscall-user-dispatch can raise SIGSYS after advancing
            // PC without executing the syscall. Its unchanged number register
            // is not a completed mmap result and must never become an orphan.
            else if (WSTOPSIG(status)==SIGSYS && signalInfo.si_code>0 &&
                     static_cast<uint32_t>(signalInfo.si_syscall)==plan->number) {
                // This fault belongs to our denied operation. Preserve the
                // target's policy and resume its original context without
                // injecting the synthetic denial into its signal handler.
                pendingSignal=0;
                recoveryState->pendingSignalInfo.reset();
                recoveryState->pendingStepTrap=!arm32;
                recoveryState->stepEnd=address+syscallSize;
                error=std::make_error_code(std::errc::operation_not_permitted);
            } else {
                rawResult = result(*completed); haveResult = true;
            }
        } else {
            error=std::make_error_code(std::errc::interrupted);
            if ((status >> 16) != PTRACE_EVENT_EXEC) {
                auto completed = getRegisters(tid);
                if (completed && pc(*completed) == address + syscallSize) {
                    rawResult = result(*completed); haveResult = true;
                }
            }
        }
    }
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        recoveryState->done=true;
        return std::unexpected(std::make_error_code(std::errc::no_such_process));
    }
    if (WIFSTOPPED(status) && (status >> 16) == PTRACE_EVENT_EXEC) {
        recoveryState->prepared=false;
        recoveryState->retired=true;
        recoveryState->rememberStop(status);
        TargetSyscallFailure failure(std::make_error_code(std::errc::operation_canceled));
        failure.pendingEvent=PTRACE_EVENT_EXEC;
        return std::unexpected(std::move(failure));
    }
    recoveryState->words.resize(changed);
    recoveryState->registersChanged = registersChanged;
    recoveryState->pendingSignal = pendingSignal;
#if defined(__aarch64__)
    recoveryState->oldSyscall = oldSyscall;
    recoveryState->syscallChanged = syscallChanged;
#endif
    auto restored = recovery->retry();
    pendingSignal=recoveryState->pendingSignal;
    if (!restored) {
        TargetSyscallFailure failure(restored.error());
        failure.pendingSignal=pendingSignal;
#if defined(__x86_64__)
        failure.pendingEvent=recoveryState->restartEvent;
#endif
        if (!recoveryState->done) failure.recovery = recovery;
        if (haveResult && rawResult < UINT64_MAX - 4094 &&
            (plan->resultWidth != 4 || static_cast<uint32_t>(rawResult) < 0xfffff001u))
            failure.completedValue = plan->resultWidth == 4 ? static_cast<uint32_t>(rawResult) : rawResult;
        return std::unexpected(std::move(failure));
    }
    // Diagnostics cannot discard a completed mmap if formatting runs out of
    // memory. The broker must receive its value to own or return the mapping.
    try {
        ce::log::debug(ce::log::Cat::Ptrace, "memory syscall tid={} nr={} raw={:#x} completed={} error={}",
            tid, plan->number, rawResult, haveResult, error.message());
    } catch (...) {}
    if (error) {
        TargetSyscallFailure failure(error);
        failure.pendingSignal=pendingSignal;
        if (haveResult && rawResult < UINT64_MAX - 4094 &&
            (plan->resultWidth != 4 || static_cast<uint32_t>(rawResult) < 0xfffff001u))
            failure.completedValue = plan->resultWidth == 4 ? static_cast<uint32_t>(rawResult) : rawResult;
        return std::unexpected(std::move(failure));
    }
    if (plan->resultWidth == 4) {
        uint32_t value=static_cast<uint32_t>(rawResult);
        if (value >= 0xfffff001u) return std::unexpected(std::error_code(-static_cast<int32_t>(value),std::system_category()));
        return value;
    }
    if (rawResult >= UINT64_MAX - 4094) return std::unexpected(std::error_code(-static_cast<int64_t>(rawResult),std::system_category()));
    return rawResult;
}
#endif

std::expected<uint64_t, TargetSyscallFailure> executeMemorySyscallInternal(
    pid_t tid, const TargetMachine& host, MemorySyscall operation, std::array<uint64_t, 6> arguments,
    const TargetProcessIdentity* expectedIdentity, const TargetSyscallRecovery* expectedImage,
    bool alreadyStopped,uintptr_t scratch,bool existingOnly,const NativeMemoryImage* savedImage,bool checkOnly=false) {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    auto native = nativeTargetMachine();
    if (host.architecture != native.architecture &&
        !(native.architecture == CpuArchitecture::X86_64 && host.architecture == CpuArchitecture::X86_32) &&
        !(native.architecture == CpuArchitecture::Arm64 && host.architecture == CpuArchitecture::Arm32)) return unsupported();
    auto initialIdentity=targetProcessIdentity(tid);
    if (!initialIdentity) return std::unexpected(initialIdentity.error());
    if (expectedIdentity && *initialIdentity!=*expectedIdentity)
        return std::unexpected(std::make_error_code(std::errc::operation_canceled));
    // Reserve both allocations before SEIZE, not merely before register/code
    // mutation. Even preflight/OOM errors must retain a failed detach owner.
    std::shared_ptr<TargetSyscallRecovery::State> recoveryState;
    std::shared_ptr<TargetSyscallRecovery> recovery;
    try {
        recoveryState=std::make_shared<TargetSyscallRecovery::State>();
        recovery=std::shared_ptr<TargetSyscallRecovery>(new TargetSyscallRecovery(recoveryState));
    } catch (const std::bad_alloc&) {
        return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
    }
    recoveryState->tid=tid; recoveryState->owner=static_cast<pid_t>(syscall(SYS_gettid));
    recoveryState->startTime=initialIdentity->startTime;
    recoveryState->detach=!alreadyStopped;
    auto execute=[&]() -> std::expected<uint64_t,TargetSyscallFailure> {
        return MemorySyscallSteps::runMemorySyscall(tid, host, operation, arguments, expectedIdentity, expectedImage, alreadyStopped, scratch,
                                existingOnly, savedImage, checkOnly, initialIdentity, recoveryState, recovery);
    };
    auto result=[&]() -> std::expected<uint64_t,TargetSyscallFailure> {
        try { return execute(); }
        catch (const std::bad_alloc&) { return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); }
        catch (...) { return std::unexpected(std::make_error_code(std::errc::io_error)); }
    }();
    if (!result && recoveryState->seized && !recoveryState->done && !result.error().recovery) {
        auto restored=recovery->retry();
        if (!restored && !recoveryState->done) {
            result.error().code=restored.error();
            result.error().recovery=recovery;
            result.error().pendingSignal=recoveryState->pendingSignal;
        }
    }
    return result;
#else
    (void)tid; (void)host; (void)operation; (void)arguments; (void)expectedIdentity; (void)expectedImage;
    (void)alreadyStopped; (void)scratch; (void)existingOnly;
    return unsupported();
#endif
}

std::expected<void,TargetSyscallFailure> executeThreadInspection(
    const TargetProcessIdentity& identity,const TargetMachine& host,bool registerWrites,
    const std::function<std::expected<void,std::error_code>()>& callback) {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    const auto native = nativeTargetMachine();
    if (host.architecture != native.architecture &&
        !(native.architecture == CpuArchitecture::X86_64 && host.architecture == CpuArchitecture::X86_32) &&
        !(native.architecture == CpuArchitecture::Arm64 && host.architecture == CpuArchitecture::Arm32))
        return unsupported();
    std::shared_ptr<TargetSyscallRecovery::State> state;
    std::shared_ptr<TargetSyscallRecovery> recovery;
    try {
        state = std::make_shared<TargetSyscallRecovery::State>();
        recovery = std::shared_ptr<TargetSyscallRecovery>(new TargetSyscallRecovery(state));
    } catch (const std::bad_alloc&) { return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); }
    state->tid = identity.pid; state->startTime = identity.startTime;
    state->owner = static_cast<pid_t>(syscall(SYS_gettid));
    auto work = [&]() -> std::expected<void,TargetSyscallFailure> {
        auto stopped = state->seizeStopped(identity);
        if (!stopped) return std::unexpected(stopped.error());
        if (registerWrites) {
            auto original = getRegisters(identity.pid);
            if (!original) return std::unexpected(original.error());
            state->original = *original;
            std::string path = "/proc/" + std::to_string(identity.pid) + "/mem";
            state->memoryFd = open(path.c_str(),O_RDWR | O_CLOEXEC);
            if (state->memoryFd < 0) return std::unexpected(currentError());
            state->executableDevice = identity.executableDevice;
            state->executableInode = identity.executableInode;
            state->prepared = true;
            state->registersChanged = true;
        }
        auto result = callback();
        if (!result) return std::unexpected(result.error());
        // A successful edit is intentional. Retain it while releasing only the
        // stop; errors below this point must not replay an obsolete GP snapshot.
        state->prepared = false; state->registersChanged = false;
        auto released = recovery->retry();
        if (!released) return std::unexpected(released.error());
        return {};
    };
    auto result = [&]() -> std::expected<void,TargetSyscallFailure> {
        try { return work(); }
        catch (const std::bad_alloc&) { return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); }
        catch (...) { return std::unexpected(std::make_error_code(std::errc::io_error)); }
    }();
    if (!result && state->seized && !state->done) {
        auto restored = recovery->retry();
        if (!restored && !state->done) {
            result.error().code = restored.error();
            result.error().recovery = recovery;
            result.error().pendingSignal = state->pendingSignal;
        }
    }
    return result;
#else
    (void)identity; (void)host; (void)registerWrites; (void)callback;
    return unsupported();
#endif
}

std::expected<uint64_t, TargetSyscallFailure> executeMemorySyscall(
    pid_t tid,const TargetMachine& host,MemorySyscall operation,std::array<uint64_t,6> arguments,
    const TargetProcessIdentity* expectedIdentity,const TargetSyscallRecovery* expectedImage,const NativeMemoryImage* savedImage) {
    return executeMemorySyscallInternal(tid,host,operation,arguments,expectedIdentity,expectedImage,false,0,false,savedImage);
}
std::expected<uint64_t, TargetSyscallFailure> executeStoppedMemorySyscall(
    pid_t tid,const TargetMachine& host,MemorySyscall operation,std::array<uint64_t,6> arguments,uintptr_t scratch) {
    if (!scratch) return std::unexpected(invalid());
    return executeMemorySyscallInternal(tid,host,operation,arguments,nullptr,nullptr,true,scratch,false,nullptr);
}
std::expected<uint64_t, TargetSyscallFailure> executeQuiescedMemorySyscall(
    pid_t tid,const TargetMachine& host,MemorySyscall operation,std::array<uint64_t,6> arguments) {
    return executeMemorySyscallInternal(tid,host,operation,arguments,nullptr,nullptr,true,0,false,nullptr);
}
std::expected<uint64_t,TargetSyscallFailure> executeOwnedMemorySyscall(
    pid_t tid,const TargetMachine& host,MemorySyscall operation,std::array<uint64_t,6> arguments) {
    return executeMemorySyscallInternal(tid,host,operation,arguments,nullptr,nullptr,true,0,true,nullptr);
}

std::expected<void,TargetSyscallFailure> verifyStoppedMemoryImage(
    pid_t tid,const TargetMachine& host,const NativeMemoryImage& image) {
    auto verified=executeMemorySyscallInternal(tid,host,MemorySyscall::Map,{},nullptr,nullptr,true,0,true,&image,true);
    if (!verified) return std::unexpected(std::move(verified.error()));
    return {};
}

std::expected<uint64_t,TargetSyscallFailure> executeOwnedMemorySyscall(
    pid_t tid,const TargetMachine& host,MemorySyscall operation,std::array<uint64_t,6> arguments,
    const TargetSyscallRecovery& image) {
    return executeMemorySyscallInternal(tid,host,operation,arguments,nullptr,&image,true,0,true,nullptr);
}

std::expected<void,std::error_code> checkStoppedFunctionAbi(pid_t tid,const TargetMachine& host) {
#if defined(__x86_64__) || defined(__aarch64__)
    auto registers=getRegisters(tid);
    if (!registers) return std::unexpected(registers.error());
#if defined(__x86_64__)
    bool compat=mode(*registers)==InstructionMode::X86_32;
    if ((compat && host.abi!=TargetAbi::LinuxI386) ||
        (!compat && host.abi!=TargetAbi::LinuxX86_64 && host.abi!=TargetAbi::LinuxX32) || !host.isX86() ||
        registers->orig_rax!=UINT64_MAX) return unsupported();
#else
    if (registers->compat || host.architecture!=CpuArchitecture::Arm64 || host.abi!=TargetAbi::LinuxAarch64 || host.byteOrder!=ByteOrder::Little)
        return unsupported();
    if (registers->pc%4) return std::unexpected(invalid());
    int syscallNumber=-1; iovec io{&syscallNumber,sizeof(syscallNumber)};
    if (ptrace(PTRACE_GETREGSET,tid,reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL),&io)<0)
        return std::unexpected(currentError());
    if (io.iov_len!=sizeof(syscallNumber) || syscallNumber!=-1) return unsupported();
    uintptr_t aligned=registers->pc&~uintptr_t(sizeof(long)-1);
    errno=0;
    long word=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
    if (word==-1 && errno) return std::unexpected(currentError());
    uint32_t instruction=0;
    std::memcpy(&instruction,reinterpret_cast<const uint8_t*>(&word)+(registers->pc-aligned),sizeof(instruction));
    if ((instruction&0xffe0001f)==0xd4000001) return unsupported(); // SVC #imm16.
#endif
    return {};
#else
    (void)tid; (void)host;
    return unsupported();
#endif
}

bool runtimeLockOwner(std::string_view path) {
    auto slash=path.rfind('/');
    auto name=slash==std::string_view::npos ? path : path.substr(slash+1);
    auto versioned=[&](std::string_view prefix) {
        return name.starts_with(prefix) && name.size()>prefix.size() && std::isdigit(static_cast<unsigned char>(name[prefix.size()]));
    };
    return name.starts_with("libc.so") || name.starts_with("libc.musl-") || name.starts_with("libpthread.so") ||
        name.starts_with("libdl.so") || name.starts_with("ld-linux") || name.starts_with("ld-musl-") ||
        name.starts_with("ld.so") || name.starts_with("ld64.so") ||
        versioned("libc-") || versioned("libpthread-") || versioned("ld-");
}

std::expected<std::vector<TargetAddressRange>,std::error_code> runtimeLockRanges(pid_t pid) {
    std::ifstream maps("/proc/"+std::to_string(pid)+"/maps");
    if (!maps) return std::unexpected(std::make_error_code(std::errc::no_such_process));
    std::vector<TargetAddressRange> ranges;
    std::string line;
    while (std::getline(maps,line)) {
        unsigned long long start=0,end=0;
        int name=0;
        if (std::sscanf(line.c_str(),"%llx-%llx %*s %*s %*s %*s %n",&start,&end,&name)<2) continue;
        if (name>0 && static_cast<size_t>(name)<line.size() && runtimeLockOwner(std::string_view(line).substr(name)))
            ranges.push_back({start,end});
    }
    return ranges;
}

std::expected<void,std::error_code> checkStoppedCallSite(pid_t tid,std::span<const TargetAddressRange> runtimeLock) {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__)
    auto registers=getRegisters(tid);
    if (!registers) return std::unexpected(registers.error());
    const uintptr_t at=pc(*registers);
    auto outside=checkRseqSection(tid,at);
    if (!outside) return outside;
    for (const auto& range : runtimeLock)
        if (at>=range.start && at<range.end)
            return std::unexpected(std::make_error_code(std::errc::resource_unavailable_try_again));
    return {};
#else
    (void)tid; (void)runtimeLock;
    return {};
#endif
}

std::expected<char,std::error_code> taskSchedulerState(pid_t pid,pid_t tid) {
    char path[96],state=0;
    std::snprintf(path,sizeof(path),"/proc/%ld/task/%ld/stat",static_cast<long>(pid),static_cast<long>(tid));
    auto birth=readTaskBirth(path,&state);
    if (!birth) return std::unexpected(birth.error());
    return state;
}

std::string targetVisiblePath(pid_t task,const std::string& path) {
    struct stat source{};
    if (path.empty() || path[0]!='/' || stat(path.c_str(),&source)<0 || !S_ISREG(source.st_mode)) return path;
    const std::string root="/proc/"+std::to_string(task)+"/root";
    auto matches=[&](const std::string& candidate) {
        struct stat target{};
        return stat((root+candidate).c_str(),&target)==0 && target.st_dev==source.st_dev && target.st_ino==source.st_ino;
    };
    if (matches(path)) return path;
    const auto decode=[](const std::string& text) {
        std::string result;
        for (size_t i=0;i<text.size();++i) {
            if (text[i]=='\\' && i+3<text.size() && text[i+1]>='0' && text[i+1]<='7' &&
                text[i+2]>='0' && text[i+2]<='7' && text[i+3]>='0' && text[i+3]<='7') {
                result+=char((text[i+1]-'0')*64+(text[i+2]-'0')*8+text[i+3]-'0');i+=3;
            } else result+=text[i];
        }
        return result;
    };
    std::ifstream mounts("/proc/"+std::to_string(task)+"/mountinfo");
    std::string line;
    while (std::getline(mounts,line)) {
        std::istringstream fields(line);
        std::string id,parent,device,mountRoot,mountPoint;
        if (!(fields>>id>>parent>>device>>mountRoot>>mountPoint)) continue;
        mountRoot=decode(mountRoot); mountPoint=decode(mountPoint);
        if (mountRoot=="/") continue;
        if (path.size()<=mountRoot.size() || path.compare(0,mountRoot.size(),mountRoot)!=0 || path[mountRoot.size()]!='/') continue;
        std::string candidate=(mountPoint=="/" ? std::string{} : mountPoint)+path.substr(mountRoot.size());
        if (matches(candidate)) return candidate;
    }
    return path;
}

std::expected<uint64_t,TargetSyscallFailure> executeStoppedFunction(
    pid_t tid,const TargetMachine& host,uintptr_t function,std::array<uint64_t,8> arguments,
    uintptr_t code,uintptr_t stackTop,int timeoutMs) {
#if defined(__x86_64__) || defined(__aarch64__)
    if (!function || !code || code>UINTPTR_MAX-16 || stackTop<64 || stackTop%16 || timeoutMs<0 || timeoutMs>60000)
        return std::unexpected(invalid());
    std::shared_ptr<TargetSyscallRecovery::State> state;
    std::shared_ptr<TargetSyscallRecovery> recovery;
    try {
        state=std::make_shared<TargetSyscallRecovery::State>();
        recovery=std::shared_ptr<TargetSyscallRecovery>(new TargetSyscallRecovery(state));
    } catch (const std::bad_alloc&) {
        return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
    }
    state->tid=tid; state->owner=static_cast<pid_t>(syscall(SYS_gettid));
    state->detach=false; state->seized=true; state->stopped=true;
    auto execute=[&]() -> std::expected<uint64_t,TargetSyscallFailure> {
        auto identity=targetProcessIdentity(tid);
        if (!identity) return std::unexpected(identity.error());
        auto original=getRegisters(tid);
        if (!original) return std::unexpected(original.error());
        auto eligible=checkStoppedFunctionAbi(tid,host);
        if (!eligible) return std::unexpected(eligible.error());
        state->original=*original;
        state->startTime=identity->startTime;
        state->executableDevice=identity->executableDevice;
        state->executableInode=identity->executableInode;
        std::ifstream taskStatus("/proc/"+std::to_string(tid)+"/status");
        std::string line;
        while (std::getline(taskStatus,line)) if (line.starts_with("Tgid:")) {
            std::istringstream value(line.substr(5));value>>state->groupLeader;break;
        }
        if (!state->groupLeader) return std::unexpected(std::make_error_code(std::errc::no_such_process));
        auto groupBirth=taskStartTime(state->groupLeader);
        if (!groupBirth) return std::unexpected(groupBirth.error());
        state->groupBirth=*groupBirth;
        Registers injected=*original;
        std::array<uint8_t,16> instructions{};
        std::array<uint8_t,32> stackArguments{};
        size_t instructionSize=0,stackSize=0;
        uintptr_t callStack=stackTop;
        bool compat=false;
#if defined(__x86_64__)
        compat=mode(*original)==InstructionMode::X86_32;
        if ((compat && host.abi!=TargetAbi::LinuxI386) ||
            (!compat && host.abi!=TargetAbi::LinuxX86_64 && host.abi!=TargetAbi::LinuxX32) || !host.isX86())
            return unsupported();
        // A remote call must not disturb hidden restart_block state belonging
        // to an interrupted kernel wait. Its caller must obtain a user stop.
        if (original->orig_rax!=UINT64_MAX) return unsupported();
        if (compat || host.abi==TargetAbi::LinuxX32) {
            if (function>UINT32_MAX || code>UINT32_MAX-16 || stackTop>UINT32_MAX) return std::unexpected(invalid());
            // x32 retains the x86-64 integer calling convention, including
            // 64-bit scalar arguments and eight-byte stack argument slots.
            if (compat) for (auto argument : arguments) if (argument>UINT32_MAX) return std::unexpected(invalid());
        }
        injected.orig_rax=UINT64_MAX;
        injected.eflags&=~uint64_t(0x100|0x400|0x10000); // TF, DF and RF.
        if (compat) {
            instructions={0xff,0xd0,0xcc}; // call eax; int3
            instructionSize=3; stackSize=32; callStack-=stackSize;
            injected.rax=function;
            for (size_t i=0;i<arguments.size();++i) {
                uint32_t word=static_cast<uint32_t>(arguments[i]);
                std::memcpy(stackArguments.data()+i*sizeof(word),&word,sizeof(word));
            }
        } else {
            instructions={0x41,0xff,0xd3,0xcc}; // call r11; int3
            instructionSize=4; stackSize=16; callStack-=stackSize;
            injected.r11=function; injected.rax=0;
            injected.rdi=arguments[0]; injected.rsi=arguments[1]; injected.rdx=arguments[2];
            injected.rcx=arguments[3]; injected.r8=arguments[4]; injected.r9=arguments[5];
            std::memcpy(stackArguments.data(),arguments.data()+6,stackSize);
        }
        injected.rsp=callStack;
#else
        if (original->compat || host.architecture!=CpuArchitecture::Arm64 || host.abi!=TargetAbi::LinuxAarch64 ||
            host.byteOrder!=ByteOrder::Little || code%4 || function%4) return unsupported();
        iovec syscallIo{&state->oldSyscall,sizeof(state->oldSyscall)};
        if (ptrace(PTRACE_GETREGSET,tid,reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL),&syscallIo)<0)
            return std::unexpected(currentError());
        if (syscallIo.iov_len!=sizeof(state->oldSyscall) || state->oldSyscall!=-1) return unsupported();
        injected.sp=callStack;
        injected.pstate&=~(uint64_t{1}<<21);
        injected.regs[16]=function;
        std::copy(arguments.begin(),arguments.end(),injected.regs);
#endif
        char memoryPath[64];
        std::snprintf(memoryPath,sizeof(memoryPath),"/proc/%ld/mem",static_cast<long>(tid));
#if defined(__aarch64__)
        state->memoryFd=open(memoryPath,O_RDWR|O_CLOEXEC);
        if (state->memoryFd<0)
#endif
        state->memoryFd=open(memoryPath,O_RDONLY|O_CLOEXEC);
        if (state->memoryFd<0) return std::unexpected(currentError());
        auto extended=captureNativeExtendedContext(tid);
        if (!extended) return std::unexpected(extended.error());
        state->extended=std::move(*extended);
        if (ptrace(PTRACE_GETSIGMASK,tid,reinterpret_cast<void*>(sizeof(state->originalMask)),&state->originalMask)<0)
            return std::unexpected(currentError());
        state->maskSaved=true;
#if defined(__aarch64__)
        bool streaming=false;
        for (const auto& regset : state->extended.regsets) if (regset.note==0x40b && regset.bytes.size()>=16) {
            uint16_t flags=0;
            std::memcpy(&flags,regset.bytes.data()+12,sizeof(flags));
            streaming=(flags&1)!=0;
        }
        std::array<uint32_t,3> words{0xd63f0200,0xd4200000,0}; // blr x16; brk #0
        instructionSize=8;
        if (streaming) {
            // Ordinary AAPCS64 callees execute outside streaming mode.
            words={0xd503427f,0xd63f0200,0xd4200000}; // smstop sm; blr x16; brk #0
            instructionSize=12;
        }
        std::memcpy(instructions.data(),words.data(),instructionSize);
        auto plan=targetSyscallPlan(host,InstructionMode::Aarch64,MemorySyscall::Map,{});
        if (!plan) return std::unexpected(plan.error());
        auto returnSite=existingSyscallInstruction(tid,state->memoryFd,*plan,InstructionMode::Aarch64,MemorySyscall::Map,{});
        if (!returnSite) return std::unexpected(returnSite.error());
        auto returned=Arm64VectorReturn::prepare(tid,state->memoryFd,*returnSite,*original,state->oldSyscall,
            state->extended,MemorySyscall::Map,{});
        if (!returned) return std::unexpected(returned.error());
        state->vectorReturn=std::move(*returned);
#endif
        state->function.emplace();
        auto& call=*state->function;
        call.stack=callStack; call.compat=compat; call.waitMilliseconds=timeoutMs;
        call.trap=code+instructionSize-
#if defined(__x86_64__)
            1;
#else
            4;
#endif
        state->prepared=true;
        auto writePrivate=[&](uintptr_t at,const uint8_t* bytes,size_t size) -> Result<void> {
            for (size_t offset=0;offset<size;) {
                uintptr_t address=at+offset,aligned=address&~uintptr_t(sizeof(long)-1);
                size_t first=address-aligned,count=std::min(size-offset,sizeof(long)-first);
                errno=0;
                long word=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
                if (word==-1 && errno) return std::unexpected(currentError());
                std::memcpy(reinterpret_cast<uint8_t*>(&word)+first,bytes+offset,count);
                // Ptrace also performs the architecture's instruction-cache
                // maintenance for the executable private page.
                if (ptrace(PTRACE_POKETEXT,tid,reinterpret_cast<void*>(aligned),reinterpret_cast<void*>(word))<0)
                    return std::unexpected(currentError());
                errno=0;
                long actual=ptrace(PTRACE_PEEKTEXT,tid,reinterpret_cast<void*>(aligned),nullptr);
                if ((actual==-1 && errno) || actual!=word) return std::unexpected(std::make_error_code(std::errc::io_error));
                offset+=count;
            }
            return {};
        };
        auto written=writePrivate(code,instructions.data(),instructionSize);
        if (!written) return std::unexpected(written.error());
        if (stackSize) {
            written=writePrivate(callStack,stackArguments.data(),stackSize);
            if (!written) return std::unexpected(written.error());
        }
        setPc(injected,code);
#if defined(__aarch64__)
        int noSyscall=-1; iovec io{&noSyscall,sizeof(noSyscall)};
        state->syscallChanged=true;
        if (ptrace(PTRACE_SETREGSET,tid,reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL),&io)<0)
            return std::unexpected(currentError());
#endif
        state->registersChanged=true;
        if (!setRegisters(tid,injected)) return std::unexpected(currentError());
        call.started=true;
        auto restored=recovery->retry();
        call.waitMilliseconds=100;
        if (!restored) {
            TargetSyscallFailure failure(restored.error());
            if (!state->done) failure.recovery=recovery;
            failure.completedValue=call.value;
            failure.pendingSignal=call.awaitingSignal ? call.signal : state->pendingSignal;
            failure.pendingEvent=call.event;
            return std::unexpected(std::move(failure));
        }
        return *call.value;
    };
    auto value=[&]() -> std::expected<uint64_t,TargetSyscallFailure> {
        try { return execute(); }
        catch (const std::bad_alloc&) { return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); }
        catch (...) { return std::unexpected(std::make_error_code(std::errc::io_error)); }
    }();
    if (!value && state->prepared && !state->done && !value.error().recovery) {
        auto restored=recovery->retry();
        if (!restored && !state->done) {
            value.error().recovery=recovery;
            value.error().code=restored.error();
            value.error().completedValue=recovery->functionResult();
        }
    }
    if (!value && state->replacementTask) {
        value.error().replacementTask=state->replacementTask;
        value.error().pendingEvent=PTRACE_EVENT_EXEC;
    }
    return value;
#else
    (void)tid; (void)host; (void)function; (void)arguments; (void)code; (void)stackTop; (void)timeoutMs;
    return unsupported();
#endif
}
} // namespace ce::os
