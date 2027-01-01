#include "core/target_capabilities.hpp"
#include "arch/target_arch.hpp"
#include "debug/tracer.hpp"
#include "core/cpu_registers.hpp"
#include "platform/linux/target_debug.hpp"

#include <sys/ptrace.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <array>
#include <cstdlib>
#include <cstdio>
#include <cctype>

namespace ce {

bool isSystemModulePath(const std::string& path) {
    std::string lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* prefix : {"/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/"})
        if (lower.starts_with(prefix)) return true;
    return lower.find("/windows/system32/") != std::string::npos ||
           lower.find("/windows/syswow64/") != std::string::npos ||
           lower.find("/lib/wine/") != std::string::npos;
}

namespace {
// Where a call instruction goes: a direct target, a register, or a pointer in
// memory. 0 when it cannot be worked out.
uintptr_t callTarget(ProcessHandle& proc, const Instruction& call, const CpuContext& context) {
    if (call.memory.present) {
        const uintptr_t slot = computeEffectiveAddress(call, context);
        if (!slot) return 0;
        uint64_t value = 0;
        const size_t width = proc.targetDescription().program.pointerWidth == 4 ? 4 : 8;
        auto read = proc.read(slot, &value, width);
        return read && *read == width ? static_cast<uintptr_t>(value) : 0;
    }
    std::string operand = call.operands;
    operand.erase(0, operand.find_first_not_of(' '));
    if (operand.starts_with("0x")) return static_cast<uintptr_t>(std::strtoull(operand.c_str() + 2, nullptr, 16));
    std::transform(operand.begin(), operand.end(), operand.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    for (const auto& reg : cpuRegisterValues(context))
        if (reg.name == operand) return static_cast<uintptr_t>(reg.value);
    return 0;
}
} // namespace

// The local (ptrace) trace: its threads, and the steps trace() takes on
// them. The tracer's flags are held by reference under their own names.
struct Tracer::LocalTrace {
    struct ThreadState {
        bool stopped = false;
        bool alive = true;
        int signal = 0;
        int event = 0;
        bool released = false;
        bool savedDebug = false;
        bool stepping = false;
        uintptr_t armedAddress = 0;
        os::NativeHardwareBank originalDebug;
        unsigned slot=0;
    };
    Tracer& tracer;
    ProcessHandle& proc;
    Debugger& dbg;
    std::atomic<bool>& cancelled_;
    std::atomic<float>& progress_;
    std::atomic<bool>& ready_;
    std::map<pid_t, ThreadState> threads;

    void error(Error value) { tracer.setError(value); }
    void consume(pid_t tid, int status) {
        auto& state = threads.at(tid);
        if (WIFEXITED(status) || WIFSIGNALED(status)) state.alive = false;
        else if (WIFSTOPPED(status)) {
            state.stopped = true;
            state.signal = WSTOPSIG(status);
            state.event = status >> 16;
            if (state.event==PTRACE_EVENT_EXEC) {
                // A setuid program that exec'd in it is not ours to trace (our
                // cap_sys_ptrace would keep its privileges reachable): stop.
                if (!processOwnedByCaller(tid)) cancelled_.store(true);
                // Exec retires the old instruction addresses and debug banks.
                for (auto& [otherTid,other] : threads) {
                    other.savedDebug=false;
                    if (otherTid!=tid) other.alive=false;
                }
                proc.targetDescription();
            }
            if (state.event != 0) state.signal = 0;
            else if (state.signal == SIGTRAP) {
                siginfo_t si{};
                if (ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) == 0) {
                    auto context=dbg.getContext(tid);
                    bool ownBreakpoint=si.si_code==TRAP_HWBKPT && state.armedAddress && context &&
                        context->instructionPointer()==state.armedAddress;
                    bool ownStep=state.stepping && (si.si_code==TRAP_TRACE || os::isNativeSyscallStepTrap(tid,si));
                    if (ownBreakpoint || ownStep) state.signal=0;
                }
            }
        }
    }
    bool waitThread(pid_t tid, int& status, bool cancellable = true) {
        for (StopPoll poll;;) {
            if (cancellable && cancelled_.load()) return false;
            pid_t result = pollTracee(tid, status, poll);
            if (result == tid) {
                consume(tid, status);
                return threads.at(tid).alive && threads.at(tid).stopped;
            }
            if (result < 0 && errno != EINTR) {
                if (errno == ECHILD || errno == ESRCH) threads.at(tid).alive = false;
                else error({errno,std::system_category()});
                return false;
            }
        }
    }
    bool resume(pid_t tid, enum __ptrace_request request) {
        auto& state = threads.at(tid);
        if (ptrace(request, tid, nullptr,
                   reinterpret_cast<void*>(static_cast<intptr_t>(state.signal))) < 0) {
            error({errno,std::system_category()}); return false;
        }
        state.stopped = false;
        state.signal = 0;
        state.event = 0;
        state.stepping=request==PTRACE_SINGLESTEP;
        return true;
    }
    bool restoreDebug(pid_t tid) {
        auto& state = threads.at(tid);
        if (!state.savedDebug) return true;
        auto restored=os::restoreNativeHardwareBank(tid,true,state.originalDebug);
        if (!restored) error(restored.error());
        else state.armedAddress=0;
        return restored.has_value();
    }
    bool arm(pid_t tid, uintptr_t address) {
        auto& state = threads.at(tid);
        if (!state.savedDebug) {
            auto bank=os::readNativeHardwareBank(tid,true);
            if (!bank) { error(bank.error()); return false; }
            state.originalDebug=*bank;
            while (state.slot<bank->count && (bank->entries[state.slot].control&
                (nativeTargetMachine().architecture==CpuArchitecture::Arm64 ? 1u : 3u))) ++state.slot;
            if (state.slot==bank->count) { error(std::make_error_code(std::errc::no_space_on_device)); return false; }
            state.savedDebug = true;
        }
        auto armed=os::setNativeHardwareBreakpoint(tid,state.slot,address,os::HardwareBreakpointAccess::Execute,
            nativeTargetMachine().architecture==CpuArchitecture::Arm64 ? 4 : 1);
        if (!armed) error(armed.error());
        else state.armedAddress=address;
        return armed.has_value();
    }
    // The new thread, 0 on failure. One that has exited already is returned
    // with alive false: that ends the thread, not the trace.
    pid_t addClone(pid_t parent) {
        unsigned long child = 0;
        if (ptrace(PTRACE_GETEVENTMSG, parent, nullptr, &child) < 0 || !child) {
            error({errno ? errno : EIO,std::system_category()}); return pid_t{0};
        }
        pid_t tid = static_cast<pid_t>(child);
        threads.emplace(tid,ThreadState{});
        int status = 0;
        if (!threads.at(tid).stopped && !waitThread(tid, status)) return threads.at(tid).alive ? pid_t{0} : tid;
        threads.at(tid).signal = 0; // The initial auto-attach stop belongs to ptrace.
        return tid;
    }
    // A hardware breakpoint trap queued for this thread but not yet delivered.
    bool queuedHardwareTrap(pid_t tid) {
        struct { uint64_t offset; uint32_t flags; int32_t count; } peek{0, 0, 32};
        std::array<siginfo_t, 32> pending{};
        const long count = ptrace(PTRACE_PEEKSIGINFO, tid, &peek, pending.data());
        for (long i = 0; i < count; ++i)
            if (pending[i].si_signo == SIGTRAP && pending[i].si_code == TRAP_HWBKPT) return true;
        return false;
    }
    // INTERRUPT can win against the start-address breakpoint: its SIGTRAP is
    // then still queued, and once the debug registers are restored and the
    // thread detached it would kill the target. Let it reach its delivery
    // stop, where consume() recognises it as ours (as the code finder's
    // drainHardwareTraps does). Call while the start breakpoint is armed.
    void drainStartTraps(pid_t tid) {
        auto& state = threads.at(tid);
        int status = 0;
        for (int tries = 0; state.alive && state.armedAddress && tries < 4 && queuedHardwareTrap(tid); ++tries) {
            const int observed = state.signal;   // an application signal already seen
            state.signal = 0;
            if (!resume(tid, PTRACE_CONT) || !waitThread(tid, status, false)) break;
            if (!state.signal) state.signal = observed;
        }
    }
};

// The optional parts of a recorded step: the memory operand's value and the
// top of the stack, read before the instruction runs.
static void recordStepDetails(ProcessHandle& proc, const TraceConfig& config, const Instruction& instruction,
                              TraceEntry& entry) {
    if (config.dereferenceAddresses && instruction.memory.present) {
        if (const uintptr_t at = computeEffectiveAddress(instruction, entry.context)) {
            uint64_t value = 0;
            const size_t width = std::min<size_t>(instruction.memory.size ? instruction.memory.size : 8, 8);
            auto got = proc.read(at, &value, width);
            char note[64];
            if (got && *got == width)
                std::snprintf(note, sizeof note, "[%llx]=%llx", static_cast<unsigned long long>(at),
                              static_cast<unsigned long long>(value));
            else
                std::snprintf(note, sizeof note, "[%llx]=??", static_cast<unsigned long long>(at));
            entry.memoryNote = note;
        }
    }
    if (config.stackBytes) {
        entry.stack.resize(config.stackBytes);
        auto got = proc.read(entry.context.stackPointer(), entry.stack.data(), config.stackBytes);
        entry.stack.resize(got ? *got : 0);
    }
}

std::vector<TraceEntry> Tracer::trace(ProcessHandle& proc, Debugger& dbg, const TraceConfig& config) {
    std::unique_lock traceLock(traceMutex_,std::try_to_lock);
    if (!traceLock.owns_lock()) {
        std::lock_guard lock(errorMutex_);
        error_=std::make_error_code(std::errc::device_or_resource_busy);
        return {};
    }
    if (!prepared_.exchange(false)) cancelled_.store(false);   // prepare() already cleared it
    progress_.store(0);
    ready_=false;
    auto error=[&](Error value) { std::lock_guard lock(errorMutex_); error_=value; };
    error({});
    std::vector<TraceEntry> entries;
    std::optional<Disassembler> disassembler;
    // A ceserver target is traced through its server; local ptrace must never
    // attach an unrelated local task that happens to have the same PID.
    if (proc.targetDescription().transport==TargetTransport::CEServer && dbg.reportsStops() &&
        !unsupportedTargetOperation(proc, TargetFeature::Trace))
        return traceRemote(proc, dbg, config);
    if (proc.targetDescription().transport!=TargetTransport::Local || unsupportedTargetOperation(proc, TargetFeature::Trace)) {
        error(std::make_error_code(std::errc::not_supported)); progress_.store(1); return entries;
    }
    if (config.maxSteps<=0 || (config.stayInModule && config.moduleEnd<=config.moduleBase)) {
        error(std::make_error_code(std::errc::invalid_argument)); progress_.store(1); return entries;
    }
    if (config.startCondition) {
        auto architecture = disassemblerArchFor(proc, config.startAddress);
        if (!config.startAddress || !architecture || (*architecture != Arch::X86_32 && *architecture != Arch::X86_64)) {
            error(std::make_error_code(std::errc::not_supported)); progress_.store(1); return entries;
        }
    }
    entries.reserve(std::min(config.maxSteps, 10000));
    std::vector<std::pair<uintptr_t, uintptr_t>> systemRanges;
    if (config.skipSystemModules)
        for (const auto& module : proc.modules())
            if (isSystemModulePath(module.path)) systemRanges.emplace_back(module.base, module.base + module.size);
    auto inSystemModule = [&](uintptr_t address) {
        return std::any_of(systemRanges.begin(), systemRanges.end(),
                           [&](const auto& range) { return address >= range.first && address < range.second; });
    };

    using ThreadState = LocalTrace::ThreadState;
    LocalTrace run{*this, proc, dbg, cancelled_, progress_, ready_};
    auto& threads = run.threads;
    auto consume = [&](pid_t tid, int status) { return run.consume(tid, status); };
    auto waitThread = [&](pid_t tid, int& status, bool cancellable = true) { return run.waitThread(tid, status, cancellable); };
    auto resume = [&](pid_t tid, enum __ptrace_request request) { return run.resume(tid, request); };
    auto restoreDebug = [&](pid_t tid) { return run.restoreDebug(tid); };
    auto arm = [&](pid_t tid, uintptr_t address) { return run.arm(tid, address); };
    auto addClone = [&](pid_t parent) { return run.addClone(parent); };
    auto drainStartTraps = [&](pid_t tid) { return run.drainStartTraps(tid); };
    struct Cleanup {
        std::function<void()> action;
        ~Cleanup() { action(); }
    } cleanup{[&] {
        // Register writes and DETACH require a stopped tracee. Cancellation while
        // waiting for a breakpoint must disarm before releasing the target.
        for (;;) {
            auto it = std::find_if(threads.begin(), threads.end(), [](const auto& entry) {
                return entry.second.alive && !entry.second.released;
            });
            if (it == threads.end()) break;
            auto& [tid, state] = *it;
            int status = 0;
            pid_t pending=waitpid(tid,&status,__WALL|__WNOTHREAD|WNOHANG);
            if (pending==tid) consume(tid,status);
            else if (pending<0 && (errno==ECHILD || errno==ESRCH)) state.alive=false;
            if (!state.alive) continue;
            if (!state.stopped) {
                ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr);
                if (!waitThread(tid, status, false)) { usleep(20000); continue; }
            }
            if (state.event == PTRACE_EVENT_CLONE) {
                unsigned long child = 0;
                if (ptrace(PTRACE_GETEVENTMSG, tid, nullptr, &child) == 0 && child) {
                    threads.emplace(static_cast<pid_t>(child),ThreadState{});
                }
            }
            drainStartTraps(tid);
            if (!state.alive) continue;
            if (!restoreDebug(tid)) { usleep(20000); continue; }
            if (ptrace(PTRACE_DETACH,tid,nullptr,reinterpret_cast<void*>(static_cast<intptr_t>(state.signal)))<0 &&
                errno!=ESRCH && errno!=ECHILD) {
                error({errno,std::system_category()}); usleep(20000); continue;
            }
            state.released=true;
        }
        progress_.store(1);
        ready_=false;
    }};

    // A thread not yet seized can clone while we work through the list, and
    // its child would run the start address untraced. List again until a
    // pass finds nothing new, as DebugSession::seizeAllThreads does.
    std::set<pid_t> attempted;
    for (int pass = 0; pass < 16; ++pass) {
        std::vector<pid_t> tids;
        for (const auto& thread : proc.threads()) if (attempted.insert(thread.tid).second) tids.push_back(thread.tid);
        if (pass == 0 && tids.empty() && attempted.insert(proc.pid()).second) tids.push_back(proc.pid());
        if (tids.empty()) break;
        for (pid_t tid : tids) {
            if (cancelled_.load()) return entries;
            // A clone event from an earlier parent can already own a listed child.
            // Seizing it again would fail and lose the retained ownership record.
            if (threads.contains(tid)) continue;
            threads.emplace(tid, ThreadState{});
            if (ce::seizeIfOwned(tid,PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXEC)<0) {
                int failure=errno;
                threads.erase(tid);
                if (failure==ESRCH) continue;
                error({failure,std::system_category()}); return entries;
            }
            // A thread can exit between the listing and here: the wait reaps
            // it, and the trace goes on with the others.
            if (ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr) < 0 && errno != ESRCH) {
                error({errno,std::system_category()}); return entries;
            }
            int status = 0;
            if (!waitThread(tid, status)) {
                if (threads.at(tid).alive) return entries;
                continue;
            }
            if (threads.at(tid).event==PTRACE_EVENT_CLONE && !addClone(tid)) return entries;
            if (threads.at(tid).event==PTRACE_EVENT_EXEC) return entries;
        }
    }
    auto live = threads.find(proc.pid());
    if (live == threads.end() || !live->second.alive)
        live = std::find_if(threads.begin(), threads.end(), [](const auto& entry) { return entry.second.alive; });
    if (live == threads.end()) return entries;
    pid_t traceTid = live->first;

    if (config.startAddress) {
        for (auto& [tid, state] : threads) {
            if (!state.alive) continue;
            if (!arm(tid, config.startAddress) || !resume(tid, PTRACE_CONT)) return entries;
        }
        ready_=true;
        bool hit = false;
        StopPoll poll;
        while (!hit && !cancelled_.load()) {
            bool alive = false;
            for (auto& [tid, state] : threads) {
                if (!state.alive || state.stopped) continue;
                alive = true;
                int status = 0;
                pid_t result = waitpid(tid, &status, __WALL | __WNOTHREAD | WNOHANG);
                if (result<0 && errno!=EINTR) {
                    if (errno==ECHILD || errno==ESRCH) { state.alive=false; continue; }
                    error({errno,std::system_category()}); return entries;
                }
                if (result != tid) continue;
                poll.restart();
                consume(tid, status);
                if (!state.alive || !state.stopped) continue;
                if (state.event==PTRACE_EVENT_EXEC) return entries;
                if ((status >> 16) == PTRACE_EVENT_CLONE) {
                    pid_t child = addClone(tid);
                    if (!child || (threads.at(child).alive &&
                                   (!arm(child, config.startAddress) || !resume(child, PTRACE_CONT)))) return entries;
                } else if (WSTOPSIG(status) == SIGTRAP && (status >> 16) == 0) {
                    siginfo_t si{};
                    auto ctx = dbg.getContext(tid);
                    if (ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) == 0 &&
                        si.si_code == TRAP_HWBKPT && ctx && ctx->instructionPointer() == config.startAddress &&
                        (!config.startCondition || config.startCondition(*ctx))) {
                        traceTid = tid; hit = true; break;
                    }
                }
                if (!resume(tid, PTRACE_CONT)) return entries;
            }
            if (!alive) return entries;
            if (!hit) poll.pause();
        }
        if (!hit) return entries;
        for (auto& [tid, state] : threads) {
            if (!state.alive) continue;
            if (!state.stopped) {
                if (ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr) < 0 && errno != ESRCH) {
                    error({errno,std::system_category()}); return entries;
                }
                int status = 0;
                if (!waitThread(tid, status)) {
                    if (state.alive) return entries;
                    continue;
                }
                if ((status >> 16) == PTRACE_EVENT_CLONE && !addClone(tid)) return entries;
            }
            // Another thread may have reached the start address too.
            drainStartTraps(tid);
            if (!state.alive) continue;
            if (!restoreDebug(tid)) return entries;
        }
    }

    for (int step = 0; step < config.maxSteps && !cancelled_.load(); ++step) {
        progress_.store(static_cast<float>(step) / config.maxSteps);
        auto ctx = dbg.getContext(traceTid);
        if (!ctx) { error(ctx.error()); break; }
        uintptr_t pc=ctx->instructionPointer();
        auto architecture=disassemblerArchFor(proc,pc);
        if (!architecture) { error(std::make_error_code(std::errc::not_supported)); break; }
        try {
            if (!disassembler) disassembler.emplace(*architecture);
            else disassembler->setArch(*architecture);
        } catch (const std::runtime_error&) {
            error(std::make_error_code(std::errc::not_supported));
            break;
        }
        uint8_t bytes[16];
        auto read = proc.read(pc, bytes, sizeof(bytes));
        if (!read) { error(read.error()); break; }
        size_t count = read ? std::min(*read, sizeof(bytes)) : 0;
        auto instructions = disassembler->disassemble(pc, {bytes, count}, 1);
        if (instructions.empty()) { error(std::make_error_code(std::errc::illegal_byte_sequence)); break; }
        std::string text = instructions[0].mnemonic + " " + instructions[0].operands;
        entries.push_back({pc, text, *ctx});
        recordStepDetails(proc, config, instructions[0], entries.back());
        if (config.stopCondition && config.stopCondition(*ctx)) break;
        if ((config.stopAddress && pc == config.stopAddress) ||
            (config.stayInModule &&
             (pc < config.moduleBase || pc >= config.moduleEnd))) break;

        const auto& current = instructions[0];
        const bool repeated = config.stepOverRep && current.mnemonic.starts_with("rep");
        const bool systemCall = !systemRanges.empty() && current.isCall && inSystemModule(callTarget(proc, current, *ctx));
        bool overCall = (config.stepOverCalls && current.isCall) || repeated || systemCall;
        uintptr_t next = overCall ? pc + instructions[0].size : 0;
        // The call returns with the stack pointer back at (or, after a callee
        // that pops its arguments, above) its value here. A recursive call
        // reaching `next` in a deeper frame has a lower one and runs on.
        const uint64_t callSp = ctx->stackPointer();
        bool steppingPast = false;   // single-stepping a deeper frame past `next`
        auto request = [&] { return overCall && !steppingPast ? PTRACE_CONT : PTRACE_SINGLESTEP; };
        if (overCall && !arm(traceTid, next)) break;
        if (!resume(traceTid, request())) break;
        for (;;) {
            int status = 0;
            if (!waitThread(traceTid, status)) return entries;
            if ((status >> 16) == PTRACE_EVENT_CLONE) {
                if (!addClone(traceTid) || !resume(traceTid, request())) return entries;
                continue;
            }
            if ((status>>16)==PTRACE_EVENT_EXEC) return entries;
            if ((status>>8)==(SIGTRAP|(PTRACE_EVENT_STOP<<8))) {
                if (!resume(traceTid, request())) return entries;
                continue;
            }
            // An ordinary signal (a timer, SIGCHLD, a runtime's GC suspend
            // signal) is delivered and stepping goes on: ending here presented
            // a cut-short trace as complete. A fatal one ends the thread,
            // which the wait reports.
            if (WSTOPSIG(status) != SIGTRAP && (status >> 16) == 0) {
                if (!resume(traceTid, request())) return entries;
                continue;
            }
            siginfo_t si{};
            if (WSTOPSIG(status) != SIGTRAP || (status >> 16) != 0 ||
                ptrace(PTRACE_GETSIGINFO, traceTid, nullptr, &si) < 0) return entries;
            if ((!overCall || steppingPast) && (si.si_code==TRAP_TRACE || os::isNativeSyscallStepTrap(traceTid,si))) {
                threads.at(traceTid).signal=0;
                if (!overCall) break;
                // Past the breakpoint: arm it again for the frame we wait for.
                steppingPast = false;
                if (!arm(traceTid, next) || !resume(traceTid, PTRACE_CONT)) return entries;
                continue;
            }
            auto context = dbg.getContext(traceTid);
            if (overCall && !steppingPast && si.si_code == TRAP_HWBKPT && context && context->instructionPointer() == next) {
                if (!restoreDebug(traceTid)) return entries;
                if (context->stackPointer() >= callSp) break;
                // A deeper frame of a recursive call returned here first. An
                // armed execute breakpoint would trap again on arm64, so step
                // it past with the breakpoint lifted.
                steppingPast = true;
                if (!resume(traceTid, PTRACE_SINGLESTEP)) return entries;
                continue;
            }
            // Preserve genuine signals and unrelated traps for the target. A
            // trap that is not our step (the program's own int3) ends the
            // trace; say so rather than look finished.
            if (!overCall || steppingPast) { error(std::make_error_code(std::errc::interrupted)); return entries; }
            if (!resume(traceTid, PTRACE_CONT)) return entries;
        }
    }
    return entries;
}

// Break and Trace on a ceserver target. The start address gets an execute
// breakpoint (debug register 0); a hit whose start condition holds becomes
// the traced thread. Each step reads that thread's registers and instruction
// over the connection and single-steps it (RemoteDebugger::singleStep). A
// call stepped over, a rep instruction or a call into a system library runs
// to an execute breakpoint (debug register 1) on the next instruction, in
// this frame or one above it. The trace leaves the thread stopped; detaching
// at the end lets it run on.
std::vector<TraceEntry> Tracer::traceRemote(ProcessHandle& proc, Debugger& dbg, const TraceConfig& config) {
    std::vector<TraceEntry> entries;
    if (config.maxSteps <= 0 || !config.startAddress || (config.stayInModule && config.moduleEnd <= config.moduleBase)) {
        setError(std::make_error_code(std::errc::invalid_argument)); progress_.store(1); return entries;
    }
    const pid_t pid = proc.pid();
    if (auto attached = dbg.attach(pid); !attached) { setError(attached.error()); progress_.store(1); return entries; }
    struct Release {
        Debugger& dbg;
        ~Release() { (void)dbg.detach(); }
    } release{dbg};
    if (auto set = dbg.setBreakpoint(pid, 0, config.startAddress, 0, 1); !set) {
        setError(set.error()); progress_.store(1); return entries;
    }
    ready_ = true;
    pid_t traceTid = 0;
    while (!cancelled_.load() && !traceTid) {
        auto event = dbg.waitForStop(200);
        if (!event) {
            if (dbg.reportsStops()) continue;
            setError(std::make_error_code(std::errc::not_connected)); progress_.store(1); return entries;
        }
        const pid_t tid = event->tid;
        if (event->signal == SIGTRAP && event->address == config.startAddress) {
            auto context = dbg.getContext(tid);
            if (!context) { setError(context.error()); progress_.store(1); return entries; }
            if (!config.startCondition || config.startCondition(*context)) { traceTid = tid; break; }
        }
        (void)dbg.continueStop(tid);   // another stop, or the condition is false: run on
    }
    if (!traceTid) { progress_.store(1); return entries; }
    (void)dbg.removeBreakpoint(traceTid, 0);   // the thread steps on from the start instruction

    std::vector<std::pair<uintptr_t, uintptr_t>> systemRanges;
    if (config.skipSystemModules)
        for (const auto& module : proc.modules())
            if (isSystemModulePath(module.path)) systemRanges.emplace_back(module.base, module.base + module.size);
    auto inSystemModule = [&](uintptr_t address) {
        return std::any_of(systemRanges.begin(), systemRanges.end(),
                           [&](const auto& range) { return address >= range.first && address < range.second; });
    };
    std::optional<Disassembler> disassembler;
    entries.reserve(std::min(config.maxSteps, 10000));
    for (int step = 0; step < config.maxSteps && !cancelled_.load(); ++step) {
        progress_.store(static_cast<float>(step) / config.maxSteps);
        auto ctx = dbg.getContext(traceTid);
        if (!ctx) { setError(ctx.error()); break; }
        const uintptr_t pc = ctx->instructionPointer();
        auto architecture = disassemblerArchFor(proc, pc);
        if (!architecture) { setError(std::make_error_code(std::errc::not_supported)); break; }
        try {
            if (!disassembler) disassembler.emplace(*architecture);
            else disassembler->setArch(*architecture);
        } catch (const std::runtime_error&) {
            setError(std::make_error_code(std::errc::not_supported));
            break;
        }
        uint8_t bytes[16];
        auto read = proc.read(pc, bytes, sizeof(bytes));
        if (!read) { setError(read.error()); break; }
        auto instructions = disassembler->disassemble(pc, {bytes, std::min(*read, sizeof(bytes))}, 1);
        if (instructions.empty()) { setError(std::make_error_code(std::errc::illegal_byte_sequence)); break; }
        const auto& current = instructions[0];
        entries.push_back({pc, current.mnemonic + " " + current.operands, *ctx});
        recordStepDetails(proc, config, current, entries.back());
        if (config.stopCondition && config.stopCondition(*ctx)) break;
        if ((config.stopAddress && pc == config.stopAddress) ||
            (config.stayInModule && (pc < config.moduleBase || pc >= config.moduleEnd))) break;

        const bool repeated = config.stepOverRep && current.mnemonic.starts_with("rep");
        const bool systemCall = !systemRanges.empty() && current.isCall && inSystemModule(callTarget(proc, current, *ctx));
        if (!((config.stepOverCalls && current.isCall) || repeated || systemCall)) {
            if (auto stepped = dbg.singleStep(traceTid); !stepped) { setError(stepped.error()); break; }
            continue;
        }
        // Run to the next instruction. The call returns with the stack pointer
        // back at (or above) its value here; a recursive call reaching it in a
        // deeper frame runs on.
        const uintptr_t next = pc + current.size;
        const uint64_t callSp = ctx->stackPointer();
        if (auto set = dbg.setBreakpoint(traceTid, 1, next, 0, 1); !set) { setError(set.error()); break; }
        if (auto resumed = dbg.continueStop(traceTid); !resumed) { setError(resumed.error()); break; }
        bool back = false;
        while (!cancelled_.load()) {
            auto event = dbg.waitForStop(200);
            if (!event) {
                if (dbg.reportsStops()) continue;
                setError(std::make_error_code(std::errc::not_connected)); break;
            }
            const pid_t tid = event->tid;
            if (tid == traceTid && event->signal == SIGTRAP && event->address == next) {
                auto now = dbg.getContext(tid);
                if (now && now->stackPointer() >= callSp) { back = true; break; }
            }
            (void)dbg.continueStop(tid);
        }
        (void)dbg.removeBreakpoint(traceTid, 1);
        if (!back) break;
    }
    progress_.store(1);
    return entries;
}

} // namespace ce
