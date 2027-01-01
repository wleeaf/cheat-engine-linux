#include "core/expression.hpp"
#include "scripting/lua_safe.hpp"
#include "scripting/lua_engine.hpp"
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_memrec.hpp"
#include "core/log.hpp"
#include "core/address_list.hpp"
#include "debug/debug_session.hpp"
#include "platform/linux/ceserver_client.hpp"   // complete type for ownedCeserverClient_

extern "C" {
#include <set>
#include <cctype>
#include <string>
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

#include <cstring>
#include <chrono>
#include <vector>
#include <exception>
#include <utility>


#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))
#undef lua_register
#define lua_register(L, n, f) ce::registerSafeLuaFunction((L), (n), (f))
#define luaL_setfuncs(L, f, n) ce::setSafeLuaFunctions((L), (f), (n))

namespace ce {

// Store engine pointer in Lua registry
static const char* ENGINE_KEY = "ce_engine";
static const char* ADDRESSLIST_KEY = "ce_addresslist";
static const char* MEMREC_CALLBACKS_KEY = "ce_memrec_callbacks";

LuaEngine* LuaEngine::instanceFromState(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, ENGINE_KEY);
    auto* eng = (LuaEngine*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    return eng;
}

void LuaEngine::setOwnedCeserverClient(std::unique_ptr<os::CEServerClient> client) {
    // A remote handle's destructor sends CLOSEHANDLE through its client.
    // Release the old target before replacing the connection it references.
    setProcess(nullptr);
    ownedCeserverClient_ = std::move(client);
}

void LuaEngine::resetTarget() {
    debugSession_.reset();
    {
        std::lock_guard lock(debugMutex_);
        debugQueue_.clear();
    }
    if (proc_) {
        for (const auto& [id, hook] : hooks_) {
            if (!removeSimpleHook(*proc_, hook))
                ce::log::warn(ce::log::Cat::Lua, "could not restore hook {} before switching target", id);
        }
    }
    hooks_.clear();
    if (resolver_) resolver_->clear();
    if (L_) {
        // The new target's symbols load on first use (see getResolver).
        lua_pushboolean(L_, 0);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver_loaded");
        lua_pushnil(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_lua_breakpoints");
        lua_pushboolean(L_, 0);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_lua_debug_broken");
    }
}

void LuaEngine::setProcess(ProcessHandle* proc) {
    if (proc == proc_) return;
    resetTarget();
    ownedProc_.reset();
    proc_ = proc;
    if (L_) {
        lua_pushlightuserdata(L_, proc_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    }
}

void LuaEngine::setResolver(SymbolResolver* resolver) {
    resolver_ = resolver;
    if (L_) {
        lua_pushlightuserdata(L_, resolver_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");
    }
}

void LuaEngine::setOwnedProcess(std::unique_ptr<ProcessHandle> proc) {
    resetTarget();
    ownedProc_ = std::move(proc);
    proc_ = ownedProc_.get();

    if (L_) {
        lua_pushlightuserdata(L_, proc_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    }
}

DebugSession* LuaEngine::debugSession() {
    if (debugSession_ && debugSession_->isAttached()) return debugSession_.get();
    debugSession_.reset();
    if (!proc_) return nullptr;
    auto sess = std::make_unique<DebugSession>();
    // Runs on the tracer thread — it MUST NOT touch Lua. It only queues the hit;
    // the Lua thread drains the queue in the debug_pumpEvents binding.
    sess->setEventCallback([this](const DebugEvent& e) {
        if (e.type != DebugEventType::BreakpointHit &&
            e.type != DebugEventType::ExceptionBreakpointHit &&
            e.type != DebugEventType::SignalReceived &&
            e.type != DebugEventType::ThreadExiting &&
            e.type != DebugEventType::ProcessExecuted) return;
        {
            std::lock_guard<std::mutex> lk(debugMutex_);
            if (e.type==DebugEventType::ProcessExecuted) debugQueue_.clear();
            debugQueue_.push_back({e.tid,e.address,e.context,e.type,e.generation,e.signal,e.exitingTid});
        }
        debugCv_.notify_all();
    });
    if (!sess->attach(proc_->pid(), proc_)) return nullptr;
    debugSession_ = std::move(sess);
    return debugSession_.get();
}

bool LuaEngine::debugAttached() const {
    return debugSession_ && debugSession_->isAttached();
}

bool LuaEngine::nextDebugHit(DebugHit& out, int timeoutMs) {
    std::unique_lock<std::mutex> lk(debugMutex_);
    if (!debugCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                           [this] { return !debugQueue_.empty(); }))
        return false;
    out = debugQueue_.front();
    debugQueue_.pop_front();
    return true;
}

void LuaEngine::setAddressList(IAddressList* list) {
    // Detach the previous list's callback, which captures `this`; otherwise it
    // would outlive this engine and touch a closed lua_State.
    if (addressList_ && addressList_ != list)
        addressList_->setActivationCallback(nullptr);
    bool changed = addressList_ != list;
    addressList_ = list;
    if (!L_) return;
    if (changed) {
        lua_getfield(L_, LUA_REGISTRYINDEX, "ce_addresslist_generation");
        lua_Integer generation = lua_tointeger(L_, -1);
        lua_pop(L_, 1);
        lua_pushinteger(L_, generation == LUA_MAXINTEGER ? 1 : generation + 1);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_addresslist_generation");
        lua_newtable(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);
    }

    lua_pushlightuserdata(L_, list);
    lua_setfield(L_, LUA_REGISTRYINDEX, ADDRESSLIST_KEY);

    if (!list) return;

    // Subscribe a single C++ callback that fans out to the per-record Lua callbacks
    // stored in LUA_REGISTRYINDEX[MEMREC_CALLBACKS_KEY] keyed by record id. The
    // whole lookup runs protected, so no Lua error can unwind through the list.
    list->setActivationCallback([this](int id, bool active) {
        if (!L_) return;
        lua_pushcfunction(L_, dispatchMemoryRecordActivation);
        lua_pushinteger(L_, id);
        lua_pushboolean(L_, active);
        if (lua_pcall(L_, 2, 0, 0) != LUA_OK) {
            const char* msg = lua_tostring(L_, -1);
            std::string err = msg ? msg : "lua error";
            lua_pop(L_, 1);
            if (outputCb_) outputCb_(std::string(active ? "OnActivate" : "OnDeactivate") + " error: " + err);
        }
    });
}

// ── Lua bindings ──

static int l_getAddress(lua_State* L) {
    auto* resolver = luaSymbolResolver(L);
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);

    const char* name = luaL_checkstring(L, 1);
    uintptr_t addr = resolver ? resolver->lookup(name) : 0;
    // Fall back to the full expression parser so getAddress also accepts hex,
    // "module+offset", arithmetic and [pointer] derefs — as CE's getAddress does.
    if (!addr) {
        ExpressionParser parser(proc, resolver);
        if (auto v = parser.parse(name)) addr = *v;
    }
    if (addr) lua_pushinteger(L, (lua_Integer)addr);
    else      lua_pushnil(L);
    return 1;
}

static int l_getProcessId(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    if (!proc) { lua_pushinteger(L, 0); return 1; }
    lua_pushinteger(L, proc->pid());
    return 1;
}

// ── Engine implementation ──

// io.open for reading only: write modes would let a table overwrite files.
static int l_ioOpenReadOnly(lua_State* L) {
    const char* mode = luaL_optstring(L, 2, "r");
    if (std::strpbrk(mode, "wa+"))
        return luaL_error(L, "io.open: writing files is blocked; launch with CECORE_LUA_ALLOW_UNSAFE=1 for tables "
                             "you trust (see SECURITY.md)");
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// load() for source text only: Lua does not verify binary chunks, and a
// crafted one can corrupt memory.
static int l_loadText(lua_State* L) {
    // load(chunk [, chunkname [, mode [, env]]]): set mode to "t". An absent
    // env must stay absent (an explicit nil would leave the chunk no globals).
    if (lua_gettop(L) < 3) lua_settop(L, 3);
    lua_pushliteral(L, "t");
    lua_replace(L, 3);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// Default-deny (SECURITY.md): unless CECORE_LUA_ALLOW_UNSAFE is set, scripts
// get no shell, no native code (package.loadlib), no debug library, no file
// writes and no binary chunks. Reading files and the clock stay.
static void openLibraries(lua_State* L) {
    if (ce::luaUnsafeAllowed(L)) { luaL_openlibs(L); return; }
    const luaL_Reg libraries[] = {
        {"_G", luaopen_base}, {LUA_COLIBNAME, luaopen_coroutine}, {LUA_TABLIBNAME, luaopen_table},
        {LUA_STRLIBNAME, luaopen_string}, {LUA_MATHLIBNAME, luaopen_math}, {LUA_UTF8LIBNAME, luaopen_utf8},
        {LUA_IOLIBNAME, luaopen_io}, {LUA_OSLIBNAME, luaopen_os},
    };
    for (const auto& library : libraries) {
        luaL_requiref(L, library.name, library.func, 1);
        lua_pop(L, 1);
    }
    for (const char* name : {"dofile", "loadfile"}) {
        lua_pushnil(L);
        lua_setglobal(L, name);
    }
    lua_getglobal(L, "load");
    lua_pushcclosure(L, l_loadText, 1);
    lua_setglobal(L, "load");
    lua_getglobal(L, "string");
    lua_pushnil(L);
    lua_setfield(L, -2, "dump");
    lua_pop(L, 1);
    // os: the clock only.
    lua_newtable(L);
    lua_getglobal(L, "os");
    for (const char* name : {"clock", "date", "difftime", "time"}) {
        lua_getfield(L, -1, name);
        lua_setfield(L, -3, name);
    }
    lua_pop(L, 1);
    lua_setglobal(L, "os");
    // io: reading. No popen, temporary files or redirected output.
    lua_getglobal(L, "io");
    for (const char* name : {"popen", "tmpfile", "output"}) {
        lua_pushnil(L);
        lua_setfield(L, -2, name);
    }
    lua_getfield(L, -1, "open");
    lua_pushcclosure(L, l_ioOpenReadOnly, 1);
    lua_setfield(L, -2, "open");
    lua_pop(L, 1);
}

LuaEngine::LuaEngine() {
    L_ = luaL_newstate();
    markLuaUnsafeAllowed(L_);
    openLibraries(L_);

    // Store engine pointer
    lua_pushlightuserdata(L_, this);
    lua_setfield(L_, LUA_REGISTRYINDEX, ENGINE_KEY);

    registerBindings();
}

LuaEngine::~LuaEngine() {
    // Tear the debug session down first: its destructor joins the tracer thread,
    // whose callback touches debugMutex_/debugQueue_/debugCv_, which must still be
    // alive here (and before lua_close, since a hit could reference this state).
    debugSession_.reset();
    // The address list may outlive this engine; drop its callback (captures
    // `this` and L_) before closing the state so a later activation can't UAF.
    if (addressList_) addressList_->setActivationCallback(nullptr);
    if (L_) lua_close(L_);
}

void LuaEngine::registerBindings() {
    // Override print
    lua_pushcfunction(L_, [](lua_State* L) -> int {
        auto* eng = LuaEngine::instanceFromState(L);
        int n = lua_gettop(L);
        // Join in a Lua buffer: a __tostring that raises would longjmp past a
        // std::string and leak it.
        luaL_Buffer b;
        luaL_buffinit(L, &b);
        for (int i = 1; i <= n; ++i) {
            if (i > 1) luaL_addchar(&b, '\t');
            luaL_tolstring(L, i, nullptr);
            luaL_addvalue(&b);
        }
        luaL_pushresult(&b);
        size_t length = 0;
        const char* joined = lua_tolstring(L, -1, &length);
        const std::string out(joined, length);
        if (eng && eng->outputCb_)
            eng->outputCb_(out);
        else
            fprintf(stdout, "%s\n", out.c_str());
        return 0;
    });
    lua_setglobal(L_, "print");

    // Core functions. The memory reads and writes are registered with the
    // other CE bindings (registerExtendedBindings).
    lua_register(L_, "getAddress", l_getAddress);
    // CE's getAddressSafe returns nil on failure (getAddress throws). Our
    // getAddress already returns nil, so alias it — cheat-table scripts that call
    // getAddressSafe(...) then work unchanged.
    lua_register(L_, "getAddressSafe", l_getAddress);
    lua_register(L_, "getProcessID", l_getProcessId);

    // Store process and resolver pointers (updated when setProcess/setResolver called)
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, ADDRESSLIST_KEY);

    // OnActivate/OnDeactivate callback dispatch table
    lua_newtable(L_);
    lua_setfield(L_, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);

    // Register extended bindings (readByte, readString, disassemble, autoAssemble, etc.)
    registerExtendedBindings(L_);
    addCheatEngineCaseAliases(L_);
}

void addCheatEngineCaseAliases(lua_State* L) {
    // Lua's own functions keep their one name, as in Cheat Engine.
    static const std::set<std::string, std::less<>> baseLibrary = {
        "assert", "collectgarbage", "dofile", "error", "getmetatable", "ipairs", "load", "loadfile", "next",
        "pairs", "pcall", "print", "rawequal", "rawget", "rawlen", "rawset", "require", "select",
        "setmetatable", "tonumber", "tostring", "type", "xpcall"};
    static constexpr const char* kAliases = "ce_case_aliases";   // alias name -> the function it was given
    if (lua_getfield(L, LUA_REGISTRYINDEX, kAliases) != LUA_TTABLE) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, kAliases);
    }
    const int aliases = lua_gettop(L);
    lua_pushglobaltable(L);
    const int globals = lua_gettop(L);
    std::vector<std::string> names;
    for (lua_pushnil(L); lua_next(L, globals); lua_pop(L, 1))
        if (lua_type(L, -2) == LUA_TSTRING && lua_iscfunction(L, -1)) names.emplace_back(lua_tostring(L, -2));
    for (const auto& name : names) {
        const unsigned char first = static_cast<unsigned char>(name.front());
        if (!std::isalpha(first) || baseLibrary.contains(name)) continue;
        // An alias is not a source of further aliases.
        if (lua_getfield(L, aliases, name.c_str()) != LUA_TNIL) { lua_pop(L, 1); continue; }
        lua_pop(L, 1);
        std::string other = name;
        other.front() = static_cast<char>(first ^ 0x20);
        lua_pushstring(L, other.c_str());
        lua_rawget(L, globals);                       // what the other name holds now
        lua_getfield(L, aliases, other.c_str());      // what this gave it before, if anything
        const bool free = lua_isnil(L, -2) || (!lua_isnil(L, -1) && lua_rawequal(L, -1, -2));
        lua_pop(L, 2);
        if (!free) continue;
        lua_pushstring(L, name.c_str());
        lua_rawget(L, globals);
        lua_pushvalue(L, -1);
        lua_setfield(L, aliases, other.c_str());
        lua_pushstring(L, other.c_str());
        lua_insert(L, -2);
        lua_rawset(L, globals);
    }
    lua_pop(L, 2);
}

std::string LuaEngine::execute(const std::string& code) {
    // Update process/resolver pointers
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    int top = lua_gettop(L_);
    if (luaL_dostring(L_, code.c_str()) != LUA_OK) {
        const char* msg = lua_tostring(L_, -1);
        std::string err = msg ? msg : "lua error";
        lua_settop(L_, top);
        return err;
    }
    lua_settop(L_, top);
    return {};
}

bool LuaEngine::compiles(const std::string& code) {
    const bool ok = luaL_loadstring(L_, code.c_str()) == LUA_OK;
    lua_pop(L_, 1);   // the chunk or the error message
    return ok;
}

std::expected<std::string, std::string>
LuaEngine::evalToString(const std::string& code) {
    if (!L_) return std::unexpected("lua state not initialised");
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    int top = lua_gettop(L_);
    if (luaL_dostring(L_, code.c_str()) != LUA_OK) {
        std::string err = lua_tostring(L_, -1) ? lua_tostring(L_, -1) : "lua error";
        lua_pop(L_, 1);
        ce::log::warn(ce::log::Cat::Lua, "eval error: {}", err);
        return std::unexpected(err);
    }
    int returned = lua_gettop(L_) - top;
    std::string result;
    if (returned > 0) {
        size_t length = 0;
        const char* s = lua_tolstring(L_, -returned, &length);
        if (s) result.assign(s, length);
        lua_pop(L_, returned);
    }
    return result;
}

std::string LuaEngine::executeFile(const std::string& path) {
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    int top = lua_gettop(L_);
    if (luaL_dofile(L_, path.c_str()) != LUA_OK) {
        const char* msg = lua_tostring(L_, -1);
        std::string err = msg ? msg : "lua error";
        lua_settop(L_, top);
        return err;
    }
    lua_settop(L_, top);
    return {};
}

// ── CE timer API backing ──

static double steadyNowMs() {
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

int LuaEngine::createTimer(double intervalMs) {
    int id = nextObjectId_++;
    LuaTimer t;
    t.intervalMs = intervalMs > 0 ? intervalMs : 1000;
    t.lastMs = steadyNowMs();
    timers_[id] = t;
    return id;
}

void LuaEngine::setTimerInterval(int id, double intervalMs) {
    auto it = timers_.find(id);
    if (it != timers_.end()) it->second.intervalMs = intervalMs;
}

void LuaEngine::setTimerCallback(int id, int cbRef) {
    auto it = timers_.find(id);
    if (it == timers_.end()) { if (L_ && cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, cbRef); return; }
    if (L_ && it->second.cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, it->second.cbRef);
    it->second.cbRef = cbRef;
}

void LuaEngine::setTimerEnabled(int id, bool enabled) {
    auto it = timers_.find(id);
    if (it != timers_.end()) it->second.enabled = enabled;
}

void LuaEngine::destroyTimer(int id) {
    auto it = timers_.find(id);
    if (it == timers_.end()) return;
    if (L_ && it->second.cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, it->second.cbRef);
    timers_.erase(it);
}

// ── CE stringlist object ──

int LuaEngine::createStringlist() {
    int id = nextObjectId_++;
    stringlists_[id] = {};
    return id;
}
void LuaEngine::stringlistAdd(int id, const std::string& s) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end()) it->second.push_back(s);
}
int LuaEngine::stringlistCount(int id) const {
    auto it = stringlists_.find(id);
    return it == stringlists_.end() ? 0 : static_cast<int>(it->second.size());
}
std::string LuaEngine::stringlistGet(int id, int index) const {
    auto it = stringlists_.find(id);
    if (it == stringlists_.end() || index < 0 || index >= (int)it->second.size()) return {};
    return it->second[index];
}
void LuaEngine::stringlistSet(int id, int index, const std::string& s) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end() && index >= 0 && index < (int)it->second.size()) it->second[index] = s;
}
void LuaEngine::stringlistRemove(int id, int index) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end() && index >= 0 && index < (int)it->second.size())
        it->second.erase(it->second.begin() + index);
}
void LuaEngine::stringlistClear(int id) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end()) it->second.clear();
}

void LuaEngine::pumpTimers() {
    if (!L_) return;
    const double now = steadyNowMs();
    if (now - lastHotkeyMs_ >= 40) {
        lastHotkeyMs_ = now;
        lua_detail::pumpHotkeys(L_, [this](const std::string& error) {
            ce::log::warn(ce::log::Cat::Lua, "hotkey callback error: {}", error);
            if (outputCb_) outputCb_("Hotkey error: " + error);
        });
    }
    if (timers_.empty()) return;
    // Collect due timers first: a callback may create/destroy timers, which would
    // invalidate an in-progress iterator.
    std::vector<int> due;
    for (auto& [id, t] : timers_) {
        if (t.enabled && t.intervalMs > 0 && t.cbRef >= 0 && (now - t.lastMs) >= t.intervalMs)
            due.push_back(id);
    }
    for (int id : due) {
        auto it = timers_.find(id);
        if (it == timers_.end()) continue;          // destroyed by an earlier callback
        const auto& timer = it->second;
        if (!timer.enabled || timer.intervalMs <= 0 || timer.cbRef < 0 ||
            now - timer.lastMs < timer.intervalMs) continue;
        it->second.lastMs = now;
        int ref = it->second.cbRef;
        lua_rawgeti(L_, LUA_REGISTRYINDEX, ref);
        if (lua_isfunction(L_, -1)) {
            if (lua_pcall(L_, 0, 0, 0) != LUA_OK) {
                const char* msg = lua_tostring(L_, -1);
                std::string err = msg ? msg : "lua error";
                lua_pop(L_, 1);
                ce::log::warn(ce::log::Cat::Lua, "timer callback error: {}", err);
                if (outputCb_) outputCb_("Timer error: " + err);
            }
        } else {
            lua_pop(L_, 1);
        }
    }
}

} // namespace ce
