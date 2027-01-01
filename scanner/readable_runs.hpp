#pragma once
/// Reading memory that may have unreadable pages in it.

#include "platform/process_api.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace ce {

/// Reads [base, base + size) into `buffer` and calls visit(offset, length) for
/// each readable stretch, in order. A page inside a mapping can fault although
/// the memory map calls it readable (glibc's guard pages at the start of a
/// thread's stack do), and one plain read would end there and lose the rest.
/// Gives up after 16 unreadable pages in a row.
template <typename Visit>
void readReadableRuns(ProcessHandle& proc, uintptr_t base, uint8_t* buffer, size_t size, Visit visit) {
    constexpr uintptr_t kPage = 4096;
    int failures = 0;
    for (size_t offset = 0; offset < size && failures < 16;) {
        const auto read = proc.read(base + offset, buffer + offset, size - offset);
        const size_t got = read ? std::min(*read, size - offset) : 0;
        if (got) {
            failures = 0;
            visit(offset, got);
            offset += got;
            if (offset >= size) return;
        }
        ++failures;
        const size_t skip = static_cast<size_t>(kPage - (base + offset) % kPage);
        if (skip >= size - offset) return;
        offset += skip;
    }
}

} // namespace ce
