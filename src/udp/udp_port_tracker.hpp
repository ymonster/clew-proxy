#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <type_traits>

#include "rules/policy_table.hpp"

namespace clew {

enum class udp_slot_state : uint8_t {
    empty = 0,
    pending = 1,
    proxied = 2,
    direct = 3,
    abandoned = 4,
};

inline const char* udp_slot_state_name(udp_slot_state state) {
    switch (state) {
    case udp_slot_state::empty: return "empty";
    case udp_slot_state::pending: return "pending";
    case udp_slot_state::proxied: return "proxied";
    case udp_slot_state::direct: return "direct";
    case udp_slot_state::abandoned: return "abandoned";
    }
    return "?";
}

constexpr uint32_t UDP_NO_POOL_IDX = 0xFFFFFFFFu;

constexpr uint64_t udp_pack_word(udp_slot_state state, uint32_t gen, uint32_t idx) {
    return (static_cast<uint64_t>(state) << 56)
        | (static_cast<uint64_t>(gen & 0xFFFFFFu) << 32)
        | static_cast<uint64_t>(idx);
}
constexpr udp_slot_state udp_word_state(uint64_t word) {
    return static_cast<udp_slot_state>(word >> 56);
}
constexpr uint32_t udp_word_gen(uint64_t word) {
    return static_cast<uint32_t>((word >> 32) & 0xFFFFFFu);
}
constexpr uint32_t udp_word_idx(uint64_t word) {
    return static_cast<uint32_t>(word & 0xFFFFFFFFu);
}
constexpr uint64_t udp_decided_word(udp_slot_state state) {
    return udp_pack_word(state, 0, UDP_NO_POOL_IDX);
}
constexpr uint64_t UDP_EMPTY_WORD = udp_decided_word(udp_slot_state::empty);

struct UdpTrackerEntry {
    uint32_t group_id{0};
    uint32_t pid{0};
    uint32_t policy_id{GLOBAL_ONLY_POLICY};
    uint32_t reserved{0};
    uint64_t endpoint_id{0};
    uint64_t bind_gen{0};
};

static_assert(std::is_trivially_copyable_v<UdpTrackerEntry>);

struct udp_parked_ref {
    uint32_t idx{UDP_NO_POOL_IDX};
    uint32_t gen{0};

    bool valid() const { return idx != UDP_NO_POOL_IDX; }
};

struct udp_slot_view {
    uint64_t word{UDP_EMPTY_WORD};
    int64_t decision_ts{0};
    int64_t pending_ts{0};
    int64_t pinned_ts{0};
    int64_t closed_ts{0};

    udp_slot_state state() const { return udp_word_state(word); }
};

enum class udp_publish_outcome : uint8_t {
    stored,
    released_parked,
    late_rejected,
};

struct udp_publish_result {
    udp_publish_outcome outcome{udp_publish_outcome::stored};
    udp_parked_ref parked{};
    std::optional<UdpTrackerEntry> old_proxied;
    uint64_t generation{0};
};

struct udp_close_result {
    std::optional<UdpTrackerEntry> old;
    udp_parked_ref parked{};
    bool close_while_pending{false};
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) UdpTrackerSlot {
    std::atomic<uint64_t> word{UDP_EMPTY_WORD};
    std::atomic<uint64_t> seq{0};
    std::atomic<uint32_t> group_id{0};
    std::atomic<uint32_t> pid{0};
    std::atomic<uint32_t> policy_id{GLOBAL_ONLY_POLICY};
    std::atomic<uint64_t> endpoint_id{0};
    std::atomic<uint64_t> bind_gen{0};
    std::atomic<int64_t> decision_ts{0};
    std::atomic<int64_t> pending_ts{0};
    std::atomic<int64_t> pinned_ts{0};
    std::atomic<int64_t> closed_ts{0};
};
#pragma warning(pop)

class UdpPortTracker {
public:
    uint64_t put_new_bind(uint16_t src_port, const UdpTrackerEntry& entry) {
        return publish(src_port, udp_slot_state::proxied, entry,
                       (std::numeric_limits<int64_t>::max)()).generation;
    }

    uint64_t put(uint16_t src_port, UdpTrackerEntry entry) {
        if (entry.bind_gen == 0) {
            entry.bind_gen = allocate_generation();
        } else {
            advance_generation(entry.bind_gen);
        }
        const auto result = publish(src_port, udp_slot_state::proxied, entry,
                                    (std::numeric_limits<int64_t>::max()),
                                    /*preserve_generation=*/true);
        return result.generation;
    }

    udp_publish_result publish(uint16_t port, udp_slot_state decision,
                               UdpTrackerEntry entry, int64_t event_ts,
                               bool preserve_generation = false) {
        std::lock_guard lock(transition_mutex(port));
        auto& slot = slots_[port];
        const auto current = slot.word.load(std::memory_order_acquire);
        const auto state = udp_word_state(current);

        if (state == udp_slot_state::abandoned &&
            event_ts <= slot.pinned_ts.load(std::memory_order_relaxed) &&
            decision == udp_slot_state::proxied) {
            auto identity = read_entry(slot);
            identity.pid = entry.pid;
            identity.endpoint_id = entry.endpoint_id;
            write_entry(slot, identity);
            return {udp_publish_outcome::late_rejected};
        }

        if (!preserve_generation || entry.bind_gen == 0) {
            entry.bind_gen = allocate_generation();
        } else {
            advance_generation(entry.bind_gen);
        }

        std::optional<UdpTrackerEntry> old;
        if (state == udp_slot_state::proxied) old = read_entry(slot);

        write_entry(slot, entry);
        slot.decision_ts.store(event_ts, std::memory_order_relaxed);

        if (state == udp_slot_state::abandoned &&
            event_ts <= slot.pinned_ts.load(std::memory_order_relaxed)) {
            return {udp_publish_outcome::stored, {}, std::nullopt, entry.bind_gen};
        }

        const udp_parked_ref parked = state == udp_slot_state::pending
            ? udp_parked_ref{udp_word_idx(current), udp_word_gen(current)}
            : udp_parked_ref{};
        uint64_t expected = current;
        if (!slot.word.compare_exchange_strong(
                expected, udp_decided_word(decision),
                std::memory_order_acq_rel, std::memory_order_acquire)) {
            return {udp_publish_outcome::late_rejected};
        }
        return {parked.valid() ? udp_publish_outcome::released_parked
                               : udp_publish_outcome::stored,
                parked, old, entry.bind_gen};
    }

    bool try_park(uint16_t port, uint64_t expected, uint32_t gen,
                  uint32_t idx, int64_t packet_ts) {
        std::lock_guard lock(transition_mutex(port));
        auto& slot = slots_[port];
        slot.pending_ts.store(packet_ts, std::memory_order_relaxed);
        return slot.word.compare_exchange_strong(
            expected, udp_pack_word(udp_slot_state::pending, gen, idx),
            std::memory_order_acq_rel, std::memory_order_acquire);
    }

    bool pin_abandoned(uint16_t port, uint64_t expected, int64_t packet_ts) {
        std::lock_guard lock(transition_mutex(port));
        auto& slot = slots_[port];
        slot.pinned_ts.store(packet_ts, std::memory_order_relaxed);
        return slot.word.compare_exchange_strong(
            expected, udp_decided_word(udp_slot_state::abandoned),
            std::memory_order_acq_rel, std::memory_order_acquire);
    }

    udp_close_result on_close(uint16_t port, uint32_t pid,
                              uint64_t endpoint_id, int64_t close_ts) {
        std::lock_guard lock(transition_mutex(port));
        auto& slot = slots_[port];
        const auto current = slot.word.load(std::memory_order_acquire);
        const auto state = udp_word_state(current);
        if (state == udp_slot_state::empty) return {};

        if (state == udp_slot_state::pending) {
            if (close_ts < slot.pending_ts.load(std::memory_order_relaxed)) return {};
        } else if (state == udp_slot_state::abandoned) {
            if (close_ts < slot.pinned_ts.load(std::memory_order_relaxed)) return {};
        } else if (close_ts < slot.decision_ts.load(std::memory_order_relaxed)) {
            return {};
        }

        const auto old = read_entry(slot);
        const bool unknown_abandoned = state == udp_slot_state::abandoned && old.pid == 0;
        if (state != udp_slot_state::pending && !unknown_abandoned &&
            (old.pid != pid || !endpoint_matches(old.endpoint_id, endpoint_id))) {
            return {};
        }

        const udp_parked_ref parked = state == udp_slot_state::pending
            ? udp_parked_ref{udp_word_idx(current), udp_word_gen(current)}
            : udp_parked_ref{};
        uint64_t expected = current;
        if (!slot.word.compare_exchange_strong(
                expected, UDP_EMPTY_WORD,
                std::memory_order_acq_rel, std::memory_order_acquire)) {
            return {};
        }
        slot.closed_ts.store(close_ts, std::memory_order_relaxed);
        clear_entry(slot);
        return {state == udp_slot_state::pending ? std::nullopt
                                                 : std::optional<UdpTrackerEntry>(old),
                parked, parked.valid()};
    }

    std::optional<UdpTrackerEntry> clear_if_identity(
        uint16_t port, uint32_t pid, uint64_t endpoint_id) {
        return on_close(port, pid, endpoint_id,
                        (std::numeric_limits<int64_t>::max)()).old;
    }

    void clear(uint16_t port) {
        std::lock_guard lock(transition_mutex(port));
        auto& slot = slots_[port];
        slot.word.store(UDP_EMPTY_WORD, std::memory_order_release);
        clear_entry(slot);
    }

    std::optional<UdpTrackerEntry> get(uint16_t port) const noexcept {
        const auto& slot = slots_[port];
        for (;;) {
            const auto word = slot.word.load(std::memory_order_acquire);
            const auto state = udp_word_state(word);
            if (state != udp_slot_state::proxied && state != udp_slot_state::direct) {
                return std::nullopt;
            }
            const auto first = slot.seq.load(std::memory_order_acquire);
            if (first & 1ULL) continue;
            auto entry = read_entry(slot);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (first != slot.seq.load(std::memory_order_relaxed)) continue;
            if (word != slot.word.load(std::memory_order_acquire)) continue;
            return entry;
        }
    }

    udp_slot_view load(uint16_t port) const {
        const auto& slot = slots_[port];
        return {
            slot.word.load(std::memory_order_acquire),
            slot.decision_ts.load(std::memory_order_relaxed),
            slot.pending_ts.load(std::memory_order_relaxed),
            slot.pinned_ts.load(std::memory_order_relaxed),
            slot.closed_ts.load(std::memory_order_relaxed),
        };
    }

    udp_slot_state state(uint16_t port) const {
        return udp_word_state(slots_[port].word.load(std::memory_order_acquire));
    }

    bool is_active(uint16_t port) const {
        return this->state(port) == udp_slot_state::proxied;
    }

    static bool endpoint_matches(uint64_t stored, uint64_t observed) {
        return stored == observed || stored == 0 || observed == 0;
    }

private:
    std::mutex& transition_mutex(uint16_t port) {
        return transition_mutexes_[port & (transition_mutexes_.size() - 1)];
    }

    uint64_t allocate_generation() {
        return next_bind_gen_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    void advance_generation(uint64_t generation) {
        auto current = next_bind_gen_.load(std::memory_order_relaxed);
        while (current < generation &&
               !next_bind_gen_.compare_exchange_weak(
                   current, generation,
                   std::memory_order_relaxed, std::memory_order_relaxed)) {}
    }

    static UdpTrackerEntry read_entry(const UdpTrackerSlot& slot) {
        UdpTrackerEntry entry{};
        entry.group_id = slot.group_id.load(std::memory_order_relaxed);
        entry.pid = slot.pid.load(std::memory_order_relaxed);
        entry.policy_id = slot.policy_id.load(std::memory_order_relaxed);
        entry.endpoint_id = slot.endpoint_id.load(std::memory_order_relaxed);
        entry.bind_gen = slot.bind_gen.load(std::memory_order_relaxed);
        return entry;
    }

    static void write_entry(UdpTrackerSlot& slot, const UdpTrackerEntry& entry) {
        const auto seq = slot.seq.load(std::memory_order_relaxed);
        slot.seq.store(seq + 1, std::memory_order_release);
        slot.group_id.store(entry.group_id, std::memory_order_relaxed);
        slot.pid.store(entry.pid, std::memory_order_relaxed);
        slot.policy_id.store(entry.policy_id, std::memory_order_relaxed);
        slot.endpoint_id.store(entry.endpoint_id, std::memory_order_relaxed);
        slot.bind_gen.store(entry.bind_gen, std::memory_order_relaxed);
        slot.seq.store(seq + 2, std::memory_order_release);
    }

    static void clear_entry(UdpTrackerSlot& slot) {
        write_entry(slot, UdpTrackerEntry{});
    }

    std::atomic<uint64_t> next_bind_gen_{0};
    std::array<UdpTrackerSlot, 65536> slots_{};
    std::array<std::mutex, 256> transition_mutexes_;
};

} // namespace clew
