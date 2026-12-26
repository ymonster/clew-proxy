#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <windivert.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/log.hpp"
#include "udp/udp_port_tracker.hpp"

namespace clew {

struct udp_parking_counters {
    uint64_t parked = 0;
    uint64_t released_by_decision = 0;
    uint64_t released_by_decision_direct = 0;
    uint64_t released_by_decision_proxied = 0;
    uint64_t released_by_watchdog = 0;
    uint64_t dropped_on_close = 0;
    uint64_t dropped_on_drain = 0;
    uint64_t cas_lost_to_decision = 0;
    uint64_t pool_exhausted = 0;
    uint64_t oversize_abandoned = 0;
    uint64_t pending_oversize_drops = 0;
    uint64_t pending_overflow_drops = 0;
    uint64_t pending_pool_exhausted = 0;
    uint64_t stale_drops = 0;
    uint64_t gen_mismatch = 0;
    uint64_t send_failures = 0;
    uint64_t pool_in_use = 0;
    uint64_t pool_peak = 0;
    uint64_t park_us_max = 0;
    uint64_t park_us_sum = 0;
    uint32_t pool_size = 0;
    uint32_t watchdog_ms = 0;
    uint32_t max_packets_per_port = 0;
    bool hires_timer = false;
};

enum class udp_park_result : uint8_t {
    parked,
    pool_exhausted,
    cas_lost,
};

enum class udp_append_result : uint8_t {
    parked,
    oversize_dropped,
    overflow_dropped,
    pool_exhausted_dropped,
    stale_dropped,
};

class UdpPacketParker {
public:
    static constexpr size_t MAX_PACKET = 2048;
    static constexpr uint32_t MAX_PACKETS_PER_PORT = 8;
    static constexpr uint32_t MIN_POOL = 32;
    static constexpr uint32_t MAX_POOL = 4096;
    static constexpr int MIN_WATCHDOG_MS = 5;
    static constexpr int MAX_WATCHDOG_MS = 50;

    static constexpr uint32_t next_pool_generation(uint32_t generation) {
        return generation >= 0xFFFFFFu ? 1 : generation + 1;
    }

    using sender = std::function<bool(uint8_t*, UINT, WINDIVERT_ADDRESS*,
                                      udp_slot_state, const UdpTrackerEntry&)>;

    UdpPacketParker(UdpPortTracker& tracker, int watchdog_ms, uint32_t pool_size)
        : tracker_(tracker)
        , watchdog_ms_(std::clamp(watchdog_ms, MIN_WATCHDOG_MS, MAX_WATCHDOG_MS))
        , pool_size_(std::clamp(pool_size, MIN_POOL, MAX_POOL))
        , pool_(pool_size_) {
        watchdog_ticks_ = ms_to_ticks(watchdog_ms_);
        queue_event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    }

    ~UdpPacketParker() {
        stop();
        if (queue_event_) CloseHandle(queue_event_);
    }

    UdpPacketParker(const UdpPacketParker&) = delete;
    UdpPacketParker& operator=(const UdpPacketParker&) = delete;

    int watchdog_ms() const { return watchdog_ms_; }
    uint32_t pool_size() const { return pool_size_; }

    void start(sender send) {
        if (running_.exchange(true)) return;
        sender_ = std::move(send);
        injector_ = std::jthread([this] { injector_loop(); });
        PC_LOG_INFO("[UDP-PARK] injector started: watchdog={}ms pool={} fifo={}",
                    watchdog_ms_, pool_size_, MAX_PACKETS_PER_PORT);
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (queue_event_) SetEvent(queue_event_);
        if (injector_.joinable()) injector_.join();
        const auto c = snapshot();
        PC_LOG_INFO("[UDP-PARK] injector stopped: parked={} decision={} watchdog={} "
                    "close_drop={} drain_drop={} exhausted={} pending_drops={} "
                    "in_use={} peak={} park_us_max={}",
                    c.parked, c.released_by_decision, c.released_by_watchdog,
                    c.dropped_on_close, c.dropped_on_drain, c.pool_exhausted,
                    c.pending_oversize_drops + c.pending_overflow_drops +
                        c.pending_pool_exhausted,
                    c.pool_in_use, c.pool_peak, c.park_us_max);
    }

    std::unique_lock<std::mutex> lock_port(uint16_t port) {
        return std::unique_lock<std::mutex>(port_mutex(port));
    }

    udp_publish_result publish(uint16_t port, udp_slot_state decision,
                               const UdpTrackerEntry& entry, int64_t timestamp) {
        auto ordered = lock_port(port);
        const auto result = tracker_.publish(port, decision, entry, timestamp);
        if (result.outcome == udp_publish_outcome::late_rejected) return result;

        auto published = entry;
        published.bind_gen = result.generation;
        auto effective_decision = decision;
        if (tracker_.state(port) == udp_slot_state::abandoned) {
            effective_decision = udp_slot_state::abandoned;
            published = {};
        }
        std::lock_guard lock(mu_);
        update_decision_locked(port, effective_decision, published.bind_gen, published);
        if (result.outcome == udp_publish_outcome::released_parked) {
            release_locked(result.parked, port, effective_decision,
                           published.bind_gen, published, false);
            signal_queue();
        }
        return result;
    }

    udp_close_result close(uint16_t port, uint32_t pid,
                           uint64_t endpoint_id, int64_t timestamp) {
        auto ordered = lock_port(port);
        const auto result = tracker_.on_close(port, pid, endpoint_id, timestamp);
        if (!result.old && !result.parked.valid()) return result;
        std::lock_guard lock(mu_);
        invalidate_release_locked(port);
        if (result.parked.valid()) drop_locked(result.parked, false);
        return result;
    }

    udp_park_result park_first(const uint8_t* packet, UINT length,
                               const WINDIVERT_ADDRESS& address, uint16_t port,
                               uint64_t expected_word) {
        const auto ref = allocate_packet(packet, length, address, port);
        if (!ref.valid()) return udp_park_result::pool_exhausted;

        {
            std::lock_guard lock(mu_);
            chains_.emplace(ref.idx, chain{port, ref, {ref}, pool_[ref.idx].park_qpc});
        }
        if (tracker_.try_park(port, expected_word, ref.gen, ref.idx, address.Timestamp)) {
            parked_.fetch_add(1, std::memory_order_relaxed);
            return udp_park_result::parked;
        }

        {
            std::lock_guard lock(mu_);
            chains_.erase(ref.idx);
        }
        free(ref.idx);
        cas_lost_to_decision_.fetch_add(1, std::memory_order_relaxed);
        return udp_park_result::cas_lost;
    }

    udp_append_result append(udp_parked_ref head, const uint8_t* packet,
                             UINT length, const WINDIVERT_ADDRESS& address,
                             uint16_t port) {
        std::lock_guard lock(mu_);
        auto active = chains_.find(head.idx);
        if (active == chains_.end() || active->second.head.gen != head.gen) {
            stale_drops_.fetch_add(1, std::memory_order_relaxed);
            return udp_append_result::stale_dropped;
        }

        if (length > MAX_PACKET) {
            pending_oversize_drops_.fetch_add(1, std::memory_order_relaxed);
            return udp_append_result::oversize_dropped;
        }
        auto& packets = active->second.packets;
        if (packets.size() >= MAX_PACKETS_PER_PORT) {
            pending_overflow_drops_.fetch_add(1, std::memory_order_relaxed);
            return udp_append_result::overflow_dropped;
        }
        const auto ref = allocate_packet(packet, length, address, port);
        if (!ref.valid()) {
            pending_pool_exhausted_.fetch_add(1, std::memory_order_relaxed);
            return udp_append_result::pool_exhausted_dropped;
        }
        packets.push_back(ref);
        parked_.fetch_add(1, std::memory_order_relaxed);
        return udp_append_result::parked;
    }

    bool append_decided(uint16_t port, udp_slot_state decision,
                        const UdpTrackerEntry& entry, const uint8_t* packet,
                        UINT length, const WINDIVERT_ADDRESS& address) {
        std::lock_guard lock(mu_);
        auto barrier = release_states_.find(port);
        if (barrier == release_states_.end() || barrier->second.remaining == 0) return false;
        if (barrier->second.decision != decision ||
            barrier->second.bind_gen != entry.bind_gen) {
            stale_drops_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (length > MAX_PACKET) {
            pending_oversize_drops_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (barrier->second.remaining >= MAX_PACKETS_PER_PORT) {
            pending_overflow_drops_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }

        const auto ref = allocate_packet(packet, length, address, port);
        if (!ref.valid()) {
            pending_pool_exhausted_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        auto& state = barrier->second;
        queue_.push_back({ref, port, state.epoch, decision, entry, false});
        ++state.remaining;
        parked_.fetch_add(1, std::memory_order_relaxed);
        signal_queue();
        return true;
    }

    void release(udp_parked_ref head, uint16_t port, udp_slot_state decision,
                 const UdpTrackerEntry& entry, bool watchdog = false) {
        auto ordered = lock_port(port);
        std::lock_guard lock(mu_);
        update_decision_locked(port, decision, entry.bind_gen, entry);
        release_locked(head, port, decision, entry.bind_gen, entry, watchdog);
        signal_queue();
    }

    bool abandon(udp_parked_ref head, uint16_t port, uint64_t expected,
                 int64_t timestamp) {
        using enum udp_slot_state;
        const auto pending_word = udp_pack_word(pending, head.gen, head.idx);
        if (!head.valid() || expected != pending_word) return false;
        auto ordered = lock_port(port);
        if (!tracker_.pin_abandoned(port, pending_word, timestamp)) return false;
        std::lock_guard lock(mu_);
        update_decision_locked(port, abandoned, 0, {});
        release_locked(head, port, abandoned, 0, {}, true);
        signal_queue();
        return true;
    }

    void drop(udp_parked_ref head, bool draining = false) {
        auto ordered = lock_port(head_port(head));
        std::lock_guard lock(mu_);
        drop_locked(head, draining);
    }

    void note_pool_exhausted() {
        const auto count = pool_exhausted_.fetch_add(1, std::memory_order_relaxed) + 1;
        if (count == 1 || count % 1000 == 0) {
            PC_LOG_WARN("[UDP-PARK] pool exhausted ({} times): undecided first "
                        "datagrams pass direct and are pinned", count);
        }
    }

    void note_oversize_abandoned() {
        oversize_abandoned_.fetch_add(1, std::memory_order_relaxed);
    }

    void note_pending_oversize() {
        pending_oversize_drops_.fetch_add(1, std::memory_order_relaxed);
    }

    udp_parking_counters snapshot() const {
        udp_parking_counters c;
        c.parked = parked_.load();
        c.released_by_decision = released_by_decision_.load();
        c.released_by_decision_direct = released_by_decision_direct_.load();
        c.released_by_decision_proxied = released_by_decision_proxied_.load();
        c.released_by_watchdog = released_by_watchdog_.load();
        c.dropped_on_close = dropped_on_close_.load();
        c.dropped_on_drain = dropped_on_drain_.load();
        c.cas_lost_to_decision = cas_lost_to_decision_.load();
        c.pool_exhausted = pool_exhausted_.load();
        c.oversize_abandoned = oversize_abandoned_.load();
        c.pending_oversize_drops = pending_oversize_drops_.load();
        c.pending_overflow_drops = pending_overflow_drops_.load();
        c.pending_pool_exhausted = pending_pool_exhausted_.load();
        c.stale_drops = stale_drops_.load();
        c.gen_mismatch = gen_mismatch_.load();
        c.send_failures = send_failures_.load();
        c.pool_in_use = static_cast<uint64_t>(pool_in_use_.load());
        c.pool_peak = static_cast<uint64_t>(pool_peak_.load());
        c.park_us_max = park_us_max_.load();
        c.park_us_sum = park_us_sum_.load();
        c.pool_size = pool_size_;
        c.watchdog_ms = static_cast<uint32_t>(watchdog_ms_);
        c.max_packets_per_port = MAX_PACKETS_PER_PORT;
        c.hires_timer = hires_timer_.load();
        return c;
    }

private:
    struct pool_entry {
        std::atomic<bool> in_use{false};
        std::atomic<uint32_t> gen{1};
        int64_t park_qpc{0};
        int64_t kernel_ts{0};
        uint16_t port{0};
        UINT length{0};
        WINDIVERT_ADDRESS address{};
        uint8_t packet[MAX_PACKET];
    };

    struct chain {
        uint16_t port;
        udp_parked_ref head;
        std::vector<udp_parked_ref> packets;
        int64_t first_park_qpc;
    };

    struct release_state {
        uint64_t epoch{0};
        udp_slot_state decision{udp_slot_state::empty};
        uint64_t bind_gen{0};
        uint32_t remaining{0};
    };

    struct release_request {
        udp_parked_ref ref;
        uint16_t port;
        uint64_t epoch;
        udp_slot_state decision;
        UdpTrackerEntry entry;
        bool watchdog{false};
    };

    UdpPortTracker& tracker_;
    int watchdog_ms_{20};
    uint32_t pool_size_{1024};
    int64_t watchdog_ticks_{0};
    std::vector<pool_entry> pool_;
    std::atomic<uint32_t> pool_hint_{0};
    std::atomic<int32_t> pool_in_use_{0};
    std::atomic<int32_t> pool_peak_{0};

    std::mutex mu_;
    std::unordered_map<uint32_t, chain> chains_;
    std::unordered_map<uint16_t, release_state> release_states_;
    uint64_t next_release_epoch_{1};
    std::deque<release_request> queue_;
    HANDLE queue_event_{nullptr};
    sender sender_;
    std::atomic<bool> running_{false};
    std::atomic<bool> hires_timer_{false};
    std::jthread injector_;
    std::array<std::mutex, 256> port_mutexes_;

    std::atomic<uint64_t> parked_{0}, released_by_decision_{0},
        released_by_decision_direct_{0}, released_by_decision_proxied_{0},
        released_by_watchdog_{0}, dropped_on_close_{0}, dropped_on_drain_{0},
        cas_lost_to_decision_{0}, pool_exhausted_{0}, oversize_abandoned_{0},
        pending_oversize_drops_{0}, pending_overflow_drops_{0},
        pending_pool_exhausted_{0}, stale_drops_{0}, gen_mismatch_{0},
        send_failures_{0}, park_us_max_{0}, park_us_sum_{0};

    std::mutex& port_mutex(uint16_t port) {
        return port_mutexes_[port & (port_mutexes_.size() - 1)];
    }

    uint16_t head_port(udp_parked_ref head) {
        return head.valid() && head.idx < pool_size_ ? pool_[head.idx].port : 0;
    }

    int64_t qpc_frequency() const {
        static const int64_t frequency = [] {
            LARGE_INTEGER value{};
            QueryPerformanceFrequency(&value);
            return value.QuadPart > 0 ? value.QuadPart : 10'000'000;
        }();
        return frequency;
    }

    int64_t ms_to_ticks(int64_t ms) const { return ms * qpc_frequency() / 1000; }

    static int64_t now_qpc() {
        LARGE_INTEGER value{};
        QueryPerformanceCounter(&value);
        return value.QuadPart;
    }

    uint64_t ticks_to_us(int64_t ticks) const {
        return static_cast<uint64_t>(ticks * 1'000'000 / qpc_frequency());
    }

    void signal_queue() {
        if (queue_event_) SetEvent(queue_event_);
    }

    void update_decision_locked(uint16_t port, udp_slot_state decision,
                                uint64_t bind_gen, const UdpTrackerEntry&) {
        auto it = release_states_.find(port);
        if (it == release_states_.end()) return;
        if (it->second.decision == decision && it->second.bind_gen == bind_gen) return;
        invalidate_release_locked(port);
        it->second.decision = decision;
        it->second.bind_gen = bind_gen;
    }

    void invalidate_release_locked(uint16_t port) {
        auto it = release_states_.find(port);
        if (it == release_states_.end()) return;
        it->second.epoch = next_release_epoch_++;
        it->second.decision = udp_slot_state::empty;
        it->second.bind_gen = 0;
        it->second.remaining = 0;
        for (auto request = queue_.begin(); request != queue_.end();) {
            if (request->port != port) {
                ++request;
                continue;
            }
            free(request->ref.idx);
            stale_drops_.fetch_add(1, std::memory_order_relaxed);
            request = queue_.erase(request);
        }
    }

    void release_locked(udp_parked_ref head, uint16_t port, udp_slot_state decision,
                        uint64_t bind_gen, const UdpTrackerEntry& entry, bool watchdog) {
        auto it = chains_.find(head.idx);
        if (it == chains_.end() || it->second.head.gen != head.gen) {
            gen_mismatch_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        auto [barrier, inserted] = release_states_.try_emplace(
            port, release_state{next_release_epoch_++, decision, bind_gen, 0});
        if (!inserted && (barrier->second.decision != decision ||
                          barrier->second.bind_gen != bind_gen)) {
            invalidate_release_locked(port);
            barrier->second.decision = decision;
            barrier->second.bind_gen = bind_gen;
        }
        for (const auto ref : it->second.packets) {
            queue_.push_back({ref, port, barrier->second.epoch, decision, entry, watchdog});
            ++barrier->second.remaining;
        }
        chains_.erase(it);
    }

    void drop_locked(udp_parked_ref head, bool draining) {
        auto it = chains_.find(head.idx);
        if (it == chains_.end() || it->second.head.gen != head.gen) {
            gen_mismatch_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        for (const auto ref : it->second.packets) {
            free(ref.idx);
            (draining ? dropped_on_drain_ : dropped_on_close_).fetch_add(
                1, std::memory_order_relaxed);
        }
        chains_.erase(it);
    }

    udp_parked_ref allocate_packet(const uint8_t* packet, UINT length,
                                   const WINDIVERT_ADDRESS& address, uint16_t port) {
        if (length > MAX_PACKET) return {};
        const uint32_t start = pool_hint_.fetch_add(1, std::memory_order_relaxed) % pool_size_;
        for (uint32_t offset = 0; offset < pool_size_; ++offset) {
            const uint32_t idx = (start + offset) % pool_size_;
            auto& entry = pool_[idx];
            bool expected = false;
            if (!entry.in_use.compare_exchange_strong(
                    expected, true, std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                continue;
            }
            const auto used = pool_in_use_.fetch_add(1, std::memory_order_relaxed) + 1;
            auto peak = pool_peak_.load(std::memory_order_relaxed);
            while (used > peak && !pool_peak_.compare_exchange_weak(
                       peak, used, std::memory_order_relaxed)) {}

            std::memcpy(entry.packet, packet, length);
            entry.length = length;
            entry.address = address;
            entry.port = port;
            entry.kernel_ts = address.Timestamp;
            entry.park_qpc = now_qpc();
            return {idx, entry.gen.load(std::memory_order_acquire)};
        }
        return {};
    }

    void free(uint32_t idx) {
        auto& entry = pool_[idx];
        auto generation = entry.gen.load(std::memory_order_relaxed);
        for (;;) {
            const uint32_t next = next_pool_generation(generation);
            if (entry.gen.compare_exchange_weak(
                    generation, next, std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                break;
            }
        }
        entry.in_use.store(false, std::memory_order_release);
        pool_in_use_.fetch_sub(1, std::memory_order_relaxed);
    }

    void injector_loop() {
        HANDLE timer = CreateWaitableTimerExW(
            nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        if (timer) {
            hires_timer_ = true;
        } else {
            PC_LOG_WARN("[UDP-PARK] high-resolution timer unavailable ({}); "
                        "watchdog uses the system timer", GetLastError());
            timer = CreateWaitableTimerExW(nullptr, nullptr, 0, TIMER_ALL_ACCESS);
        }
        if (timer) {
            LARGE_INTEGER due{.QuadPart = -10000};
            SetWaitableTimer(timer, &due, 1, nullptr, nullptr, FALSE);
        }
        HANDLE waits[2] = {queue_event_, timer};
        const DWORD count = timer ? 2 : 1;

        while (running_.load(std::memory_order_relaxed)) {
            WaitForMultipleObjects(count, waits, FALSE, 50);
            drain_queue();
            sweep_watchdog();
        }
        drain_queue();
        drop_all_pending();
        if (timer) CloseHandle(timer);
    }

    void drain_queue() {
        for (;;) {
            release_request request;
            {
                std::lock_guard lock(mu_);
                if (queue_.empty()) return;
                request = queue_.front();
                queue_.pop_front();
            }
            release_packet(request);
        }
    }

    void sweep_watchdog() {
        struct expired_head {
            uint16_t port;
            udp_parked_ref ref;
            int64_t kernel_ts;
            uint64_t expected_word;
        };
        std::vector<expired_head> expired;
        const auto now = now_qpc();
        {
            std::lock_guard lock(mu_);
            for (const auto& [idx, parked] : chains_) {
                if (now - parked.first_park_qpc < watchdog_ticks_) continue;
                const auto expected_word = udp_pack_word(
                    udp_slot_state::pending, parked.head.gen, parked.head.idx);
                const auto view = tracker_.load(parked.port);
                if (view.word != expected_word) continue;
                expired.push_back({parked.port, parked.head,
                                   pool_[parked.head.idx].kernel_ts, expected_word});
            }
        }
        for (const auto& head : expired) {
            abandon(head.ref, head.port, head.expected_word, head.kernel_ts);
        }
    }

    void drop_all_pending() {
        std::lock_guard lock(mu_);
        for (auto& [idx, parked] : chains_) {
            for (const auto ref : parked.packets) {
                free(ref.idx);
                dropped_on_drain_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        chains_.clear();
        release_states_.clear();
    }

    void release_packet(const release_request& request) {
        auto ordered = lock_port(request.port);
        auto& entry = pool_[request.ref.idx];
        if (!entry.in_use.load(std::memory_order_acquire) ||
            entry.gen.load(std::memory_order_acquire) != request.ref.gen) {
            gen_mismatch_.fetch_add(1, std::memory_order_relaxed);
            PC_LOG_ERROR("[UDP-PARK] pool generation mismatch idx={}", request.ref.idx);
            return;
        }

        bool current = false;
        {
            std::lock_guard lock(mu_);
            auto barrier = release_states_.find(request.port);
            if (barrier != release_states_.end()) {
                current = barrier->second.epoch == request.epoch;
                if (barrier->second.remaining > 0) --barrier->second.remaining;
                if (barrier->second.remaining == 0) release_states_.erase(barrier);
            }
        }
        if (!current) {
            stale_drops_.fetch_add(1, std::memory_order_relaxed);
            free(request.ref.idx);
            return;
        }

        uint8_t packet[MAX_PACKET];
        WINDIVERT_ADDRESS address = entry.address;
        const UINT length = entry.length;
        if (length > MAX_PACKET) {
            stale_drops_.fetch_add(1, std::memory_order_relaxed);
            free(request.ref.idx);
            return;
        }
        const auto parked_at = entry.park_qpc;
        std::memcpy(packet, entry.packet, length);
        free(request.ref.idx);

        const auto park_us = ticks_to_us(now_qpc() - parked_at);
        if (request.watchdog) {
            released_by_watchdog_.fetch_add(1, std::memory_order_relaxed);
        } else {
            released_by_decision_.fetch_add(1, std::memory_order_relaxed);
            if (request.decision == udp_slot_state::direct) {
                released_by_decision_direct_.fetch_add(1, std::memory_order_relaxed);
            } else if (request.decision == udp_slot_state::proxied) {
                released_by_decision_proxied_.fetch_add(1, std::memory_order_relaxed);
            }
            park_us_sum_.fetch_add(park_us, std::memory_order_relaxed);
            auto maximum = park_us_max_.load(std::memory_order_relaxed);
            while (park_us > maximum && !park_us_max_.compare_exchange_weak(
                       maximum, park_us, std::memory_order_relaxed)) {}
        }

        if (!sender_ || !sender_(packet, length, &address,
                                 request.decision, request.entry)) {
            send_failures_.fetch_add(1, std::memory_order_relaxed);
        }
    }
};

} // namespace clew
