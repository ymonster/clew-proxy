#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace clew {

struct UdpSession {
    uint32_t orig_dst_addr{};
    uint16_t orig_dst_port{};
    uint32_t app_src_addr{};
    uint16_t app_src_port{};
    uint32_t pid{};
    uint32_t group_id{};
    UINT32 ifidx{};
    UINT32 subifidx{};
    uint64_t endpoint_id{0};
    uint64_t bind_gen{0};
    std::chrono::steady_clock::time_point last_active{std::chrono::steady_clock::now()};
};

class UdpSessionTable {
public:
    bool upsert(uint16_t app_port, const UdpSession& session) {
        std::unique_lock lk(mu_);
        if (session.bind_gen <= invalidated_gen_[app_port]) {
            stale_upsert_rejects_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        auto it = sessions_.find(app_port);
        if (it != sessions_.end() && it->second.bind_gen > session.bind_gen) {
            stale_upsert_rejects_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        auto copy = session;
        copy.last_active = std::chrono::steady_clock::now();
        sessions_[app_port] = copy;
        return true;
    }

    std::optional<UdpSession> lookup(uint16_t app_port) const {
        std::shared_lock lk(mu_);
        auto it = sessions_.find(app_port);
        if (it != sessions_.end()) return it->second;
        return std::nullopt;
    }

    void remove(uint16_t app_port) {
        std::unique_lock lk(mu_);
        sessions_.erase(app_port);
    }

    bool remove_if_identity(uint16_t app_port, uint32_t pid,
                            uint64_t endpoint_id, uint64_t bind_gen) {
        std::unique_lock lk(mu_);
        auto it = sessions_.find(app_port);
        if (it == sessions_.end() || it->second.pid != pid ||
            it->second.bind_gen != bind_gen ||
            !endpoint_matches(it->second.endpoint_id, endpoint_id)) {
            return false;
        }
        sessions_.erase(it);
        return true;
    }

    void invalidate_gen(uint16_t app_port, uint64_t bind_gen) {
        std::unique_lock lk(mu_);
        auto& watermark = invalidated_gen_[app_port];
        watermark = (std::max)(watermark, bind_gen);
        auto it = sessions_.find(app_port);
        if (it != sessions_.end() && it->second.bind_gen <= watermark) {
            sessions_.erase(it);
        }
    }

    size_t cleanup_orphans(
        const std::unordered_set<uint16_t>& active_ports,
        std::chrono::milliseconds timeout = std::chrono::seconds(120),
        std::chrono::milliseconds dns_timeout = std::chrono::seconds(10)) {
        const auto now = std::chrono::steady_clock::now();
        std::unique_lock lk(mu_);
        return std::erase_if(sessions_, [&](const auto& item) {
            if (active_ports.contains(item.first)) return false;
            const auto effective_timeout = item.second.orig_dst_port == htons(53)
                ? dns_timeout : timeout;
            return now - item.second.last_active >= effective_timeout;
        });
    }

    std::vector<UdpSession> snapshot() const {
        std::shared_lock lk(mu_);
        std::vector<UdpSession> result;
        result.reserve(sessions_.size());
        for (const auto& [_, session] : sessions_) result.push_back(session);
        return result;
    }

    size_t size() const {
        std::shared_lock lk(mu_);
        return sessions_.size();
    }

    uint64_t stale_upsert_rejects() const {
        return stale_upsert_rejects_.load(std::memory_order_relaxed);
    }

private:
    static bool endpoint_matches(uint64_t stored, uint64_t observed) {
        return stored == observed || stored == 0 || observed == 0;
    }

    mutable std::shared_mutex mu_;
    std::unordered_map<uint16_t, UdpSession> sessions_;
    std::array<uint64_t, 65536> invalidated_gen_{};
    std::atomic<uint64_t> stale_upsert_rejects_{0};
};

} // namespace clew
