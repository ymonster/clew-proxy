#pragma once

#define ASIO_STANDALONE
#include <asio.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/log.hpp"
#include "udp/socks5_udp_session.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_session_table.hpp"

namespace clew {

class Socks5UdpManager {
public:
    Socks5UdpManager(asio::io_context& ioc,
                     const std::unordered_map<uint32_t, UdpProxyGroupConfig>& groups,
                     UdpManagerOptions options = {},
                     UdpSessionTable* session_table = nullptr)
        : state_(std::make_shared<ManagerSharedState>())
        , cleanup_(std::make_shared<CleanupState>(ioc, state_, session_table)) {
        state_->options = options;
        for (const auto& [group_id, config] : groups) {
            ManagerSharedState::GroupRuntime runtime;
            runtime.config = config;
            state_->groups.emplace(group_id, std::move(runtime));
        }
        arm_cleanup(cleanup_);
    }

    ~Socks5UdpManager() { stop(); }

    Socks5UdpManager(const Socks5UdpManager&) = delete;
    Socks5UdpManager& operator=(const Socks5UdpManager&) = delete;

    void set_on_downstream(UdpDownstreamCallback callback) {
        std::lock_guard lk(state_->mu);
        state_->on_downstream = std::move(callback);
    }

    void set_on_session_closed(UdpSessionClosedCallback callback) {
        std::lock_guard lk(state_->mu);
        state_->on_closed = std::move(callback);
    }

    std::shared_ptr<Socks5UdpSession> get_or_create(
        uint16_t app_port, uint32_t group_id,
        uint32_t owner_pid = 0, uint64_t endpoint_id = 0, uint64_t bind_gen = 1) {
        std::shared_ptr<Socks5UdpSession> stale;
        std::shared_ptr<Socks5UdpSession> created;
        UdpHandshakePermit permit;
        bool should_grant = false;

        {
            std::lock_guard lk(state_->mu);
            if (state_->stopped) return nullptr;

            auto existing = state_->sessions.find(app_port);
            if (existing != state_->sessions.end() && existing->second) {
                auto& session = existing->second;
                if (session->bind_gen() > bind_gen) {
                    state_->stale_gen_upstream_drops.fetch_add(1, std::memory_order_relaxed);
                    return nullptr;
                }
                if (session->bind_gen() == bind_gen && session->group_id() == group_id &&
                    session->owner_pid() == owner_pid &&
                    UdpPortTracker::endpoint_matches(session->endpoint_id(), endpoint_id) &&
                    !session->is_closing()) {
                    return session;
                }
                stale = std::move(existing->second);
                state_->sessions.erase(existing);
            }

            const auto now = UdpClock::now();
            auto cooldown = state_->cooldowns.find({app_port, bind_gen});
            if (cooldown != state_->cooldowns.end()) {
                if (now < cooldown->second.until) {
                    state_->per_port_cooldown_drops.fetch_add(1, std::memory_order_relaxed);
                    if (stale) stale->request_close();
                    return nullptr;
                }
                state_->cooldowns.erase(cooldown);
            }

            auto group_it = state_->groups.find(group_id);
            if (group_it == state_->groups.end()) {
                if (stale) stale->request_close();
                return nullptr;
            }
            auto& group = group_it->second;
            bool is_probe = false;
            bool wait_for_slot = false;

            if (group.state == UdpCircuitState::Degraded) {
                if (group.probe_in_flight || now < group.next_probe) {
                    state_->circuit_drops.fetch_add(1, std::memory_order_relaxed);
                    if (stale) stale->request_close();
                    return nullptr;
                }
                group.probe_in_flight = true;
                group.probe_epoch = group.circuit_epoch;
                is_probe = true;
            } else if (group.handshakes_in_flight >= state_->options.max_concurrent_handshakes) {
                if (group.waiters.size() >= state_->options.max_handshake_waiters) {
                    state_->wait_queue_overflow_drops.fetch_add(1, std::memory_order_relaxed);
                    state_->cooldowns[{app_port, bind_gen}] = {
                        group_id, now + state_->options.failure_cooldown};
                    if (stale) stale->request_close();
                    return nullptr;
                }
                wait_for_slot = true;
            }

            UdpSessionIdentity identity{
                .app_port = app_port,
                .pid = owner_pid,
                .group_id = group_id,
                .endpoint_id = endpoint_id,
                .bind_gen = bind_gen,
                .session_id = state_->next_session_id.fetch_add(1, std::memory_order_relaxed) + 1,
            };

            if (!wait_for_slot) {
                ++group.handshakes_in_flight;
                permit = UdpHandshakePermit(
                    state_, group_id, group.circuit_epoch, is_probe);
                should_grant = true;
            }

            created = std::make_shared<Socks5UdpSession>(
                static_cast<asio::io_context&>(cleanup_->timer.get_executor().context()),
                state_, identity, group.config, group.circuit_epoch, is_probe);
            state_->sessions[app_port] = created;
            if (wait_for_slot) group.waiters.push_back(created);
            state_->sessions_created.fetch_add(1, std::memory_order_relaxed);
        }

        if (stale) stale->request_close();
        created->start();
        if (should_grant) created->grant_handshake(std::move(permit));
        PC_LOG_DEBUG("[SOCKS5-MGR] Session {} created for port={} group={} gen={} (total={})",
                     created->id(), app_port, group_id, bind_gen, active_count());
        return created;
    }

    void remove_if_owner(uint16_t app_port, uint32_t pid,
                         uint64_t endpoint_id, uint64_t bind_gen = 0) {
        std::shared_ptr<Socks5UdpSession> session;
        {
            std::lock_guard lk(state_->mu);
            auto it = state_->sessions.find(app_port);
            if (it == state_->sessions.end() || !it->second) return;
            if (it->second->owner_pid() != pid ||
                !UdpPortTracker::endpoint_matches(it->second->endpoint_id(), endpoint_id) ||
                (bind_gen != 0 && it->second->bind_gen() != bind_gen)) {
                return;
            }
            session = std::move(it->second);
            state_->sessions.erase(it);
        }
        session->request_close();
    }

    void update_groups(const std::unordered_map<uint32_t, UdpProxyGroupConfig>& configs) {
        std::vector<std::shared_ptr<Socks5UdpSession>> close_sessions;
        UdpSessionClosedCallback on_closed;
        {
            std::lock_guard lk(state_->mu);
            if (state_->stopped) return;
            on_closed = state_->on_closed;
            auto retire_group = [&](uint32_t group_id) {
                for (auto it = state_->sessions.begin(); it != state_->sessions.end();) {
                    if (it->second && it->second->group_id() == group_id) {
                        close_sessions.push_back(std::move(it->second));
                        it = state_->sessions.erase(it);
                    } else {
                        ++it;
                    }
                }
                std::erase_if(state_->cooldowns, [group_id](const auto& item) {
                    return item.second.group_id == group_id;
                });
            };

            for (auto it = state_->groups.begin(); it != state_->groups.end();) {
                if (configs.contains(it->first)) {
                    ++it;
                    continue;
                }
                retire_group(it->first);
                it = state_->groups.erase(it);
            }

            for (const auto& [group_id, config] : configs) {
                auto existing = state_->groups.find(group_id);
                if (existing == state_->groups.end()) {
                    ManagerSharedState::GroupRuntime runtime;
                    runtime.config = config;
                    state_->groups.emplace(group_id, std::move(runtime));
                    continue;
                }
                if (same_endpoint(existing->second.config, config)) continue;

                retire_group(group_id);
                auto& group = existing->second;
                group.config = config;
                group.state = UdpCircuitState::Healthy;
                ++group.circuit_epoch;
                group.consecutive_failures = 0;
                group.probe_in_flight = false;
                group.next_probe = {};
                group.waiters.clear();
            }
        }

        std::unordered_set<uint64_t> retired_ids;
        for (auto& session : close_sessions) {
            if (!retired_ids.insert(session->id()).second) continue;
            if (on_closed) on_closed(session->identity());
            session->request_close();
        }
    }

    void stop() {
        std::vector<std::shared_ptr<Socks5UdpSession>> sessions;
        {
            std::lock_guard lk(state_->mu);
            if (state_->stopped) return;
            state_->stopped = true;
            state_->on_downstream = nullptr;
            for (auto& [_, session] : state_->sessions) {
                if (session) sessions.push_back(std::move(session));
            }
            state_->sessions.clear();
            for (auto& [_, group] : state_->groups) group.waiters.clear();
        }
        cleanup_->timer.cancel();
        for (auto& session : sessions) session->request_close();
        PC_LOG_DEBUG("[SOCKS5-MGR] Stopped, {} sessions closing", sessions.size());
    }

    size_t active_count() const {
        std::lock_guard lk(state_->mu);
        return state_->sessions.size();
    }

    bool is_current(const UdpSessionIdentity& identity) const {
        std::lock_guard lk(state_->mu);
        auto it = state_->sessions.find(identity.app_port);
        return it != state_->sessions.end() && it->second &&
               it->second->id() == identity.session_id &&
               it->second->bind_gen() == identity.bind_gen;
    }

    UdpGroupSnapshot group_snapshot(uint32_t group_id) const {
        std::lock_guard lk(state_->mu);
        UdpGroupSnapshot snapshot;
        auto it = state_->groups.find(group_id);
        if (it == state_->groups.end()) return snapshot;
        const auto& group = it->second;
        snapshot.state = group.state;
        snapshot.circuit_epoch = group.circuit_epoch;
        snapshot.handshakes_in_flight = group.handshakes_in_flight;
        snapshot.handshake_waiters = group.waiters.size();
        snapshot.consecutive_failures = group.consecutive_failures;
        snapshot.probe_in_flight = group.probe_in_flight;
        return snapshot;
    }

    size_t global_queued_bytes() const { return state_->global_queued_bytes.load(); }
    uint64_t circuit_drops() const { return state_->circuit_drops.load(); }
    uint64_t wait_queue_overflow_drops() const { return state_->wait_queue_overflow_drops.load(); }
    uint64_t per_port_cooldown_drops() const { return state_->per_port_cooldown_drops.load(); }
    uint64_t stale_gen_upstream_drops() const { return state_->stale_gen_upstream_drops.load(); }
    uint64_t control_lost_count() const { return state_->control_lost_count.load(); }
    uint64_t dropped_queue_full() const { return state_->dropped_queue_full.load(); }
    std::shared_ptr<ManagerSharedState> shared_state() const { return state_; }

private:
    struct CleanupState {
        CleanupState(asio::io_context& ioc, std::shared_ptr<ManagerSharedState> state,
                     UdpSessionTable* table)
            : timer(ioc), manager_state(std::move(state)), session_table(table) {}

        asio::steady_timer timer;
        std::shared_ptr<ManagerSharedState> manager_state;
        UdpSessionTable* session_table;
    };

    static bool same_endpoint(const UdpProxyGroupConfig& left,
                              const UdpProxyGroupConfig& right) {
        return left.host == right.host && left.port == right.port;
    }

    static void arm_cleanup(const std::shared_ptr<CleanupState>& cleanup) {
        cleanup->timer.expires_after(cleanup->manager_state->options.cleanup_interval);
        cleanup->timer.async_wait([cleanup](const asio::error_code& ec) {
            if (ec) return;
            std::vector<std::shared_ptr<Socks5UdpSession>> expired;
            std::unordered_set<uint16_t> active_ports;
            const auto now = UdpClock::now();
            {
                auto& state = *cleanup->manager_state;
                std::lock_guard lk(state.mu);
                if (state.stopped) return;
                active_ports.reserve(state.sessions.size());
                for (const auto& [port, session] : state.sessions) {
                    active_ports.insert(port);
                    if (session && now - session->last_active() >= session->idle_timeout()) {
                        expired.push_back(session);
                    }
                }
                std::erase_if(state.cooldowns, [now](const auto& item) {
                    return item.second.until <= now;
                });
            }
            for (auto& session : expired) session->request_close();
            if (cleanup->session_table) {
                cleanup->session_table->cleanup_orphans(
                    active_ports,
                    cleanup->manager_state->options.idle_timeout,
                    cleanup->manager_state->options.dns_idle_timeout);
            }
            arm_cleanup(cleanup);
        });
    }

    std::shared_ptr<ManagerSharedState> state_;
    std::shared_ptr<CleanupState> cleanup_;
};

} // namespace clew
