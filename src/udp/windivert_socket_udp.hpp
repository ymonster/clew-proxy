#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <windivert.h>

#define ASIO_STANDALONE
#include <asio.hpp>

#include <atomic>
#include <format>
#include <functional>

#include "core/log.hpp"
#include "process/flat_tree.hpp"
#include "rules/rule_engine_v3.hpp"
#include "udp/socks5_udp_manager.hpp"
#include "udp/udp_packet_parker.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_session_table.hpp"

namespace clew {

struct udp_socket_counters {
    uint64_t events = 0;
    uint64_t closes = 0;
    uint64_t proxied_decisions = 0;
    uint64_t direct_decisions = 0;
    uint64_t self_direct = 0;
    uint64_t pid4_echo_ignored = 0;
    uint64_t pid4_connect_ignored = 0;
    uint64_t late_rejected_proxied = 0;
    uint64_t close_while_pending = 0;
};

class windivert_socket_udp {
public:
    windivert_socket_udp(asio::io_context& ioc,
                         asio::strand<asio::io_context::executor_type>& strand,
                         flat_tree& tree,
                         rule_engine_v3& rules,
                         UdpPortTracker& tracker,
                         UdpSessionTable& session_table,
                         Socks5UdpManager& session_manager,
                         std::function<bool(DWORD)> resolve_unknown_pid,
                         UdpPacketParker* parker = nullptr)
        : ioc_(ioc)
        , strand_(strand)
        , tree_(tree)
        , rules_(rules)
        , tracker_(tracker)
        , session_table_(session_table)
        , session_manager_(session_manager)
        , resolve_unknown_pid_(std::move(resolve_unknown_pid))
        , parker_(parker) {}

    ~windivert_socket_udp() { close(); }

    bool open() {
        const auto filter = parker_
            ? std::string("udp and !loopback")
            : std::format("udp and !loopback and processId != {}", GetCurrentProcessId());
        handle_ = WinDivertOpen(filter.c_str(), WINDIVERT_LAYER_SOCKET, 0,
                                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        if (handle_ == INVALID_HANDLE_VALUE) {
            PC_LOG_ERROR("[WD-SOCKET-UDP] Open failed: {}", GetLastError());
            return false;
        }

        std::error_code ec;
        asio::use_service<asio::detail::win_iocp_io_context>(ioc_)
            .register_handle(handle_, ec);
        if (ec) {
            PC_LOG_WARN("[WD-SOCKET-UDP] IOCP register failed: {}, using blocking fallback",
                        ec.message());
            use_iocp_ = false;
        } else {
            use_iocp_ = true;
        }
        PC_LOG_INFO("[WD-SOCKET-UDP] Opened (SNIFF+RECV_ONLY, IOCP={})", use_iocp_);
        return true;
    }

    void start() {
        if (handle_ == INVALID_HANDLE_VALUE) return;
        running_.store(true, std::memory_order_release);
        if (use_iocp_) {
            async_recv();
        } else {
            blocking_thread_ = std::jthread([this]() { blocking_recv_loop(); });
        }
    }

    void close() {
        if (closed_.exchange(true)) return;
        running_.store(false, std::memory_order_release);
        if (handle_ != INVALID_HANDLE_VALUE) {
            WinDivertClose(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        if (blocking_thread_.joinable()) blocking_thread_.join();
        PC_LOG_INFO("[WD-SOCKET-UDP] Closed (events={}, matches={})",
                    event_count_.load(), match_count_.load());
    }

    uint64_t event_count() const { return event_count_; }
    uint64_t match_count() const { return match_count_; }

    udp_socket_counters snapshot() const {
        return {
            event_count_.load(), close_count_.load(), match_count_.load(),
            direct_count_.load(), self_direct_count_.load(),
            pid4_echo_count_.load(), pid4_connect_count_.load(),
            late_rejected_proxied_count_.load(), close_while_pending_count_.load(),
        };
    }

private:
    asio::io_context& ioc_;
    asio::strand<asio::io_context::executor_type>& strand_;
    flat_tree& tree_;
    rule_engine_v3& rules_;
    UdpPortTracker& tracker_;
    UdpSessionTable& session_table_;
    Socks5UdpManager& session_manager_;
    std::function<bool(DWORD)> resolve_unknown_pid_;
    UdpPacketParker* parker_;
    const DWORD self_pid_{GetCurrentProcessId()};

    HANDLE handle_{INVALID_HANDLE_VALUE};
    bool use_iocp_{true};
    std::atomic<bool> closed_{false};
    std::atomic<bool> running_{false};
    std::jthread blocking_thread_;
    WINDIVERT_ADDRESS addr_{};
    UINT addr_len_{sizeof(WINDIVERT_ADDRESS)};
    std::atomic<uint64_t> event_count_{0};
    std::atomic<uint64_t> close_count_{0};
    std::atomic<uint64_t> match_count_{0};
    std::atomic<uint64_t> direct_count_{0};
    std::atomic<uint64_t> self_direct_count_{0};
    std::atomic<uint64_t> pid4_echo_count_{0};
    std::atomic<uint64_t> pid4_connect_count_{0};
    std::atomic<uint64_t> late_rejected_proxied_count_{0};
    std::atomic<uint64_t> close_while_pending_count_{0};

    void async_recv() {
        if (!running_.load(std::memory_order_acquire)) return;
        asio::windows::overlapped_ptr operation{
            strand_,
            [this](std::error_code ec, std::size_t) {
                if (!ec && running_.load(std::memory_order_acquire)) {
                    on_socket_event(addr_);
                    async_recv();
                }
            }};

        const BOOL ok = WinDivertRecvEx(
            handle_, nullptr, 0, nullptr, 0,
            &addr_, &addr_len_, operation.get());
        const DWORD error = GetLastError();
        if (!ok && error == ERROR_IO_PENDING) {
            operation.release();
        } else if (ok) {
            operation.complete(std::error_code{}, 0);
        } else if (running_.load(std::memory_order_acquire)) {
            PC_LOG_ERROR("[WD-SOCKET-UDP] RecvEx error: {}", error);
        }
    }

    void blocking_recv_loop() {
        WINDIVERT_ADDRESS address;
        while (running_.load(std::memory_order_acquire)) {
            UINT received = 0;
            if (!WinDivertRecv(handle_, nullptr, 0, &received, &address)) {
                const auto error = GetLastError();
                if (error == ERROR_NO_DATA || error == ERROR_INVALID_HANDLE) break;
                continue;
            }
            asio::post(strand_, [this, address]() { on_socket_event(address); });
        }
    }

    void retire(const UdpTrackerEntry& old, uint16_t port) {
        if (old.bind_gen == 0) return;
        session_table_.invalidate_gen(port, old.bind_gen);
        session_manager_.remove_if_owner(
            port, old.pid, old.endpoint_id, old.bind_gen);
    }

    void clear_slot(uint16_t port, uint32_t pid, uint64_t endpoint_id, bool new_bind) {
        std::optional<UdpTrackerEntry> old;
        if (new_bind) {
            old = tracker_.get(port);
            tracker_.clear(port);
        } else {
            old = tracker_.clear_if_identity(port, pid, endpoint_id);
        }
        if (old) retire(*old, port);
    }

    uint64_t publish(uint16_t port, uint32_t pid, uint64_t endpoint_id,
                     udp_slot_state decision, const UdpTrackerEntry& tracked,
                     int64_t timestamp, bool new_bind) {
        if (!parker_ && decision == udp_slot_state::direct) {
            clear_slot(port, pid, endpoint_id, new_bind);
            return 1;
        }

        const auto result = parker_
            ? parker_->publish(port, decision, tracked, timestamp)
            : tracker_.publish(port, decision, tracked, timestamp);
        if (result.outcome == udp_publish_outcome::late_rejected) {
            if (decision == udp_slot_state::proxied) {
                late_rejected_proxied_count_.fetch_add(1, std::memory_order_relaxed);
                PC_LOG_INFO("[WD-SOCKET-UDP] Late proxied decision rejected: PID={} "
                            "port={} endpoint={}; datagram already released direct",
                            pid, port, endpoint_id);
            }
            return 0;
        }

        if (decision == udp_slot_state::proxied && result.generation > 1) {
            session_table_.invalidate_gen(port, result.generation - 1);
        }
        if (result.old_proxied) retire(*result.old_proxied, port);
        return result.generation;
    }

    void on_close(const WINDIVERT_ADDRESS& address, uint16_t port,
                  uint32_t pid, uint64_t endpoint_id) {
        close_count_.fetch_add(1, std::memory_order_relaxed);
        const auto result = parker_
            ? parker_->close(port, pid, endpoint_id, address.Timestamp)
            : tracker_.on_close(port, pid, endpoint_id, address.Timestamp);
        if (result.close_while_pending) {
            close_while_pending_count_.fetch_add(1, std::memory_order_relaxed);
        }
        if (result.old) retire(*result.old, port);
    }

public:
    void on_socket_event(const WINDIVERT_ADDRESS& address) {
        const auto port = static_cast<uint16_t>(address.Socket.LocalPort);
        const auto pid = address.Socket.ProcessId;
        const auto endpoint_id = static_cast<uint64_t>(address.Socket.EndpointId);

        if (address.Event == WINDIVERT_EVENT_SOCKET_CLOSE) {
            on_close(address, port, pid, endpoint_id);
            return;
        }
        if (address.Event != WINDIVERT_EVENT_SOCKET_BIND &&
            address.Event != WINDIVERT_EVENT_SOCKET_CONNECT) {
            return;
        }

        const bool is_connect = address.Event == WINDIVERT_EVENT_SOCKET_CONNECT;
        const bool new_bind = !is_connect;
        event_count_.fetch_add(1, std::memory_order_relaxed);
        if (pid == 4 && is_connect) {
            pid4_connect_count_.fetch_add(1, std::memory_order_relaxed);
            const auto state = tracker_.state(port);
            if (state == udp_slot_state::proxied || state == udp_slot_state::direct) {
                if (auto current = tracker_.get(port); current && current->pid != 4) {
                    pid4_echo_count_.fetch_add(1, std::memory_order_relaxed);
                }
            }
            return;
        }

        UdpTrackerEntry tracked{};
        tracked.pid = pid;
        tracked.endpoint_id = endpoint_id;

        if (pid == 4) {
            direct_count_.fetch_add(1, std::memory_order_relaxed);
            publish(port, pid, endpoint_id, udp_slot_state::direct,
                    tracked, address.Timestamp, new_bind);
            return;
        }
        if (pid == self_pid_) {
            self_direct_count_.fetch_add(1, std::memory_order_relaxed);
            direct_count_.fetch_add(1, std::memory_order_relaxed);
            publish(port, pid, endpoint_id, udp_slot_state::direct,
                    tracked, address.Timestamp, new_bind);
            return;
        }

        if (resolve_unknown_pid_ && !resolve_unknown_pid_(pid)) {
            direct_count_.fetch_add(1, std::memory_order_relaxed);
            publish(port, pid, endpoint_id, udp_slot_state::direct,
                    tracked, address.Timestamp, new_bind);
            return;
        }
        if (!rules_.should_proxy_protocol(tree_, pid, "udp")) {
            direct_count_.fetch_add(1, std::memory_order_relaxed);
            publish(port, pid, endpoint_id, udp_slot_state::direct,
                    tracked, address.Timestamp, new_bind);
            return;
        }

        const auto index = tree_.find_by_pid(pid);
        if (index == INVALID_IDX) {
            direct_count_.fetch_add(1, std::memory_order_relaxed);
            publish(port, pid, endpoint_id, udp_slot_state::direct,
                    tracked, address.Timestamp, new_bind);
            return;
        }
        const auto& entry = tree_.at(index);

        if (is_connect) {
            if (!address.IPv6) {
                const auto destination = address.Socket.RemoteAddr[0];
                const auto reason = rules_.ip_exclude_reason(tree_, pid, destination);
                if (reason != IpExcludeReason::none) {
                    direct_count_.fetch_add(1, std::memory_order_relaxed);
                    publish(port, pid, endpoint_id, udp_slot_state::direct,
                            tracked, address.Timestamp, new_bind);
                    PC_LOG_DEBUG("[WD-SOCKET-UDP] Direct PID={} port={} -> {}:{} reason={}",
                                 pid, port, CidrRange::uint_to_ip(destination),
                                 static_cast<uint16_t>(address.Socket.RemotePort),
                                 ip_exclude_reason_name(reason));
                    return;
                }
            }
            if (tracker_.state(port) == udp_slot_state::proxied) {
                if (auto current = tracker_.get(port);
                    current && current->pid == pid &&
                    UdpPortTracker::endpoint_matches(current->endpoint_id, endpoint_id)) {
                    return;
                }
            }
        }

        tracked.group_id = entry.group_id;
        tracked.policy_id = rules_.policy_id_for(tree_, pid);
        const auto generation = publish(port, pid, endpoint_id, udp_slot_state::proxied,
                                        tracked, address.Timestamp, new_bind);
        if (generation == 0) return;

        match_count_.fetch_add(1, std::memory_order_relaxed);
        PC_LOG_DEBUG("[WD-SOCKET-UDP] Match PID={} port={} endpoint={} gen={} event={} group={} policy={}",
                     pid, port, endpoint_id, generation,
                     is_connect ? "CONNECT" : "BIND",
                     tracked.group_id, tracked.policy_id);
    }
};

} // namespace clew
