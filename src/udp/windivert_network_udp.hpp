#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windivert.h>

#include <atomic>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

#include "core/log.hpp"
#include "rules/policy_table.hpp"
#include "udp/udp_packet_parker.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_session_table.hpp"

namespace clew {

class windivert_network_udp {
public:
    using raw_sender = std::function<bool(uint8_t*, UINT, WINDIVERT_ADDRESS*)>;

    windivert_network_udp(UdpPortTracker& tracker, uint16_t relay_port,
                          UdpSessionTable& session_table,
                          const PolicyPublisher& policies,
                          UdpPacketParker* parker = nullptr,
                          raw_sender send = {})
        : tracker_(tracker)
        , relay_port_(relay_port)
        , session_table_(session_table)
        , policies_(policies)
        , parker_(parker)
        , raw_sender_(std::move(send))
        , parked_policies_(policies_) {}

    ~windivert_network_udp() { close(); }

    // Keep DHCPv4 on the interface Windows selected. Even direct passthrough
    // reinjects outbound packets, which can break discovery before a lease exists.
    static constexpr const char* capture_filter =
        "ip and udp and outbound and !loopback "
        "and (udp.SrcPort != 68 or udp.DstPort != 67)";

    bool open() {
        handle_ = WinDivertOpen(capture_filter, WINDIVERT_LAYER_NETWORK, 0, 0);
        if (handle_ == INVALID_HANDLE_VALUE) {
            PC_LOG_ERROR("[WD-NET-UDP] Open failed: {}", GetLastError());
            return false;
        }

        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_TIME, 2000);
        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_SIZE, 16 * 1024 * 1024);
        PC_LOG_INFO("[WD-NET-UDP] Opened (filter: {})", capture_filter);
        return true;
    }

    void start_parker() {
        if (!parker_) return;
        parker_->start([this](uint8_t* packet, UINT length,
                              WINDIVERT_ADDRESS* address, udp_slot_state decision,
                              const UdpTrackerEntry& tracked) {
            return forward_decided(packet, length, address, decision, tracked,
                                   parked_policies_);
        });
    }

    void start(int num_workers = 2) {
        running_.store(true, std::memory_order_release);
        recv_stopped_ = false;
        for (int i = 0; i < num_workers; ++i) {
            workers_.emplace_back([this](std::stop_token token) { worker_loop(token); });
        }
        PC_LOG_INFO("[WD-NET-UDP] {} workers started", num_workers);
    }

    void stop_recv() {
        if (recv_stopped_.exchange(true)) return;
        running_.store(false, std::memory_order_release);
        for (auto& worker : workers_) worker.request_stop();
        if (handle_ != INVALID_HANDLE_VALUE) {
            if (!WinDivertShutdown(handle_, WINDIVERT_SHUTDOWN_RECV)) {
                const auto error = GetLastError();
                if (error != ERROR_INVALID_HANDLE && error != ERROR_NO_DATA) {
                    PC_LOG_DEBUG("[WD-NET-UDP] Shutdown recv failed: {}", error);
                }
            }
        }
        workers_.clear();
        PC_LOG_DEBUG("[WD-NET-UDP] Receive workers stopped");
    }

    void close() {
        stop_recv();
        if (parker_) parker_->stop();
        if (closed_.exchange(true)) return;
        if (handle_ != INVALID_HANDLE_VALUE) {
            WinDivertClose(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        PC_LOG_INFO("[WD-NET-UDP] Closed (reflected={}, passed={}, stale_drops={})",
                    reflect_count_.load(), pass_count_.load(), stale_drop_count_.load());
    }

    HANDLE handle() const { return handle_; }
    uint64_t reflect_count() const { return reflect_count_; }
    uint64_t pass_count() const { return pass_count_; }
    uint64_t direct_pass_count() const { return direct_pass_count_; }
    uint64_t abandoned_pass_count() const { return abandoned_pass_count_; }
    uint64_t stale_drop_count() const { return stale_drop_count_; }

    bool forward_decided(uint8_t* packet, UINT length,
                         WINDIVERT_ADDRESS* address, udp_slot_state decision,
                         const UdpTrackerEntry& tracked, PolicyReader& policies) {
        if (decision != udp_slot_state::proxied) return passthrough(packet, length, address);

        PWINDIVERT_IPHDR ip = nullptr;
        PWINDIVERT_UDPHDR udp = nullptr;
        WinDivertHelperParsePacket(
            packet, length, &ip, nullptr, nullptr, nullptr, nullptr,
            nullptr, &udp, nullptr, nullptr, nullptr, nullptr);
        if (!ip || !udp) return passthrough(packet, length, address);
        return forward_parsed(packet, length, address, ip, udp, tracked, policies);
    }

    void handle_datagram(uint8_t* packet, UINT length,
                         WINDIVERT_ADDRESS* address, PolicyReader& policies) {
        PWINDIVERT_IPHDR ip = nullptr;
        PWINDIVERT_UDPHDR udp = nullptr;
        WinDivertHelperParsePacket(
            packet, length, &ip, nullptr, nullptr, nullptr, nullptr,
            nullptr, &udp, nullptr, nullptr, nullptr, nullptr);
        if (!ip || !udp) {
            passthrough(packet, length, address);
            return;
        }

        const auto source_port = ntohs(udp->SrcPort);
        std::unique_lock<std::mutex> ordered;
        if (parker_) ordered = parker_->lock_port(source_port);
        for (;;) {
            const auto view = tracker_.load(source_port);
            switch (view.state()) {
            case udp_slot_state::proxied: {
                auto tracked = tracker_.get(source_port);
                if (!tracked) continue;
                if (parker_ && parker_->append_decided(source_port, udp_slot_state::proxied,
                                            *tracked, packet, length, *address)) {
                    return;
                }
                forward_parsed(packet, length, address, ip, udp, *tracked, policies);
                return;
            }
            case udp_slot_state::direct:
            case udp_slot_state::abandoned: {
                UdpTrackerEntry tracked{};
                if (view.state() == udp_slot_state::direct) {
                    auto current = tracker_.get(source_port);
                    if (!current) continue;
                    tracked = *current;
                }
                if (parker_ && parker_->append_decided(source_port, view.state(), tracked,
                                            packet, length, *address)) {
                    return;
                }
                if (view.state() == udp_slot_state::direct) {
                    direct_pass_count_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    abandoned_pass_count_.fetch_add(1, std::memory_order_relaxed);
                }
                passthrough(packet, length, address);
                return;
            }
            case udp_slot_state::pending: {
                if (!parker_) {
                    passthrough(packet, length, address);
                    return;
                }
                if (length > UdpPacketParker::MAX_PACKET) {
                    parker_->note_pending_oversize();
                    return;
                }
                const udp_parked_ref head{udp_word_idx(view.word), udp_word_gen(view.word)};
                parker_->append(head, packet, length, *address, source_port);
                return;
            }
            case udp_slot_state::empty:
                break;
            }

            if (!parker_) {
                passthrough(packet, length, address);
                return;
            }
            if (address->Timestamp < view.closed_ts) {
                stale_drop_count_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (length > UdpPacketParker::MAX_PACKET) {
                parker_->note_oversize_abandoned();
                if (tracker_.pin_abandoned(source_port, view.word, address->Timestamp)) {
                    passthrough(packet, length, address);
                    return;
                }
                continue;
            }

            const auto result = parker_->park_first(
                packet, length, *address, source_port, view.word);
            if (result == udp_park_result::parked) return;
            if (result == udp_park_result::cas_lost) continue;

            parker_->note_pool_exhausted();
            if (tracker_.pin_abandoned(source_port, view.word, address->Timestamp)) {
                passthrough(packet, length, address);
                return;
            }
        }
    }

private:
    UdpPortTracker& tracker_;
    uint16_t relay_port_;
    UdpSessionTable& session_table_;
    const PolicyPublisher& policies_;
    UdpPacketParker* parker_;
    raw_sender raw_sender_;
    PolicyReader parked_policies_;

    HANDLE handle_{INVALID_HANDLE_VALUE};
    std::atomic<bool> closed_{false};
    std::atomic<bool> recv_stopped_{false};
    std::atomic<bool> running_{false};
    std::vector<std::jthread> workers_;
    std::atomic<uint64_t> reflect_count_{0};
    std::atomic<uint64_t> pass_count_{0};
    std::atomic<uint64_t> direct_pass_count_{0};
    std::atomic<uint64_t> abandoned_pass_count_{0};
    std::atomic<uint64_t> stale_drop_count_{0};

    bool send_raw(uint8_t* packet, UINT length, WINDIVERT_ADDRESS* address) {
        if (raw_sender_) return raw_sender_(packet, length, address);
        return WinDivertSend(handle_, packet, length, nullptr, address) != FALSE;
    }

    bool passthrough(uint8_t* packet, UINT length, WINDIVERT_ADDRESS* address) {
        if (!send_raw(packet, length, address)) {
            PC_LOG_WARN("[WD-NET-UDP] Direct send failed: {}", GetLastError());
            return false;
        }
        pass_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    bool forward_parsed(uint8_t* packet, UINT length,
                        WINDIVERT_ADDRESS* address, PWINDIVERT_IPHDR ip,
                        PWINDIVERT_UDPHDR udp, const UdpTrackerEntry& tracked,
                        PolicyReader& policies) {
        const auto source_port = ntohs(udp->SrcPort);
        const auto destination_ip = ntohl(ip->DstAddr);
        const auto exclude_reason = policies.evaluate(tracked.policy_id, destination_ip);
        if (exclude_reason != IpExcludeReason::none) {
            PC_LOG_DEBUG("[WD-NET-UDP] Direct PID={} port={} -> {}:{} reason={}",
                         tracked.pid, source_port,
                         CidrRange::uint_to_ip(destination_ip),
                         ntohs(udp->DstPort), ip_exclude_reason_name(exclude_reason));
            return passthrough(packet, length, address);
        }

        UdpSession session{};
        session.orig_dst_addr = ip->DstAddr;
        session.orig_dst_port = udp->DstPort;
        session.app_src_addr = ip->SrcAddr;
        session.app_src_port = source_port;
        session.pid = tracked.pid;
        session.group_id = tracked.group_id;
        session.ifidx = address->Network.IfIdx;
        session.subifidx = address->Network.SubIfIdx;
        session.endpoint_id = tracked.endpoint_id;
        session.bind_gen = tracked.bind_gen;
        if (!session_table_.upsert(source_port, session)) {
            stale_drop_count_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }

        const auto original_source = ip->SrcAddr;
        ip->SrcAddr = ip->DstAddr;
        ip->DstAddr = original_source;
        udp->DstPort = htons(relay_port_);
        address->Outbound = 0;
        WinDivertHelperCalcChecksums(packet, length, address, 0);

        if (!send_raw(packet, length, address)) {
            PC_LOG_WARN("[WD-NET-UDP] Reflect send failed: {}", GetLastError());
            return false;
        }
        reflect_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    void worker_loop(std::stop_token token) {
        uint8_t packet_buffer[65535];
        WINDIVERT_ADDRESS address;
        PolicyReader policies(policies_);

        while (!token.stop_requested() && running_.load(std::memory_order_acquire)) {
            UINT packet_length = sizeof(packet_buffer);
            if (!WinDivertRecv(handle_, packet_buffer, packet_length,
                               &packet_length, &address)) {
                const auto error = GetLastError();
                if (error == ERROR_NO_DATA || error == ERROR_INVALID_HANDLE ||
                    error == ERROR_OPERATION_ABORTED) {
                    break;
                }
                continue;
            }
            handle_datagram(packet_buffer, packet_length, &address, policies);
        }
    }
};

} // namespace clew
