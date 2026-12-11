#pragma once

#define ASIO_STANDALONE
#include <asio.hpp>
#include <asio/use_awaitable.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windivert.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>

#include "core/log.hpp"
#include "udp/socks5_udp_codec.hpp"
#include "udp/socks5_udp_manager.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_session_table.hpp"

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

namespace clew {

class UdpRelay {
public:
    UdpRelay(asio::io_context& ioc,
             UdpPortTracker& port_tracker,
             UdpSessionTable& session_table,
             Socks5UdpManager& socks5_mgr,
             HANDLE wd_handle,
             uint16_t relay_port)
        : impl_(std::make_shared<Impl>(
              ioc, port_tracker, session_table, socks5_mgr, wd_handle, relay_port)) {
        std::weak_ptr<Impl> weak = impl_;
        socks5_mgr.set_on_downstream(
            [weak](const UdpSessionIdentity& identity, const uint8_t* data, size_t size) {
                auto impl = weak.lock();
                if (!impl) return;
                handle_downstream(*impl, identity, data, size);
            });
        socks5_mgr.set_on_session_closed(
            [weak](const UdpSessionIdentity& identity) {
                auto impl = weak.lock();
                if (!impl) return;
                impl->session_table.remove_if_identity(
                    identity.app_port, identity.pid,
                    identity.endpoint_id, identity.bind_gen);
            });
    }

    ~UdpRelay() { stop(); }

    bool start() {
        try {
            impl_->socket.open(asio::ip::udp::v4());
            impl_->socket.bind(asio::ip::udp::endpoint(
                asio::ip::address_v4::any(), impl_->relay_port));
            BOOL disabled = FALSE;
            DWORD returned = 0;
            (void)::WSAIoctl(impl_->socket.native_handle(), SIO_UDP_CONNRESET,
                             &disabled, sizeof(disabled), nullptr, 0,
                             &returned, nullptr, nullptr);
            impl_->running.store(true, std::memory_order_release);
            asio::co_spawn(impl_->strand, upstream_loop(impl_), asio::detached);
            PC_LOG_INFO("[UDP-RELAY] Listening on port {}", impl_->relay_port);
            return true;
        } catch (const std::exception& e) {
            PC_LOG_ERROR("[UDP-RELAY] Start failed: {}", e.what());
            return false;
        }
    }

    void stop() {
        if (impl_->stopped.exchange(true)) return;
        impl_->running.store(false, std::memory_order_release);
        impl_->socks5_mgr.set_on_downstream(nullptr);
        impl_->socks5_mgr.set_on_session_closed(nullptr);
        auto impl = impl_;
        asio::dispatch(impl->strand, [impl] {
            asio::error_code ec;
            impl->socket.close(ec);
        });
        PC_LOG_INFO("[UDP-RELAY] Stopped (up={}, down={}, injected={})",
                    impl_->upstream_count.load(), impl_->downstream_count.load(),
                    impl_->injected_count.load());
    }

    uint64_t upstream_count() const { return impl_->upstream_count; }
    uint64_t downstream_count() const { return impl_->downstream_count; }
    uint64_t injected_count() const { return impl_->injected_count; }

private:
    struct Impl {
        Impl(asio::io_context& ioc,
             UdpPortTracker& tracker,
             UdpSessionTable& table,
             Socks5UdpManager& manager,
             HANDLE handle,
             uint16_t port)
            : port_tracker(tracker)
            , session_table(table)
            , socks5_mgr(manager)
            , wd_handle(handle)
            , relay_port(port)
            , strand(asio::make_strand(ioc))
            , socket(strand) {}

        UdpPortTracker& port_tracker;
        UdpSessionTable& session_table;
        Socks5UdpManager& socks5_mgr;
        HANDLE wd_handle;
        uint16_t relay_port;
        asio::strand<asio::io_context::executor_type> strand;
        asio::ip::udp::socket socket;
        std::atomic<bool> stopped{false};
        std::atomic<bool> running{false};
        std::atomic<uint64_t> upstream_count{0};
        std::atomic<uint64_t> downstream_count{0};
        std::atomic<uint64_t> injected_count{0};
    };

    static asio::awaitable<void> upstream_loop(std::shared_ptr<Impl> impl) {
        uint8_t buffer[65536];
        asio::ip::udp::endpoint sender;
        while (impl->running.load(std::memory_order_acquire)) {
            auto [ec, size] = co_await impl->socket.async_receive_from(
                asio::buffer(buffer), sender, asio::as_tuple(asio::use_awaitable));
            if (ec) {
                if (ec == asio::error::connection_reset ||
                    ec == asio::error::connection_refused) {
                    continue;
                }
                if (impl->running.load(std::memory_order_acquire)) {
                    PC_LOG_DEBUG("[UDP-RELAY] upstream recv error: {}", ec.message());
                }
                break;
            }

            const auto app_port = sender.port();
            auto session = impl->session_table.lookup(app_port);
            if (!session) continue;
            auto socks5 = impl->socks5_mgr.get_or_create(
                app_port, session->group_id, session->pid,
                session->endpoint_id, session->bind_gen);
            if (!socks5) continue;

            const auto destination_port = ntohs(session->orig_dst_port);
            auto frame = socks5_udp::encode(
                session->orig_dst_addr, destination_port, buffer, size);
            const bool accepted = socks5->enqueue_packet(std::move(frame));
            if (accepted) impl->upstream_count.fetch_add(1, std::memory_order_relaxed);
            PC_LOG_DEBUG("[UDP-RELAY] UP app_port={} dst_port={} bytes={} accepted={}",
                         app_port, destination_port, size, accepted);
        }
    }

    static void handle_downstream(Impl& impl,
                                  const UdpSessionIdentity& identity,
                                  const uint8_t* data, size_t size) {
        if (!impl.running.load(std::memory_order_acquire) ||
            impl.port_tracker.state(identity.app_port) != udp_slot_state::proxied ||
            !impl.socks5_mgr.is_current(identity)) {
            return;
        }
        auto session = impl.session_table.lookup(identity.app_port);
        auto tracked = impl.port_tracker.get(identity.app_port);
        if (!session || !tracked ||
            session->bind_gen != identity.bind_gen ||
            session->pid != identity.pid ||
            tracked->bind_gen != identity.bind_gen ||
            tracked->pid != identity.pid ||
            !UdpPortTracker::endpoint_matches(tracked->endpoint_id, identity.endpoint_id)) {
            return;
        }

        auto frame = socks5_udp::decode(data, size);
        if (!frame) {
            PC_LOG_DEBUG("[UDP-RELAY] Bad SOCKS5 frame ({} bytes) port={}",
                         size, identity.app_port);
            return;
        }
        impl.downstream_count.fetch_add(1, std::memory_order_relaxed);
        PC_LOG_DEBUG("[UDP-RELAY] DOWN port={} bytes={}",
                     identity.app_port, frame->data_len);
        inject_reply(impl, *session, frame->data, frame->data_len);
    }

    static void inject_reply(Impl& impl, const UdpSession& session,
                             const uint8_t* payload, size_t payload_len) {
        if (impl.wd_handle == INVALID_HANDLE_VALUE || payload_len > 65535 - 28) return;
        const size_t packet_size = 20 + 8 + payload_len;
        uint8_t packet[65535];
        std::memset(packet, 0, 28);
        auto* ip = reinterpret_cast<WINDIVERT_IPHDR*>(packet);
        ip->Version = 4;
        ip->HdrLength = 5;
        ip->Length = htons(static_cast<uint16_t>(packet_size));
        ip->Id = htons(static_cast<uint16_t>(GetTickCount() & 0xFFFF));
        ip->TTL = 64;
        ip->Protocol = 17;
        ip->SrcAddr = session.orig_dst_addr;
        ip->DstAddr = session.app_src_addr;

        auto* udp = reinterpret_cast<WINDIVERT_UDPHDR*>(packet + 20);
        udp->SrcPort = session.orig_dst_port;
        udp->DstPort = htons(session.app_src_port);
        udp->Length = htons(static_cast<uint16_t>(8 + payload_len));
        std::memcpy(packet + 28, payload, payload_len);

        WINDIVERT_ADDRESS address{};
        address.Outbound = FALSE;
        address.Network.IfIdx = session.ifidx;
        address.Network.SubIfIdx = session.subifidx;
        WinDivertHelperCalcChecksums(
            packet, static_cast<UINT>(packet_size), &address, 0);

        UINT sent = 0;
        if (WinDivertSend(impl.wd_handle, packet,
                          static_cast<UINT>(packet_size), &sent, &address)) {
            impl.injected_count.fetch_add(1, std::memory_order_relaxed);
        } else {
            PC_LOG_WARN("[UDP-RELAY] Inject failed: {}", GetLastError());
        }
    }

    std::shared_ptr<Impl> impl_;
};

} // namespace clew
