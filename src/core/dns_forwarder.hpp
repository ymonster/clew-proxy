#pragma once

#define ASIO_STANDALONE
#include <asio.hpp>
#include <asio/use_awaitable.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/log.hpp"
#include "udp/socks5_udp_codec.hpp"
#include "udp/socks5_udp_session.hpp"

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

namespace clew {

class dns_forwarder : public std::enable_shared_from_this<dns_forwarder> {
public:
    dns_forwarder(asio::io_context& ioc,
                  const std::string& listen_ip, uint16_t listen_port,
                  const std::string& proxy_host, uint16_t proxy_port,
                  const std::string& dns_server = "8.8.8.8", uint16_t dns_port = 53)
        : ioc_(ioc)
        , listen_ep_(asio::ip::make_address(listen_ip), listen_port)
        , proxy_host_(proxy_host)
        , proxy_port_(proxy_port)
        , dns_port_(dns_port)
        , strand_(asio::make_strand(ioc))
        , listen_sock_(strand_) {
        const auto address = asio::ip::make_address_v4(dns_server);
        dns_ip_net_ = htonl(address.to_uint());
    }

    ~dns_forwarder() = default;

    dns_forwarder(const dns_forwarder&) = delete;
    dns_forwarder& operator=(const dns_forwarder&) = delete;

    bool start() {
        if (running_.load(std::memory_order_acquire)) return true;
        try {
            listen_sock_.open(asio::ip::udp::v4());
            listen_sock_.bind(listen_ep_);
            bound_ep_ = listen_sock_.local_endpoint();
            BOOL disabled = FALSE;
            DWORD returned = 0;
            (void)::WSAIoctl(listen_sock_.native_handle(), SIO_UDP_CONNRESET,
                             &disabled, sizeof(disabled), nullptr, 0,
                             &returned, nullptr, nullptr);
            running_.store(true, std::memory_order_release);
            asio::co_spawn(strand_,
                [self = shared_from_this()]() -> asio::awaitable<void> {
                    co_await self->query_loop();
                }, asio::detached);
            PC_LOG_INFO("[DNS-FWD] Listening on {}:{} -> SOCKS5 {}:{} (upstream deferred)",
                        bound_ep_.address().to_string(), bound_ep_.port(),
                        proxy_host_, proxy_port_);
            return true;
        } catch (const std::exception& e) {
            asio::error_code ec;
            listen_sock_.close(ec);
            PC_LOG_ERROR("[DNS-FWD] Start failed: {}", e.what());
            return false;
        }
    }

    bool reconfigure(const std::string& proxy_host, uint16_t proxy_port,
                     const std::string& dns_server, uint16_t dns_port) {
        asio::error_code ec;
        const auto address = asio::ip::make_address_v4(dns_server, ec);
        if (ec) {
            PC_LOG_WARN("[DNS-FWD] Reject invalid upstream DNS address '{}'", dns_server);
            return false;
        }
        const auto dns_ip_net = htonl(address.to_uint());
        asio::dispatch(strand_,
            [self = shared_from_this(), proxy_host, proxy_port, dns_ip_net, dns_port]() {
                self->proxy_host_ = proxy_host;
                self->proxy_port_ = proxy_port;
                self->dns_port_ = dns_port;
                self->dns_ip_net_ = dns_ip_net;
                self->active_session_id_ = 0;
                self->active_handshake_succeeded_ = false;
                self->connecting_ = false;
                if (self->socks5_session_) {
                    self->socks5_session_->request_close();
                    self->socks5_session_.reset();
                }
                self->pending_.clear();
                self->responses_.clear();
                self->next_connect_ = {};
                self->reconnect_backoff_ = std::chrono::milliseconds(50);
            });
        return true;
    }

    asio::ip::udp::endpoint local_endpoint() const { return bound_ep_; }

    void set_io_running(bool running) { io_running_hint_.store(running, std::memory_order_release); }

    void stop() {
        if (!running_.exchange(false, std::memory_order_acq_rel)) return;
        auto completion = std::make_shared<StopCompletion>();
        const bool wait_for_close =
            (io_running_hint_.load(std::memory_order_acquire) ||
             io_active_.load(std::memory_order_acquire)) &&
            !ioc_.stopped() && !strand_.running_in_this_thread();
        asio::dispatch(strand_, [self = shared_from_this(), completion]() {
            self->close_in_strand();
            std::lock_guard lock(completion->mutex);
            completion->done = true;
            completion->condition.notify_one();
        });
        if (wait_for_close) {
            std::unique_lock lock(completion->mutex);
            if (!completion->condition.wait_for(
                    lock, std::chrono::seconds(2), [&] { return completion->done; })) {
                PC_LOG_WARN("[DNS-FWD] Timed out waiting for listener close");
            }
        }
        PC_LOG_INFO("[DNS-FWD] Stopped (queries={}, responses={})",
                    query_count_.load(), response_count_.load());
    }

private:
    struct StopCompletion {
        std::mutex mutex;
        std::condition_variable condition;
        bool done{false};
    };

    struct PendingQuery {
        asio::ip::udp::endpoint client;
        uint16_t original_id;
        std::chrono::steady_clock::time_point sent_at;
    };

    struct Response {
        asio::ip::udp::endpoint client;
        std::vector<uint8_t> bytes;
    };

    static constexpr size_t kMaxPending = 4096;
    static constexpr size_t kMaxResponseQueue = 2048;

    asio::io_context& ioc_;
    asio::ip::udp::endpoint listen_ep_;
    asio::ip::udp::endpoint bound_ep_;
    std::string proxy_host_;
    uint16_t proxy_port_;
    uint16_t dns_port_;
    uint32_t dns_ip_net_{0};

    asio::strand<asio::io_context::executor_type> strand_;
    asio::ip::udp::socket listen_sock_;
    std::shared_ptr<Socks5UdpSession> socks5_session_;
    uint64_t active_session_id_{0};
    bool active_handshake_succeeded_{false};
    bool connecting_{false};
    std::chrono::milliseconds reconnect_backoff_{50};
    std::chrono::steady_clock::time_point next_connect_{};

    std::unordered_map<uint16_t, PendingQuery> pending_;
    uint16_t next_upstream_id_{0};
    std::deque<Response> responses_;
    bool response_pump_running_{false};

    std::atomic<bool> running_{false};
    std::atomic<bool> io_active_{false};
    std::atomic<bool> io_running_hint_{false};
    std::atomic<uint64_t> query_count_{0};
    std::atomic<uint64_t> response_count_{0};

    static std::string parse_dns_qname(const uint8_t* buffer, size_t size) {
        std::string name;
        if (size <= 12) return name;
        size_t position = 12;
        while (position < size && buffer[position] != 0) {
            const uint8_t length = buffer[position++];
            if (position + length > size) break;
            if (!name.empty()) name += '.';
            name.append(reinterpret_cast<const char*>(buffer + position), length);
            position += length;
        }
        return name;
    }

    void close_in_strand() {
        asio::error_code ec;
        listen_sock_.close(ec);
        active_session_id_ = 0;
        active_handshake_succeeded_ = false;
        connecting_ = false;
        if (socks5_session_) socks5_session_->request_close();
        pending_.clear();
        responses_.clear();
    }

    asio::awaitable<void> query_loop() {
        io_active_.store(true, std::memory_order_release);
        uint8_t buffer[4096];
        asio::ip::udp::endpoint client;
        while (running_.load(std::memory_order_acquire)) {
            auto [ec, size] = co_await listen_sock_.async_receive_from(
                asio::buffer(buffer), client,
                asio::as_tuple(asio::use_awaitable));
            if (ec) {
                if (ec == asio::error::connection_reset ||
                    ec == asio::error::connection_refused) {
                    continue;
                }
                if (running_.load(std::memory_order_acquire)) {
                    PC_LOG_DEBUG("[DNS-FWD] listen recv error: {}", ec.message());
                }
                break;
            }
            if (size >= 12) handle_query(client, buffer, size);
        }
        io_active_.store(false, std::memory_order_release);
    }

    void handle_query(const asio::ip::udp::endpoint& client,
                      const uint8_t* data, size_t size) {
        cleanup_expired();
        if (pending_.size() >= kMaxPending) return;

        uint16_t upstream_id = 0;
        bool found = false;
        for (size_t attempt = 0; attempt <= 65535; ++attempt) {
            upstream_id = next_upstream_id_++;
            if (!pending_.contains(upstream_id)) {
                found = true;
                break;
            }
        }
        if (!found) return;

        std::vector<uint8_t> query(data, data + size);
        const auto original_id = static_cast<uint16_t>(
            (static_cast<uint16_t>(query[0]) << 8) | query[1]);
        query[0] = static_cast<uint8_t>(upstream_id >> 8);
        query[1] = static_cast<uint8_t>(upstream_id & 0xff);
        pending_.emplace(upstream_id, PendingQuery{
            client, original_id, std::chrono::steady_clock::now()});

        PC_LOG_DEBUG("[DNS-FWD] Q tx={:#06x} upstream={:#06x} {} from {}:{}",
                     original_id, upstream_id, parse_dns_qname(data, size),
                     client.address().to_string(), client.port());

        auto session = ensure_session();
        if (!session) {
            pending_.erase(upstream_id);
            return;
        }
        auto frame = socks5_udp::encode(dns_ip_net_, dns_port_, query.data(), query.size());
        if (!session->enqueue_packet(std::move(frame))) {
            pending_.erase(upstream_id);
            return;
        }
        query_count_.fetch_add(1, std::memory_order_relaxed);
    }

    std::shared_ptr<Socks5UdpSession> ensure_session() {
        if (socks5_session_ && !socks5_session_->is_closing()) return socks5_session_;
        if (socks5_session_) {
            socks5_session_->request_close();
            socks5_session_.reset();
        }
        const auto now = std::chrono::steady_clock::now();
        if (connecting_ || now < next_connect_) return nullptr;
        connecting_ = true;
        active_handshake_succeeded_ = false;

        std::weak_ptr<dns_forwarder> weak = shared_from_this();
        Socks5UdpSession::Callbacks callbacks;
        callbacks.on_handshake_done = [weak](uint64_t session_id, bool success) {
            auto self = weak.lock();
            if (!self) return;
            asio::post(self->strand_, [self, session_id, success]() {
                if (session_id != self->active_session_id_) return;
                self->connecting_ = false;
                self->active_handshake_succeeded_ = success;
                if (success) {
                    self->reconnect_backoff_ = std::chrono::milliseconds(50);
                    self->next_connect_ = {};
                } else {
                    self->next_connect_ = std::chrono::steady_clock::now() + self->reconnect_backoff_;
                    self->reconnect_backoff_ = (std::min)(
                        self->reconnect_backoff_ * 2, std::chrono::milliseconds(1000));
                }
            });
        };
        callbacks.on_downstream = [weak](
            const UdpSessionIdentity& identity, const uint8_t* data, size_t size) {
            auto self = weak.lock();
            if (!self) return;
            std::vector<uint8_t> packet(data, data + size);
            asio::post(self->strand_, [self, session_id = identity.session_id,
                                       packet = std::move(packet)]() {
                self->handle_response(session_id, packet);
            });
        };
        callbacks.on_closed = [weak](uint64_t session_id) {
            auto self = weak.lock();
            if (!self) return;
            asio::post(self->strand_, [self, session_id]() {
                if (session_id != self->active_session_id_) return;
                if (self->socks5_session_ && self->socks5_session_->id() == session_id) {
                    self->socks5_session_.reset();
                }
                self->active_session_id_ = 0;
                self->connecting_ = false;
                if (self->active_handshake_succeeded_) self->next_connect_ = {};
                self->active_handshake_succeeded_ = false;
            });
        };

        socks5_session_ = std::make_shared<Socks5UdpSession>(
            ioc_, proxy_host_, proxy_port_, std::move(callbacks));
        active_session_id_ = socks5_session_->id();
        socks5_session_->start();
        return socks5_session_;
    }

    void cleanup_expired() {
        const auto now = std::chrono::steady_clock::now();
        std::erase_if(pending_, [now](const auto& item) {
            return now - item.second.sent_at > std::chrono::seconds(10);
        });
    }

    void handle_response(uint64_t session_id, const std::vector<uint8_t>& packet) {
        if (!running_.load(std::memory_order_acquire) ||
            session_id != active_session_id_) {
            return;
        }
        auto frame = socks5_udp::decode(packet.data(), packet.size());
        if (!frame || frame->data_len < 12 ||
            frame->addr_net != dns_ip_net_ || frame->port_host != dns_port_) {
            return;
        }

        const auto upstream_id = static_cast<uint16_t>(
            (static_cast<uint16_t>(frame->data[0]) << 8) | frame->data[1]);
        auto pending = pending_.find(upstream_id);
        if (pending == pending_.end()) return;
        if (responses_.size() >= kMaxResponseQueue) {
            pending_.erase(pending);
            return;
        }

        Response response;
        response.client = pending->second.client;
        response.bytes.assign(frame->data, frame->data + frame->data_len);
        response.bytes[0] = static_cast<uint8_t>(pending->second.original_id >> 8);
        response.bytes[1] = static_cast<uint8_t>(pending->second.original_id & 0xff);
        pending_.erase(pending);
        responses_.push_back(std::move(response));
        start_response_pump();
    }

    void start_response_pump() {
        if (response_pump_running_ || responses_.empty()) return;
        response_pump_running_ = true;
        asio::co_spawn(strand_,
            [self = shared_from_this()]() -> asio::awaitable<void> {
                co_await self->response_pump();
            }, asio::detached);
    }

    asio::awaitable<void> response_pump() {
        while (running_.load(std::memory_order_acquire) && !responses_.empty()) {
            auto response = std::move(responses_.front());
            responses_.pop_front();
            auto [ec, size] = co_await listen_sock_.async_send_to(
                asio::buffer(response.bytes), response.client,
                asio::as_tuple(asio::use_awaitable));
            (void)size;
            if (!ec) {
                response_count_.fetch_add(1, std::memory_order_relaxed);
            } else if (running_.load(std::memory_order_acquire)) {
                PC_LOG_DEBUG("[DNS-FWD] response send failed: {}", ec.message());
            }
        }
        response_pump_running_ = false;
        if (running_.load(std::memory_order_acquire) && !responses_.empty()) {
            start_response_pump();
        }
    }
};

} // namespace clew
