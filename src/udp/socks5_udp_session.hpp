#pragma once

#define ASIO_STANDALONE
#include <asio.hpp>
#include <asio/use_awaitable.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/log.hpp"

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

namespace clew {

using asio::ip::tcp;
using asio::ip::udp;
using UdpClock = std::chrono::steady_clock;

struct UdpProxyGroupConfig {
    std::string host;
    uint16_t port{1080};
};

struct UdpSessionIdentity {
    uint16_t app_port{0};
    uint32_t pid{0};
    uint32_t group_id{0};
    uint64_t endpoint_id{0};
    uint64_t bind_gen{0};
    uint64_t session_id{0};
};

enum class UdpHandshakeOutcome : uint8_t {
    Success,
    ProxyFailure,
    SessionLocalFailure,
    LocalAbort,
};

enum class UdpCircuitState : uint8_t {
    Healthy,
    Degraded,
};

struct UdpManagerOptions {
    size_t max_concurrent_handshakes{64};
    size_t max_handshake_waiters{256};
    std::chrono::milliseconds handshake_timeout{std::chrono::seconds(5)};
    std::chrono::milliseconds failure_cooldown{std::chrono::milliseconds(250)};
    std::chrono::milliseconds cleanup_interval{std::chrono::seconds(5)};
    std::chrono::milliseconds dns_idle_timeout{std::chrono::seconds(10)};
    std::chrono::milliseconds idle_timeout{std::chrono::seconds(120)};
};

struct UdpGroupSnapshot {
    UdpCircuitState state{UdpCircuitState::Healthy};
    uint64_t circuit_epoch{1};
    size_t handshakes_in_flight{0};
    size_t handshake_waiters{0};
    uint32_t consecutive_failures{0};
    bool probe_in_flight{false};
};

using UdpDownstreamCallback = std::function<void(
    const UdpSessionIdentity&, const uint8_t*, size_t)>;
using UdpSessionClosedCallback = std::function<void(const UdpSessionIdentity&)>;

class Socks5UdpSession;
class UdpHandshakePermit;

struct ManagerSharedState : public std::enable_shared_from_this<ManagerSharedState> {
    struct Cooldown {
        uint32_t group_id;
        UdpClock::time_point until;
    };

    struct PortGeneration {
        uint16_t port;
        uint64_t generation;
        bool operator==(const PortGeneration&) const = default;
    };

    struct PortGenerationHash {
        size_t operator()(const PortGeneration& key) const {
            return (static_cast<size_t>(key.port) << 32) ^
                   static_cast<size_t>(key.generation ^ (key.generation >> 32));
        }
    };

    struct GroupRuntime {
        UdpProxyGroupConfig config;
        UdpCircuitState state{UdpCircuitState::Healthy};
        uint64_t circuit_epoch{1};
        size_t handshakes_in_flight{0};
        uint32_t consecutive_failures{0};
        bool probe_in_flight{false};
        uint64_t probe_epoch{0};
        UdpClock::time_point next_probe{};
        std::deque<std::weak_ptr<Socks5UdpSession>> waiters;
    };

    static constexpr size_t kMaxGlobalQueuedBytes = 16ULL * 1024 * 1024;

    mutable std::mutex mu;
    bool stopped{false};
    UdpManagerOptions options;
    std::unordered_map<uint32_t, GroupRuntime> groups;
    std::unordered_map<uint16_t, std::shared_ptr<Socks5UdpSession>> sessions;
    std::unordered_map<PortGeneration, Cooldown, PortGenerationHash> cooldowns;
    UdpDownstreamCallback on_downstream;
    UdpSessionClosedCallback on_closed;

    std::atomic<size_t> global_queued_bytes{0};
    std::atomic<uint64_t> next_session_id{0};
    std::atomic<uint64_t> circuit_drops{0};
    std::atomic<uint64_t> wait_queue_overflow_drops{0};
    std::atomic<uint64_t> per_port_cooldown_drops{0};
    std::atomic<uint64_t> stale_gen_upstream_drops{0};
    std::atomic<uint64_t> sessions_created{0};
    std::atomic<uint64_t> establish_succeeded{0};
    std::atomic<uint64_t> establish_failed{0};
    std::atomic<uint64_t> control_lost_count{0};
    std::atomic<uint64_t> dropped_queue_full{0};

    bool try_reserve_global_bytes(size_t bytes) {
        auto current = global_queued_bytes.load(std::memory_order_relaxed);
        for (;;) {
            if (bytes > kMaxGlobalQueuedBytes - current) return false;
            if (global_queued_bytes.compare_exchange_weak(
                    current, current + bytes,
                    std::memory_order_acq_rel, std::memory_order_relaxed)) {
                return true;
            }
        }
    }

    void release_global_bytes(size_t bytes) {
        if (bytes != 0) global_queued_bytes.fetch_sub(bytes, std::memory_order_acq_rel);
    }

    void on_handshake_complete(const UdpSessionIdentity& identity,
                               uint64_t launch_epoch, bool is_probe,
                               UdpHandshakeOutcome outcome);
    void release_handshake(uint32_t group_id, uint64_t launch_epoch, bool is_probe);
    void remove_if_id(const UdpSessionIdentity& identity);
};

class UdpHandshakePermit {
public:
    UdpHandshakePermit() = default;
    UdpHandshakePermit(std::shared_ptr<ManagerSharedState> state,
                       uint32_t group_id, uint64_t epoch, bool probe)
        : state_(std::move(state)), group_id_(group_id), epoch_(epoch), probe_(probe), active_(true) {}

    UdpHandshakePermit(const UdpHandshakePermit&) = delete;
    UdpHandshakePermit& operator=(const UdpHandshakePermit&) = delete;

    UdpHandshakePermit(UdpHandshakePermit&& other) noexcept
        : state_(std::move(other.state_))
        , group_id_(std::exchange(other.group_id_, 0))
        , epoch_(std::exchange(other.epoch_, 0))
        , probe_(std::exchange(other.probe_, false))
        , active_(std::exchange(other.active_, false)) {}

    UdpHandshakePermit& operator=(UdpHandshakePermit&& other) noexcept {
        if (this != &other) {
            reset();
            state_ = std::move(other.state_);
            group_id_ = std::exchange(other.group_id_, 0);
            epoch_ = std::exchange(other.epoch_, 0);
            probe_ = std::exchange(other.probe_, false);
            active_ = std::exchange(other.active_, false);
        }
        return *this;
    }

    ~UdpHandshakePermit() { reset(); }

    void reset() {
        if (!active_) return;
        active_ = false;
        if (state_) state_->release_handshake(group_id_, epoch_, probe_);
        state_.reset();
    }

    explicit operator bool() const { return active_; }

private:
    std::shared_ptr<ManagerSharedState> state_;
    uint32_t group_id_{0};
    uint64_t epoch_{0};
    bool probe_{false};
    bool active_{false};
};

struct UdpSessionBudget {
    explicit UdpSessionBudget(std::shared_ptr<ManagerSharedState> state)
        : manager_state(std::move(state)) {}

    std::shared_ptr<ManagerSharedState> manager_state;
    std::atomic<size_t> queued_bytes{0};
};

class Socks5UdpSession : public std::enable_shared_from_this<Socks5UdpSession> {
public:
    struct Callbacks {
        std::function<void(uint64_t, bool)> on_handshake_done;
        UdpDownstreamCallback on_downstream;
        std::function<void(uint64_t)> on_closed;
    };

    static constexpr size_t kMaxSessionQueuedBytes = 64ULL * 1024;

    enum class State : uint8_t {
        WaitingHandshakeSlot,
        Connecting,
        Ready,
        Closed,
    };

    Socks5UdpSession(asio::io_context& ioc,
                     std::shared_ptr<ManagerSharedState> manager_state,
                     UdpSessionIdentity identity,
                     UdpProxyGroupConfig proxy_config,
                     uint64_t launch_epoch, bool is_probe)
        : manager_state_(std::move(manager_state))
        , budget_(std::make_shared<UdpSessionBudget>(manager_state_))
        , identity_(identity)
        , proxy_config_(std::move(proxy_config))
        , launch_epoch_(launch_epoch)
        , is_probe_(is_probe)
        , managed_(true)
        , strand_(asio::make_strand(ioc))
        , resolver_(strand_)
        , tcp_control_(strand_)
        , udp_data_(strand_)
        , handshake_timer_(strand_)
        , rx_buf_(std::make_unique<uint8_t[]>(65536)) {}

    Socks5UdpSession(asio::io_context& ioc,
                     const std::string& proxy_host, uint16_t proxy_port,
                     Callbacks callbacks = {})
        : manager_state_(std::make_shared<ManagerSharedState>())
        , budget_(std::make_shared<UdpSessionBudget>(manager_state_))
        , identity_{.session_id = next_standalone_session_id()}
        , proxy_config_{proxy_host, proxy_port}
        , callbacks_(std::move(callbacks))
        , strand_(asio::make_strand(ioc))
        , resolver_(strand_)
        , tcp_control_(strand_)
        , udp_data_(strand_)
        , handshake_timer_(strand_)
        , rx_buf_(std::make_unique<uint8_t[]>(65536)) {}

    ~Socks5UdpSession() = default;

    Socks5UdpSession(const Socks5UdpSession&) = delete;
    Socks5UdpSession& operator=(const Socks5UdpSession&) = delete;

    void start() {
        if (started_.exchange(true, std::memory_order_acq_rel)) return;
        asio::dispatch(strand_, [self = shared_from_this()]() {
            if (!self->managed_) self->start_handshake_in_strand({});
        });
    }

    void grant_handshake(UdpHandshakePermit permit) {
        asio::dispatch(strand_,
            [self = shared_from_this(), permit = std::move(permit)]() mutable {
                self->start_handshake_in_strand(std::move(permit));
            });
    }

    void request_close() noexcept {
        if (closing_.exchange(true, std::memory_order_acq_rel)) return;
        asio::dispatch(strand_, [self = shared_from_this()]() {
            self->close_in_strand();
        });
    }

    bool enqueue_packet(std::vector<uint8_t> frame) {
        if (closing_.load(std::memory_order_acquire)) return false;
        const size_t bytes = frame.size();
        if (bytes == 0 || bytes > kMaxSessionQueuedBytes) {
            drop_queue_full();
            return false;
        }

        auto current = budget_->queued_bytes.load(std::memory_order_relaxed);
        for (;;) {
            if (bytes > kMaxSessionQueuedBytes - current) {
                drop_queue_full();
                return false;
            }
            if (budget_->queued_bytes.compare_exchange_weak(
                    current, current + bytes,
                    std::memory_order_acq_rel, std::memory_order_relaxed)) {
                break;
            }
        }
        if (!manager_state_->try_reserve_global_bytes(bytes)) {
            budget_->queued_bytes.fetch_sub(bytes, std::memory_order_acq_rel);
            drop_queue_full();
            return false;
        }

        last_active_.store(UdpClock::now(), std::memory_order_relaxed);
        QueuedPacket packet(std::move(frame), bytes, budget_);
        try {
            asio::dispatch(strand_,
                [self = shared_from_this(), packet = std::move(packet)]() mutable {
                    self->enqueue_in_strand(std::move(packet));
                });
            return true;
        } catch (...) {
            return false;
        }
    }

    uint64_t id() const { return identity_.session_id; }
    uint16_t app_port() const { return identity_.app_port; }
    uint32_t owner_pid() const { return identity_.pid; }
    uint32_t group_id() const { return identity_.group_id; }
    uint64_t endpoint_id() const { return identity_.endpoint_id; }
    uint64_t bind_gen() const { return identity_.bind_gen; }
    const UdpSessionIdentity& identity() const { return identity_; }
    bool is_alive() const { return !closing_.load(std::memory_order_acquire); }
    bool is_closing() const { return closing_.load(std::memory_order_acquire); }
    bool is_ready() const { return ready_.load(std::memory_order_acquire); }
    UdpClock::time_point last_active() const { return last_active_.load(); }
    size_t queued_bytes() const { return budget_->queued_bytes.load(); }
    uint64_t dropped_queue_full() const { return dropped_queue_full_.load(); }

    std::chrono::milliseconds idle_timeout() const {
        return dns_traffic_.load(std::memory_order_relaxed)
            ? manager_state_->options.dns_idle_timeout
            : manager_state_->options.idle_timeout;
    }

    udp::endpoint local_udp_endpoint() const { return local_udp_endpoint_; }

    const udp::endpoint& relay_endpoint() const { return relay_endpoint_; }

#ifdef CLEW_TEST_HOOKS
    using test_on_closed_wrapper =
        std::function<void(uint64_t, const std::function<void()>&)>;

    static void set_test_standalone_on_closed_wrapper(test_on_closed_wrapper wrapper) {
        std::lock_guard lock(test_close_hook_mutex());
        test_standalone_on_closed_wrapper() = std::move(wrapper);
    }
#endif

private:
    struct QueuedPacket {
        std::vector<uint8_t> frame;
        size_t reserved{0};
        std::shared_ptr<UdpSessionBudget> budget;

        QueuedPacket() = default;
        QueuedPacket(std::vector<uint8_t> data, size_t bytes,
                     std::shared_ptr<UdpSessionBudget> owner)
            : frame(std::move(data)), reserved(bytes), budget(std::move(owner)) {}

        QueuedPacket(const QueuedPacket&) = delete;
        QueuedPacket& operator=(const QueuedPacket&) = delete;

        QueuedPacket(QueuedPacket&& other) noexcept
            : frame(std::move(other.frame))
            , reserved(std::exchange(other.reserved, 0))
            , budget(std::move(other.budget)) {}

        QueuedPacket& operator=(QueuedPacket&& other) noexcept {
            if (this != &other) {
                release();
                frame = std::move(other.frame);
                reserved = std::exchange(other.reserved, 0);
                budget = std::move(other.budget);
            }
            return *this;
        }

        ~QueuedPacket() { release(); }

        void release() {
            if (reserved == 0) return;
            budget->queued_bytes.fetch_sub(reserved, std::memory_order_acq_rel);
            budget->manager_state->release_global_bytes(reserved);
            reserved = 0;
        }
    };

    static uint64_t next_standalone_session_id() noexcept {
        static std::atomic<uint64_t> next_id{0};
        return next_id.fetch_add(1, std::memory_order_relaxed) + 1;
    }

#ifdef CLEW_TEST_HOOKS
    static std::mutex& test_close_hook_mutex() {
        static std::mutex mu;
        return mu;
    }

    static test_on_closed_wrapper& test_standalone_on_closed_wrapper() {
        static test_on_closed_wrapper wrapper;
        return wrapper;
    }
#endif

    void drop_queue_full() {
        dropped_queue_full_.fetch_add(1, std::memory_order_relaxed);
        manager_state_->dropped_queue_full.fetch_add(1, std::memory_order_relaxed);
    }

    bool handshake_cancelled() const {
        return closing_.load(std::memory_order_acquire) || state_ != State::Connecting;
    }

    void start_handshake_in_strand(UdpHandshakePermit permit) {
        if (closing_.load(std::memory_order_acquire) || state_ == State::Closed) return;
        if (managed_) {
            if (state_ != State::WaitingHandshakeSlot || !permit) return;
            permit_ = std::move(permit);
            state_ = State::Connecting;
        } else if (state_ != State::WaitingHandshakeSlot) {
            return;
        } else {
            state_ = State::Connecting;
        }

        handshake_started_ = true;
        last_active_.store(UdpClock::now(), std::memory_order_relaxed);
        asio::co_spawn(strand_,
            [self = shared_from_this()]() -> asio::awaitable<void> {
                co_await self->establish_in_strand();
            }, asio::detached);
    }

    void finish_handshake(UdpHandshakeOutcome outcome) {
        if (handshake_reported_ || (!handshake_started_ && !permit_)) return;
        handshake_reported_ = true;
        if (managed_) {
            manager_state_->on_handshake_complete(
                identity_, launch_epoch_, is_probe_, outcome);
            permit_.reset();
        } else if (callbacks_.on_handshake_done) {
            callbacks_.on_handshake_done(identity_.session_id,
                                         outcome == UdpHandshakeOutcome::Success);
        }
    }

    void fail_handshake(UdpHandshakeOutcome outcome) {
        if (state_ == State::Closed) return;
        finish_handshake(outcome);
        close_in_strand();
    }

    void close_in_strand() {
        closing_.store(true, std::memory_order_release);
        ready_.store(false, std::memory_order_release);
        if (state_ == State::Closed) {
            pending_queue_.clear();
            permit_.reset();
            return;
        }
        state_ = State::Closed;

        asio::error_code ec;
        handshake_timer_.cancel(ec);
        resolver_.cancel();
        tcp_control_.close(ec);
        udp_data_.close(ec);
        pending_queue_.clear();
        finish_handshake(UdpHandshakeOutcome::LocalAbort);
        permit_.reset();

        if (managed_) {
            manager_state_->remove_if_id(identity_);
        } else if (callbacks_.on_closed) {
#ifdef CLEW_TEST_HOOKS
            test_on_closed_wrapper wrapper;
            {
                std::lock_guard lock(test_close_hook_mutex());
                wrapper = test_standalone_on_closed_wrapper();
            }
            if (wrapper) {
                wrapper(identity_.session_id,
                        [callback = callbacks_.on_closed,
                         session_id = identity_.session_id] { callback(session_id); });
            } else {
                callbacks_.on_closed(identity_.session_id);
            }
#else
            callbacks_.on_closed(identity_.session_id);
#endif
        }
    }

    void enqueue_in_strand(QueuedPacket&& packet) {
        if (state_ == State::Closed || closing_.load(std::memory_order_acquire)) return;
        if (!dns_traffic_.load(std::memory_order_relaxed) &&
            packet.frame.size() >= 10 && packet.frame[3] == 0x01) {
            const auto port = static_cast<uint16_t>(
                (static_cast<uint16_t>(packet.frame[8]) << 8) | packet.frame[9]);
            if (port == 53) dns_traffic_.store(true, std::memory_order_relaxed);
        }
        pending_queue_.push_back(std::move(packet));
        start_send_pump_if_needed();
    }

    void start_send_pump_if_needed() {
        if (state_ != State::Ready || send_pump_running_ || pending_queue_.empty()) return;
        send_pump_running_ = true;
        asio::co_spawn(strand_,
            [self = shared_from_this()]() -> asio::awaitable<void> {
                co_await self->send_pump_in_strand();
            }, asio::detached);
    }

    bool open_local_udp() {
        asio::error_code ec;
        udp_data_.open(udp::v4(), ec);
        if (!ec) {
            BOOL disabled = FALSE;
            DWORD returned = 0;
            (void)::WSAIoctl(udp_data_.native_handle(), SIO_UDP_CONNRESET,
                             &disabled, sizeof(disabled), nullptr, 0,
                             &returned, nullptr, nullptr);
            udp_data_.bind(udp::endpoint(udp::v4(), 0), ec);
        }
        if (ec) {
            PC_LOG_WARN("[SOCKS5-UDP] Local UDP open/bind failed: {}", ec.message());
            return false;
        }
        local_udp_endpoint_ = udp_data_.local_endpoint(ec);
        return !ec;
    }

    asio::awaitable<void> establish_in_strand() {
        handshake_timer_.expires_after(manager_state_->options.handshake_timeout);
        handshake_timer_.async_wait(asio::bind_executor(strand_,
            [self = shared_from_this()](const asio::error_code& ec) {
                if (ec || self->state_ != State::Connecting) return;
                self->fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            }));

        if (!open_local_udp()) {
            fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
            co_return;
        }

        std::vector<tcp::endpoint> endpoints;
        asio::error_code parse_ec;
        const auto literal = asio::ip::make_address(proxy_config_.host, parse_ec);
        if (!parse_ec) {
            endpoints.emplace_back(literal, proxy_config_.port);
        } else {
            auto [ec, results] = co_await resolver_.async_resolve(
                proxy_config_.host, std::to_string(proxy_config_.port),
                asio::as_tuple(asio::use_awaitable));
            if (handshake_cancelled()) co_return;
            if (ec || results.empty()) {
                fail_handshake(UdpHandshakeOutcome::ProxyFailure);
                co_return;
            }
            for (const auto& result : results) endpoints.push_back(result.endpoint());
            std::stable_partition(endpoints.begin(), endpoints.end(),
                [](const tcp::endpoint& endpoint) { return endpoint.protocol() == tcp::v4(); });
        }

        bool connected = false;
        bool local_open_failure = false;
        for (const auto& endpoint : endpoints) {
            if (handshake_cancelled()) co_return;
            asio::error_code ec;
            tcp_control_.close(ec);
            tcp_control_.open(endpoint.protocol(), ec);
            if (ec) {
                local_open_failure = true;
                continue;
            }
            auto [connect_ec] = co_await tcp_control_.async_connect(
                endpoint, asio::as_tuple(asio::use_awaitable));
            if (handshake_cancelled()) co_return;
            if (!connect_ec) {
                connected = true;
                break;
            }
        }
        if (!connected) {
            fail_handshake(local_open_failure
                ? UdpHandshakeOutcome::SessionLocalFailure
                : UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        asio::error_code option_ec;
        tcp_control_.set_option(tcp::no_delay(true), option_ec);
        tcp_control_.set_option(asio::socket_base::keep_alive(true), option_ec);

        static constexpr uint8_t auth_request[] = {0x05, 0x01, 0x00};
        auto [auth_write_ec, auth_write_size] = co_await asio::async_write(
            tcp_control_, asio::buffer(auth_request),
            asio::as_tuple(asio::use_awaitable));
        (void)auth_write_size;
        if (handshake_cancelled()) co_return;
        if (auth_write_ec) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        uint8_t auth_response[2]{};
        auto [auth_read_ec, auth_read_size] = co_await asio::async_read(
            tcp_control_, asio::buffer(auth_response),
            asio::as_tuple(asio::use_awaitable));
        (void)auth_read_size;
        if (handshake_cancelled()) co_return;
        if (auth_read_ec || auth_response[0] != 0x05 || auth_response[1] != 0x00) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        static constexpr uint8_t associate_request[] = {
            0x05, 0x03, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        auto [assoc_write_ec, assoc_write_size] = co_await asio::async_write(
            tcp_control_, asio::buffer(associate_request),
            asio::as_tuple(asio::use_awaitable));
        (void)assoc_write_size;
        if (handshake_cancelled()) co_return;
        if (assoc_write_ec) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        uint8_t response[4]{};
        auto [assoc_read_ec, assoc_read_size] = co_await asio::async_read(
            tcp_control_, asio::buffer(response),
            asio::as_tuple(asio::use_awaitable));
        (void)assoc_read_size;
        if (handshake_cancelled()) co_return;
        if (assoc_read_ec || response[0] != 0x05 || response[2] != 0x00) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }
        if (response[1] != 0x00) {
            const bool group_failure = response[1] == 0x01 || response[1] == 0x07;
            PC_LOG_DEBUG("[SOCKS5-UDP] ASSOCIATE rejected: REP=0x{:02X}", response[1]);
            fail_handshake(group_failure
                ? UdpHandshakeOutcome::ProxyFailure
                : UdpHandshakeOutcome::SessionLocalFailure);
            co_return;
        }

        asio::error_code remote_ec;
        const auto remote = tcp_control_.remote_endpoint(remote_ec);
        if (remote_ec) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        if (response[3] == 0x01) {
            uint8_t bnd[6]{};
            auto [ec, size] = co_await asio::async_read(
                tcp_control_, asio::buffer(bnd), asio::as_tuple(asio::use_awaitable));
            (void)size;
            if (handshake_cancelled()) co_return;
            if (ec) {
                fail_handshake(UdpHandshakeOutcome::ProxyFailure);
                co_return;
            }
            uint32_t raw_address = 0;
            std::memcpy(&raw_address, bnd, 4);
            auto address = asio::ip::address_v4(ntohl(raw_address));
            if (address.is_unspecified()) {
                if (!remote.address().is_v4()) {
                    fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
                    co_return;
                }
                address = remote.address().to_v4();
            }
            const auto port = static_cast<uint16_t>(
                (static_cast<uint16_t>(bnd[4]) << 8) | bnd[5]);
            relay_endpoint_ = udp::endpoint(address, port);
        } else if (response[3] == 0x03) {
            uint8_t length = 0;
            auto [length_ec, length_size] = co_await asio::async_read(
                tcp_control_, asio::buffer(&length, 1),
                asio::as_tuple(asio::use_awaitable));
            (void)length_size;
            if (handshake_cancelled()) co_return;
            if (length_ec || length == 0) {
                fail_handshake(UdpHandshakeOutcome::ProxyFailure);
                co_return;
            }
            std::vector<uint8_t> tail(static_cast<size_t>(length) + 2);
            auto [ec, size] = co_await asio::async_read(
                tcp_control_, asio::buffer(tail), asio::as_tuple(asio::use_awaitable));
            (void)size;
            if (handshake_cancelled()) co_return;
            if (ec) {
                fail_handshake(UdpHandshakeOutcome::ProxyFailure);
                co_return;
            }
            const std::string host(reinterpret_cast<const char*>(tail.data()), length);
            const auto port = static_cast<uint16_t>(
                (static_cast<uint16_t>(tail[length]) << 8) | tail[length + 1]);
            asio::error_code address_ec;
            const auto literal_bnd = asio::ip::make_address(host, address_ec);
            if (!address_ec) {
                if (!literal_bnd.is_v4()) {
                    fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
                    co_return;
                }
                auto address = literal_bnd.to_v4();
                if (address.is_unspecified()) {
                    if (!remote.address().is_v4()) {
                        fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
                        co_return;
                    }
                    address = remote.address().to_v4();
                }
                relay_endpoint_ = udp::endpoint(address, port);
            } else {
                auto [resolve_ec, results] = co_await resolver_.async_resolve(
                    host, std::to_string(port), asio::as_tuple(asio::use_awaitable));
                if (handshake_cancelled()) co_return;
                if (resolve_ec || results.empty()) {
                    fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
                    co_return;
                }
                bool found_ipv4 = false;
                for (const auto& result : results) {
                    if (result.endpoint().address().is_v4()) {
                        relay_endpoint_ = udp::endpoint(result.endpoint().address().to_v4(), port);
                        found_ipv4 = true;
                        break;
                    }
                }
                if (!found_ipv4) {
                    fail_handshake(UdpHandshakeOutcome::SessionLocalFailure);
                    co_return;
                }
            }
        } else if (response[3] == 0x04) {
            uint8_t bnd[18]{};
            auto [ec, size] = co_await asio::async_read(
                tcp_control_, asio::buffer(bnd), asio::as_tuple(asio::use_awaitable));
            (void)size;
            if (handshake_cancelled()) co_return;
            fail_handshake(ec ? UdpHandshakeOutcome::ProxyFailure
                              : UdpHandshakeOutcome::SessionLocalFailure);
            co_return;
        } else {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        if (relay_endpoint_.port() == 0) {
            fail_handshake(UdpHandshakeOutcome::ProxyFailure);
            co_return;
        }

        handshake_timer_.cancel();
        state_ = State::Ready;
        ready_.store(true, std::memory_order_release);
        last_active_.store(UdpClock::now(), std::memory_order_relaxed);
        finish_handshake(UdpHandshakeOutcome::Success);
        if (closing_.load(std::memory_order_acquire) || state_ != State::Ready) co_return;

        PC_LOG_DEBUG("[SOCKS5-UDP] Session {} ready: local={} relay={}:{}",
                     identity_.session_id, local_udp_endpoint().port(),
                     relay_endpoint_.address().to_string(), relay_endpoint_.port());

        asio::co_spawn(strand_,
            [self = shared_from_this()]() -> asio::awaitable<void> {
                co_await self->watchdog_in_strand();
            }, asio::detached);
        asio::co_spawn(strand_,
            [self = shared_from_this()]() -> asio::awaitable<void> {
                co_await self->downstream_in_strand();
            }, asio::detached);
        start_send_pump_if_needed();
    }

    asio::awaitable<void> watchdog_in_strand() {
        uint8_t byte = 0;
        auto [ec, size] = co_await tcp_control_.async_read_some(
            asio::buffer(&byte, 1), asio::as_tuple(asio::use_awaitable));
        (void)size;
        if (state_ != State::Ready) co_return;
        if (!closing_.load(std::memory_order_acquire)) {
            manager_state_->control_lost_count.fetch_add(1, std::memory_order_relaxed);
            PC_LOG_DEBUG("[SOCKS5-UDP] Control connection lost for session {}: {}",
                         identity_.session_id, ec.message());
        }
        close_in_strand();
    }

    asio::awaitable<void> send_pump_in_strand() {
        while (state_ == State::Ready && !pending_queue_.empty()) {
            auto packet = std::move(pending_queue_.front());
            pending_queue_.pop_front();
            auto wire = std::move(packet.frame);
            packet.release();

            auto [ec, size] = co_await udp_data_.async_send_to(
                asio::buffer(wire), relay_endpoint_,
                asio::as_tuple(asio::use_awaitable));
            (void)size;
            if (state_ != State::Ready) break;
            if (!ec) {
                last_active_.store(UdpClock::now(), std::memory_order_relaxed);
            } else if (ec != asio::error::connection_reset &&
                       ec != asio::error::connection_refused) {
                PC_LOG_DEBUG("[SOCKS5-UDP] UDP send failed for session {}: {}",
                             identity_.session_id, ec.message());
            }
        }
        send_pump_running_ = false;
        if (state_ == State::Ready && !pending_queue_.empty()) start_send_pump_if_needed();
    }

    asio::awaitable<void> downstream_in_strand() {
        while (state_ == State::Ready) {
            udp::endpoint sender;
            auto [ec, size] = co_await udp_data_.async_receive_from(
                asio::buffer(rx_buf_.get(), 65536), sender,
                asio::as_tuple(asio::use_awaitable));
            if (state_ != State::Ready) break;
            if (ec) {
                if (ec == asio::error::connection_reset ||
                    ec == asio::error::connection_refused) {
                    continue;
                }
                PC_LOG_DEBUG("[SOCKS5-UDP] UDP receive failed for session {}: {}",
                             identity_.session_id, ec.message());
                close_in_strand();
                break;
            }
            if (size == 0) continue;
            if (sender != relay_endpoint_) {
                foreign_drops_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            last_active_.store(UdpClock::now(), std::memory_order_relaxed);
            if (managed_) {
                UdpDownstreamCallback callback;
                {
                    std::lock_guard lk(manager_state_->mu);
                    callback = manager_state_->on_downstream;
                }
                if (callback) callback(identity_, rx_buf_.get(), size);
            } else if (callbacks_.on_downstream) {
                callbacks_.on_downstream(identity_, rx_buf_.get(), size);
            }
        }
    }

    std::shared_ptr<ManagerSharedState> manager_state_;
    std::shared_ptr<UdpSessionBudget> budget_;
    UdpSessionIdentity identity_;
    UdpProxyGroupConfig proxy_config_;
    uint64_t launch_epoch_{0};
    bool is_probe_{false};
    bool managed_{false};
    Callbacks callbacks_;

    asio::strand<asio::io_context::executor_type> strand_;
    tcp::resolver resolver_;
    tcp::socket tcp_control_;
    udp::socket udp_data_;
    asio::steady_timer handshake_timer_;
    udp::endpoint relay_endpoint_;
    udp::endpoint local_udp_endpoint_;

    State state_{State::WaitingHandshakeSlot};
    UdpHandshakePermit permit_;
    bool handshake_started_{false};
    bool handshake_reported_{false};
    bool send_pump_running_{false};
    std::deque<QueuedPacket> pending_queue_;
    std::unique_ptr<uint8_t[]> rx_buf_;

    std::atomic<bool> started_{false};
    std::atomic<bool> closing_{false};
    std::atomic<bool> ready_{false};
    std::atomic<bool> dns_traffic_{false};
    std::atomic<UdpClock::time_point> last_active_{UdpClock::now()};
    std::atomic<uint64_t> dropped_queue_full_{0};
    std::atomic<uint64_t> foreign_drops_{0};
};

inline void ManagerSharedState::remove_if_id(const UdpSessionIdentity& identity) {
    UdpSessionClosedCallback callback;
    {
        std::lock_guard lk(mu);
        auto it = sessions.find(identity.app_port);
        if (it == sessions.end() || !it->second ||
            it->second->id() != identity.session_id) {
            return;
        }
        sessions.erase(it);
        callback = on_closed;
    }
    if (callback) callback(identity);
}

inline void ManagerSharedState::on_handshake_complete(
    const UdpSessionIdentity& identity, uint64_t launch_epoch, bool is_probe,
    UdpHandshakeOutcome outcome) {
    if (outcome == UdpHandshakeOutcome::Success) {
        establish_succeeded.fetch_add(1, std::memory_order_relaxed);
    } else if (outcome == UdpHandshakeOutcome::ProxyFailure) {
        establish_failed.fetch_add(1, std::memory_order_relaxed);
    }

    std::vector<std::shared_ptr<Socks5UdpSession>> close_waiters;
    {
        std::lock_guard lk(mu);
        auto group_it = groups.find(identity.group_id);
        if (group_it == groups.end()) return;
        auto& group = group_it->second;

        if (launch_epoch != group.circuit_epoch) return;

        if (outcome == UdpHandshakeOutcome::ProxyFailure ||
            outcome == UdpHandshakeOutcome::SessionLocalFailure) {
            cooldowns[{identity.app_port, identity.bind_gen}] = {
                identity.group_id,
                UdpClock::now() + options.failure_cooldown};
        }

        switch (outcome) {
        case UdpHandshakeOutcome::Success:
            if (group.state == UdpCircuitState::Degraded) {
                if (is_probe && group.probe_in_flight && group.probe_epoch == launch_epoch) {
                    group.probe_in_flight = false;
                    group.state = UdpCircuitState::Healthy;
                    ++group.circuit_epoch;
                    group.consecutive_failures = 0;
                    group.next_probe = {};
                }
            } else {
                group.consecutive_failures = 0;
            }
            break;
        case UdpHandshakeOutcome::ProxyFailure:
            if (group.state == UdpCircuitState::Healthy) {
                ++group.consecutive_failures;
                if (group.consecutive_failures >= 3) {
                    group.state = UdpCircuitState::Degraded;
                    ++group.circuit_epoch;
                    group.probe_in_flight = false;
                    group.next_probe = UdpClock::now() + std::chrono::milliseconds(50);
                    for (auto& weak : group.waiters) {
                        if (auto session = weak.lock()) close_waiters.push_back(std::move(session));
                    }
                    group.waiters.clear();
                }
            } else if (is_probe && group.probe_in_flight && group.probe_epoch == launch_epoch) {
                group.probe_in_flight = false;
                ++group.consecutive_failures;
                const auto shift = (std::min)(
                    group.consecutive_failures > 3 ? group.consecutive_failures - 3 : 0, 5u);
                group.next_probe = UdpClock::now() +
                    std::chrono::milliseconds((std::min)(50LL << shift, 1000LL));
            }
            break;
        case UdpHandshakeOutcome::SessionLocalFailure:
        case UdpHandshakeOutcome::LocalAbort:
            if (group.state == UdpCircuitState::Degraded && is_probe &&
                group.probe_in_flight && group.probe_epoch == launch_epoch) {
                group.probe_in_flight = false;
                group.next_probe = UdpClock::now();
            }
            break;
        }
    }

    for (auto& session : close_waiters) session->request_close();
}

inline void ManagerSharedState::release_handshake(
    uint32_t group_id, uint64_t launch_epoch, bool is_probe) {
    std::vector<std::pair<std::shared_ptr<Socks5UdpSession>, UdpHandshakePermit>> grants;
    {
        std::lock_guard lk(mu);
        auto group_it = groups.find(group_id);
        if (group_it == groups.end()) return;
        auto& group = group_it->second;
        if (group.handshakes_in_flight > 0) --group.handshakes_in_flight;
        if (is_probe && group.probe_in_flight && group.probe_epoch == launch_epoch) {
            group.probe_in_flight = false;
        }
        if (stopped) return;

        while (group.state == UdpCircuitState::Healthy &&
               group.handshakes_in_flight < options.max_concurrent_handshakes &&
               !group.waiters.empty()) {
            auto weak = std::move(group.waiters.front());
            group.waiters.pop_front();
            auto session = weak.lock();
            if (!session || session->is_closing()) continue;

            ++group.handshakes_in_flight;
            grants.emplace_back(
                std::move(session),
                UdpHandshakePermit(shared_from_this(), group_id,
                                   group.circuit_epoch, false));
        }
    }

    for (auto& [session, permit] : grants) {
        session->grant_handshake(std::move(permit));
    }
}

} // namespace clew
