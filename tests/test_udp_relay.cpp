// UDP Stage 1 lifecycle tests. Loopback only; no WinDivert driver or admin rights.
//
// Build with the same MSVC/vcpkg settings as test_components.cpp, then link
// ws2_32.lib iphlpapi.lib advapi32.lib ole32.lib WinDivert.lib.
// The mock below is only an external SOCKS5/UDP peer; all lifecycle
// objects under test are the real production classes.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "core/dns_forwarder.hpp"
#include "core/dns_manager.hpp"
#include "core/log.hpp"
#include "udp/socks5_udp_manager.hpp"
#include "udp/udp_relay.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_session_table.hpp"
#include "udp/windivert_network_udp.hpp"
#include "udp/windivert_socket_udp.hpp"

using asio::ip::tcp;
using asio::ip::udp;
using clew::udp_slot_state;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

static int g_pass = 0;
static int g_fail = 0;
static std::vector<std::string> g_errors;

#define TEST(name) \
    static void test_##name(); \
    static struct register_##name { \
        register_##name() { tests.push_back({#name, test_##name}); } \
    } register_instance_##name; \
    static void test_##name()

#define ASSERT_TRUE(expression) do { \
    if (!(expression)) { \
        std::ostringstream message; \
        message << __FILE__ << ":" << __LINE__ << ": " << #expression; \
        throw std::runtime_error(message.str()); \
    } \
} while (false)

#define ASSERT_FALSE(expression) ASSERT_TRUE(!(expression))
#define ASSERT_EQ(left, right) ASSERT_TRUE((left) == (right))

struct TestEntry {
    std::string name;
    std::function<void()> function;
};
static std::vector<TestEntry> tests;

template<typename Predicate>
bool wait_for(Predicate predicate, std::chrono::milliseconds timeout = 5s) {
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        if (predicate()) return true;
        std::this_thread::sleep_for(2ms);
    }
    return predicate();
}

struct IoRunner {
    asio::io_context ioc;
    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work{
        std::in_place, ioc.get_executor()};
    std::vector<std::jthread> threads;

    void start(size_t count = 4) {
        for (size_t i = 0; i < count; ++i) {
            threads.emplace_back([this] { ioc.run(); });
        }
    }

    void stop() {
        work.reset();
        ioc.stop();
        for (auto& thread : threads) {
            if (thread.joinable()) thread.join();
        }
        threads.clear();
    }

    ~IoRunner() { stop(); }
};

static size_t udp_socket_count_for_process() {
    DWORD bytes = 0;
    GetExtendedUdpTable(nullptr, &bytes, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    std::vector<uint8_t> buffer(bytes);
    const auto result = GetExtendedUdpTable(
        buffer.data(), &bytes, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    ASSERT_EQ(result, static_cast<DWORD>(NO_ERROR));
    const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buffer.data());
    const auto pid = GetCurrentProcessId();
    return static_cast<size_t>(std::count_if(
        table->table, table->table + table->dwNumEntries,
        [pid](const auto& row) { return row.dwOwningPid == pid; }));
}

static size_t tcp_socket_count_for_process() {
    DWORD bytes = 0;
    GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<uint8_t> buffer(bytes);
    const auto result = GetExtendedTcpTable(
        buffer.data(), &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    ASSERT_EQ(result, static_cast<DWORD>(NO_ERROR));
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    const auto pid = GetCurrentProcessId();
    return static_cast<size_t>(std::count_if(
        table->table, table->table + table->dwNumEntries,
        [pid](const auto& row) {
            return row.dwOwningPid == pid && row.dwState != MIB_TCP_STATE_TIME_WAIT;
        }));
}

class MockSocks5Server {
public:
    enum class Behavior : uint8_t {
        Normal,
        WildcardBnd,
        DomainBnd,
        Ipv6Bnd,
        StallGreeting,
        StallAssociateHalf,
        Reject,
    };

    explicit MockSocks5Server(uint16_t tcp_port = 0)
        : acceptor_(ioc_, {asio::ip::address_v4::loopback(), tcp_port})
        , udp_(ioc_, {asio::ip::address_v4::loopback(), 0}) {
        asio::co_spawn(ioc_, accept_loop(), asio::detached);
        asio::co_spawn(ioc_, udp_loop(), asio::detached);
        for (int i = 0; i < 2; ++i) threads_.emplace_back([this] { ioc_.run(); });
    }

    ~MockSocks5Server() { stop(); }

    uint16_t tcp_port() const { return acceptor_.local_endpoint().port(); }
    uint64_t tcp_accept_count() const { return tcp_accepts_.load(); }
    uint64_t udp_packet_count() const { return udp_packets_.load(); }

    std::vector<std::vector<uint8_t>> received_frames() const {
        std::lock_guard lock(received_mutex_);
        return received_frames_;
    }

    void set_behavior(Behavior behavior, uint8_t reply = 0x01) {
        reply_code_.store(reply);
        behavior_.store(behavior);
    }

    void set_spoof_source(bool enabled) { spoof_source_.store(enabled); }

    size_t active_control_count() const {
        std::lock_guard lock(control_mutex_);
        return controls_.size();
    }

    void release_stalled() {
        behavior_.store(Behavior::Normal);
        std::vector<std::shared_ptr<asio::steady_timer>> timers;
        {
            std::lock_guard lock(stall_mutex_);
            timers.swap(stall_timers_);
        }
        for (auto& timer : timers) {
            asio::post(ioc_, [timer] { timer->cancel(); });
        }
    }

    size_t close_all_controls(bool rst) {
        auto promise = std::make_shared<std::promise<size_t>>();
        auto future = promise->get_future();
        asio::post(ioc_, [this, rst, promise] {
            std::vector<std::shared_ptr<tcp::socket>> controls;
            {
                std::lock_guard lock(control_mutex_);
                controls.swap(controls_);
            }
            for (auto& socket : controls) {
                asio::error_code ec;
                if (rst) socket->set_option(asio::socket_base::linger(true, 0), ec);
                socket->close(ec);
            }
            promise->set_value(controls.size());
        });
        return future.get();
    }

    bool send_downstream(uint16_t local_port, const std::vector<uint8_t>& frame) {
        auto promise = std::make_shared<std::promise<bool>>();
        auto future = promise->get_future();
        asio::post(ioc_, [this, local_port, frame, promise] {
            asio::error_code ec;
            udp_.send_to(asio::buffer(frame),
                         {asio::ip::address_v4::loopback(), local_port}, 0, ec);
            promise->set_value(!ec);
        });
        return future.get();
    }

    void stop() {
        if (stopped_.exchange(true)) return;
        release_stalled();
        close_all_controls(true);
        asio::post(ioc_, [this] {
            asio::error_code ec;
            acceptor_.close(ec);
            udp_.close(ec);
        });
        work_.reset();
        ioc_.stop();
        for (auto& thread : threads_) {
            if (thread.joinable()) thread.join();
        }
    }

private:
    asio::awaitable<void> wait_at_stall() {
        auto timer = std::make_shared<asio::steady_timer>(ioc_);
        {
            std::lock_guard lock(stall_mutex_);
            stall_timers_.push_back(timer);
        }
        timer->expires_after(10s);
        auto [ec] = co_await timer->async_wait(asio::as_tuple(asio::use_awaitable));
        (void)ec;
    }

    asio::awaitable<void> accept_loop() {
        while (!stopped_.load()) {
            auto socket = std::make_shared<tcp::socket>(ioc_);
            auto [ec] = co_await acceptor_.async_accept(
                *socket, asio::as_tuple(asio::use_awaitable));
            if (ec) break;
            ++tcp_accepts_;
            asio::co_spawn(ioc_, handle_client(std::move(socket)), asio::detached);
        }
    }

    asio::awaitable<void> handle_client(std::shared_ptr<tcp::socket> socket) {
        if (behavior_.load() == Behavior::StallGreeting) co_await wait_at_stall();

        std::array<uint8_t, 3> greeting{};
        auto [greeting_ec, greeting_size] = co_await asio::async_read(
            *socket, asio::buffer(greeting), asio::as_tuple(asio::use_awaitable));
        if (greeting_ec || greeting_size != greeting.size()) co_return;
        const std::array<uint8_t, 2> auth_reply{0x05, 0x00};
        co_await asio::async_write(*socket, asio::buffer(auth_reply), asio::use_awaitable);

        std::array<uint8_t, 10> associate{};
        auto [associate_ec, associate_size] = co_await asio::async_read(
            *socket, asio::buffer(associate), asio::as_tuple(asio::use_awaitable));
        if (associate_ec || associate_size != associate.size()) co_return;

        const auto behavior = behavior_.load();
        if (behavior == Behavior::Reject) {
            const std::array<uint8_t, 10> reject{
                0x05, reply_code_.load(), 0x00, 0x01,
                0, 0, 0, 0, 0, 0};
            co_await asio::async_write(*socket, asio::buffer(reject), asio::use_awaitable);
            co_return;
        }

        const auto relay_port = udp_.local_endpoint().port();
        const std::array<uint8_t, 4> header{
            0x05, 0x00, 0x00,
            behavior == Behavior::DomainBnd ? uint8_t{0x03}
                : behavior == Behavior::Ipv6Bnd ? uint8_t{0x04} : uint8_t{0x01}};
        co_await asio::async_write(*socket, asio::buffer(header), asio::use_awaitable);
        if (behavior == Behavior::StallAssociateHalf) co_await wait_at_stall();

        if (behavior_.load() == Behavior::DomainBnd) {
            const std::string host = "localhost";
            std::vector<uint8_t> tail{static_cast<uint8_t>(host.size())};
            tail.insert(tail.end(), host.begin(), host.end());
            tail.push_back(static_cast<uint8_t>(relay_port >> 8));
            tail.push_back(static_cast<uint8_t>(relay_port & 0xff));
            co_await asio::async_write(*socket, asio::buffer(tail), asio::use_awaitable);
        } else if (behavior_.load() == Behavior::Ipv6Bnd) {
            std::array<uint8_t, 18> tail{};
            tail[16] = static_cast<uint8_t>(relay_port >> 8);
            tail[17] = static_cast<uint8_t>(relay_port & 0xff);
            co_await asio::async_write(*socket, asio::buffer(tail), asio::use_awaitable);
        } else {
            const auto address = behavior_.load() == Behavior::WildcardBnd
                ? asio::ip::address_v4::any().to_bytes()
                : asio::ip::address_v4::loopback().to_bytes();
            std::array<uint8_t, 6> tail{
                address[0], address[1], address[2], address[3],
                static_cast<uint8_t>(relay_port >> 8),
                static_cast<uint8_t>(relay_port & 0xff)};
            co_await asio::async_write(*socket, asio::buffer(tail), asio::use_awaitable);
        }

        {
            std::lock_guard lock(control_mutex_);
            controls_.push_back(socket);
        }
        uint8_t byte;
        auto [watchdog_ec, watchdog_size] = co_await socket->async_read_some(
            asio::buffer(&byte, 1), asio::as_tuple(asio::use_awaitable));
        (void)watchdog_ec;
        (void)watchdog_size;
        std::lock_guard lock(control_mutex_);
        std::erase(controls_, socket);
    }

    asio::awaitable<void> udp_loop() {
        std::array<uint8_t, 65536> buffer{};
        while (!stopped_.load()) {
            udp::endpoint sender;
            auto [ec, size] = co_await udp_.async_receive_from(
                asio::buffer(buffer), sender, asio::as_tuple(asio::use_awaitable));
            if (ec) break;
            ++udp_packets_;
            {
                std::lock_guard lock(received_mutex_);
                received_frames_.emplace_back(buffer.begin(), buffer.begin() + size);
            }
            if (spoof_source_.load() && size >= 10) {
                buffer[4] = 1;
                buffer[5] = 2;
                buffer[6] = 3;
                buffer[7] = 4;
            }
            co_await udp_.async_send_to(
                asio::buffer(buffer.data(), size), sender, asio::use_awaitable);
        }
    }

    asio::io_context ioc_;
    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work_{
        std::in_place, ioc_.get_executor()};
    tcp::acceptor acceptor_;
    udp::socket udp_;
    std::vector<std::jthread> threads_;
    std::atomic<bool> stopped_{false};
    std::atomic<Behavior> behavior_{Behavior::Normal};
    std::atomic<uint8_t> reply_code_{0x01};
    std::atomic<bool> spoof_source_{false};
    std::atomic<uint64_t> tcp_accepts_{0};
    std::atomic<uint64_t> udp_packets_{0};
    mutable std::mutex received_mutex_;
    std::vector<std::vector<uint8_t>> received_frames_;
    mutable std::mutex control_mutex_;
    std::vector<std::shared_ptr<tcp::socket>> controls_;
    std::mutex stall_mutex_;
    std::vector<std::shared_ptr<asio::steady_timer>> stall_timers_;
};

static clew::UdpManagerOptions test_options() {
    clew::UdpManagerOptions options;
    options.failure_cooldown = 0ms;
    options.cleanup_interval = 1h;
    options.handshake_timeout = 2s;
    return options;
}

static std::vector<uint8_t> udp_frame(uint16_t destination_port, size_t payload_size = 16) {
    std::vector<uint8_t> frame(10 + payload_size, 0x5a);
    frame[3] = 0x01;
    frame[4] = 8;
    frame[5] = 8;
    frame[6] = 8;
    frame[7] = 8;
    frame[8] = static_cast<uint8_t>(destination_port >> 8);
    frame[9] = static_cast<uint8_t>(destination_port & 0xff);
    return frame;
}

TEST(tracker_and_table_reject_stale_generation_and_close) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::UdpTrackerEntry first;
    first.pid = 1234;
    first.group_id = 7;
    first.endpoint_id = 10;
    const auto first_gen = tracker->put_new_bind(55000, first);

    clew::UdpSession session;
    session.pid = first.pid;
    session.group_id = first.group_id;
    session.endpoint_id = first.endpoint_id;
    session.bind_gen = first_gen;
    ASSERT_TRUE(table.upsert(55000, session));

    first.endpoint_id = 11;
    const auto second_gen = tracker->put_new_bind(55000, first);
    table.invalidate_gen(55000, first_gen);
    session.endpoint_id = 11;
    session.bind_gen = second_gen;
    ASSERT_TRUE(table.upsert(55000, session));
    session.bind_gen = first_gen;
    ASSERT_FALSE(table.upsert(55000, session));
    ASSERT_EQ(table.lookup(55000)->bind_gen, second_gen);

    ASSERT_FALSE(tracker->clear_if_identity(55000, 1234, 10).has_value());
    ASSERT_EQ(tracker->get(55000)->bind_gen, second_gen);
    auto closed = tracker->clear_if_identity(55000, 1234, 11);
    ASSERT_TRUE(closed.has_value());
    table.invalidate_gen(55000, closed->bind_gen);
    ASSERT_FALSE(table.lookup(55000).has_value());
}

TEST(concurrent_network_upserts_cannot_regress_rebind_generation) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    constexpr uint16_t port = 55001;
    for (uint64_t iteration = 1; iteration <= 300; ++iteration) {
        clew::UdpTrackerEntry entry;
        entry.pid = 1234;
        entry.group_id = 1;
        entry.endpoint_id = iteration;
        const auto generation = tracker->put_new_bind(port, entry);
        ASSERT_EQ(generation, iteration);

        std::thread older([&] {
            if (iteration == 1) return;
            clew::UdpSession stale;
            stale.pid = entry.pid;
            stale.group_id = 1;
            stale.endpoint_id = iteration - 1;
            stale.bind_gen = iteration - 1;
            table.upsert(port, stale);
        });
        std::thread newer([&] {
            clew::UdpSession current;
            current.pid = entry.pid;
            current.group_id = 1;
            current.endpoint_id = iteration;
            current.bind_gen = iteration;
            table.upsert(port, current);
        });
        older.join();
        newer.join();
        if (iteration > 1) table.invalidate_gen(port, iteration - 1);

        const auto current = table.lookup(port);
        ASSERT_TRUE(current.has_value());
        ASSERT_EQ(current->bind_gen, iteration);
        const auto tracked = tracker->get(port);
        ASSERT_TRUE(tracked.has_value());
        ASSERT_EQ(tracked->bind_gen, current->bind_gen);
        if (iteration > 1) {
            ASSERT_FALSE(tracker->clear_if_identity(port, 1234, iteration - 1).has_value());
        }
    }
}

TEST(orphan_table_entry_expires_while_tracker_survives) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    entry.group_id = 1;
    entry.endpoint_id = 10;
    const auto generation = tracker->put_new_bind(55002, entry);
    clew::UdpSession orphan;
    orphan.pid = entry.pid;
    orphan.group_id = 1;
    orphan.endpoint_id = 10;
    orphan.bind_gen = generation;
    orphan.orig_dst_port = htons(443);
    ASSERT_TRUE(table.upsert(55002, orphan));

    IoRunner runner;
    auto options = test_options();
    options.cleanup_interval = 20ms;
    options.idle_timeout = 50ms;
    clew::Socks5UdpManager manager(runner.ioc, {}, options, &table);
    runner.start();
    ASSERT_FALSE(manager.get_or_create(55002, 1, 1234, 10, generation));
    ASSERT_TRUE(wait_for([&] { return table.size() == 0; }, 1s));
    ASSERT_TRUE(tracker->get(55002).has_value());
    manager.stop();
    runner.stop();
}

struct CapturedDatagram {
    std::vector<uint8_t> packet;
    WINDIVERT_ADDRESS address{};
};

static std::vector<uint8_t> make_udp_datagram(
    uint16_t source_port, uint32_t destination_host = clew::CidrRange::ip_to_uint("203.0.113.9"),
    uint16_t destination_port = 443, uint8_t marker = 0x11, size_t payload_size = 32) {
    std::vector<uint8_t> packet(28 + payload_size, 0);
    std::fill(packet.begin() + 28, packet.end(), marker);
    auto* ip = reinterpret_cast<PWINDIVERT_IPHDR>(packet.data());
    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons(static_cast<uint16_t>(packet.size()));
    ip->TTL = 64;
    ip->Protocol = IPPROTO_UDP;
    ip->SrcAddr = htonl(clew::CidrRange::ip_to_uint("192.0.2.10"));
    ip->DstAddr = htonl(destination_host);
    auto* udp = reinterpret_cast<PWINDIVERT_UDPHDR>(packet.data() + 20);
    udp->SrcPort = htons(source_port);
    udp->DstPort = htons(destination_port);
    udp->Length = htons(static_cast<uint16_t>(8 + payload_size));
    return packet;
}

struct ParkingFixture {
    explicit ParkingFixture(int watchdog_ms = 50, uint32_t pool_size = 32)
        : reader(policies) {
        tracker = std::make_unique<clew::UdpPortTracker>();
        parker = std::make_unique<clew::UdpPacketParker>(*tracker, watchdog_ms, pool_size);
        network = std::make_unique<clew::windivert_network_udp>(
            *tracker, uint16_t{19999}, table, policies, parker.get(),
            [this](uint8_t* packet, UINT length, WINDIVERT_ADDRESS* address) {
                std::lock_guard lock(sent_mutex);
                sent_packets.push_back({{packet, packet + length}, *address});
                return true;
            });
        network->start_parker();
    }

    ~ParkingFixture() { network->close(); }

    void send(std::vector<uint8_t>& packet, int64_t timestamp = 100) {
        WINDIVERT_ADDRESS address{};
        address.Timestamp = timestamp;
        address.Outbound = 1;
        address.Network.IfIdx = 7;
        address.Network.SubIfIdx = 3;
        network->handle_datagram(packet.data(), static_cast<UINT>(packet.size()),
                                 &address, reader);
    }

    clew::udp_publish_result publish(uint16_t port, udp_slot_state decision,
                                     clew::UdpTrackerEntry entry, int64_t timestamp = 101) {
        return parker->publish(port, decision, entry, timestamp);
    }

    std::vector<CapturedDatagram> sent() const {
        std::lock_guard lock(sent_mutex);
        return sent_packets;
    }

    std::unique_ptr<clew::UdpPortTracker> tracker;
    clew::UdpSessionTable table;
    clew::PolicyPublisher policies;
    clew::PolicyReader reader;
    std::unique_ptr<clew::UdpPacketParker> parker;
    std::unique_ptr<clew::windivert_network_udp> network;
    mutable std::mutex sent_mutex;
    std::vector<CapturedDatagram> sent_packets;
};

TEST(parking_releases_first_datagram_through_full_proxy_path) {
    ParkingFixture fixture;
    constexpr uint16_t port = 55100;
    auto packet = make_udp_datagram(port);
    const auto original_source = reinterpret_cast<PWINDIVERT_IPHDR>(packet.data())->SrcAddr;
    const auto original_destination = reinterpret_cast<PWINDIVERT_IPHDR>(packet.data())->DstAddr;
    fixture.send(packet);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::pending);
    ASSERT_TRUE(fixture.sent().empty());
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 1u);

    clew::UdpTrackerEntry entry;
    entry.pid = 4242;
    entry.group_id = 3;
    entry.endpoint_id = 99;
    const auto result = fixture.publish(port, udp_slot_state::proxied, entry);
    ASSERT_EQ(result.outcome, clew::udp_publish_outcome::released_parked);
    ASSERT_TRUE(wait_for([&] { return fixture.sent().size() == 1; }));
    ASSERT_TRUE(wait_for([&] { return fixture.parker->snapshot().pool_in_use == 0; }));

    const auto sent = fixture.sent();
    PWINDIVERT_IPHDR ip = nullptr;
    PWINDIVERT_UDPHDR udp = nullptr;
    WinDivertHelperParsePacket(sent[0].packet.data(),
                               static_cast<UINT>(sent[0].packet.size()),
                               &ip, nullptr, nullptr, nullptr, nullptr, nullptr,
                               &udp, nullptr, nullptr, nullptr, nullptr);
    ASSERT_TRUE(ip != nullptr);
    ASSERT_TRUE(udp != nullptr);
    ASSERT_EQ(ip->SrcAddr, original_destination);
    ASSERT_EQ(ip->DstAddr, original_source);
    ASSERT_EQ(ntohs(udp->DstPort), 19999u);
    ASSERT_EQ(sent[0].address.Outbound, 0);
    ASSERT_EQ(sent[0].packet[28], 0x11);

    const auto session = fixture.table.lookup(port);
    ASSERT_TRUE(session.has_value());
    ASSERT_EQ(session->pid, 4242u);
    ASSERT_EQ(session->group_id, 3u);
    ASSERT_EQ(session->endpoint_id, 99u);
    ASSERT_EQ(session->bind_gen, result.generation);
    ASSERT_EQ(session->ifidx, 7u);
    ASSERT_EQ(session->subifidx, 3u);
    ASSERT_EQ(fixture.parker->snapshot().released_by_decision, 1u);
    ASSERT_EQ(fixture.parker->snapshot().gen_mismatch, 0u);
}

TEST(parking_pending_fifo_preserves_direct_decision_order) {
    ParkingFixture fixture;
    constexpr uint16_t port = 55101;
    for (uint8_t marker = 1; marker <= 4; ++marker) {
        auto packet = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                        443, marker);
        fixture.send(packet, 100 + marker);
    }
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 4u);
    fixture.publish(port, udp_slot_state::direct, clew::UdpTrackerEntry{});
    ASSERT_TRUE(wait_for([&] { return fixture.sent().size() == 4; }));
    const auto sent = fixture.sent();
    for (size_t i = 0; i < sent.size(); ++i) {
        ASSERT_EQ(sent[i].packet[28], i + 1);
        ASSERT_EQ(sent[i].address.Outbound, 1);
    }
    ASSERT_EQ(fixture.parker->snapshot().released_by_decision, 4u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
    ASSERT_FALSE(fixture.table.lookup(port).has_value());
}

TEST(parking_decided_packets_wait_for_release_barrier_fifo) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::PolicyPublisher publisher;
    clew::PolicyReader reader(publisher);
    clew::UdpPacketParker parker(*tracker, 50, 32);
    std::mutex mutex;
    std::condition_variable condition;
    std::vector<uint8_t> markers;
    bool first_started = false;
    bool unblock_first = false;

    clew::windivert_network_udp network(
        *tracker, uint16_t{19999}, table, publisher, &parker,
        [&](uint8_t* packet, UINT, WINDIVERT_ADDRESS*) {
            std::unique_lock lock(mutex);
            const auto marker = packet[28];
            markers.push_back(marker);
            if (marker == 1) {
                first_started = true;
                condition.notify_all();
                condition.wait(lock, [&] { return unblock_first; });
            }
            return true;
        });
    network.start_parker();

    constexpr uint16_t port = 55101;
    auto send = [&](uint8_t marker, int64_t timestamp) {
        auto packet = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                        443, marker);
        WINDIVERT_ADDRESS address{};
        address.Timestamp = timestamp;
        address.Outbound = 1;
        network.handle_datagram(packet.data(), static_cast<UINT>(packet.size()),
                                &address, reader);
    };
    send(1, 1100);
    send(2, 1101);
    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    entry.group_id = 1;
    parker.publish(port, udp_slot_state::proxied, entry, 1102);

    {
        std::unique_lock lock(mutex);
        condition.wait(lock, [&] { return first_started; });
    }
    std::jthread third([&] { send(3, 1103); });
    std::this_thread::sleep_for(20ms);
    {
        std::lock_guard lock(mutex);
        ASSERT_EQ(markers.size(), 1u);
        ASSERT_EQ(markers[0], 1);
    }
    {
        std::lock_guard lock(mutex);
        unblock_first = true;
        condition.notify_all();
    }
    third.join();
    ASSERT_TRUE(wait_for([&] {
        std::lock_guard lock(mutex);
        return markers.size() == 3;
    }));
    {
        std::lock_guard lock(mutex);
        ASSERT_EQ(markers[0], 1);
        ASSERT_EQ(markers[1], 2);
        ASSERT_EQ(markers[2], 3);
    }
    ASSERT_EQ(parker.snapshot().stale_drops, 0u);
    ASSERT_EQ(parker.snapshot().pool_in_use, 0u);
    network.close();
}

TEST(parking_close_and_generation_change_reclaim_queued_old_packets) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpPacketParker parker(*tracker, 50, 32);
    constexpr uint16_t port = 55101;
    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    entry.endpoint_id = 8;

    auto park_two = [&](int64_t timestamp) {
        auto ordered = parker.lock_port(port);
        auto first = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 1);
        WINDIVERT_ADDRESS first_address{};
        first_address.Timestamp = timestamp + 1;
        ASSERT_EQ(parker.park_first(first.data(), static_cast<UINT>(first.size()),
                                    first_address, port, tracker->load(port).word),
                  clew::udp_park_result::parked);
        const auto view = tracker->load(port);
        const clew::udp_parked_ref head{clew::udp_word_idx(view.word), clew::udp_word_gen(view.word)};
        auto second = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 2);
        WINDIVERT_ADDRESS second_address{};
        second_address.Timestamp = timestamp + 2;
        ASSERT_EQ(parker.append(head, second.data(), static_cast<UINT>(second.size()),
                                second_address, port),
                  clew::udp_append_result::parked);
    };

    park_two(1000);
    parker.publish(port, udp_slot_state::proxied, entry, 1010);
    ASSERT_EQ(parker.snapshot().pool_in_use, 2u);
    const auto old_close = parker.close(port, 1234, 8, 1009);
    ASSERT_FALSE(old_close.old.has_value());
    ASSERT_EQ(parker.snapshot().pool_in_use, 2u);
    const auto current_close = parker.close(port, 1234, 8, 1011);
    ASSERT_TRUE(current_close.old.has_value());
    ASSERT_EQ(parker.snapshot().pool_in_use, 0u);
    ASSERT_EQ(parker.snapshot().stale_drops, 2u);

    park_two(1100);
    parker.publish(port, udp_slot_state::proxied, entry, 1110);
    ASSERT_EQ(parker.snapshot().pool_in_use, 2u);
    parker.publish(port, udp_slot_state::direct, entry, 1111);
    ASSERT_EQ(parker.snapshot().pool_in_use, 0u);
    ASSERT_EQ(parker.snapshot().stale_drops, 4u);
    auto packet = make_udp_datagram(port);
    WINDIVERT_ADDRESS address{};
    ASSERT_FALSE(parker.append_decided(port, udp_slot_state::direct,
                                       *tracker->get(port), packet.data(),
                                       static_cast<UINT>(packet.size()), address));
}

TEST(parking_release_applies_policy_and_never_directs_stale_generation) {
    ParkingFixture fixture;
    auto table = std::make_shared<clew::PolicyTable>();
    table->rows.resize(1);
    table->rows[0].global_cidrs = {clew::CidrRange::parse("203.0.113.0/24")};
    fixture.policies.publish(table);

    constexpr uint16_t excluded_port = 55102;
    auto excluded = make_udp_datagram(excluded_port);
    fixture.send(excluded);
    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    fixture.publish(excluded_port, udp_slot_state::proxied, entry);
    ASSERT_TRUE(wait_for([&] { return fixture.sent().size() == 1; }));
    ASSERT_EQ(fixture.sent()[0].address.Outbound, 1);
    ASSERT_EQ(ntohs(reinterpret_cast<PWINDIVERT_UDPHDR>(
                        fixture.sent()[0].packet.data() + 20)->DstPort), 443u);
    ASSERT_FALSE(fixture.table.lookup(excluded_port).has_value());

    constexpr uint16_t stale_port = 55103;
    auto stale = make_udp_datagram(stale_port, clew::CidrRange::ip_to_uint("198.51.100.8"));
    fixture.send(stale, 200);
    const auto result = fixture.tracker->publish(stale_port, udp_slot_state::proxied, entry, 201);
    entry.bind_gen = result.generation;
    fixture.table.invalidate_gen(stale_port, result.generation);
    fixture.parker->release(result.parked, stale_port, udp_slot_state::proxied, entry);
    ASSERT_TRUE(wait_for([&] { return fixture.network->stale_drop_count() == 1; }));
    ASSERT_TRUE(wait_for([&] { return fixture.parker->snapshot().pool_in_use == 0; }));
    ASSERT_EQ(fixture.sent().size(), 1u);
    ASSERT_EQ(fixture.parker->snapshot().gen_mismatch, 0u);
}

TEST(parking_close_while_pending_and_old_close_are_generation_safe) {
    ParkingFixture fixture;
    constexpr uint16_t port = 55104;
    auto packet = make_udp_datagram(port);
    fixture.send(packet, 500);

    auto old_close = fixture.tracker->on_close(port, 1234, 77, 499);
    ASSERT_FALSE(old_close.parked.valid());
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::pending);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 1u);

    auto current_close = fixture.tracker->on_close(port, 1234, 77, 501);
    ASSERT_TRUE(current_close.close_while_pending);
    ASSERT_TRUE(current_close.parked.valid());
    fixture.parker->drop(current_close.parked);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::empty);
    ASSERT_EQ(fixture.parker->snapshot().dropped_on_close, 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
    ASSERT_TRUE(fixture.sent().empty());
}

TEST(parking_oversize_abandons_empty_and_rejects_late_proxy_decision) {
    ParkingFixture fixture;
    constexpr uint16_t port = 55105;
    auto packet = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                    443, 0x22, 2100);
    fixture.send(packet, 600);
    ASSERT_EQ(fixture.sent().size(), 1u);
    ASSERT_EQ(fixture.sent()[0].address.Outbound, 1);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::abandoned);
    ASSERT_EQ(fixture.parker->snapshot().oversize_abandoned, 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);

    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    entry.endpoint_id = 8;
    auto late = fixture.tracker->publish(port, udp_slot_state::proxied, entry, 600);
    ASSERT_EQ(late.outcome, clew::udp_publish_outcome::late_rejected);
    auto direct = fixture.tracker->publish(port, udp_slot_state::direct, entry, 600);
    ASSERT_EQ(direct.outcome, clew::udp_publish_outcome::stored);
    auto closed = fixture.tracker->on_close(port, 1234, 8, 601);
    ASSERT_TRUE(closed.old.has_value());
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::empty);

    auto rebound = fixture.tracker->publish(port, udp_slot_state::proxied, entry, 602);
    ASSERT_EQ(rebound.outcome, clew::udp_publish_outcome::stored);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::proxied);
}

TEST(parking_abandoned_close_and_pre_close_packet_do_not_pollute_reuse) {
    ParkingFixture fixture;
    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    entry.endpoint_id = 8;

    constexpr uint16_t identified_port = 55105;
    auto identified = make_udp_datagram(identified_port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                        443, 0x22, 2100);
    fixture.send(identified, 600);
    const auto late = fixture.tracker->publish(
        identified_port, udp_slot_state::proxied, entry, 600);
    ASSERT_EQ(late.outcome, clew::udp_publish_outcome::late_rejected);
    const auto identified_close = fixture.tracker->on_close(identified_port, 1234, 8, 601);
    ASSERT_TRUE(identified_close.old.has_value());
    ASSERT_EQ(fixture.tracker->state(identified_port), udp_slot_state::empty);

    constexpr uint16_t unknown_port = 55106;
    auto unknown = make_udp_datagram(unknown_port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                     443, 0x33, 2100);
    fixture.send(unknown, 700);
    ASSERT_EQ(fixture.tracker->state(unknown_port), udp_slot_state::abandoned);
    const auto unknown_close = fixture.tracker->on_close(unknown_port, 4321, 99, 701);
    ASSERT_TRUE(unknown_close.old.has_value());
    ASSERT_EQ(fixture.tracker->state(unknown_port), udp_slot_state::empty);

    constexpr uint16_t closed_port = 55107;
    fixture.parker->publish(closed_port, udp_slot_state::proxied, entry, 800);
    fixture.parker->close(closed_port, 1234, 8, 900);
    auto stale = make_udp_datagram(closed_port);
    const auto sent_before = fixture.sent().size();
    fixture.send(stale, 899);
    ASSERT_EQ(fixture.sent().size(), sent_before);
    ASSERT_EQ(fixture.network->stale_drop_count(), 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
}

TEST(parking_pending_oversize_overflow_and_pool_full_drop_without_bypass) {
    ParkingFixture fixture;
    constexpr uint16_t overflow_port = 55106;
    for (uint8_t marker = 0; marker < clew::UdpPacketParker::MAX_PACKETS_PER_PORT; ++marker) {
        auto packet = make_udp_datagram(overflow_port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                        443, marker);
        fixture.send(packet, 700 + marker);
    }
    auto ninth = make_udp_datagram(overflow_port);
    fixture.send(ninth, 720);
    auto oversized = make_udp_datagram(overflow_port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                       443, 0x33, 2100);
    fixture.send(oversized, 721);
    ASSERT_EQ(fixture.parker->snapshot().pending_overflow_drops, 1u);
    ASSERT_EQ(fixture.parker->snapshot().pending_oversize_drops, 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 8u);
    ASSERT_TRUE(fixture.sent().empty());

    for (uint16_t port = 55107; port < 55107 + 24; ++port) {
        auto packet = make_udp_datagram(port);
        fixture.send(packet, 730 + port - 55107);
    }
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 32u);
    constexpr uint16_t empty_port = 55140;
    auto empty = make_udp_datagram(empty_port);
    fixture.send(empty, 800);
    ASSERT_EQ(fixture.sent().size(), 1u);
    ASSERT_EQ(fixture.sent()[0].address.Outbound, 1);
    ASSERT_EQ(fixture.tracker->state(empty_port), udp_slot_state::abandoned);
    ASSERT_EQ(fixture.parker->snapshot().pool_exhausted, 1u);

    auto extra = make_udp_datagram(55107);
    fixture.send(extra, 801);
    ASSERT_EQ(fixture.parker->snapshot().pending_pool_exhausted, 1u);
    ASSERT_EQ(fixture.sent().size(), 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 32u);

    for (uint16_t port = 55107; port < 55107 + 24; ++port) {
        auto closed = fixture.tracker->on_close(port, 1, 0, 900 + port - 55107);
        if (closed.parked.valid()) fixture.parker->drop(closed.parked);
    }
    auto overflow_close = fixture.tracker->on_close(overflow_port, 1, 0, 1000);
    ASSERT_TRUE(overflow_close.parked.valid());
    fixture.parker->drop(overflow_close.parked);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
}

TEST(parking_watchdog_releases_fifo_direct_and_pins_generation) {
    ParkingFixture fixture(5);
    constexpr uint16_t port = 55141;
    for (uint8_t marker = 1; marker <= 2; ++marker) {
        auto packet = make_udp_datagram(port, clew::CidrRange::ip_to_uint("203.0.113.9"),
                                        443, marker);
        fixture.send(packet, 1000 + marker);
    }
    ASSERT_TRUE(wait_for([&] { return fixture.sent().size() == 2; }, 1s));
    const auto sent = fixture.sent();
    ASSERT_EQ(sent[0].packet[28], 1);
    ASSERT_EQ(sent[1].packet[28], 2);
    ASSERT_EQ(sent[0].address.Outbound, 1);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::abandoned);
    ASSERT_EQ(fixture.parker->snapshot().released_by_watchdog, 2u);
    ASSERT_EQ(fixture.parker->snapshot().released_by_decision, 0u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
    const auto late = fixture.tracker->publish(
        port, udp_slot_state::proxied, clew::UdpTrackerEntry{}, 1001);
    ASSERT_EQ(late.outcome, clew::udp_publish_outcome::late_rejected);
}

TEST(parking_decided_oversize_drops_during_barrier_without_pool_overflow) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::PolicyPublisher publisher;
    clew::PolicyReader reader(publisher);
    clew::UdpPacketParker parker(*tracker, 50, 32);
    std::mutex mutex;
    std::condition_variable condition;
    struct SentInfo {
        uint8_t marker;
        UINT length;
        UINT outbound;
    };
    std::vector<SentInfo> sent;
    bool first_started = false;
    bool unblock_first = false;
    bool abort_gate = false;

    clew::windivert_network_udp network(
        *tracker, uint16_t{19999}, table, publisher, &parker,
        [&mutex, &condition, &sent, &first_started, &unblock_first, &abort_gate](
            const uint8_t* packet, UINT length, const WINDIVERT_ADDRESS* address) {
            std::unique_lock lock(mutex);
            const auto marker = packet[28];
            sent.push_back({marker, length, address->Outbound});
            if (marker == 1) {
                first_started = true;
                condition.notify_all();
                condition.wait_for(lock, 5s, [&unblock_first, &abort_gate] {
                    return unblock_first || abort_gate;
                });
            }
            return true;
        });
    network.start_parker();

    struct ScopedGateUnblock {
        std::mutex& mutex;
        std::condition_variable& condition;
        bool& abort_gate;

        ScopedGateUnblock(std::mutex& mu,
                          std::condition_variable& cv,
                          bool& abort_flag) noexcept
            : mutex(mu), condition(cv), abort_gate(abort_flag) {}
        ScopedGateUnblock(const ScopedGateUnblock&) = delete;
        ScopedGateUnblock& operator=(const ScopedGateUnblock&) = delete;
        ScopedGateUnblock(ScopedGateUnblock&&) = delete;
        ScopedGateUnblock& operator=(ScopedGateUnblock&&) = delete;

        ~ScopedGateUnblock() noexcept {
            try {
                {
                    std::lock_guard lock(mutex);
                    abort_gate = true;
                }
                condition.notify_all();
            } catch (...) {
                // Best-effort test teardown; destructors must not throw.
            }
        }
    };
    ScopedGateUnblock unblock_guard{mutex, condition, abort_gate};

    auto send_via_network = [&network, &reader](
                                uint16_t port, uint8_t marker, int64_t timestamp,
                                size_t payload_size = 32) {
        auto packet = make_udp_datagram(
            port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, marker, payload_size);
        WINDIVERT_ADDRESS address{};
        address.Timestamp = timestamp;
        address.Outbound = 1;
        network.handle_datagram(packet.data(), static_cast<UINT>(packet.size()),
                                &address, reader);
    };
    auto wait_first_started = [&mutex, &condition, &first_started] {
        std::unique_lock lock(mutex);
        ASSERT_TRUE(condition.wait_for(lock, 5s, [&first_started] { return first_started; }));
    };
    auto release_first = [&mutex, &condition, &unblock_first] {
        std::lock_guard lock(mutex);
        unblock_first = true;
        condition.notify_all();
    };
    auto reset_gate = [&mutex, &first_started, &unblock_first] {
        std::lock_guard lock(mutex);
        first_started = false;
        unblock_first = false;
    };

    constexpr uint16_t proxied_port = 55145;
    send_via_network(proxied_port, 1, 1100);
    send_via_network(proxied_port, 2, 1101);
    const auto view = tracker->load(proxied_port);
    const clew::udp_parked_ref head{
        clew::udp_word_idx(view.word), clew::udp_word_gen(view.word)};
    auto oversized_4k = make_udp_datagram(
        proxied_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x66, 4096);
    WINDIVERT_ADDRESS addr{};
    addr.Timestamp = 1102;
    addr.Outbound = 1;
    ASSERT_EQ(parker.append(head, oversized_4k.data(),
                            static_cast<UINT>(oversized_4k.size()), addr, proxied_port),
              clew::udp_append_result::oversize_dropped);
    ASSERT_EQ(parker.snapshot().pending_oversize_drops, 1u);

    clew::UdpTrackerEntry proxied_entry;
    proxied_entry.pid = 1234;
    proxied_entry.group_id = 1;
    const auto proxied_pub = parker.publish(
        proxied_port, udp_slot_state::proxied, proxied_entry, 1103);
    proxied_entry.bind_gen = proxied_pub.generation;
    wait_first_started();

    auto oversized_16k = make_udp_datagram(
        proxied_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x77, 16384);
    auto third = make_udp_datagram(
        proxied_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 3, 32);
    ASSERT_TRUE(parker.append_decided(
        proxied_port, udp_slot_state::proxied, proxied_entry,
        oversized_16k.data(), static_cast<UINT>(oversized_16k.size()), addr));
    ASSERT_TRUE(parker.append_decided(
        proxied_port, udp_slot_state::proxied, proxied_entry,
        third.data(), static_cast<UINT>(third.size()), addr));
    release_first();

    ASSERT_TRUE(wait_for([&mutex, &sent] {
        std::lock_guard lock(mutex);
        return sent.size() == 3;
    }));
    {
        std::lock_guard lock(mutex);
        ASSERT_EQ(sent[0].marker, 1);
        ASSERT_EQ(sent[1].marker, 2);
        ASSERT_EQ(sent[2].marker, 3);
        for (const auto& info : sent) ASSERT_EQ(info.outbound, 0u);
    }
    ASSERT_TRUE(wait_for([&parker] { return parker.snapshot().pool_in_use == 0u; }));
    ASSERT_EQ(parker.snapshot().pending_oversize_drops, 2u);
    ASSERT_EQ(parker.snapshot().gen_mismatch, 0u);
    ASSERT_EQ(parker.snapshot().stale_drops, 0u);

    // Steady-state large datagrams bypass the pool once the release barrier drains.
    send_via_network(proxied_port, 0x55, 1104, 4096);
    {
        std::lock_guard lock(mutex);
        ASSERT_EQ(sent.size(), 4u);
        ASSERT_EQ(sent[3].marker, 0x55);
        ASSERT_EQ(sent[3].length, static_cast<UINT>(28 + 4096));
        ASSERT_EQ(sent[3].outbound, 0u);
    }

    // Also verify direct and abandoned barriers drop oversized datagrams safely.
    reset_gate();
    constexpr uint16_t direct_port = 55148;
    send_via_network(direct_port, 1, 1200);
    send_via_network(direct_port, 2, 1201);
    clew::UdpTrackerEntry direct_entry;
    direct_entry.pid = 1235;
    const auto direct_pub = parker.publish(
        direct_port, udp_slot_state::direct, direct_entry, 1202);
    direct_entry.bind_gen = direct_pub.generation;
    wait_first_started();
    auto direct_oversized = make_udp_datagram(
        direct_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x78, 16384);
    ASSERT_TRUE(parker.append_decided(
        direct_port, udp_slot_state::direct, direct_entry,
        direct_oversized.data(), static_cast<UINT>(direct_oversized.size()), addr));
    release_first();
    ASSERT_TRUE(wait_for([&mutex, &sent] {
        std::lock_guard lock(mutex);
        return sent.size() == 6;
    }));
    ASSERT_TRUE(wait_for([&parker] { return parker.snapshot().pool_in_use == 0u; }));

    reset_gate();
    constexpr uint16_t abandoned_port = 55149;
    send_via_network(abandoned_port, 1, 1300);
    send_via_network(abandoned_port, 2, 1301);
    parker.publish(abandoned_port, udp_slot_state::abandoned, {}, 1302);
    wait_first_started();
    auto abandoned_oversized = make_udp_datagram(
        abandoned_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x79, 16384);
    ASSERT_TRUE(parker.append_decided(
        abandoned_port, udp_slot_state::abandoned, {},
        abandoned_oversized.data(), static_cast<UINT>(abandoned_oversized.size()), addr));
    release_first();
    ASSERT_TRUE(wait_for([&mutex, &sent] {
        std::lock_guard lock(mutex);
        return sent.size() == 8;
    }));
    ASSERT_TRUE(wait_for([&parker] { return parker.snapshot().pool_in_use == 0u; }));
    ASSERT_EQ(parker.snapshot().pending_oversize_drops, 4u);
    ASSERT_EQ(parker.snapshot().gen_mismatch, 0u);
    ASSERT_EQ(parker.snapshot().stale_drops, 0u);
    network.close();
}

TEST(parking_watchdog_does_not_abandon_already_decided_chain) {
    ParkingFixture fixture(5);

    // Mid-publish lock-split: tracker already transitioned to proxied while
    // the old pending chain is still present in parker.chains_.
    constexpr uint16_t port = 55146;
    auto first = make_udp_datagram(
        port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x41);
    fixture.send(first, 100);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::pending);

    clew::UdpTrackerEntry entry;
    entry.pid = 4242;
    entry.group_id = 1;
    entry.endpoint_id = 9;
    const auto pub = fixture.tracker->publish(port, udp_slot_state::proxied, entry, 101);
    ASSERT_EQ(pub.outcome, clew::udp_publish_outcome::released_parked);
    ASSERT_TRUE(pub.parked.valid());
    entry.bind_gen = pub.generation;

    ASSERT_FALSE(fixture.parker->abandon(
        pub.parked, port, fixture.tracker->load(port).word, 100));
    std::this_thread::sleep_for(30ms);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::proxied);
    ASSERT_EQ(fixture.parker->snapshot().released_by_watchdog, 0u);
    ASSERT_TRUE(fixture.sent().empty());

    fixture.parker->release(pub.parked, port, udp_slot_state::proxied, entry);
    ASSERT_TRUE(wait_for([&fixture] { return fixture.sent().size() == 1; }));
    ASSERT_TRUE(wait_for([&fixture] { return fixture.parker->snapshot().pool_in_use == 0; }));
    ASSERT_EQ(fixture.sent()[0].address.Outbound, 0);
    ASSERT_EQ(fixture.sent()[0].packet[28], 0x41);
    ASSERT_EQ(fixture.parker->snapshot().gen_mismatch, 0u);
    ASSERT_EQ(fixture.parker->snapshot().stale_drops, 0u);

    auto second = make_udp_datagram(
        port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x42);
    fixture.send(second, 102);
    ASSERT_EQ(fixture.sent().size(), 2u);
    ASSERT_EQ(fixture.sent()[1].address.Outbound, 0);
    ASSERT_EQ(fixture.network->abandoned_pass_count(), 0u);

    // Mid-close lock-split: tracker already transitioned to empty while
    // the old pending chain is still present in parker.chains_.
    constexpr uint16_t close_port = 55147;
    auto close_pkt = make_udp_datagram(
        close_port, clew::CidrRange::ip_to_uint("203.0.113.9"), 443, 0x43);
    fixture.send(close_pkt, 200);
    const auto closed = fixture.tracker->on_close(close_port, 4242, 9, 201);
    ASSERT_TRUE(closed.parked.valid());
    std::this_thread::sleep_for(30ms);
    ASSERT_EQ(fixture.tracker->state(close_port), udp_slot_state::empty);
    ASSERT_EQ(fixture.parker->snapshot().released_by_watchdog, 0u);

    fixture.parker->drop(closed.parked);
    ASSERT_EQ(fixture.parker->snapshot().dropped_on_close, 1u);
    ASSERT_EQ(fixture.parker->snapshot().pool_in_use, 0u);
}

TEST(parking_kill_switch_preserves_unparked_and_decided_paths) {
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::PolicyPublisher publisher;
    clew::PolicyReader reader(publisher);
    std::vector<CapturedDatagram> sent;
    clew::windivert_network_udp network(
        *tracker, uint16_t{19999}, table, publisher, nullptr,
        [&](uint8_t* packet, UINT length, WINDIVERT_ADDRESS* address) {
            sent.push_back({{packet, packet + length}, *address});
            return true;
        });
    constexpr uint16_t port = 55142;
    auto packet = make_udp_datagram(port);
    WINDIVERT_ADDRESS address{};
    address.Outbound = 1;
    address.Timestamp = 1100;
    network.handle_datagram(packet.data(), static_cast<UINT>(packet.size()), &address, reader);
    ASSERT_EQ(sent.size(), 1u);
    ASSERT_EQ(tracker->state(port), udp_slot_state::empty);

    clew::UdpTrackerEntry entry;
    entry.pid = 1234;
    tracker->put_new_bind(port, entry);
    auto proxied = make_udp_datagram(port);
    network.handle_datagram(proxied.data(), static_cast<UINT>(proxied.size()), &address, reader);
    ASSERT_EQ(sent.size(), 2u);
    ASSERT_EQ(sent[1].address.Outbound, 0);

    tracker->publish(port, udp_slot_state::direct, entry, 1101);
    address.Outbound = 1;
    auto direct = make_udp_datagram(port);
    network.handle_datagram(direct.data(), static_cast<UINT>(direct.size()), &address, reader);
    ASSERT_EQ(sent.size(), 3u);
    ASSERT_EQ(sent[2].address.Outbound, 1);
    ASSERT_EQ(network.direct_pass_count(), 1u);
    ASSERT_EQ(network.abandoned_pass_count(), 0u);

    ASSERT_TRUE(tracker->pin_abandoned(port, tracker->load(port).word, 1102));
    auto abandoned = make_udp_datagram(port);
    network.handle_datagram(abandoned.data(), static_cast<UINT>(abandoned.size()), &address, reader);
    ASSERT_EQ(sent.size(), 4u);
    ASSERT_EQ(sent[3].address.Outbound, 1);
    ASSERT_EQ(network.direct_pass_count(), 1u);
    ASSERT_EQ(network.abandoned_pass_count(), 1u);
    network.close();
}

struct SocketEventFixture {
    SocketEventFixture()
        : strand(asio::make_strand(ioc))
        , manager(ioc, {}, test_options())
        , parker(*tracker, 50, 32)
        , socket(ioc, strand, tree, rules, *tracker, table, manager,
                 [](DWORD) { return true; }, &parker) {
        parker.start([](uint8_t*, UINT, WINDIVERT_ADDRESS*,
                        udp_slot_state, const clew::UdpTrackerEntry&) { return true; });
    }

    ~SocketEventFixture() {
        parker.stop();
        manager.stop();
        ioc.stop();
    }

    asio::io_context ioc;
    asio::strand<asio::io_context::executor_type> strand;
    clew::flat_tree tree;
    clew::rule_engine_v3 rules;
    std::unique_ptr<clew::UdpPortTracker> tracker{std::make_unique<clew::UdpPortTracker>()};
    clew::UdpSessionTable table;
    clew::Socks5UdpManager manager;
    clew::UdpPacketParker parker;
    clew::windivert_socket_udp socket;
};

TEST(socket_self_publishes_direct_and_close_clears_it) {
    SocketEventFixture fixture;
    constexpr uint16_t port = 55150;
    WINDIVERT_ADDRESS address{};
    address.Event = WINDIVERT_EVENT_SOCKET_BIND;
    address.Timestamp = 1200;
    address.Socket.ProcessId = GetCurrentProcessId();
    address.Socket.LocalPort = port;
    address.Socket.EndpointId = 71;
    fixture.socket.on_socket_event(address);

    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::direct);
    ASSERT_EQ(fixture.tracker->get(port)->pid, GetCurrentProcessId());
    ASSERT_EQ(fixture.socket.snapshot().self_direct, 1u);
    address.Event = WINDIVERT_EVENT_SOCKET_CLOSE;
    address.Timestamp = 1201;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::empty);
}

TEST(socket_pid4_echo_and_proxied_to_direct_retire_old_generation) {
    SocketEventFixture fixture;
    constexpr DWORD pid = 1234;
    constexpr uint16_t port = 55151;
    const auto index = fixture.tree.add_entry(
        pid, 0, 1, clew::ROOT_PSN_SENTINEL, FILETIME{}, L"app.exe");
    fixture.tree.mark_root(index);
    fixture.rules.manual_hijack(fixture.tree, pid, 1);
    fixture.rules.set_default_exclude_cidrs({"203.0.113.0/24"});

    clew::UdpTrackerEntry entry;
    entry.pid = pid;
    entry.group_id = 1;
    entry.endpoint_id = 72;
    const auto generation = fixture.tracker->put_new_bind(port, entry);
    clew::UdpSession session;
    session.pid = pid;
    session.group_id = 1;
    session.endpoint_id = 72;
    session.bind_gen = generation;
    ASSERT_TRUE(fixture.table.upsert(port, session));

    WINDIVERT_ADDRESS address{};
    address.Event = WINDIVERT_EVENT_SOCKET_CONNECT;
    address.Timestamp = 1300;
    address.Socket.ProcessId = 4;
    address.Socket.LocalPort = port;
    address.Socket.EndpointId = 72;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::proxied);
    ASSERT_EQ(fixture.tracker->get(port)->bind_gen, generation);
    ASSERT_EQ(fixture.socket.snapshot().pid4_echo_ignored, 1u);
    ASSERT_EQ(fixture.socket.snapshot().pid4_connect_ignored, 1u);

    address.Socket.ProcessId = pid;
    address.Socket.RemoteAddr[0] = clew::CidrRange::ip_to_uint("203.0.113.9");
    address.Socket.RemotePort = 443;
    address.Timestamp = 1301;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::direct);
    ASSERT_EQ(fixture.tracker->get(port)->pid, pid);
    ASSERT_FALSE(fixture.table.lookup(port).has_value());
    ASSERT_EQ(fixture.socket.snapshot().direct_decisions, 1u);
}

TEST(socket_pid4_bind_releases_pending_as_direct_without_watchdog) {
    SocketEventFixture fixture;
    constexpr uint16_t port = 55152;
    auto packet = make_udp_datagram(port);
    WINDIVERT_ADDRESS network{};
    network.Timestamp = 1400;
    network.Outbound = 1;
    {
        auto ordered = fixture.parker.lock_port(port);
        const auto result = fixture.parker.park_first(
            packet.data(), static_cast<UINT>(packet.size()), network, port,
            fixture.tracker->load(port).word);
        ASSERT_EQ(result, clew::udp_park_result::parked);
    }
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::pending);

    WINDIVERT_ADDRESS address{};
    address.Event = WINDIVERT_EVENT_SOCKET_BIND;
    address.Timestamp = 1401;
    address.Socket.ProcessId = 4;
    address.Socket.LocalPort = port;
    address.Socket.EndpointId = 73;
    fixture.socket.on_socket_event(address);
    ASSERT_TRUE(wait_for([&] { return fixture.parker.snapshot().pool_in_use == 0; }));
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::direct);
    ASSERT_EQ(fixture.socket.snapshot().direct_decisions, 1u);
    ASSERT_EQ(fixture.socket.snapshot().pid4_echo_ignored, 0u);
    ASSERT_EQ(fixture.socket.snapshot().pid4_connect_ignored, 0u);
    ASSERT_EQ(fixture.parker.snapshot().released_by_decision_direct, 1u);
    ASSERT_EQ(fixture.parker.snapshot().released_by_decision_proxied, 0u);
    ASSERT_EQ(fixture.parker.snapshot().released_by_watchdog, 0u);
}

TEST(socket_pid4_connect_is_ignored_on_empty_and_abandoned) {
    SocketEventFixture fixture;
    constexpr uint16_t port = 55153;
    WINDIVERT_ADDRESS address{};
    address.Event = WINDIVERT_EVENT_SOCKET_CONNECT;
    address.Timestamp = 1400;
    address.Socket.ProcessId = 4;
    address.Socket.LocalPort = port;
    address.Socket.EndpointId = 74;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::empty);
    ASSERT_EQ(fixture.socket.snapshot().pid4_connect_ignored, 1u);
    ASSERT_EQ(fixture.socket.snapshot().direct_decisions, 0u);

    const auto view = fixture.tracker->load(port);
    ASSERT_TRUE(fixture.tracker->try_park(port, view.word, 1, 0, 1401));
    ASSERT_TRUE(fixture.tracker->pin_abandoned(
        port, fixture.tracker->load(port).word, 1401));
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::abandoned);
    address.Timestamp = 1402;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::abandoned);
    ASSERT_EQ(fixture.socket.snapshot().pid4_connect_ignored, 2u);
    ASSERT_EQ(fixture.socket.snapshot().direct_decisions, 0u);
}

TEST(socket_pid4_connect_does_not_release_pending_before_real_bind) {
    SocketEventFixture fixture;
    constexpr DWORD app_pid = 1234;
    constexpr uint16_t port = 55154;
    const auto index = fixture.tree.add_entry(
        app_pid, 0, 1, clew::ROOT_PSN_SENTINEL, FILETIME{}, L"app.exe");
    fixture.tree.mark_root(index);
    fixture.rules.manual_hijack(fixture.tree, app_pid, 1);

    auto packet = make_udp_datagram(port);
    WINDIVERT_ADDRESS network{};
    network.Timestamp = 1400;
    network.Outbound = 1;
    {
        auto ordered = fixture.parker.lock_port(port);
        ASSERT_EQ(fixture.parker.park_first(
            packet.data(), static_cast<UINT>(packet.size()), network, port,
            fixture.tracker->load(port).word), clew::udp_park_result::parked);
    }

    WINDIVERT_ADDRESS address{};
    address.Event = WINDIVERT_EVENT_SOCKET_CONNECT;
    address.Timestamp = 1401;
    address.Socket.ProcessId = 4;
    address.Socket.LocalPort = port;
    address.Socket.EndpointId = 75;
    fixture.socket.on_socket_event(address);
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::pending);
    ASSERT_EQ(fixture.parker.snapshot().released_by_decision, 0u);
    ASSERT_EQ(fixture.socket.snapshot().pid4_connect_ignored, 1u);

    address.Event = WINDIVERT_EVENT_SOCKET_BIND;
    address.Timestamp = 1402;
    address.Socket.ProcessId = app_pid;
    fixture.socket.on_socket_event(address);
    ASSERT_TRUE(wait_for([&] { return fixture.parker.snapshot().pool_in_use == 0; }));
    ASSERT_EQ(fixture.tracker->state(port), udp_slot_state::proxied);
    ASSERT_EQ(fixture.parker.snapshot().released_by_decision_direct, 0u);
    ASSERT_EQ(fixture.parker.snapshot().released_by_decision_proxied, 1u);
    ASSERT_EQ(fixture.parker.snapshot().released_by_watchdog, 0u);
}

TEST(pool_generation_wraps_within_tracker_word_width) {
    ASSERT_EQ(clew::UdpPacketParker::next_pool_generation(1), 2u);
    ASSERT_EQ(clew::UdpPacketParker::next_pool_generation(0xFFFFFEu), 0xFFFFFFu);
    ASSERT_EQ(clew::UdpPacketParker::next_pool_generation(0xFFFFFFu), 1u);
    ASSERT_EQ(clew::udp_word_gen(clew::udp_pack_word(
                  udp_slot_state::pending,
                  clew::UdpPacketParker::next_pool_generation(0xFFFFFFu), 7)),
              1u);
}

TEST(handshake_interruption_and_permit_accounting) {
    MockSocks5Server server;
    IoRunner runner;
    auto options = test_options();
    options.handshake_timeout = 60ms;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    for (auto behavior : {MockSocks5Server::Behavior::StallGreeting,
                          MockSocks5Server::Behavior::StallAssociateHalf}) {
        server.set_behavior(behavior);
        auto session = manager.get_or_create(10000, 1, 10, 20, 1);
        ASSERT_TRUE(session);
        ASSERT_TRUE(wait_for([&] { return !session->is_alive(); }));
        ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);
    }

    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    auto closing = manager.get_or_create(10001, 1, 10, 20, 2);
    closing->request_close();
    ASSERT_TRUE(wait_for([&] { return manager.active_count() == 0; }));
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);

    manager.stop();
    runner.stop();
}

TEST(localhost_resolve_cancel_never_reopens_closed_session) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    IoRunner runner;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"localhost", server.tcp_port()}}}, test_options());
    runner.start();
    for (uint64_t generation = 1; generation <= 100; ++generation) {
        auto session = manager.get_or_create(10500, 1, 1, 1, generation);
        ASSERT_TRUE(session);
        session->request_close();
    }
    ASSERT_TRUE(wait_for([&] { return manager.active_count() == 0; }));
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);
    ASSERT_EQ(manager.global_queued_bytes(), 0u);
    manager.stop();
    runner.stop();
}

TEST(waiting_sessions_do_not_time_out_and_overflow_has_cooldown) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    IoRunner runner;
    auto options = test_options();
    options.max_concurrent_handshakes = 2;
    options.max_handshake_waiters = 2;
    options.handshake_timeout = 800ms;
    options.failure_cooldown = 500ms;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    std::vector<std::shared_ptr<clew::Socks5UdpSession>> sessions;
    for (uint16_t port = 11000; port < 11004; ++port) {
        auto session = manager.get_or_create(port, 1, 10, 20, port);
        ASSERT_TRUE(session);
        sessions.push_back(session);
    }
    auto snapshot = manager.group_snapshot(1);
    ASSERT_EQ(snapshot.handshakes_in_flight, 2u);
    ASSERT_EQ(snapshot.handshake_waiters, 2u);
    std::this_thread::sleep_for(150ms);
    ASSERT_EQ(manager.group_snapshot(1).handshake_waiters, 2u);
    ASSERT_TRUE(sessions[2]->is_alive());
    ASSERT_TRUE(sessions[3]->is_alive());

    ASSERT_FALSE(manager.get_or_create(12000, 1, 10, 20, 1));
    ASSERT_EQ(manager.wait_queue_overflow_drops(), 1u);
    ASSERT_FALSE(manager.get_or_create(12000, 1, 10, 20, 1));
    ASSERT_TRUE(manager.per_port_cooldown_drops() > 0);

    server.release_stalled();
    for (const auto& session : sessions) {
        ASSERT_TRUE(wait_for([&] { return session->is_ready(); }));
    }
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);
    ASSERT_EQ(manager.group_snapshot(1).handshake_waiters, 0u);

    manager.stop();
    runner.stop();
}

TEST(default_limits_allow_64_connecting_and_256_waiters) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    IoRunner runner;
    auto options = test_options();
    options.handshake_timeout = 10s;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    std::vector<std::shared_ptr<clew::Socks5UdpSession>> sessions;
    for (uint16_t port = 12500; port < 12820; ++port) {
        auto session = manager.get_or_create(port, 1, 1, 1, port);
        ASSERT_TRUE(session);
        sessions.push_back(session);
    }
    const auto snapshot = manager.group_snapshot(1);
    ASSERT_EQ(snapshot.handshakes_in_flight, 64u);
    ASSERT_EQ(snapshot.handshake_waiters, 256u);
    ASSERT_FALSE(manager.get_or_create(12820, 1, 1, 1, 12820));
    ASSERT_EQ(manager.wait_queue_overflow_drops(), 1u);

    manager.stop();
    runner.stop();
}

TEST(permit_handoff_skips_closed_waiter) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    IoRunner runner;
    auto options = test_options();
    options.max_concurrent_handshakes = 1;
    options.handshake_timeout = 1s;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    auto first = manager.get_or_create(13000, 1, 1, 1, 1);
    auto waiting = manager.get_or_create(13001, 1, 1, 1, 2);
    ASSERT_TRUE(first && waiting);
    waiting->request_close();
    ASSERT_TRUE(wait_for([&] { return !waiting->is_alive(); }));
    server.release_stalled();
    ASSERT_TRUE(wait_for([&] { return first->is_ready(); }));
    first->request_close();
    ASSERT_TRUE(wait_for([&] { return manager.active_count() == 0; }));
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);

    for (uint64_t generation = 3; generation < 67; ++generation) {
        auto session = manager.get_or_create(13002, 1, 1, 1, generation);
        ASSERT_TRUE(session);
        ASSERT_TRUE(wait_for([&] { return session->is_ready(); }));
        session->request_close();
        ASSERT_TRUE(wait_for([&] { return !session->is_alive(); }));
    }
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);
    manager.stop();
    runner.stop();
}

TEST(manager_can_be_destroyed_before_io_context) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    auto ioc = std::make_unique<asio::io_context>();
    std::shared_ptr<clew::ManagerSharedState> state;
    std::shared_ptr<clew::Socks5UdpSession> session;
    {
        clew::Socks5UdpManager manager(*ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, test_options());
        state = manager.shared_state();
        session = manager.get_or_create(13400, 1, 1, 1, 1);
        ASSERT_TRUE(session->enqueue_packet(udp_frame(443)));
    }
    ASSERT_EQ(session->queued_bytes(), udp_frame(443).size());
    session.reset();
    ioc->stop();
    ioc.reset();
    ASSERT_TRUE(state);
    ASSERT_EQ(state->global_queued_bytes.load(), 0u);
    ASSERT_EQ(state->groups[1].handshakes_in_flight, 0u);
}

TEST(unexecuted_grant_handler_returns_permit_once) {
    auto state = std::make_shared<clew::ManagerSharedState>();
    clew::ManagerSharedState::GroupRuntime group;
    group.config = {"127.0.0.1", 1080};
    state->groups.emplace(1, std::move(group));
    state->groups[1].handshakes_in_flight = 1;

    auto ioc = std::make_unique<asio::io_context>();
    clew::UdpSessionIdentity identity{
        .app_port = 13500, .pid = 1, .group_id = 1,
        .endpoint_id = 1, .bind_gen = 1, .session_id = 1};
    auto session = std::make_shared<clew::Socks5UdpSession>(
        *ioc, state, identity, clew::UdpProxyGroupConfig{"127.0.0.1", 1080}, 1, false);
    session->start();
    session->grant_handshake(clew::UdpHandshakePermit(state, 1, 1, false));
    session.reset();
    ioc.reset();
    ASSERT_EQ(state->groups[1].handshakes_in_flight, 0u);

    state->groups[1].handshakes_in_flight = 1;
    clew::UdpHandshakePermit permit(state, 1, 1, false);
    permit.reset();
    permit.reset();
    ASSERT_EQ(state->groups[1].handshakes_in_flight, 0u);
}

TEST(domain_bnd_is_resolved_and_ipv6_bnd_fails_explicitly) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::DomainBnd);
    IoRunner runner;
    runner.start();

    auto domain = std::make_shared<clew::Socks5UdpSession>(
        runner.ioc, "127.0.0.1", server.tcp_port());
    domain->start();
    ASSERT_TRUE(wait_for([&] { return domain->is_ready(); }));
    ASSERT_TRUE(domain->relay_endpoint().address().is_loopback());
    domain->request_close();
    ASSERT_TRUE(wait_for([&] { return !domain->is_alive(); }));

    server.set_behavior(MockSocks5Server::Behavior::Ipv6Bnd);
    auto ipv6 = std::make_shared<clew::Socks5UdpSession>(
        runner.ioc, "127.0.0.1", server.tcp_port());
    ipv6->start();
    ASSERT_TRUE(wait_for([&] { return !ipv6->is_alive(); }));
    ASSERT_FALSE(ipv6->is_ready());
    runner.stop();
}

TEST(control_connection_fin_rst_churn_releases_resources) {
    MockSocks5Server server;
    IoRunner runner;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, test_options());
    runner.start();
    DWORD baseline_handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &baseline_handles);
    const auto baseline_udp = udp_socket_count_for_process();
    const auto baseline_tcp = tcp_socket_count_for_process();

    constexpr int iterations = 2000;
    for (int i = 0; i < iterations; ++i) {
        const auto port = static_cast<uint16_t>(14000 + (i % 2000));
        auto session = manager.get_or_create(port, 1, 1234, 99, i + 1);
        ASSERT_TRUE(session);
        ASSERT_TRUE(wait_for([&] { return session->is_ready(); }, 2s));
        server.close_all_controls((i & 1) != 0);
        ASSERT_TRUE(wait_for([&] { return !session->is_alive(); }, 2s));
        ASSERT_TRUE(wait_for([&] { return manager.active_count() == 0; }, 2s));
    }
    ASSERT_EQ(manager.control_lost_count(), static_cast<uint64_t>(iterations));
    ASSERT_EQ(manager.group_snapshot(1).handshakes_in_flight, 0u);
    ASSERT_EQ(manager.global_queued_bytes(), 0u);

    DWORD final_handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &final_handles);
    ASSERT_TRUE(final_handles < baseline_handles + 256);
    ASSERT_TRUE(udp_socket_count_for_process() <= baseline_udp + 8);
    ASSERT_TRUE(tcp_socket_count_for_process() <= baseline_tcp + 64);
    manager.stop();
    runner.stop();
}

TEST(queue_tail_drop_and_global_budget_are_returned) {
    MockSocks5Server server;
    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    IoRunner runner;
    auto options = test_options();
    options.max_concurrent_handshakes = 1;
    options.max_handshake_waiters = 300;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    auto session = manager.get_or_create(15000, 1, 1, 1, 1);
    const std::vector<uint8_t> first_packet(1000, 0x11);
    const std::vector<uint8_t> last_packet(536, 0x33);
    ASSERT_TRUE(session->enqueue_packet(first_packet));
    for (int i = 0; i < 64; ++i) {
        ASSERT_TRUE(session->enqueue_packet(std::vector<uint8_t>(1000, 0x22)));
    }
    ASSERT_TRUE(session->enqueue_packet(last_packet));
    ASSERT_FALSE(session->enqueue_packet(std::vector<uint8_t>(1, 0x44)));
    ASSERT_EQ(session->queued_bytes(), 65536u);
    ASSERT_EQ(session->dropped_queue_full(), 1u);

    server.release_stalled();
    ASSERT_TRUE(wait_for([&] { return session->is_ready(); }));
    ASSERT_TRUE(wait_for([&] { return server.udp_packet_count() >= 66; }));
    const auto received = server.received_frames();
    ASSERT_EQ(received[0], first_packet);
    ASSERT_EQ(received[65], last_packet);
    ASSERT_TRUE(std::none_of(received.begin(), received.end(), [](const auto& frame) {
        return frame.size() == 1 && frame[0] == 0x44;
    }));
    session->request_close();
    ASSERT_TRUE(wait_for([&] { return manager.global_queued_bytes() == 0; }));
    ASSERT_EQ(session->queued_bytes(), 0u);

    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    std::vector<std::shared_ptr<clew::Socks5UdpSession>> sessions;
    for (uint16_t port = 16000; port < 16256; ++port) {
        auto queued = manager.get_or_create(port, 1, 1, 1, port);
        ASSERT_TRUE(queued);
        sessions.push_back(queued);
        ASSERT_TRUE(queued->enqueue_packet(std::vector<uint8_t>(65536)));
    }
    ASSERT_EQ(manager.global_queued_bytes(), 16u * 1024u * 1024u);
    auto overflow = manager.get_or_create(16256, 1, 1, 1, 16256);
    ASSERT_TRUE(overflow);
    ASSERT_FALSE(overflow->enqueue_packet(std::vector<uint8_t>(1)));

    manager.stop();
    ASSERT_TRUE(wait_for([&] { return manager.global_queued_bytes() == 0; }));
    runner.stop();
}

TEST(circuit_threshold_local_failures_and_probe_recovery) {
    MockSocks5Server server;
    IoRunner runner;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, test_options());
    runner.start();

    auto ready = manager.get_or_create(17000, 1, 1, 1, 1);
    ASSERT_TRUE(wait_for([&] { return ready->is_ready(); }));
    server.set_behavior(MockSocks5Server::Behavior::Reject, 0x01);
    for (uint16_t port = 17001; port < 17003; ++port) {
        auto failed = manager.get_or_create(port, 1, 1, 1, port);
        ASSERT_TRUE(wait_for([&] { return !failed->is_alive(); }));
    }
    auto snapshot = manager.group_snapshot(1);
    ASSERT_EQ(snapshot.state, clew::UdpCircuitState::Healthy);
    ASSERT_EQ(snapshot.consecutive_failures, 2u);

    auto third = manager.get_or_create(17003, 1, 1, 1, 17003);
    ASSERT_TRUE(wait_for([&] { return !third->is_alive(); }));
    snapshot = manager.group_snapshot(1);
    ASSERT_EQ(snapshot.state, clew::UdpCircuitState::Degraded);
    ASSERT_TRUE(ready->is_ready());
    std::shared_ptr<clew::Socks5UdpSession> failed_probe;
    ASSERT_TRUE(wait_for([&] {
        failed_probe = manager.get_or_create(17004, 1, 1, 1, 17004);
        return failed_probe != nullptr;
    }, 1s));
    ASSERT_TRUE(wait_for([&] { return !failed_probe->is_alive(); }));
    ASSERT_FALSE(manager.get_or_create(17005, 1, 1, 1, 17005));

    server.set_behavior(MockSocks5Server::Behavior::StallGreeting);
    std::shared_ptr<clew::Socks5UdpSession> interrupted_probe;
    ASSERT_TRUE(wait_for([&] {
        interrupted_probe = manager.get_or_create(17006, 1, 1, 1, 17006);
        return interrupted_probe != nullptr;
    }, 2s));
    interrupted_probe->request_close();
    ASSERT_TRUE(wait_for([&] { return !interrupted_probe->is_alive(); }));
    ASSERT_TRUE(wait_for([&] { return !manager.group_snapshot(1).probe_in_flight; }));

    server.set_behavior(MockSocks5Server::Behavior::Normal);
    auto recovered = manager.get_or_create(17006, 1, 1, 1, 17006);
    ASSERT_TRUE(wait_for([&] { return recovered->is_ready(); }));
    ASSERT_EQ(manager.group_snapshot(1).state, clew::UdpCircuitState::Healthy);

    server.set_behavior(MockSocks5Server::Behavior::Reject, 0x02);
    for (uint16_t port = 17100; port < 17103; ++port) {
        auto local_failure = manager.get_or_create(port, 1, 1, 1, port);
        ASSERT_TRUE(wait_for([&] { return !local_failure->is_alive(); }));
    }
    ASSERT_EQ(manager.group_snapshot(1).state, clew::UdpCircuitState::Healthy);
    ASSERT_EQ(manager.group_snapshot(1).consecutive_failures, 0u);

    manager.stop();
    runner.stop();
}

TEST(circuit_ignores_old_epoch_and_success_resets_failures) {
    auto state = std::make_shared<clew::ManagerSharedState>();
    clew::ManagerSharedState::GroupRuntime group;
    group.config = {"127.0.0.1", 1080};
    state->groups.emplace(1, std::move(group));
    clew::UdpSessionIdentity identity{.app_port = 18000, .group_id = 1, .bind_gen = 1};

    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::ProxyFailure);
    ASSERT_EQ(state->groups[1].consecutive_failures, 1u);
    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::Success);
    ASSERT_EQ(state->groups[1].consecutive_failures, 0u);
    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::ProxyFailure);
    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::ProxyFailure);
    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::ProxyFailure);
    ASSERT_EQ(state->groups[1].state, clew::UdpCircuitState::Degraded);
    const auto epoch = state->groups[1].circuit_epoch;
    state->on_handshake_complete(identity, 1, false, clew::UdpHandshakeOutcome::Success);
    ASSERT_EQ(state->groups[1].state, clew::UdpCircuitState::Degraded);
    ASSERT_EQ(state->groups[1].circuit_epoch, epoch);
}

TEST(idle_collection_and_downstream_activity) {
    MockSocks5Server server;
    IoRunner runner;
    auto options = test_options();
    options.cleanup_interval = 20ms;
    options.dns_idle_timeout = 60ms;
    options.idle_timeout = 200ms;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, options);
    runner.start();

    auto normal = manager.get_or_create(19000, 1, 1, 1, 1);
    auto dns = manager.get_or_create(19001, 1, 1, 1, 2);
    ASSERT_TRUE(wait_for([&] { return normal->is_ready() && dns->is_ready(); }));
    ASSERT_TRUE(dns->enqueue_packet(udp_frame(53)));
    ASSERT_TRUE(wait_for([&] { return !dns->is_alive(); }));
    ASSERT_TRUE(normal->is_alive());

    for (int i = 0; i < 6; ++i) {
        ASSERT_TRUE(server.send_downstream(normal->local_udp_endpoint().port(), udp_frame(443)));
        std::this_thread::sleep_for(50ms);
    }
    ASSERT_TRUE(normal->is_alive());
    ASSERT_TRUE(wait_for([&] { return !normal->is_alive(); }));
    ASSERT_TRUE(wait_for([&] { return manager.active_count() == 0; }));

    manager.stop();
    runner.stop();
}

TEST(relay_round_trip_uses_actor_callbacks_and_identity_checks) {
    MockSocks5Server server;
    IoRunner runner;
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpSessionTable table;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, test_options());

    asio::io_context reservation_ioc;
    udp::socket reservation(reservation_ioc, {asio::ip::address_v4::loopback(), 0});
    const auto relay_port = reservation.local_endpoint().port();
    reservation.close();
    udp::socket client(reservation_ioc, {asio::ip::address_v4::loopback(), 0});
    const auto app_port = client.local_endpoint().port();

    clew::UdpTrackerEntry tracked;
    tracked.pid = 1234;
    tracked.group_id = 1;
    tracked.endpoint_id = 99;
    const auto generation = tracker->put_new_bind(app_port, tracked);
    clew::UdpSession session;
    session.orig_dst_addr = htonl(asio::ip::address_v4::loopback().to_uint());
    session.orig_dst_port = htons(53);
    session.app_src_addr = htonl(asio::ip::address_v4::loopback().to_uint());
    session.app_src_port = app_port;
    session.pid = tracked.pid;
    session.group_id = 1;
    session.endpoint_id = tracked.endpoint_id;
    session.bind_gen = generation;
    ASSERT_TRUE(table.upsert(app_port, session));

    clew::UdpRelay relay(runner.ioc, *tracker, table, manager, INVALID_HANDLE_VALUE, relay_port);
    ASSERT_TRUE(relay.start());
    runner.start();
    const std::array<uint8_t, 5> payload{1, 2, 3, 4, 5};
    asio::error_code ec;
    client.send_to(asio::buffer(payload),
                   {asio::ip::address_v4::loopback(), relay_port}, 0, ec);
    ASSERT_FALSE(ec);
    ASSERT_TRUE(wait_for([&] { return relay.upstream_count() == 1; }));
    ASSERT_TRUE(wait_for([&] { return relay.downstream_count() == 1; }));
    ASSERT_EQ(relay.injected_count(), 0u);

    manager.stop();
    relay.stop();
    runner.stop();
}

TEST(config_update_preserves_unchanged_group_and_retires_changed_group) {
    MockSocks5Server server;
    IoRunner runner;
    clew::Socks5UdpManager manager(runner.ioc, {{1, {"127.0.0.1", server.tcp_port()}}}, test_options());
    runner.start();
    auto session = manager.get_or_create(20000, 1, 1, 1, 1);
    ASSERT_TRUE(wait_for([&] { return session->is_ready(); }));
    const auto epoch = manager.group_snapshot(1).circuit_epoch;

    manager.update_groups({{1, {"127.0.0.1", server.tcp_port()}}});
    ASSERT_EQ(manager.get_or_create(20000, 1, 1, 1, 1), session);
    ASSERT_EQ(manager.group_snapshot(1).circuit_epoch, epoch);

    manager.update_groups({{1, {"localhost", server.tcp_port()}}});
    ASSERT_TRUE(wait_for([&] { return !session->is_alive(); }));
    ASSERT_EQ(manager.group_snapshot(1).circuit_epoch, epoch + 1);
    auto replacement = manager.get_or_create(20000, 1, 1, 1, 1);
    ASSERT_TRUE(replacement);
    ASSERT_TRUE(wait_for([&] { return replacement->is_ready(); }));
    ASSERT_TRUE(replacement != session);

    manager.stop();
    runner.stop();
}

static std::vector<uint8_t> dns_query(uint16_t id) {
    return {
        static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id & 0xff),
        0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
}

static bool receive_udp(udp::socket& socket, std::vector<uint8_t>& output,
                        std::chrono::milliseconds timeout) {
    asio::error_code ec;
    socket.non_blocking(true, ec);
    std::array<uint8_t, 4096> buffer{};
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        const auto size = socket.receive(asio::buffer(buffer), 0, ec);
        if (!ec) {
            output.assign(buffer.begin(), buffer.begin() + size);
            return true;
        }
        if (ec != asio::error::would_block && ec != asio::error::try_again) return false;
        std::this_thread::sleep_for(5ms);
    }
    return false;
}

TEST(dns_forwarder_routes_duplicate_ids_and_validates_source) {
    MockSocks5Server server;
    IoRunner runner;
    auto forwarder = std::make_shared<clew::dns_forwarder>(
        runner.ioc, "127.0.0.2", uint16_t{0}, "127.0.0.1", server.tcp_port(), "8.8.8.8", uint16_t{53});
    ASSERT_TRUE(forwarder->start());
    const auto listen = forwarder->local_endpoint();
    runner.start();

    asio::io_context client_ioc;
    udp::socket first(client_ioc, {asio::ip::address_v4::loopback(), 0});
    udp::socket second(client_ioc, {asio::ip::address_v4::loopback(), 0});
    const auto query = dns_query(0x4242);
    asio::error_code ec;
    first.send_to(asio::buffer(query), listen, 0, ec);
    second.send_to(asio::buffer(query), listen, 0, ec);
    std::vector<uint8_t> first_response;
    std::vector<uint8_t> second_response;
    ASSERT_TRUE(receive_udp(first, first_response, 2s));
    ASSERT_TRUE(receive_udp(second, second_response, 2s));
    ASSERT_TRUE(first_response.size() >= 2 && second_response.size() >= 2);
    ASSERT_EQ(first_response[0], 0x42);
    ASSERT_EQ(first_response[1], 0x42);
    ASSERT_EQ(second_response[0], 0x42);
    ASSERT_EQ(second_response[1], 0x42);

    server.set_spoof_source(true);
    first.send_to(asio::buffer(dns_query(0x4243)), listen, 0, ec);
    std::vector<uint8_t> spoofed;
    ASSERT_FALSE(receive_udp(first, spoofed, 300ms));

    forwarder->stop();
    runner.stop();
}

TEST(dns_forwarder_offline_upstream_recovers_without_listener_restart) {
    asio::io_context reservation_ioc;
    tcp::acceptor reservation(
        reservation_ioc, {asio::ip::address_v4::loopback(), 0});
    const auto proxy_port = reservation.local_endpoint().port();
    reservation.close();

    IoRunner runner;
    auto forwarder = std::make_shared<clew::dns_forwarder>(
        runner.ioc, "127.0.0.2", uint16_t{0}, "127.0.0.1", proxy_port, "8.8.8.8", uint16_t{53});
    ASSERT_TRUE(forwarder->start());
    const auto listen = forwarder->local_endpoint();
    runner.start();

    asio::io_context client_ioc;
    udp::socket client(client_ioc, {asio::ip::address_v4::loopback(), 0});
    asio::error_code ec;
    for (uint16_t attempt = 0; attempt < 100; ++attempt) {
        client.send_to(asio::buffer(dns_query(0x5000 + attempt)), listen, 0, ec);
    }
    std::vector<uint8_t> response;
    ASSERT_FALSE(receive_udp(client, response, 300ms));

    MockSocks5Server server(proxy_port);
    bool recovered = false;
    for (uint16_t attempt = 0; attempt < 20 && !recovered; ++attempt) {
        client.send_to(asio::buffer(dns_query(0x5001 + attempt)), listen, 0, ec);
        recovered = receive_udp(client, response, 250ms);
    }
    ASSERT_TRUE(recovered);
    ASSERT_TRUE(response.size() >= 2);
    ASSERT_TRUE(server.tcp_accept_count() <= 10);

    forwarder->stop();
    runner.stop();
}

TEST(dns_forwarder_fixed_port_restart_and_reconfigure) {
    MockSocks5Server server;
    IoRunner runner;
    runner.start();
    asio::io_context reservation_ioc;
    udp::socket reservation(
        reservation_ioc, {asio::ip::make_address("127.0.0.2"), 0});
    const auto listen_port = reservation.local_endpoint().port();
    reservation.close();

    for (int iteration = 0; iteration < 20; ++iteration) {
        auto forwarder = std::make_shared<clew::dns_forwarder>(
            runner.ioc, "127.0.0.2", listen_port,
            "127.0.0.1", server.tcp_port(), "8.8.8.8", uint16_t{53});
        forwarder->set_io_running(true);
        ASSERT_TRUE(forwarder->start());
        ASSERT_TRUE(forwarder->reconfigure(
            iteration % 2 == 0 ? "localhost" : "127.0.0.1",
            server.tcp_port(), "8.8.8.8", 53));
        forwarder->stop();
        forwarder.reset();
    }

    auto forwarder = std::make_shared<clew::dns_forwarder>(
        runner.ioc, "127.0.0.2", listen_port,
        "127.0.0.1", server.tcp_port(), "8.8.8.8", uint16_t{53});
    forwarder->set_io_running(true);
    ASSERT_TRUE(forwarder->start());
    udp::socket client(reservation_ioc, {asio::ip::address_v4::loopback(), 0});
    asio::error_code ec;
    client.send_to(asio::buffer(dns_query(0x6060)),
                   {asio::ip::make_address("127.0.0.2"), listen_port}, 0, ec);
    std::vector<uint8_t> response;
    ASSERT_TRUE(receive_udp(client, response, 2s));
    forwarder->stop();
    runner.stop();
}

TEST(dns_invalid_reconfigure_keeps_existing_service) {
    MockSocks5Server server;
    IoRunner runner;
    auto forwarder = std::make_shared<clew::dns_forwarder>(
        runner.ioc, "127.0.0.2", uint16_t{0},
        "127.0.0.1", server.tcp_port(), "8.8.8.8", uint16_t{53});
    forwarder->set_io_running(true);
    ASSERT_TRUE(forwarder->start());
    const auto listen = forwarder->local_endpoint();
    runner.start();

    asio::io_context client_ioc;
    udp::socket client(client_ioc, {asio::ip::address_v4::loopback(), 0});
    asio::error_code ec;
    client.send_to(asio::buffer(dns_query(0x6100)), listen, 0, ec);
    std::vector<uint8_t> response;
    ASSERT_TRUE(receive_udp(client, response, 2s));

    ASSERT_FALSE(forwarder->reconfigure(
        "127.0.0.1", server.tcp_port(), "not-an-ip", 53));
    ASSERT_FALSE(forwarder->reconfigure(
        "127.0.0.1", server.tcp_port(), "2001:4860:4860::8888", 53));
    ASSERT_EQ(forwarder->local_endpoint(), listen);

    client.send_to(asio::buffer(dns_query(0x6101)), listen, 0, ec);
    ASSERT_TRUE(receive_udp(client, response, 2s));
    ASSERT_TRUE(response.size() >= 2);
    ASSERT_EQ(response[0], 0x61);
    ASSERT_EQ(response[1], 0x01);
    forwarder->stop();
    runner.stop();
}

TEST(dns_forwarder_repeated_start_stop_and_bind_failure) {
    IoRunner runner;
    runner.start();
    for (int i = 0; i < 100; ++i) {
        auto forwarder = std::make_shared<clew::dns_forwarder>(
            runner.ioc, "127.0.0.2", uint16_t{0}, "127.0.0.1", uint16_t{9}, "8.8.8.8", uint16_t{53});
        std::weak_ptr<clew::dns_forwarder> weak = forwarder;
        ASSERT_TRUE(forwarder->start());
        forwarder->stop();
        forwarder.reset();
        ASSERT_TRUE(wait_for([&] { return weak.expired(); }, 1s));
    }
    runner.stop();

    asio::io_context ioc;
    udp::socket occupied(ioc, {asio::ip::make_address("127.0.0.2"), 0});
    const auto port = occupied.local_endpoint().port();
    const auto state_file = std::filesystem::temp_directory_path() /
        ("clew-udp-dns-test-" + std::to_string(GetCurrentProcessId()) + ".json");
    std::filesystem::remove(state_file);
    {
        clew::DnsManager manager(ioc, state_file);
        clew::DnsConfig config;
        config.enabled = true;
        config.listen_host = "127.0.0.2";
        config.listen_port = port;
        manager.apply(config, "127.0.0.1", uint16_t{9});
        ASSERT_FALSE(std::filesystem::exists(state_file));
    }
    {
        clew::DnsManager manager(ioc, state_file);
        clew::DnsConfig config;
        config.enabled = true;
        config.listen_host = "127.0.0.2";
        config.listen_port = 0;
        config.upstream_host = "2001:4860:4860::8888";
        manager.apply(config, "127.0.0.1", uint16_t{9});
        ASSERT_FALSE(std::filesystem::exists(state_file));
        config.upstream_host = "not-an-ip";
        manager.apply(config, "127.0.0.1", uint16_t{9});
        ASSERT_FALSE(std::filesystem::exists(state_file));
        config.listen_host = "invalid-listen-address";
        manager.apply(config, "127.0.0.1", uint16_t{9});
        ASSERT_FALSE(std::filesystem::exists(state_file));
    }
    std::filesystem::remove(state_file);
}

int main() {
    quill::Backend::start();
    auto sink = quill::Frontend::create_or_get_sink<quill::ConsoleSink>("test_udp_console");
    clew::g_logger = quill::Frontend::create_or_get_logger("test_udp", std::move(sink));
    clew::g_logger->set_log_level(quill::LogLevel::Warning);
    std::cout << "Clew UDP Stage 1 lifecycle tests\n";
    for (const auto& test : tests) {
        const auto started = Clock::now();
        try {
            test.function();
            ++g_pass;
            std::cout << "  [PASS] " << test.name << " ("
                      << std::chrono::duration_cast<std::chrono::milliseconds>(
                             Clock::now() - started).count() << "ms)\n";
        } catch (const std::exception& error) {
            ++g_fail;
            g_errors.push_back(test.name + ": " + error.what());
            std::cerr << "  [FAIL] " << test.name << ": " << error.what() << '\n';
        } catch (...) {
            ++g_fail;
            g_errors.push_back(test.name + ": unknown exception");
            std::cerr << "  [FAIL] " << test.name << ": unknown exception\n";
        }
    }
    std::cout << "Results: " << g_pass << " passed, " << g_fail
              << " failed, " << tests.size() << " total\n";
    for (const auto& error : g_errors) std::cerr << error << '\n';
    return g_fail == 0 ? 0 : 1;
}
