#pragma once

#define ASIO_STANDALONE
#include <asio.hpp>

#include <filesystem>
#include <memory>
#include <string>

#include "config/types.hpp"
#include "core/dns_forwarder.hpp"
#include "core/log.hpp"
#include "core/system_dns.hpp"

namespace clew {

class DnsManager {
public:
    explicit DnsManager(asio::io_context& ioc,
                        std::filesystem::path state_file = "dns_state.json")
        : ioc_(ioc), state_file_(std::move(state_file)) {}

    ~DnsManager() noexcept {
        try { stop(); }
        catch (const std::exception& e) {
            PC_LOG_ERROR("[DNS-MGR] destructor caught: {}", e.what());
        } catch (...) {
            PC_LOG_ERROR("[DNS-MGR] destructor caught non-std exception");
        }
    }

    DnsManager(const DnsManager&) = delete;
    DnsManager& operator=(const DnsManager&) = delete;

    void recover_crash_state() {
        auto states = system_dns::load_state(state_file_);
        if (!states) return;
        PC_LOG_INFO("[DNS-MGR] Found dns_state.json from previous session, restoring...");
        for (const auto& state : *states) {
            if (system_dns::restore_interface_dns(state)) {
                PC_LOG_INFO("[DNS-MGR] Restored DNS for {}: mode={} servers={}",
                            state.friendly_name, state.automatic ? "automatic" : "manual",
                            state.dns_servers.size());
            }
        }
        system_dns::delete_state(state_file_);
    }

    void apply(const DnsConfig& config,
               const std::string& proxy_host, uint16_t proxy_port) {
        const bool was_enabled = current_cfg_.enabled;
        const bool want_enabled = config.enabled && config.mode == "forwarder";
        if (config.enabled && config.mode != "forwarder") {
            PC_LOG_WARN("[DNS-MGR] DNS mode '{}' not yet implemented (forwarder only)", config.mode);
        }

        if (!was_enabled && !want_enabled) {
            current_cfg_ = config;
            return;
        }
        if (!was_enabled && want_enabled) {
            if (!start_forwarder(config, proxy_host, proxy_port)) {
                current_cfg_ = DnsConfig{};
                return;
            }
            set_system_dns(config.listen_host);
            current_cfg_ = config;
            return;
        }
        if (was_enabled && !want_enabled) {
            stop_forwarder();
            restore_system_dns();
            current_cfg_ = config;
            return;
        }

        const bool listener_changed =
            current_cfg_.listen_host != config.listen_host ||
            current_cfg_.listen_port != config.listen_port;
        const bool upstream_changed =
            current_cfg_.upstream_host != config.upstream_host ||
            current_cfg_.upstream_port != config.upstream_port ||
            current_proxy_host_ != proxy_host || current_proxy_port_ != proxy_port;
        const bool listen_host_changed = current_cfg_.listen_host != config.listen_host;

        if (listener_changed) {
            PC_LOG_INFO("[DNS-MGR] Listener changed, restarting forwarder");
            stop_forwarder();
            if (!start_forwarder(config, proxy_host, proxy_port)) {
                restore_system_dns();
                current_cfg_ = DnsConfig{};
                return;
            }
        } else if (upstream_changed) {
            if (!forwarder_) {
                if (!start_forwarder(config, proxy_host, proxy_port)) {
                    restore_system_dns();
                    current_cfg_ = DnsConfig{};
                    return;
                }
            } else {
                if (!forwarder_->reconfigure(
                        proxy_host, proxy_port, config.upstream_host, config.upstream_port)) {
                    PC_LOG_WARN("[DNS-MGR] Keep previous DNS upstream after invalid config");
                    return;
                }
                current_proxy_host_ = proxy_host;
                current_proxy_port_ = proxy_port;
            }
        }
        if (listen_host_changed) {
            restore_system_dns();
            set_system_dns(config.listen_host);
        }
        current_cfg_ = config;
    }

    void set_io_running(bool running) {
        io_running_.store(running, std::memory_order_release);
        if (forwarder_) forwarder_->set_io_running(running);
    }

    void stop() {
        stop_forwarder();
        if (system_dns_modified_) restore_system_dns();
    }

private:
    asio::io_context& ioc_;
    std::filesystem::path state_file_;
    std::shared_ptr<dns_forwarder> forwarder_;
    DnsConfig current_cfg_{};
    std::string current_proxy_host_;
    uint16_t current_proxy_port_{0};
    std::atomic<bool> io_running_{false};
    bool system_dns_modified_{false};
    std::vector<system_dns::InterfaceDnsState> saved_states_;

    bool start_forwarder(const DnsConfig& config,
                         const std::string& proxy_host, uint16_t proxy_port) {
        try {
            forwarder_ = std::make_shared<dns_forwarder>(
                ioc_, config.listen_host, config.listen_port,
                proxy_host, proxy_port, config.upstream_host, config.upstream_port);
            forwarder_->set_io_running(io_running_.load(std::memory_order_acquire));
            if (!forwarder_->start()) {
                PC_LOG_WARN("[DNS-MGR] Forwarder failed to start");
                forwarder_.reset();
                return false;
            }
            PC_LOG_INFO("[DNS-MGR] Forwarder started: {}:{} -> SOCKS5 {}:{} -> {}:{}",
                        config.listen_host, config.listen_port,
                        proxy_host, proxy_port, config.upstream_host, config.upstream_port);
            current_proxy_host_ = proxy_host;
            current_proxy_port_ = proxy_port;
            return true;
        } catch (const std::exception& e) {
            PC_LOG_WARN("[DNS-MGR] Forwarder construction failed: {}", e.what());
            forwarder_.reset();
            return false;
        } catch (...) {
            PC_LOG_WARN("[DNS-MGR] Forwarder construction failed with non-std exception");
            forwarder_.reset();
            return false;
        }
    }

    void stop_forwarder() {
        if (!forwarder_) return;
        forwarder_->stop();
        forwarder_.reset();
        PC_LOG_INFO("[DNS-MGR] Forwarder stopped");
    }

    void set_system_dns(const std::string& listen_host) {
        auto interfaces = system_dns::enumerate_active_interfaces();
        if (interfaces.empty()) {
            PC_LOG_WARN("[DNS-MGR] No active IPv4 interfaces found, skip system DNS");
            return;
        }
        saved_states_ = interfaces;
        system_dns::save_state(state_file_, saved_states_);
        int succeeded = 0;
        for (const auto& state : interfaces) {
            if (system_dns::set_interface_dns(state.adapter_guid, {listen_host})) {
                ++succeeded;
                PC_LOG_INFO("[DNS-MGR] Set DNS {} on {} (had: {} servers)",
                            listen_host, state.friendly_name, state.dns_servers.size());
            }
        }
        system_dns_modified_ = succeeded > 0;
        if (succeeded == 0) {
            system_dns::delete_state(state_file_);
            saved_states_.clear();
        }
    }

    void restore_system_dns() {
        for (const auto& state : saved_states_) {
            if (system_dns::restore_interface_dns(state)) {
                PC_LOG_INFO("[DNS-MGR] Restored DNS on {}: mode={} servers={}",
                            state.friendly_name, state.automatic ? "automatic" : "manual",
                            state.dns_servers.size());
            }
        }
        system_dns::delete_state(state_file_);
        saved_states_.clear();
        system_dns_modified_ = false;
    }
};

} // namespace clew
