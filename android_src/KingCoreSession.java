package com.kingvpn.king_vpn;

/** Immutable, core-neutral connection request shared by all runtime adapters. */
final class KingCoreSession {
    final String config;
    final String remark;
    final String serverAddress;
    final String serverPort;

    KingCoreSession(String config, String remark, String serverAddress, String serverPort) {
        if (config == null || config.isEmpty()) throw new IllegalArgumentException("config is required");
        this.config = config;
        this.remark = remark == null ? "" : remark;
        this.serverAddress = serverAddress == null ? "" : serverAddress;
        this.serverPort = serverPort == null ? "" : serverPort;
    }
}
