package com.kingvpn.king_vpn;

/** Immutable, core-neutral connection request shared by all runtime adapters. */
final class KingCoreSession {
    final String coreId;
    final String config;
    final String remark;
    final String serverAddress;
    final String serverPort;

    KingCoreSession(String coreId, String config, String remark, String serverAddress, String serverPort) {
        if (coreId == null || coreId.trim().isEmpty()) throw new IllegalArgumentException("core id is required");
        if (config == null || config.isEmpty()) throw new IllegalArgumentException("config is required");
        this.coreId = coreId.trim().toLowerCase(java.util.Locale.ROOT);
        this.config = config;
        this.remark = remark == null ? "" : remark;
        this.serverAddress = serverAddress == null ? "" : serverAddress;
        this.serverPort = serverPort == null ? "" : serverPort;
    }
}
