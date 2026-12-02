package com.kingvpn.king_vpn;

/** Immutable, core-neutral connection request shared by all runtime adapters. */
public final class KingCoreSession {
    public final String coreId;
    public final String config;
    public final String remark;
    public final String serverAddress;
    public final String serverPort;

    public KingCoreSession(String coreId, String config, String remark, String serverAddress, String serverPort) {
        if (coreId == null || coreId.trim().isEmpty()) throw new IllegalArgumentException("core id is required");
        if (config == null || config.isEmpty()) throw new IllegalArgumentException("config is required");
        this.coreId = coreId.trim().toLowerCase(java.util.Locale.ROOT);
        this.config = config;
        this.remark = remark == null ? "" : remark;
        this.serverAddress = serverAddress == null ? "" : serverAddress;
        this.serverPort = serverPort == null ? "" : serverPort;
    }
}
