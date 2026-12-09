package com.kingvpn.king_vpn;

/** Alias adapter: one shared libbox runtime exposes the required protocol profiles. */
final class KingSingBoxCoreAdapter implements KingCoreAdapter {
    private final String coreId;
    private final KingSingBoxCoreRuntime runtime;

    KingSingBoxCoreAdapter(String coreId, KingSingBoxCoreRuntime runtime) {
        if (coreId == null || runtime == null) throw new IllegalArgumentException("core id and runtime are required");
        this.coreId = coreId;
        this.runtime = runtime;
    }

    @Override public String id() { return coreId; }
    @Override public boolean isRunning() { return runtime.isRunning(); }

    @Override public boolean start(KingCoreSession session, int tunFd) {
        if (!coreId.equals(session.coreId)) {
            throw new IllegalArgumentException("sing-box adapter received core " + session.coreId);
        }
        return runtime.start(session, tunFd);
    }

    @Override public void stop() { runtime.stop(); }
}
