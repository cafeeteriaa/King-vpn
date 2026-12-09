package com.kingvpn.king_vpn;

/**
 * Core-neutral contract for a backend that consumes the service-owned TUN FD.
 * Implementations must not create/stop Android VpnService instances or establish
 * their own TUN interface. The host serializes every lifecycle call.
 *
 * The tunFd passed to start() is borrowed: the service owns it and adapters must never close it. Native runtimes needing independent FD ownership must duplicate
 * it through KingTunCoordinator.duplicateForCore() and close only that duplicate
 * after a confirmed runtime stop.
 */
interface KingCoreAdapter {
    String id();
    boolean isRunning();
    boolean start(KingCoreSession session, int tunFd);
    void stop();

    /**
     * Lifecycle evidence from adapters that track their own state machine (KingCoreLifecycle).
     * Adapters without one report UNKNOWN, which leaves their existing host behavior unchanged.
     */
    default String lifecycleState() { return "UNKNOWN"; }
}
