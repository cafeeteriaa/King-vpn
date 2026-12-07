package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Process-local registry of executable core adapters. Registration is explicit;
 * a capability name or parser is never promoted into a runnable backend.
 */
final class KingCoreAdapterRegistry {
    private final Map<String, KingCoreAdapter> adapters = new LinkedHashMap<>();

    synchronized void register(KingCoreAdapter adapter) {
        if (adapter == null) throw new IllegalArgumentException("adapter is required");
        String id = adapter.id();
        if (id == null || !id.matches("[a-z0-9][a-z0-9._-]*")) {
            throw new IllegalArgumentException("invalid core adapter id: " + id);
        }
        if (adapters.containsKey(id)) {
            throw new IllegalStateException("core adapter already registered: " + id);
        }
        adapters.put(id, adapter);
    }

    synchronized KingCoreAdapter require(String id) {
        KingCoreAdapter adapter = adapters.get(id);
        if (adapter == null) throw new IllegalArgumentException("core runtime unavailable: " + id);
        return adapter;
    }

    synchronized Set<String> registeredIds() {
        return Collections.unmodifiableSet(new java.util.LinkedHashSet<>(adapters.keySet()));
    }
}
