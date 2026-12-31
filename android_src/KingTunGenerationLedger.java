package com.kingvpn.king_vpn;

import java.util.HashSet;
import java.util.Set;

/**
 * Process-scoped ownership ledger for the TUN descriptor and the native core.
 *
 * Why process-scoped: the native core (Xray/Go runtime) is one instance per process, not
 * per Service object. A destroyed Service object can therefore still hold a TUN and a
 * retry while a newer Service object exists. Per-object flags cannot see that, so the
 * ownership facts live here, in one place, and every decision is taken against them.
 *
 * Model:
 *  - open() issues a generation id to each Service object. Ids are unique and increasing.
 *  - One generation may own the TUN (tunOwner). A different generation cannot claim it
 *    while it is owned. Recreating a Service does not transfer ownership.
 *  - One generation may own the native core (nativeOwner). Starting the core requires
 *    TUN ownership by the same generation (TUN first, as bringUp does).
 *  - UNCERTAIN is a native state of its own. It is never treated as STOPPED.
 *  - releaseTun() is the decision point. It re-checks, at the moment of release, that the
 *    caller is the current TUN owner and that the native stop is verified. A request made
 *    earlier does not count.
 *  - Callbacks from a generation that no longer owns the native core are rejected
 *    (DENIED_STALE), so a late callback cannot change the state of a newer generation.
 *  - A destroyed generation is retired only when it owns neither the TUN nor the native
 *    core. An orphaned owner (destroyed, still owning) stays live and can still release.
 *
 * Pure logic: no Android, no I/O, no native calls. All methods are synchronized, so the
 * ledger is safe under concurrent callbacks from the worker, the scheduler and onDestroy.
 */
final class KingTunGenerationLedger {

    enum NativeState { STOPPED, RUNNING, UNCERTAIN }

    enum Decision {
        ALLOWED,
        DENIED_UNKNOWN_GENERATION, // never opened, or already retired
        DENIED_STALE,              // the caller is not the current owner of the resource
        DENIED_OWNED_BY_OTHER,     // another live generation holds the TUN
        DENIED_NATIVE_NOT_STOPPED, // release or new start needs a verified stop
        DENIED_WRONG_STATE         // e.g. starting the core without owning the TUN
    }

    private long nextId = 1L;
    private final Set<Long> live = new HashSet<>();
    private final Set<Long> destroyed = new HashSet<>();
    private long tunOwner = 0L;
    private long nativeOwner = 0L;
    private NativeState nativeState = NativeState.STOPPED;

    /** Issues a new generation for a Service object. It becomes live immediately. */
    synchronized long open() {
        // Zero is the unowned sentinel and negative IDs are never valid generations.
        // Stop issuing IDs at exhaustion rather than wrapping and reusing a live/stale ID.
        final long id = nextId;
        if (id <= 0L) throw new IllegalStateException("TUN generation id space exhausted");
        nextId = id == Long.MAX_VALUE ? 0L : id + 1L;
        if (!live.add(id)) throw new IllegalStateException("duplicate TUN generation id");
        return id;
    }

    synchronized boolean isLive(long gen) { return live.contains(gen); }

    /** Atomic, immutable ownership evidence for diagnostics; never grants ownership. */
    synchronized java.util.Map<String, Object> snapshot(long gen) {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("generation", gen);
        out.put("generationLive", live.contains(gen));
        out.put("generationDestroyed", destroyed.contains(gen));
        out.put("tunOwner", tunOwner);
        out.put("nativeOwner", nativeOwner);
        out.put("nativeState", nativeState.name());
        out.put("ownsTun", gen != 0L && tunOwner == gen);
        out.put("ownsNativeCore", gen != 0L && nativeOwner == gen);
        out.put("orphanedTun", tunOwner != 0L && destroyed.contains(tunOwner));
        out.put("orphanedNativeCore", nativeOwner != 0L && destroyed.contains(nativeOwner));
        out.put("nativeHeldByOther", nativeOwner != 0L && nativeOwner != gen);
        out.put("mayAttemptRelease", gen != 0L && live.contains(gen) && tunOwner == gen);
        return java.util.Collections.unmodifiableMap(out);
    }

    synchronized long tunOwner() { return tunOwner; }

    synchronized long nativeOwner() { return nativeOwner; }

    synchronized NativeState nativeState() { return nativeState; }

    /** True when a destroyed generation still owns the TUN: nothing else will release it. */
    synchronized boolean isOrphanedTun() {
        return tunOwner != 0L && destroyed.contains(tunOwner);
    }

    /** True when another generation holds the native core, so this one must not stop it. */
    synchronized boolean nativeHeldByOther(long gen) {
        return nativeOwner != 0L && nativeOwner != gen;
    }

    /**
     * Claims the TUN for a generation. Idempotent for the current owner. Refused while
     * another live generation owns the TUN.
     */
    synchronized Decision claimTun(long gen) {
        if (!live.contains(gen)) return Decision.DENIED_UNKNOWN_GENERATION;
        if (tunOwner == 0L || tunOwner == gen) {
            tunOwner = gen;
            return Decision.ALLOWED;
        }
        return Decision.DENIED_OWNED_BY_OTHER;
    }

    /**
     * Records that a generation started the native core. Requires that the same generation
     * owns the TUN and that no generation currently owns the native core.
     */
    synchronized Decision startNative(long gen) {
        if (!live.contains(gen)) return Decision.DENIED_UNKNOWN_GENERATION;
        if (tunOwner != gen) return Decision.DENIED_WRONG_STATE;
        if (nativeOwner != 0L) {
            return nativeOwner == gen ? Decision.DENIED_WRONG_STATE : Decision.DENIED_OWNED_BY_OTHER;
        }
        nativeOwner = gen;
        nativeState = NativeState.RUNNING;
        return Decision.ALLOWED;
    }

    /**
     * Records an observation of the native core made by a generation. Accepted only from the
     * generation that owns the core: a late or stale callback is refused.
     * STOPPED frees the core. UNCERTAIN and RUNNING keep ownership.
     */
    synchronized Decision reportNative(long gen, NativeState observed) {
        if (!live.contains(gen)) return Decision.DENIED_UNKNOWN_GENERATION;
        if (nativeOwner != gen) return Decision.DENIED_STALE;
        // Reject null before mutating process-wide ownership state. A malformed native
        // observation must never poison the ledger with a state outside NativeState.
        if (observed == null) return Decision.DENIED_WRONG_STATE;
        if (observed == NativeState.STOPPED) {
            nativeOwner = 0L;
            nativeState = NativeState.STOPPED;
        } else {
            nativeState = observed;
        }
        return Decision.ALLOWED;
    }

    /**
     * The release decision point. Frees the TUN only if: the caller is the current TUN owner,
     * the caller has verified the native stop at this moment, and no generation still owns
     * the native core. Anything else keeps the TUN owned.
     */
    synchronized Decision releaseTun(long gen, boolean verifiedStop) {
        if (!live.contains(gen)) return Decision.DENIED_UNKNOWN_GENERATION;
        if (tunOwner != gen) return Decision.DENIED_STALE;
        if (!verifiedStop || nativeOwner != 0L || nativeState != NativeState.STOPPED) {
            return Decision.DENIED_NATIVE_NOT_STOPPED;
        }
        tunOwner = 0L;
        retireIfIdle(gen);
        return Decision.ALLOWED;
    }

    /** True when a retry of this generation may act on the TUN and the core. */
    synchronized boolean mayAttemptRelease(long gen) {
        return live.contains(gen) && tunOwner == gen;
    }

    /**
     * Marks the Service object of this generation as destroyed. The generation stays live
     * while it owns the TUN or the native core. Otherwise it is retired at once.
     */
    synchronized void markDestroyed(long gen) {
        if (!live.contains(gen)) return;
        destroyed.add(gen);
        retireIfIdle(gen);
    }

    private void retireIfIdle(long gen) {
        if (destroyed.contains(gen) && tunOwner != gen && nativeOwner != gen) {
            live.remove(gen);
            destroyed.remove(gen);
        }
    }
}
