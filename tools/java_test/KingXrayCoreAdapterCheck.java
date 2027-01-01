package com.kingvpn.king_vpn;

import android.app.Service;
import org.kingvpn.xray.go.Seq;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import dev.amirzr.flutter_v2ray_client.v2ray.utils.V2rayConfig;

public final class KingXrayCoreAdapterCheck {
    /** Ticking clock: every read advances an hour, so backoff never defers the sequential cases. */
    private static final java.util.concurrent.atomic.AtomicLong TICK = new java.util.concurrent.atomic.AtomicLong(1_000_000L);
    static KingXrayCoreAdapter newAdapter(Service s, V2rayServicesListener l) {
        return new KingXrayCoreAdapter(s, l, () -> TICK.addAndGet(3_600_000L), 30_000L, 15_000L, 5_000L);
    }

    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        check(KingXrayCoreAdapter.saturatedNonNegativeAdd(0L, 0L) == 0L,
                "native duration aggregation preserves zero");
        check(KingXrayCoreAdapter.saturatedNonNegativeAdd(12L, 30L) == 42L,
                "native duration aggregation adds ordinary samples");
        check(KingXrayCoreAdapter.saturatedNonNegativeAdd(Long.MAX_VALUE - 4L, 9L)
                        == Long.MAX_VALUE,
                "native duration aggregation saturates instead of overflowing");
        boolean negativeDurationRejected = false;
        try {
            KingXrayCoreAdapter.saturatedNonNegativeAdd(1L, -1L);
        } catch (IllegalArgumentException expected) {
            negativeDurationRejected = true;
        }
        check(negativeDurationRejected,
                "native duration aggregation rejects invalid negative samples");
        check("IDLE".equals(KingXrayCoreAdapter.nativeActivity(false, false, false)),
                "native activity label reports idle with no in-flight operation");
        check("START".equals(KingXrayCoreAdapter.nativeActivity(true, false, false)),
                "native activity label identifies an in-flight start");
        check("STOP".equals(KingXrayCoreAdapter.nativeActivity(false, true, false)),
                "native activity label identifies an in-flight stop");
        check("QUERY".equals(KingXrayCoreAdapter.nativeActivity(false, false, true)),
                "native activity label identifies an in-flight state query");
        check("MULTIPLE".equals(KingXrayCoreAdapter.nativeActivity(true, true, false))
                        && "MULTIPLE".equals(KingXrayCoreAdapter.nativeActivity(true, false, true))
                        && "MULTIPLE".equals(KingXrayCoreAdapter.nativeActivity(false, true, true)),
                "native activity label preserves an explicit multiple-operation diagnostic");
        java.util.concurrent.atomic.AtomicInteger pendingBoundary =
                new java.util.concurrent.atomic.AtomicInteger(Integer.MAX_VALUE);
        check(!KingXrayCoreAdapter.acquirePendingSlot(pendingBoundary)
                        && pendingBoundary.get() == Integer.MAX_VALUE,
                "pending-native admission saturates instead of overflowing");
        pendingBoundary.set(0);
        check(!KingXrayCoreAdapter.releasePendingSlot(pendingBoundary) && pendingBoundary.get() == 0,
                "pending-native release never underflows");
        pendingBoundary.set(1);
        check(KingXrayCoreAdapter.releasePendingSlot(pendingBoundary) && pendingBoundary.get() == 0,
                "pending-native release decrements one owned slot");
        pendingBoundary.set(Integer.MAX_VALUE);
        check(KingXrayCoreAdapter.releasePendingSlot(pendingBoundary)
                        && pendingBoundary.get() == Integer.MAX_VALUE - 1,
                "pending-native release safely decrements a saturated counter");
        java.util.concurrent.atomic.AtomicInteger pendingPeak = new java.util.concurrent.atomic.AtomicInteger();
        pendingBoundary.set(0);
        check(KingXrayCoreAdapter.acquirePendingSlot(pendingBoundary, pendingPeak) && pendingPeak.get() == 1,
                "pending admission records its first high-water mark");
        check(KingXrayCoreAdapter.acquirePendingSlot(pendingBoundary, pendingPeak) && pendingPeak.get() == 2,
                "pending admission raises the high-water mark monotonically");
        check(KingXrayCoreAdapter.releasePendingSlot(pendingBoundary) && pendingPeak.get() == 2,
                "pending release does not reduce the historical high-water mark");
        check(KingXrayCoreAdapter.acquirePendingSlot(pendingBoundary, pendingPeak) && pendingPeak.get() == 2,
                "later admission below the peak preserves the historical maximum");
        long wrappingDeadline = KingXrayCoreAdapter.deadlineAfterMillis(
                Long.MAX_VALUE - 100L, 1_000L);
        check(KingXrayCoreAdapter.remainingMs(
                        wrappingDeadline, Long.MAX_VALUE - 100L) == 1_000L,
                "monotonic stop deadline remains valid across signed nanoTime wrap");
        check(KingXrayCoreAdapter.remainingMs(wrappingDeadline,
                        wrappingDeadline + 1L) == 0L,
                "monotonic stop deadline expires without subtraction overflow");
        long cappedDeadline = KingXrayCoreAdapter.deadlineAfterMillis(
                7L, Long.MAX_VALUE);
        check(KingXrayCoreAdapter.remainingMs(cappedDeadline, 7L) > 0L
                        && KingXrayCoreAdapter.remainingMs(cappedDeadline, 7L)
                                <= java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(Long.MAX_VALUE / 2L),
                "extreme configured stop deadline is safely capped below half-range");
        boolean unicodeDigitRejected = false;
        try {
            KingJsonParser.parse("{\"value\":1٢}");
        } catch (IllegalArgumentException expected) {
            unicodeDigitRejected = true;
        }
        check(unicodeDigitRejected,
                "strict JSON parser rejects non-ASCII digits inside numeric tokens");
        boolean arabicIndicStartRejected = false;
        try {
            KingJsonParser.parse("١");
        } catch (IllegalArgumentException expected) {
            arabicIndicStartRejected = true;
        }
        check(arabicIndicStartRejected,
                "strict JSON parser rejects non-ASCII numeric token prefixes");

        boolean unicodeEscapeHexRejected = false;
        try {
            KingJsonParser.parse("\"\\u٠٠٦١\"");
        } catch (IllegalArgumentException expected) {
            unicodeEscapeHexRejected = true;
        }
        check(unicodeEscapeHexRejected,
                "strict JSON parser accepts only ASCII hexadecimal digits in unicode escapes");
        check("a".equals(KingJsonParser.parse("\"\\u0061\"")),
                "strict JSON parser continues to accept standard ASCII unicode escapes");

        boolean streamedTrailingCommaRejected = false;
        try {
            KingJsonParser.visitArray("[1,]", ignored -> {});
        } catch (IllegalArgumentException expected) {
            streamedTrailingCommaRejected = true;
        }
        check(streamedTrailingCommaRejected,
                "streaming array visitor rejects trailing commas");
        boolean streamedEmptyArrayAccepted = true;
        try {
            KingJsonParser.visitArray(" [ ] ", ignored -> {
                throw new AssertionError("empty array must not visit an element");
            });
        } catch (IllegalArgumentException unexpected) {
            streamedEmptyArrayAccepted = false;
        }
        check(streamedEmptyArrayAccepted,
                "streaming array visitor accepts whitespace-surrounded empty arrays");

        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};
        KingXrayCoreAdapter adapter = newAdapter(service, listener);

        V2rayCoreManager.getInstance().setupThrowsOnce = true;
        check(!adapter.wireOnce(), "failed controller setup must fail closed");
        check(adapter.diagnostic().contains("initialization failed"), "setup failure diagnostic");

        // A service may reach bringUp after onCreate's first setup attempt failed.
        // refreshListener must retry controller initialization, not just bind a listener.
        int beforeRefreshRetry = V2rayCoreManager.getInstance().setupCalls;
        check(adapter.refreshListener(), "refresh retries missing native controller setup");
        check(V2rayCoreManager.getInstance().setupCalls == beforeRefreshRetry + 1,
                "refresh performs exactly one controller retry");
        check(adapter.diagnostic().isEmpty(), "successful retry clears diagnostic");

        check(adapter.wireOnce(), "already initialized controller can be rebound");
        check(V2rayCoreManager.getInstance().setupCalls == 2, "controller setup is not duplicated");
        check(adapter.refreshListener(), "service listener refresh succeeds");
        check(Seq.lastContext == service, "current service context rebound");
        check(V2rayCoreManager.getInstance().v2rayServicesListener == listener,
                "current listener rebound");

        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[]}")),
                "Xray preflight accepts an extensible JSON object");
        check(!KingXrayConfigPreflight.validate("[1,2]").isEmpty(),
                "Xray preflight rejects a non-object root");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":{}}").isEmpty(),
                "Xray preflight rejects an invalid outbounds section shape");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":null}").isEmpty(),
                "Xray preflight rejects an explicitly null section");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":[] }]}").isEmpty(),
                "Xray preflight rejects a non-object inbound sniffing block");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":true}]}").isEmpty(),
                "Xray preflight rejects a non-object outbound mux block");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"sendThrough\":42}]}").isEmpty(),
                "Xray preflight rejects a non-string outbound sendThrough value");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"enabled\":true}}],\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"enabled\":true}}]}")),
                "Xray preflight accepts valid inbound and outbound extension shapes");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":42}}]}").isEmpty(),
                "Xray preflight rejects a non-string stream transport");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":[]}}]}").isEmpty(),
                "Xray preflight rejects a non-object TLS settings block");

        check(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"usage\":\"encipherment\",\"certificate\":[\"-----BEGIN CERTIFICATE-----\"],\"key\":\"private-key\",\"oneTimeLoading\":true,\"buildChain\":false,\"ocspStapling\":3600,\"users\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"encryption\":\"none\"}]}]}}}]}").isEmpty(),
                "Xray preflight accepts structured TLS certificate entries");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[null]}}}]}").isEmpty(),
                "Xray preflight rejects null TLS certificate entries");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"certificate\":\"not-an-array\"}]}}}]}").isEmpty(),
                "Xray preflight rejects malformed TLS certificate chains");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"oneTimeLoading\":\"yes\"}]}}}]}").isEmpty(),
                "Xray preflight rejects invalid TLS certificate boolean options");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":null}}}]}").isEmpty(),
                "Xray preflight rejects explicitly null transport header objects");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"ws\",\"wsSettings\":{\"headers\":null}}}]}").isEmpty(),
                "Xray preflight rejects explicitly null transport headers maps");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"extra\":null}}}]}").isEmpty(),
                "Xray preflight rejects explicitly null transport extension values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"edge.example\"}}}]}")),
                "Xray preflight accepts XHTTP and REALITY extension settings");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"path\":\"/tunnel\",\"host\":\"edge.example\",\"mode\":\"stream-up\",\"noSSEHeader\":true,\"extra\":{\"scMaxEachPostBytes\":1000000}}}}]}")),
                "Xray preflight preserves and admits structured XHTTP transport settings");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"noSSEHeader\":\"true\"}}}]}").isEmpty(),
                "Xray preflight rejects malformed XHTTP option types");

        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"alpn\":[\"h2\",\"http/1.1\"],\"pinnedPeerCertSha256\":[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"],\"disableSystemRoot\":true,\"echForceQuery\":false,\"echConfigList\":\"encoded\"}}}]}")),
                "Xray preflight accepts extended TLS certificate pinning and ECH option types");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"disableSystemRoot\":\"true\"}}}]}").isEmpty(),
                "Xray preflight rejects malformed TLS system-root option type");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"edge.example\",\"xver\":0,\"maxTimeDiff\":3000}}}]}")),
                "Xray preflight accepts numeric REALITY compatibility options");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"xver\":\"1\"}}}]}").isEmpty(),
                "Xray preflight rejects non-numeric REALITY xver");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"xver\":1.5}}}]}").isEmpty(),
                "Xray preflight rejects fractional REALITY xver");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"realitySettings\":{\"xver\":null}}}]}").isEmpty(),
                "Xray preflight rejects explicitly null REALITY xver");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"realitySettings\":{\"maxTimeDiff\":null}}}]}").isEmpty(),
                "Xray preflight rejects explicitly null REALITY maxTimeDiff");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{},\"allocate\":{\"refresh\":null}}]}").isEmpty(),
                "Xray preflight rejects explicitly null inbound allocation refresh");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"mux\":{\"concurrency\":null}}]}").isEmpty(),
                "Xray preflight rejects explicitly null mux concurrency");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":null,\"users\":[]}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null endpoint port");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"xver\":256}}}]}").isEmpty(),
                "Xray preflight rejects out-of-range REALITY xver");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"maxTimeDiff\":-1}}}]}").isEmpty(),
                "Xray preflight rejects negative REALITY maxTimeDiff");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":42}}").isEmpty(),
                "Xray preflight rejects a non-string routing domain strategy");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":\"FutureStrategy\"}}")),
                "Xray preflight preserves forward-compatible routing domain strategies");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"FutureDomainStrategy\",\"redirect\":\"127.0.0.1:8080\"}}]}")),
                "Xray preflight accepts forward-compatible freedom domain strategies");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":7}}]}").isEmpty(),
                "Xray preflight rejects a non-string freedom domain strategy");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{\"redirect\":\"  \"}}]}").isEmpty(),
                "Xray preflight rejects a blank freedom redirect");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":null}}").isEmpty(),
                "Xray preflight rejects an explicitly null routing balancers list");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":null}}").isEmpty(),
                "Xray preflight rejects an explicitly null routing rules list");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"strategy\":null}]}}").isEmpty(),
                "Xray preflight rejects explicitly null balancer strategy");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"strategy\":{\"type\":42}}]}}").isEmpty(),
                "Xray preflight rejects non-string balancer strategy type");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"strategy\":{\"settings\":null}}]}}").isEmpty(),
                "Xray preflight rejects explicitly null balancer strategy settings");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"tag\":\"auto\",\"selector\":[\"proxy\"],\"strategy\":{\"type\":\"leastPing\",\"settings\":{}}}]}}")),
                "Xray preflight accepts typed balancer strategy and settings");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"selector\":\"proxy\"}]}}").isEmpty(),
                "Xray preflight rejects a scalar balancer selector");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"disableCache\":\"yes\"}}").isEmpty(),
                "Xray preflight rejects a non-boolean DNS cache flag");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":42}]}}").isEmpty(),
                "Xray preflight rejects an invalid DNS server address type");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"balancers\":[{\"tag\":\"auto\",\"selector\":[\"proxy\"],\"strategy\":{\"type\":\"leastPing\"}}]},\"dns\":{\"queryStrategy\":\"UseIPv4\",\"disableCache\":false,\"servers\":[{\"address\":\"https+local://dns.example/dns-query\",\"domains\":[\"domain:example.com\"],\"skipFallback\":true}]}}")),
                "Xray preflight accepts valid routing balancers and structured DNS servers");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"type\":\"future-rule-kind\",\"outboundTag\":\"proxy\"}]}}")),
                "Xray preflight accepts forward-compatible routing rule types");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":\"FutureDomainStrategy\",\"domainMatcher\":\"future-matcher\"}}")),
                "Xray preflight accepts forward-compatible routing strategy and matcher names");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":\"\"}}").isEmpty(),
                "Xray preflight rejects an empty routing domain strategy");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"domainMatcher\":\"  \"}}").isEmpty(),
                "Xray preflight rejects a blank routing domain matcher");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"type\":\"\",\"outboundTag\":\"proxy\"}]}}").isEmpty(),
                "Xray preflight rejects an empty routing rule type");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":0}]}}").isEmpty(),
                "Xray preflight rejects a DNS server port below the valid range");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":65536}]}}").isEmpty(),
                "Xray preflight rejects a DNS server port above the valid range");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":53}]}}")),
                "Xray preflight accepts a valid structured DNS server port");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":{}}}]}").isEmpty(),
                "Xray preflight rejects a non-array VLESS server list");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[42]}}]}").isEmpty(),
                "Xray preflight rejects a non-object inbound client");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":null}}]}").isEmpty(),
                "Xray preflight rejects an explicitly null inbound clients list");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":null}}]}").isEmpty(),
                "Xray preflight rejects an explicitly null inbound accounts list");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":{}}}]}").isEmpty(),
                "Xray preflight rejects a non-array inbound accounts value");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":null}]}}]}").isEmpty(),
                "Xray preflight rejects an explicitly null endpoint users list");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":null,\"port\":443}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null endpoint address");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":443,\"password\":null}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null endpoint password");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[false]}]}}]}").isEmpty(),
                "Xray preflight rejects a non-object VLESS user");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":\"443\",\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"encryption\":\"none\"}]}]}}]}").isEmpty(),
                "Xray preflight rejects a non-numeric endpoint port");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":70000}]}}]}").isEmpty(),
                "Xray preflight rejects an endpoint port above the TCP/UDP port range");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443.0,\"users\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"encryption\":\"none\"}]}]}}]}")),
                "Xray preflight accepts mathematically integral decimal endpoint ports");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443.5,\"users\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"encryption\":\"none\"}]}]}}]}").isEmpty(),
                "Xray preflight rejects fractional endpoint ports exactly");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":65535.0000000000000001,\"users\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"encryption\":\"none\"}]}]}}]}").isEmpty(),
                "Xray preflight rejects high-precision endpoint port overflow without floating-point rounding");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":0}]}}]}").isEmpty(),
                "Xray preflight rejects port zero");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"alterId\":1.5}]}}]}").isEmpty(),
                "Xray preflight rejects fractional VMess alterId values");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"level\":-1}]}}]}").isEmpty(),
                "Xray preflight rejects negative user levels");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"level\":0,\"alterId\":16}]}}]}")),
                "Xray preflight accepts valid integer VMess level and alterId values");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"alterId\":65536}]}}]}").isEmpty(),
                "Xray preflight rejects VMess alterId above uint16 range");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"level\":4294967295}]}}]}")),
                "Xray preflight accepts maximum uint32 user level without precision loss");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":42}]}}]}").isEmpty(),
                "Xray preflight rejects a non-string inbound client identity");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":null}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null client identity");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"alterId\":null}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null VMess alterId");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{\"user\":\"u\",\"pass\":null}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly null SOCKS password");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"encryption\":\"none\",\"flow\":\"xtls-rprx-vision\"}]}]}}]}")),
                "Xray preflight accepts valid VLESS endpoint and user field types");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{\"user\":42,\"pass\":\"secret\"}]}}]}").isEmpty(),
                "Xray preflight rejects non-string SOCKS account credentials");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":null}]}").isEmpty(),
                "Xray preflight rejects explicitly null sniffing options");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"allocate\":null}]}").isEmpty(),
                "Xray preflight rejects explicitly null allocation options");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"proxySettings\":null}]}").isEmpty(),
                "Xray preflight rejects explicitly null proxy options");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"mux\":null}]}").isEmpty(),
                "Xray preflight rejects explicitly null mux options");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"enabled\":\"true\"}}]}").isEmpty(),
                "Xray preflight rejects non-boolean sniffing enabled flag");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"concurrency\":\"8\"}}]}").isEmpty(),
                "Xray preflight rejects non-numeric mux concurrency");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"enabled\":1}}]}").isEmpty(),
                "Xray preflight rejects numeric mux enabled flags");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"enabled\":true,\"concurrency\":8}}]}")),
                "Xray preflight accepts valid mux option types");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"destOverride\":[\"http\",\"  \"]}}]}").isEmpty(),
                "Xray preflight accepts valid sniffing options");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{\"user\":\"client\",\"pass\":\"secret\"}]}}]}")),
                "Xray preflight accepts valid SOCKS inbound accounts");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"ws\",\"wsSettings\":{\"headers\":{\"Host\":42}}}}]}").isEmpty(),
                "Xray preflight rejects non-string WebSocket header values");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"grpc\",\"grpcSettings\":{\"multiMode\":\"true\"}}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean gRPC multiMode value");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":42}}}}]}").isEmpty(),
                "Xray preflight rejects an invalid TCP header type");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"show\":\"yes\"}}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean REALITY show flag");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"alpn\":\"h2\"}}}]}").isEmpty(),
                "Xray preflight rejects scalar TLS ALPN instead of a string list");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"domainStrategy\":\"FutureCompatibleStrategy\"}}").isEmpty(),
                "Xray preflight preserves forward-compatible routing domain strategy values");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"direct\",\"balancerTag\":\"pool\"}]}}").isEmpty(),
                "Xray preflight rejects mutually exclusive routing targets");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"type\":\"random\",\"outboundTag\":\"direct\"}]}}").isEmpty(),
                "Xray preflight preserves forward-compatible routing rule types");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"domain\":[\"\"]}]}}").isEmpty(),
                "Xray preflight rejects empty routing domain selectors");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":\"10.0.0.1\"}]}}").isEmpty(),
                "Xray preflight requires routing source selectors to be string arrays");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"user\":[42]}]}}").isEmpty(),
                "Xray preflight rejects non-string routing user selectors");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":{\"example.com\":42}}}").isEmpty(),
                "Xray preflight rejects non-string DNS host mappings");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":{\"example.com\":[\"203.0.113.10\",\"2001:db8::10\"],\"alias.example\":\"203.0.113.11\"}}}")),
                "Xray preflight accepts string and address-list DNS host mappings");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"10.0.0.0/8\"],\"user\":[\"alice\"],\"sourcePort\":\"1000-2000\"}]}}")),
                "Xray preflight accepts valid routing source and user selectors");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"2001:db8::/32\"],\"user\":[\"alice@example.com\"]}]}}")),
                "Xray preflight accepts IPv6 CIDR routing source selectors");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"10.0.0.999/24\"]}]}}").isEmpty(),
                "Xray preflight rejects malformed routing source CIDR selectors");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"0.0.0.0/0\",\"255.255.255.255/32\"]}]}}").isEmpty(),
                "Xray routing source accepts IPv4 prefix boundaries");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"::/0\",\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\"]}]}}").isEmpty(),
                "Xray routing source accepts IPv6 prefix boundaries");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"::ffff:192.0.2.1/128\"]}]}}").isEmpty(),
                "Xray routing source accepts IPv4-mapped IPv6 CIDR");
        check(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"ip\":[\"10.0.0.0/8\",\"2001:db8::/32\"]}]}}").isEmpty(),
                "Xray routing IP selectors accept IPv4 and IPv6 CIDRs");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"10.0.0.1/33\"]}]}}").isEmpty(),
                "Xray routing source rejects IPv4 prefixes above 32");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"2001:db8::1/129\"]}]}}").isEmpty(),
                "Xray routing source rejects IPv6 prefixes above 128");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"source\":[\"2001:db8::gg/64\"]}]}}").isEmpty(),
                "Xray routing source rejects malformed IPv6 literals");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"user\":[\"alice/32\"]}]}}").isEmpty(),
                "Xray routing user selectors continue to reject CIDR notation");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"\"}]}}").isEmpty(),
                "Xray preflight rejects an empty routing outbound target");

        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"network\":\"tcp,udp\"}]}}")),
                "Xray preflight accepts both supported routing transports");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"network\":\"udp\"}]}}")),
                "Xray preflight accepts a single supported routing transport");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"network\":\"tcp,,udp\"}]}}").isEmpty(),
                "Xray preflight rejects empty routing transport tokens");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"network\":\"tcp,tcp\"}]}}").isEmpty(),
                "Xray preflight rejects duplicate routing transports");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"network\":\"icmp\"}]}}").isEmpty(),
                "Xray preflight rejects unsupported routing transport names");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"ws\",\"wsSettings\":{\"path\":\"/edge\",\"headers\":{\"Host\":\"edge.example\"}}}}]}")),
                "Xray preflight accepts valid WebSocket transport headers");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"edge.example\",\"alpn\":[\"h2\",\"http/1.1\"]}}}]}")),
                "Xray TLS preflight accepts distinct ALPN protocol identifiers");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"edge.example\",\"alpn\":[\"h2\",\"h2\"]}}}]}").isEmpty(),
                "Xray TLS preflight rejects duplicate ALPN identifiers");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"edge.example\",\"alpn\":[\"bad protocol\"]}}}]}").isEmpty(),
                "Xray TLS preflight rejects whitespace in ALPN identifiers");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"edge.example\",\"pinnedPeerCertSha256\":[\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]}}}]}")),
                "Xray TLS preflight accepts a 32-byte hexadecimal certificate pin");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"edge.example\",\"pinnedPeerCertSha256\":[\"not-a-certificate-pin\"]}}}]}").isEmpty(),
                "Xray TLS preflight rejects malformed certificate pins");


        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"encryption\":\"none\"}]}]}}]}")),
                "Xray preflight accepts a valid VLESS server-list container");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[null]}").isEmpty(),
                "Xray preflight rejects a null outbound entry");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":[]}]}").isEmpty(),
                "Xray preflight rejects non-object outbound settings");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"\"}]}").isEmpty(),
                "Xray preflight rejects an empty outbound protocol");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[false]}}").isEmpty(),
                "Xray preflight rejects a non-object routing rule");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"domain\":\"example.com\"}]}}").isEmpty(),
                "Xray preflight rejects scalar routing domain matchers");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"outboundTag\":42}]}}").isEmpty(),
                "Xray preflight rejects non-string routing destinations");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":null}}}}]}").isEmpty(),
                "Xray preflight rejects an explicitly null TCP header type");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"none\"}}}}]}")),
                "Xray preflight accepts a valid TCP header type");

        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"version\":\"1.1\",\"method\":\"GET\",\"path\":[\"/\"],\"headers\":{\"Host\":\"example.com\"}},\"response\":{\"version\":\"1.1\",\"status\":\"200\",\"reason\":\"OK\",\"headers\":{\"Content-Type\":\"text/plain\"}}}}}}]}")),
                "Xray preflight accepts structured TCP HTTP header templates");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":[]}}}}]}").isEmpty(),
                "Xray preflight rejects a non-object TCP HTTP request template");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"path\":\"/\"}}}}}]}").isEmpty(),
                "Xray preflight rejects a non-array TCP HTTP request path");

        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"  \"}}}}]}").isEmpty(),
                "Xray preflight rejects a blank TCP header type");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":42}}}}]}").isEmpty(),
                "Xray preflight rejects a numeric TCP header type");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":false}}}}]}").isEmpty(),
                "Xray preflight rejects a boolean TCP header type");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":[]}}}}]}").isEmpty(),
                "Xray preflight rejects an array TCP header type");
        check(!KingXrayConfigPreflight.validate("{\"policy\":{\"levels\":null}}").isEmpty(),
                "Xray preflight rejects null policy levels");
        check(!KingXrayConfigPreflight.validate("{\"policy\":{\"levels\":{\"0\":{\"connIdle\":\"30\"}}}}").isEmpty(),
                "Xray preflight rejects non-numeric policy level limits");
        check(!KingXrayConfigPreflight.validate("{\"policy\":{\"levels\":{\"0\":{\"statsUserUplink\":1}}}}").isEmpty(),
                "Xray preflight rejects non-boolean per-user statistics policy");
        check("".equals(KingXrayConfigPreflight.validate("{\"policy\":{\"levels\":{\"0\":{\"handshake\":4,\"connIdle\":300,\"statsUserUplink\":true,\"statsUserDownlink\":false}}}}")),
                "Xray preflight accepts numeric timeouts and boolean per-user statistics policy");
        check(!KingXrayConfigPreflight.validate("{\"policy\":{\"system\":{\"statsInboundUplink\":1}}}").isEmpty(),
                "Xray preflight rejects non-boolean system policy switches");
        check("".equals(KingXrayConfigPreflight.validate("{\"policy\":{\"levels\":{\"0\":{\"handshake\":4,\"connIdle\":300}},\"system\":{\"statsInboundUplink\":true}},\"stats\":{}}")),
                "Xray preflight accepts valid policy and stats sections");
        check(!KingXrayConfigPreflight.validate("{\"stats\":{\"enabled\":true}}").isEmpty(),
                "Xray preflight rejects unsupported non-empty stats section");
        check(!KingXrayConfigPreflight.validate("{\"observatory\":{\"subjectSelector\":[\"proxy\"],\"enableConcurrency\":\"true\"}}").isEmpty(),
                "Xray preflight rejects non-boolean observatory concurrency option");
        check(!KingXrayConfigPreflight.validate("{\"observatory\":{\"subjectSelector\":[1]}}").isEmpty(),
                "Xray preflight rejects non-string observatory selectors");
        check("".equals(KingXrayConfigPreflight.validate("{\"observatory\":{\"subjectSelector\":[\"proxy\"],\"probeURL\":\"https://www.example.com/generate_204\",\"probeInterval\":\"1m\",\"enableConcurrency\":true}}")),
                "Xray preflight accepts valid observatory configuration");
        check(!KingXrayConfigPreflight.validate("{\"log\":{\"loglevel\":null,\"dnsLog\":true}}").isEmpty(),
                "Xray preflight rejects null log level");
        check(!KingXrayConfigPreflight.validate("{\"log\":{\"loglevel\":\"warning\",\"dnsLog\":\"true\"}}").isEmpty(),
                "Xray preflight rejects non-boolean DNS log option");
        check("".equals(KingXrayConfigPreflight.validate("{\"log\":{\"access\":\"none\",\"error\":\"\",\"loglevel\":\"warning\",\"dnsLog\":false}}")),
                "Xray preflight accepts valid logging options");
        check("".equals(KingXrayConfigPreflight.validate("{\"log\":{\"access\":\"\",\"error\":\"\",\"loglevel\":\"none\"}}")),
                "Xray preflight accepts empty access and error paths to disable file logging");
        check(!KingXrayConfigPreflight.validate("{\"log\":{\"loglevel\":\"\"}}").isEmpty(),
                "Xray preflight continues to reject an empty log level");
        check(!KingXrayConfigPreflight.validate("{\"api\":{\"tag\":null,\"services\":[\"StatsService\"]}}").isEmpty(),
                "Xray preflight rejects explicitly null API tag");
        check(!KingXrayConfigPreflight.validate("{\"api\":{\"tag\":\"api\",\"services\":[42]}}").isEmpty(),
                "Xray preflight rejects non-string API service names");
        check("".equals(KingXrayConfigPreflight.validate("{\"api\":{\"tag\":\"api\",\"services\":[\"StatsService\",\"HandlerService\"]}}")),
                "Xray preflight accepts valid API service declarations");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":null}}").isEmpty(),
                "Xray preflight rejects an explicitly null DNS servers list");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":null}}").isEmpty(),
                "Xray preflight rejects an explicitly null DNS hosts map");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[false]}}").isEmpty(),
                "Xray preflight rejects invalid DNS server entries");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":[]}}").isEmpty(),
                "Xray preflight rejects non-object DNS hosts");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[\"1.1.1.1\",{\"address\":\"https+local://dns.google/dns-query\"}],\"hosts\":{\"example.com\":[\"192.0.2.1\"]}},\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"domain:example.com\"],\"outboundTag\":\"proxy\"}]}}")),
                "Xray preflight accepts valid DNS objects and routing match lists");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":null}]}").isEmpty(),
                "Xray preflight rejects explicitly null inbound settings");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":[]}]}").isEmpty(),
                "Xray preflight rejects non-object outbound settings");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{}}]}")),
                "Xray preflight accepts object-shaped inbound and outbound settings");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\",\"settings\":{}}],\"futureExtension\":{\"enabled\":true}}")),
                "Xray preflight preserves valid entries and unknown extension fields");
        check(!KingXrayConfigPreflight.validate("{bad json}").isEmpty(),
                "Xray preflight rejects malformed JSON");
        check(!adapter.start(new KingCoreSession("xray", "{bad json}", "r", "h", "1"), 4),
                "malformed Xray config is refused before JNI");
        check(adapter.diagnostic().contains("before JNI"),
                "preflight refusal is explicit in the adapter diagnostic");
        check(!adapter.start(null, 4), "null session rejected");
        check(!adapter.start(new KingCoreSession("xray", "{}", "r", "h", "1"), -1),
                "invalid borrowed TUN fd rejected");
        check(V2rayCoreManager.getInstance().startCalls == 0, "invalid inputs never reach native manager");

        KingCoreSession session = new KingCoreSession("xray", "{\"outbounds\":[]}", "test", "example.org", "443");
        V2rayCoreManager.getInstance().startResult = true;
        check(adapter.start(session, 17), "native successful start propagated");
        V2rayCoreManager manager = V2rayCoreManager.getInstance();
        check(manager.lastConfig != null && session.config.equals(manager.lastConfig.V2RAY_FULL_JSON_CONFIG),
                "exact serialized config passed to native manager");
        check(manager.lastFd == 17, "borrowed TUN fd passed unchanged");
        check(manager.lastConfig.ENABLE_TRAFFIC_STATICS, "traffic statistics retained");

        // The previous successful start leaves the native core running; a second start must be refused
        // before it reaches the native manager.
        int startsBeforeDouble = manager.startCalls;
        check(!adapter.start(session, 17), "second start refused while native core is running");
        check(adapter.diagnostic().contains("busy"), "double start diagnosed");
        check(manager.startCalls == startsBeforeDouble, "double start never reaches native startCore");
        adapter.stop();
        check(!manager.running, "stop clears native running state");

        manager.startResult = false;
        long nativeStartFailuresBeforeFalse = (Long) adapter.runtimeSnapshot().get("nativeStartFailures");
        check(!adapter.start(session, 17), "native false result propagated");
        check(adapter.diagnostic().contains("returned false"), "false start diagnosed");
        check(((Long) adapter.runtimeSnapshot().get("nativeStartFailures"))
                        == nativeStartFailuresBeforeFalse + 1L,
                "native false start result increments native start failure telemetry");
        check(((Long) adapter.runtimeSnapshot().get("nativeCallFalseResults")) >= 1L,
                "native false return is classified separately from thrown native errors");
        check("FALSE".equals(adapter.runtimeSnapshot().get("lastNativeCallOutcome")),
                "runtime snapshot retains the most recent native false outcome");
        java.util.Map<String, Object> firstDiagnosticSnapshot = adapter.runtimeSnapshot();
        check(((Number) firstDiagnosticSnapshot.get("pendingNativePeak")).longValue() >= 0L,
                "runtime snapshot publishes the pending-native high-water mark");
        java.util.Map<String, Object> secondDiagnosticSnapshot = adapter.runtimeSnapshot();
        check(((Number) secondDiagnosticSnapshot.get("snapshotSequence")).longValue()
                        > ((Number) firstDiagnosticSnapshot.get("snapshotSequence")).longValue(),
                "successive runtime diagnostic snapshots expose a monotonic sequence");
        check(((Number) firstDiagnosticSnapshot.get("snapshotSequence")).longValue() > 0L,
                "runtime diagnostic snapshot sequence starts above zero");
        check(((Long) adapter.runtimeSnapshot().get("lastNativeCallDurationMs")) >= 0L,
                "runtime snapshot retains the most recent native call duration");
        java.util.Map<String, Object> durationSnapshot = adapter.runtimeSnapshot();
        long durationCalls = ((Number) durationSnapshot.get("nativeCallCount")).longValue();
        long durationTotal = ((Number) durationSnapshot.get("nativeCallDurationTotalMs")).longValue();
        check(Boolean.valueOf(durationTotal == Long.MAX_VALUE).equals(
                        durationSnapshot.get("nativeCallDurationTotalAtLimit")),
                "runtime snapshot explicitly signals when the duration aggregate is at its saturation limit");
        long durationAverage = ((Number) durationSnapshot.get("nativeCallDurationAverageMs")).longValue();
        long durationMax = ((Number) durationSnapshot.get("nativeCallDurationMaxMs")).longValue();
        long trueResults = ((Number) durationSnapshot.get("nativeCallTrueResults")).longValue();
        long falseResults = ((Number) durationSnapshot.get("nativeCallFalseResults")).longValue();
        long nativeExceptions = ((Number) durationSnapshot.get("nativeCallExceptions")).longValue();
        check(trueResults <= durationCalls && falseResults <= durationCalls
                        && nativeExceptions <= durationCalls
                        && trueResults + falseResults + nativeExceptions == durationCalls,
                "runtime snapshot publishes native outcome counters from one coherent metrics revision");
        long failedResults = ((Number) durationSnapshot.get("nativeCallFailedResults")).longValue();
        long outcomeTotal = ((Number) durationSnapshot.get("nativeCallOutcomeTotal")).longValue();
        check(failedResults == KingXrayCoreAdapter.saturatedNonNegativeAdd(
                        falseResults, nativeExceptions),
                "runtime snapshot derives failed native outcomes from false and exception counters");
        check(outcomeTotal == KingXrayCoreAdapter.saturatedNonNegativeAdd(trueResults, failedResults),
                "runtime snapshot derives total outcomes from its captured result counters");
        check(Boolean.valueOf(outcomeTotal == Long.MAX_VALUE).equals(
                        durationSnapshot.get("nativeCallOutcomeTotalAtLimit")),
                "runtime snapshot exposes outcome-total saturation without overflow");
        check(durationMax <= durationTotal,
                "runtime snapshot maximum native duration does not exceed its captured total");
        check(durationAverage == (durationCalls == 0L ? 0L : durationTotal / durationCalls),
                "runtime snapshot average is derived from its exposed aggregate values");

        manager.runningThrows = true;
        int startsBeforeStateFail = manager.startCalls;
        check(!adapter.start(session, 17), "start refused when native state is unknown");
        check(manager.startCalls == startsBeforeStateFail, "unknown native state never reaches startCore");
        manager.runningThrows = false;

        manager.throwOnStart = true;
        check(!adapter.start(session, 17), "LinkageError from JNI start is caught");
        check(adapter.diagnostic().contains("native bridge missing"), "JNI linkage failure retained");
        manager.throwOnStart = false;

        long queryFailuresBeforeExplicit = (Long) adapter.runtimeSnapshot().get("queryFailures");
        manager.runningThrows = true;
        boolean stateFailureSurfaced = false;
        try { adapter.isRunning(); } catch (UnsatisfiedLinkError expected) { stateFailureSurfaced = true; }
        check(stateFailureSurfaced, "running-state failure must not be reported as stopped");
        java.util.Map<String, Object> failedQuerySnapshot = adapter.runtimeSnapshot();
        check(((Long) failedQuerySnapshot.get("stateQueryUnknownResults")) >= 1L,
                "failed native state observations remain explicitly unknown");
        check(((Long) failedQuerySnapshot.get("stateQueryNativeLaunchAttempts")) >= 1L,
                "native state-query task submissions are counted separately from public callers");
        check(((Long) failedQuerySnapshot.get("stateQueryNativeLaunchAccepted")) >= 1L,
                "worker-accepted native query launches are tracked separately from attempts");
        check(((Long) failedQuerySnapshot.get("stateQueryNativeLaunchAccepted"))
                        <= ((Long) failedQuerySnapshot.get("stateQueryNativeLaunchAttempts")),
                "accepted native query launches cannot exceed launch attempts");
        check(((Long) failedQuerySnapshot.get("stateQueryRequests"))
                        >= ((Long) failedQuerySnapshot.get("stateQueryNativeLaunchAttempts")),
                "coalesced public requests cannot exceed native query task submissions");
        check(((Long) failedQuerySnapshot.get("stateQueryFailedResults")) >= 1L,
                "failed native state observations have a dedicated failure outcome");
        check(((Long) failedQuerySnapshot.get("stateQueryPendingResults")) == 0L,
                "completed failed observations are not left in the pending outcome bucket");
        check(((Long) failedQuerySnapshot.get("stateQueryOutcomeTotal"))
                        == ((Long) failedQuerySnapshot.get("stateQueryRequests")),
                "query outcome total accounts for every completed public request");
        check(Boolean.FALSE.equals(failedQuerySnapshot.get("stateQueryOutcomeTotalAtLimit")),
                "ordinary query outcome totals are not marked saturated");
        check(((Long) failedQuerySnapshot.get("queryFailures"))
                        == ((Long) failedQuerySnapshot.get("stateQueryFailedResults")),
                "query failure summary and detailed outcome use one captured counter value");
        check(((Long) failedQuerySnapshot.get("queryTimeouts"))
                        == ((Long) failedQuerySnapshot.get("stateQueryTimedOutResults")),
                "query timeout summary and detailed outcome use one captured counter value");
        check(((Long) adapter.runtimeSnapshot().get("queryFailures")) == queryFailuresBeforeExplicit + 1L,
                "each native state query failure is counted independently from query deadline expiry");
        check(adapter.diagnostic().contains("running-state query failed"), "running-state failure diagnosed");
        check(((Long) adapter.runtimeSnapshot().get("nativeCallExceptions")) >= 1L,
                "native query exception increments operation exception telemetry");
        check("EXCEPTION".equals(adapter.runtimeSnapshot().get("lastNativeCallOutcome")),
                "runtime snapshot distinguishes the most recent native exception outcome");
        java.util.Map<String, Object> afterErrorSnapshot = adapter.runtimeSnapshot();
        long afterErrorCalls = ((Number) afterErrorSnapshot.get("nativeCallCount")).longValue();
        long afterErrorTrue = ((Number) afterErrorSnapshot.get("nativeCallTrueResults")).longValue();
        long afterErrorFalse = ((Number) afterErrorSnapshot.get("nativeCallFalseResults")).longValue();
        long afterErrorExceptions = ((Number) afterErrorSnapshot.get("nativeCallExceptions")).longValue();
        check(afterErrorTrue + afterErrorFalse + afterErrorExceptions == afterErrorCalls,
                "native Error outcomes remain included in the coherent outcome-counter total");
        manager.runningThrows = false;
        check(adapter.isRunning() == manager.running, "running state readable again after recovery");

        // A verified-stopped core is not stopped again; the stop-failure case needs a running core.
        manager.startResult = true;
        check(adapter.start(session, 17), "core running before the stop-failure case");
        manager.stopThrows = true;
        boolean stopFailed = false;
        try { adapter.stop(); } catch (IllegalStateException expected) { stopFailed = expected.getMessage().contains("Xray native stopCore failed"); }
        check(stopFailed, "stop linkage failure is not hidden");
        check(adapter.diagnostic().contains("stopCore failed"), "stop failure diagnosed");

        // ---- Lifecycle transitions through the shared KingCoreLifecycle state machine ----
        V2rayCoreManager m = V2rayCoreManager.getInstance();
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false;
        m.startResult = true; m.running = false;
        KingXrayCoreAdapter fresh = newAdapter(service, listener);
        check(fresh.lifecycleState().equals("IDLE"), "fresh adapter is IDLE");
        java.util.Map<String, Object> initialRuntime = fresh.runtimeSnapshot();
        check(((Integer) initialRuntime.get("snapshotSchemaVersion")) == 1
                        && ((Long) initialRuntime.get("snapshotCapturedAtMonotonicMs")) > 0L,
                "runtime snapshot publishes a versioned monotonic capture timestamp");
        check("xray".equals(initialRuntime.get("coreId"))
                        && "IDLE".equals(initialRuntime.get("lifecycleState"))
                        && ((Long) initialRuntime.get("lifecycleStateRevision")) == 0L
                        && Boolean.FALSE.equals(initialRuntime.get("listenerBound"))
                        && ((Integer) initialRuntime.get("pendingNativeOps")) == 0
                        && Boolean.FALSE.equals(initialRuntime.get("nativeWorkPending"))
                        && ((Integer) initialRuntime.get("nativeOperationsInFlight")) == 0
                        && "IDLE".equals(initialRuntime.get("nativeActivity")),
                "runtime snapshot reports truthful initial Xray ownership, lifecycle and native work");
        boolean runtimeSnapshotImmutable = false;
        try { initialRuntime.put("lifecycleState", "RUNNING"); }
        catch (UnsupportedOperationException expected) { runtimeSnapshotImmutable = true; }
        check(runtimeSnapshotImmutable, "runtime snapshot cannot be mutated by diagnostics consumers");
        java.util.Map<?, ?> initialLifecycle =
                (java.util.Map<?, ?>) initialRuntime.get("lifecycle");
        check("IDLE".equals(initialLifecycle.get("state"))
                        && ((Long) initialLifecycle.get("currentAttempt")) == 0L
                        && ((Long) initialLifecycle.get("lastIssuedAttempt")) == 0L
                        && ((Long) initialLifecycle.get("transitionCount")) == 0L
                        && Boolean.TRUE.equals(initialLifecycle.get("canReleaseTun")),
                "runtime snapshot contains coherent initial lifecycle ownership evidence");
        boolean lifecycleSnapshotImmutable = false;
        try { ((java.util.Map) initialLifecycle).put("state", "RUNNING"); }
        catch (UnsupportedOperationException expected) { lifecycleSnapshotImmutable = true; }
        check(lifecycleSnapshotImmutable, "lifecycle evidence snapshot is immutable");
        check(initialRuntime.get("lifecycleState").equals(initialLifecycle.get("state")),
                "top-level lifecycle state is sourced from the same immutable lifecycle revision");
        java.util.Map<?, ?> initialBackoffForCoherence =
                (java.util.Map<?, ?>) initialRuntime.get("restartBackoff");
        check(initialRuntime.get("restartFailures").equals(
                        initialBackoffForCoherence.get("consecutiveFailures")),
                "top-level restart failure count is sourced from the same immutable backoff revision");
        check(Boolean.TRUE.equals(initialRuntime.get("nativeControllerInitialized"))
                        && ((Long) initialRuntime.get("verifiedStops")) == 0L,
                "runtime snapshot distinguishes process controller readiness from service listener ownership");
        check(((Long) initialRuntime.get("startRequests")) == 0L
                        && ((Long) initialRuntime.get("stopRequests")) == 0L
                        && ((Long) initialRuntime.get("stateQueryRequests")) == 0L
                        && ((Long) initialRuntime.get("stateQueryNativeLaunchAttempts")) == 0L
                        && ((Long) initialRuntime.get("stateQueryRunningResults")) == 0L
                        && ((Long) initialRuntime.get("stateQueryStoppedResults")) == 0L
                        && ((Long) initialRuntime.get("stateQueryUnknownResults")) == 0L,
                "runtime snapshot starts with zero public lifecycle request counters");
        check(((Long) initialRuntime.get("startDeadlineMs")) == 30_000L
                        && ((Long) initialRuntime.get("stopDeadlineMs")) == 15_000L
                        && ((Long) initialRuntime.get("queryDeadlineMs")) == 5_000L,
                "runtime snapshot exposes the effective native operation deadlines");
        java.util.Map<?, ?> initialBackoff =
                (java.util.Map<?, ?>) initialRuntime.get("restartBackoff");
        check(((Integer) initialBackoff.get("consecutiveFailures")) == 0
                        && ((Long) initialBackoff.get("retryAfterMs")) == 0L
                        && ((Long) initialBackoff.get("baseDelayMs")) == KingStartBackoff.BASE_MS
                        && ((Long) initialBackoff.get("maxDelayMs")) == KingStartBackoff.MAX_MS,
                "runtime snapshot exposes the active restart-backoff policy without changing it");
        boolean backoffSnapshotImmutable = false;
        try { ((java.util.Map) initialBackoff).put("retryAfterMs", 99L); }
        catch (UnsupportedOperationException expected) { backoffSnapshotImmutable = true; }
        check(backoffSnapshotImmutable, "restart-backoff diagnostics are immutable");

        check(fresh.start(session, 17), "fresh start succeeds");
        java.util.Map<String, Object> runningRuntime = fresh.runtimeSnapshot();
        check(Boolean.TRUE.equals(runningRuntime.get("listenerBound"))
                        && "RUNNING".equals(runningRuntime.get("lifecycleState"))
                        && ((Long) runningRuntime.get("lifecycleStateRevision")) == 2L
                        && ((Long) runningRuntime.get("lifecycleTransitionCount")) == 2L
                        && ((Integer) runningRuntime.get("workersStarted")) >= 1,
                "runtime snapshot reflects bound listener, committed start and native worker evidence");
        check(((Long) runningRuntime.get("startRequests")) == 1L
                        && ((Long) runningRuntime.get("stateQueryRequests")) >= 1L
                        && ((Long) runningRuntime.get("stateQueryStoppedResults")) >= 1L,
                "public start and state-query requests are counted independently of native calls");
        check(((Long) runningRuntime.get("nativeCallCount")) >= 2L,
                "native call telemetry includes pre-start query and successful start");
        check(((Long) runningRuntime.get("nativeCallDurationTotalMs"))
                        >= ((Long) runningRuntime.get("nativeCallDurationMaxMs")),
                "native duration total is never below the maximum observed call duration");
        check(((Integer) runningRuntime.get("workersLaunchAccepted")) >= 1,
                "successful native worker launches are counted independently from attempts");
        check(((Long) runningRuntime.get("nativeCallTrueResults")) >= 1L,
                "successful native calls have a separate true-result counter");
        check(((Long) runningRuntime.get("nativeCallFalseResults")) >= 1L,
                "stopped-state query false result is counted separately from successful native start");
        check(((Long) runningRuntime.get("nativeCallExceptions")) == 0L,
                "successful startup path has no native exception");
        check(fresh.lifecycleState().equals("RUNNING"), "successful start is RUNNING");
        check(!fresh.start(session, 17), "start while RUNNING refused");
        check(fresh.lifecycleState().equals("RUNNING"), "refused start leaves RUNNING intact");
        fresh.stop();
        check(((Long) fresh.runtimeSnapshot().get("stopRequests")) == 1L,
                "stop request telemetry records host stop invocations");
        check(fresh.lifecycleState().equals("STOPPED"), "stop verified by fresh state query is STOPPED");
        java.util.Map<String, Object> stoppedRuntime = fresh.runtimeSnapshot();
        check(((Long) stoppedRuntime.get("lifecycleTransitionCount")) == 4L
                        && ((Long) stoppedRuntime.get("lifecycleLastIssuedAttempt")) == 1L,
                "lifecycle telemetry counts each accepted start and stop transition exactly once");
        check(((Long) stoppedRuntime.get("verifiedStops")) == 1L
                        && ((Long) stoppedRuntime.get("stopTimeouts")) == 0L,
                "only a completed native stop plus fresh state evidence increments verified stop telemetry");

        check(fresh.start(session, 17), "restart after verified stop");
        m.stopThrows = true;
        boolean freshStopFailed = false;
        try { fresh.stop(); } catch (IllegalStateException expected) {
            freshStopFailed = expected.getMessage() != null
                    && expected.getMessage().contains("Xray native stopCore failed");
        }
        check(freshStopFailed, "stop linkage failure surfaces");
        check(fresh.lifecycleState().equals("UNCERTAIN"), "unverified stop leaves UNCERTAIN");
        m.stopThrows = false;
        check(!fresh.start(session, 17), "start refused while UNCERTAIN and native still running");
        check(fresh.diagnostic().contains("still running"), "UNCERTAIN refusal diagnosed");
        check(fresh.lifecycleState().equals("UNCERTAIN"), "refusal keeps UNCERTAIN");

        m.running = false;
        check(fresh.start(session, 17), "fresh evidence of stopped native clears UNCERTAIN");
        check(fresh.lifecycleState().equals("RUNNING"), "start proceeds after evidence");
        fresh.stop();

        m.throwOnStart = true; m.runningThrows = true;
        check(!fresh.start(session, 17), "start with unknown native state refused");
        check(fresh.lifecycleState().equals("UNCERTAIN"), "unknown state after failed start is UNCERTAIN");
        m.throwOnStart = false; m.runningThrows = false;

        check(fresh.start(session, 17), "UNCERTAIN cleared by evidence before next start");
        fresh.stop();
        m.throwOnStart = true;
        check(!fresh.start(session, 17), "native JNI start failure is refused and counted");
        m.throwOnStart = false;
        check(fresh.lifecycleState().equals("FAILED"), "verified-stopped native start failure is FAILED");
        m.startResult = false;
        check(!fresh.start(session, 17), "native false result refused");
        check(fresh.lifecycleState().equals("FAILED"), "verified-stopped false start is FAILED");
        m.startResult = true;
        check(fresh.start(session, 17), "start allowed after FAILED");
        check(fresh.lifecycleState().equals("RUNNING"), "RUNNING after FAILED recovery");
        m.stopThrows = true;
        boolean freshStopFailureSurfaced = false;
        try { fresh.stop(); } catch (UnsatisfiedLinkError expected) { freshStopFailureSurfaced = true; }
        check(freshStopFailureSurfaced, "native JNI stop failure is surfaced and counted");
        m.stopThrows = false;
        m.running = false;
        check(fresh.start(session, 17), "fresh stopped evidence clears uncertain stop before restart");
        java.util.Map<String, Object> failureRuntime = fresh.runtimeSnapshot();
        java.util.Map<?, ?> failureBackoff =
                (java.util.Map<?, ?>) failureRuntime.get("restartBackoff");
        check(((Integer) failureBackoff.get("consecutiveFailures")) == 0
                        && ((Long) failureBackoff.get("retryAfterMs")) == 0L
                        && String.valueOf(failureBackoff.get("lastFailureReason")).isEmpty(),
                "verified successful restart clears the prior restart-backoff failure state");
        java.util.Map<?, ?> failedLifecycle =
                (java.util.Map<?, ?>) failureRuntime.get("lifecycle");
        check("RUNNING".equals(failedLifecycle.get("state"))
                        && Boolean.FALSE.equals(failedLifecycle.get("canReleaseTun")),
                "coherent lifecycle snapshot prevents TUN release while Xray is running");
        check(Boolean.TRUE.equals(failedLifecycle.get("hasActiveAttempt"))
                        && Boolean.FALSE.equals(failedLifecycle.get("isTransitioning"))
                        && Boolean.FALSE.equals(failedLifecycle.get("isTerminal")),
                "running lifecycle snapshot exposes active, stable, non-terminal state");
        check(Boolean.TRUE.equals(failureRuntime.get("lifecycleAttemptId") != null),
                "runtime snapshot exposes the active lifecycle attempt identifier");
        check(failureRuntime.get("lifecycleAttemptId").equals(failedLifecycle.get("currentAttempt"))
                        && failureRuntime.get("lifecycleLastReason").equals(failedLifecycle.get("lastReason"))
                        && failureRuntime.get("lifecycleCanReleaseTun").equals(failedLifecycle.get("canReleaseTun")),
                "flat lifecycle telemetry is consistent with the authoritative nested snapshot");
        check(failureRuntime.get("lifecycleCanStart").equals(failedLifecycle.get("canStart"))
                        && failureRuntime.get("lifecycleRequiresNativeVerification")
                                .equals(failedLifecycle.get("requiresNativeVerification"))
                        && failureRuntime.get("lifecycleAttemptIdExhausted")
                                .equals(failedLifecycle.get("attemptIdExhausted")),
                "flat lifecycle admission telemetry matches the authoritative snapshot");
        boolean failureRuntimeSnapshotImmutable = false;
        try {
            failureRuntime.put("lifecycleState", "STOPPED");
        } catch (UnsupportedOperationException expected) {
            failureRuntimeSnapshotImmutable = true;
        }
        check(failureRuntimeSnapshotImmutable, "runtime diagnostics snapshot is immutable");
        check(((Long) failureRuntime.get("nativeStartFailures")) >= 1L
                        && ((Long) failureRuntime.get("nativeStopFailures")) >= 1L,
                "native start and stop failures are independently observable");
        fresh.stop();

        // A worker-start failure is distinct from a native operation failure: no native
        // call ran, pending accounting is rolled back, and diagnostics expose the launch fault.
        KingXrayCoreAdapter launchFailure = new KingXrayCoreAdapter(
                service, listener, () -> 9_000_000L, 30_000L, 15_000L, 5_000L,
                new KingXrayCoreAdapter.WorkerStarter() {
                    @Override public void start(Thread worker) {
                        throw new IllegalStateException("synthetic worker launch rejection");
                    }
                });
        boolean workerLaunchRejected = false;
        try { launchFailure.isRunning(); }
        catch (IllegalStateException expected) { workerLaunchRejected = true; }
        java.util.Map<String, Object> launchFailureRuntime = launchFailure.runtimeSnapshot();
        check(workerLaunchRejected, "worker launch rejection is surfaced to the caller");
        check(((Long) launchFailureRuntime.get("workerLaunchFailures")) == 1L
                        && ((Integer) launchFailureRuntime.get("pendingNativeOps")) == 0,
                "worker launch failure is counted and pending-native accounting is rolled back");
        check(((Integer) launchFailureRuntime.get("workersStarted")) == 1,
                "workersStarted retains its attempted-thread accounting semantics");
        check(((Integer) launchFailureRuntime.get("workersLaunchAccepted")) == 0,
                "worker launch acceptance counts only workers accepted by the starter");
        check(String.valueOf(launchFailureRuntime.get("diagnostic")).contains("worker"),
                "worker launch rejection is retained in the runtime diagnostic snapshot");
        // A starter may publish the thread and then throw. Both the catch path and the
        // worker's finally block must release the same pending token at most once.
        KingXrayCoreAdapter startThenReject = new KingXrayCoreAdapter(
                service, listener, () -> 9_100_000L, 30_000L, 15_000L, 5_000L,
                new KingXrayCoreAdapter.WorkerStarter() {
                    @Override public void start(Thread worker) {
                        worker.start();
                        throw new IllegalStateException("starter failed after thread start");
                    }
                });
        boolean startThenRejectSurfaced = false;
        try { startThenReject.isRunning(); }
        catch (IllegalStateException expected) { startThenRejectSurfaced = true; }
        long pendingDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(2);
        while (startThenReject.pendingNativeOps() != 0 && System.nanoTime() < pendingDeadline) {
            try { Thread.sleep(2L); } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted while awaiting worker accounting", interrupted);
            }
        }
        check(startThenRejectSurfaced, "starter exception after thread publication is surfaced");
        check(startThenReject.pendingNativeOps() == 0,
                "worker publication race releases pending-native accounting exactly once");
        check(startThenReject.pendingNativeOps() >= 0,
                "worker publication race never underflows pending-native accounting");

        // Diagnostic counters must remain non-negative at their numeric ceiling.
        try {
            java.lang.reflect.Field attemptsField = KingXrayCoreAdapter.class.getDeclaredField("workersStarted");
            attemptsField.setAccessible(true);
            ((java.util.concurrent.atomic.AtomicInteger) attemptsField.get(launchFailure))
                    .set(Integer.MAX_VALUE);
            boolean saturatedLaunchRejected = false;
            try { launchFailure.isRunning(); }
            catch (IllegalStateException expected) { saturatedLaunchRejected = true; }
            check(saturatedLaunchRejected, "worker launch rejection remains surfaced at counter saturation");
            check(launchFailure.workersStarted() == Integer.MAX_VALUE,
                    "worker launch-attempt counter saturates instead of overflowing negative");
            java.lang.reflect.Field acceptedField =
                    KingXrayCoreAdapter.class.getDeclaredField("workersLaunchAccepted");
            acceptedField.setAccessible(true);
            ((java.util.concurrent.atomic.AtomicInteger) acceptedField.get(launchFailure))
                    .set(Integer.MAX_VALUE);
            boolean acceptedCounterPathSurfaced = false;
            try { launchFailure.isRunning(); }
            catch (IllegalStateException expected) { acceptedCounterPathSurfaced = true; }
            check(acceptedCounterPathSurfaced, "worker launch rejection remains surfaced after accepted counter saturation");
            check(((java.util.concurrent.atomic.AtomicInteger) acceptedField.get(launchFailure)).get()
                            == Integer.MAX_VALUE,
                    "worker launch-accepted counter saturates instead of wrapping");
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("could not exercise worker counter saturation", failure);
        }

        check(KingXrayCoreAdapter.deadlineAfterMillis(123L, 0L) == 123L,
                "zero stop duration expires at the current monotonic instant");
        check(KingXrayCoreAdapter.deadlineAfterMillis(123L, -1L) == 123L,
                "negative stop duration cannot extend a monotonic deadline");

        // System.nanoTime() is an arbitrary signed counter and may wrap. A
        // deadline that crosses Long.MAX_VALUE must still have the same
        // positive remaining duration under subtraction-based comparisons.
        long wrapStart = Long.MAX_VALUE - 4_000_000L;
        long wrapDeadline = KingXrayCoreAdapter.deadlineAfterMillis(wrapStart, 10L);
        check(wrapDeadline < 0L,
                "monotonic deadline is allowed to wrap across the signed boundary");
        check(KingXrayCoreAdapter.remainingMs(wrapDeadline, wrapStart) == 10L,
                "remaining duration is preserved when a deadline crosses Long.MAX_VALUE");
        check(KingXrayCoreAdapter.remainingMs(wrapDeadline, wrapDeadline + 1L) == 0L,
                "wrapped deadline is recognized as expired after its instant");
        long nearWrapDeadline = KingXrayCoreAdapter.deadlineAfterMillis(
                Long.MAX_VALUE - 1L, 1L);
        check(KingXrayCoreAdapter.remainingMs(nearWrapDeadline, Long.MAX_VALUE - 1L) == 1L,
                "one-millisecond deadline remains precise at the signed counter boundary");

        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"  \"}}]}").isEmpty(),
                "Xray preflight rejects a blank stream network");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"\"}}]}").isEmpty(),
                "Xray preflight rejects a blank stream security mode");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"listen\":\"\"}]}").isEmpty(),
                "Xray preflight rejects an empty inbound listen address");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"sendThrough\":\"  \"}]}").isEmpty(),
                "Xray preflight rejects a blank outbound sendThrough address");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"listen\":\"127.0.0.1\",\"port\":1080}]}")),
                "Xray preflight accepts a valid explicit inbound listen address");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"domain\":[\"  \"],\"outboundTag\":\"direct\"}]}}").isEmpty(),
                "Xray preflight rejects blank routing domain selectors");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"inboundTag\":[\"api\",\"\"],\"outboundTag\":\"direct\"}]}}").isEmpty(),
                "Xray preflight rejects blank inbound tag selectors");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"rules\":[{\"domain\":[\"domain:example.com\"],\"protocol\":[\"bittorrent\"],\"outboundTag\":\"block\"}]}}")),
                "Xray preflight accepts non-empty routing selector lists");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[\"  \"]}}").isEmpty(),
                "Xray preflight rejects an empty DNS server string");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"\"}]}}").isEmpty(),
                "Xray preflight rejects an empty DNS server address");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[\"1.1.1.1\",{\"address\":\"https+local://cloudflare-dns.com/dns-query\"}]}}")),
                "Xray preflight accepts string and object DNS server forms");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"tag\":\"\"}]}}").isEmpty(),
                "Xray preflight rejects an empty balancer tag");
        check(!KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"selector\":[\"proxy\",\"  \"],\"strategy\":{\"type\":\"random\"}}]}}").isEmpty(),
                "Xray preflight rejects an empty balancer selector");
        check("".equals(KingXrayConfigPreflight.validate("{\"routing\":{\"balancers\":[{\"tag\":\"auto\",\"selector\":[\"proxy-us\",\"proxy-de\"],\"strategy\":{\"type\":\"random\"}}]}}")),
                "Xray preflight accepts populated balancer selectors");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":{\"example.com\":\"\"}}}").isEmpty(),
                "Xray preflight rejects an empty DNS host mapping");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":{\"example.com\":[\"1.1.1.1\",\"  \"]}}}").isEmpty(),
                "Xray preflight rejects an empty DNS host address entry");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"hosts\":{\"example.com\":[\"1.1.1.1\",\"2606:4700:4700::1111\"]}}}")),
                "Xray preflight accepts IPv4 and IPv6 DNS host mappings");
        check(!KingXrayConfigPreflight.validate("{\"api\":{\"services\":[\"HandlerService\",\"  \"]}}").isEmpty(),
                "Xray preflight rejects an empty API service name");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"expectIPs\":[\"geoip:private\",\"\"]}]}}").isEmpty(),
                "Xray preflight rejects an empty DNS expected-IP entry");
        check("".equals(KingXrayConfigPreflight.validate("{\"api\":{\"services\":[\"HandlerService\",\"StatsService\"]},\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"domain:example.com\"],\"expectIPs\":[\"geoip:private\"]}]}}")),
                "Xray preflight accepts populated API and DNS selector lists");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"clientIp\":\"  \"}]}}").isEmpty(),
                "Xray preflight rejects a blank DNS server client IP");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"queryStrategy\":\"\"}]}}").isEmpty(),
                "Xray preflight rejects a blank DNS server query strategy");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"tag\":\"  \"}]}}").isEmpty(),
                "Xray preflight rejects a blank DNS server tag");
        check("".equals(KingXrayConfigPreflight.validate("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"clientIp\":\"1.2.3.4\",\"queryStrategy\":\"UseIP\",\"tag\":\"resolver\",\"skipFallback\":true}]}}")),
                "Xray preflight accepts populated DNS server scalar options");
        check(!KingXrayConfigPreflight.validate("{\"api\":{\"tag\":\"  \"}}").isEmpty(),
                "Xray preflight rejects a blank API tag");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"queryStrategy\":\"\"}}").isEmpty(),
                "Xray preflight rejects a blank DNS query strategy");
        check(!KingXrayConfigPreflight.validate("{\"dns\":{\"clientIp\":\"  \"}}").isEmpty(),
                "Xray preflight rejects a blank DNS client IP");
        check("".equals(KingXrayConfigPreflight.validate("{\"api\":{\"tag\":\"api\"},\"dns\":{\"queryStrategy\":\"UseIP\",\"clientIp\":\"1.2.3.4\"}}")),
                "Xray preflight accepts populated API tag and DNS scalar options");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"destOverride\":[\"http\",\"  \"]}}]}").isEmpty(),
                "Xray preflight rejects a blank sniffing destination override");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\"]}}]}")),
                "Xray preflight accepts populated sniffing destination overrides");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":[\"h2\",\"  \" ]}}}]}").isEmpty(),
                "Xray preflight rejects a blank TLS ALPN entry");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":[\"h2\",\"http/1.1\"]}}}]}")),
                "Xray preflight accepts populated TLS ALPN entries");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"certificate\":[\"-----BEGIN CERTIFICATE-----\",\"  \" ]}]}}}]}").isEmpty(),
                "Xray preflight rejects an empty certificate chain entry");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"path\":[\"/\",\"  \" ]}}}}}]}").isEmpty(),
                "Xray preflight rejects an empty TCP HTTP request path entry");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"path\":[\"/\",\"/index\"]}}}}}]}")),
                "Xray preflight accepts populated TCP HTTP request paths");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"response\":{\"path\":[\"/\",\"  \"]}}}}}]}").isEmpty(),
                "Xray preflight rejects an empty TCP HTTP response path entry");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"response\":{\"path\":[\"/\",\"/status\"]}}}}}]}")),
                "Xray preflight accepts populated TCP HTTP response paths");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"  \",\"security\":\"tls\"}}]}").isEmpty(),
                "Xray preflight rejects a blank transport network");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"tcp\",\"security\":\"  \"}}]}").isEmpty(),
                "Xray preflight rejects a blank transport security mode");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"grpc\",\"security\":\"reality\"}}]}")),
                "Xray preflight accepts populated transport network and security modes");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"serverName\":\"  \"}}}]}").isEmpty(),
                "Xray preflight rejects a blank TLS server name");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"publicKey\":\"  \"}}}]}").isEmpty(),
                "Xray preflight rejects a blank Reality public key");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"wsSettings\":{\"path\":\"  \"}}}]}").isEmpty(),
                "Xray preflight rejects a blank WebSocket path");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"wsSettings\":{\"path\":\"/tunnel\"}}}]}")),
                "Xray preflight accepts a populated WebSocket path");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"allocate\":{\"strategy\":\"  \"}}]}").isEmpty(),
                "Xray preflight rejects a blank inbound allocation strategy");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"proxySettings\":{\"tag\":\"  \"}}]}").isEmpty(),
                "Xray preflight rejects a blank inbound proxy tag");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"allocate\":{\"strategy\":\"always\",\"refresh\":5,\"concurrency\":3},\"proxySettings\":{\"tag\":\"upstream\",\"transportLayer\":true}}]}")),
                "Xray preflight accepts populated allocation and proxy settings");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"enabled\":\"true\"}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean sniffing enabled option");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"enabled\":\"yes\"}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean mux enabled option");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"freedom\",\"mux\":{\"concurrency\":\"8\"}}]}").isEmpty(),
                "Xray preflight rejects a non-numeric mux concurrency option");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"proxySettings\":{\"transportLayer\":\"true\"}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean proxy transportLayer option");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"allocate\":{\"refresh\":\"5\"}}]}").isEmpty(),
                "Xray preflight rejects a non-numeric allocation refresh option");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"destOverride\":\"http\"}}]}").isEmpty(),
                "Xray preflight rejects a non-array sniffing destination override");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"dokodemo-door\",\"sniffing\":{\"destOverride\":[\"http\",7]}}]}").isEmpty(),
                "Xray preflight rejects non-string sniffing destination override entries");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"futureTransportExtension\":{\"mode\":\"adaptive\",\"values\":[1,true]}}]}")),
                "Xray preflight preserves forward-compatible unknown Xray extension fields");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":\"h2\"}}}]}").isEmpty(),
                "Xray preflight rejects a scalar TLS ALPN value");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":[\"h2\",false]}}}]}").isEmpty(),
                "Xray preflight rejects non-string TLS ALPN entries");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"maxTimeDiff\":-1}}}]}").isEmpty(),
                "Xray preflight rejects a negative Reality maxTimeDiff");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"oneTimeLoading\":\"true\"}]}}}]}").isEmpty(),
                "Xray preflight rejects a non-boolean certificate oneTimeLoading option");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":[\"h2\",\"http/1.1\"],\"certificates\":[{\"oneTimeLoading\":true,\"buildChain\":false,\"ocspStapling\":0}]}}}]}")),
                "Xray preflight accepts valid TLS ALPN and certificate options");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"certificateFile\":\"  \",\"keyFile\":\"/keys/client.key\"}]}}}]}").isEmpty(),
                "Xray preflight rejects a blank TLS certificate file path");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"key\":\"  \",\"certificate\":[\"-----BEGIN CERTIFICATE-----\"]}]}}}]}").isEmpty(),
                "Xray preflight rejects blank inline TLS private-key material");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"certificates\":[{\"certificateFile\":\"/certs/client.pem\",\"keyFile\":\"/keys/client.key\"}]}}}]}")),
                "Xray preflight accepts populated TLS certificate file paths");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"xver\":256}}}]}").isEmpty(),
                "Xray preflight rejects Reality xver above the supported byte range");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"xver\":1.5}}}]}").isEmpty(),
                "Xray preflight rejects fractional Reality xver values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"realitySettings\":{\"maxTimeDiff\":1250.5}}}]}")),
                "Xray preflight accepts fractional non-negative Reality maxTimeDiff values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]}}}]}")),
                "Xray preflight accepts a full 32-byte TLS SHA-256 pin");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"]}}}]}")),
                "Xray preflight accepts canonical unpadded Base64 TLS SHA-256 pins");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE\",\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\"]}}}]}").isEmpty(),
                "Xray preflight rejects duplicate TLS pins across padded and unpadded Base64 forms");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB\"]}}}]}").isEmpty(),
                "Xray preflight rejects non-canonical Base64 pad bits in TLS pins");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"_////////////////////////////////////////8=\"]}}}]}").isEmpty(),
                "Xray preflight rejects mixed standard and URL-safe Base64 alphabets in TLS pins");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[42]}}}]}").isEmpty(),
                "Xray preflight rejects non-string TLS pins without throwing");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"  \"]}}}]}").isEmpty(),
                "Xray preflight rejects blank TLS pinned peer certificate fingerprints");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"alpn\":[42]}}}]}").isEmpty(),
                "Xray preflight rejects non-string ALPN values without throwing");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"request\":{\"headers\":\"not-an-object\"}}}}}]}").isEmpty(),
                "Xray preflight rejects non-object TCP HTTP request headers");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"response\":{\"headers\":{\"Host\":7}}}}}}]}").isEmpty(),
                "Xray preflight rejects non-string TCP HTTP response header values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"method\":\"GET\",\"path\":[\"/\",\"/health\"],\"headers\":{\"Host\":\"example.test\",\"User-Agent\":\"king-vpn\"}},\"response\":{\"status\":\"200\",\"reason\":\"OK\",\"headers\":{\"Content-Type\":\"text/plain\"}}}}}}]}")),
                "Xray preflight accepts populated TCP HTTP request and response headers");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tcpSettings\":{\"extra\":{\"headers\":[\"x-forwarded-for\"],\"enabled\":true}}}}]}")),
                "Xray preflight preserves object-valued TCP extension data");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"client\",\"flow\":7}]}}]}").isEmpty(),
                "Xray preflight rejects non-string VLESS client flow values");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"level\":4294967296}]}}]}").isEmpty(),
                "Xray preflight rejects VMess user levels above uint32 range");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"client\",\"level\":4294967295,\"alterId\":65535}]}}]}")),
                "Xray preflight accepts maximum uint32 level and uint16 alterId boundaries");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{\"id\":\"  \",\"level\":1}]}}]}").isEmpty(),
                "Xray preflight rejects blank VMess client identifiers");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{\"user\":\"  \",\"pass\":\"secret\"}]}}]}").isEmpty(),
                "Xray preflight rejects blank SOCKS account usernames");
        check("".equals(KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{\"user\":\"king-user\",\"pass\":\"secret\"}]}}]}")),
                "Xray preflight accepts populated SOCKS account credentials");
        check(!KingXrayConfigPreflight.validate("{\"inbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"clients\":[{\"password\":\"  \"}]}}]}").isEmpty(),
                "Xray preflight rejects blank Trojan client passwords");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"  \"}]}]}}]}").isEmpty(),
                "Xray preflight rejects blank VMess client identifiers in outbound peers");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":0}]}}]}").isEmpty(),
                "Xray preflight rejects endpoint port zero");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":1}]}}]}")),
                "Xray preflight accepts minimum valid endpoint port");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":65535}]}}]}")),
                "Xray preflight accepts maximum valid endpoint port");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\" \",\"port\":1080}]}}]}").isEmpty(),
                "Xray preflight rejects blank endpoint addresses");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":1080}]}}]}")),
                "Xray preflight accepts non-empty domain endpoint addresses");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"  \",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects blank WireGuard peer endpoints");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"peer.example:51820\",\"allowedIPs\":[\"10.0.0.0/24\",\"  \"]}]}}]}").isEmpty(),
                "Xray preflight rejects blank WireGuard allowed-IP entries");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"peer.example:51820\",\"allowedIPs\":[\"0.0.0.0/0\",\"::/0\"]}]}}]}")),
                "Xray preflight accepts populated WireGuard peer configuration");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.10:51820\",\"allowedIPs\":[\"192.0.2.0/24\"]}]}}]}")),
                "Xray preflight accepts IPv4 WireGuard endpoints and CIDR ranges");
        check(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"0.0.0.0/0\",\"255.255.255.255/32\",\"::/0\",\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\"]}]}}]}").isEmpty(),
                "WireGuard allowedIPs accepts IPv4 and IPv6 prefix boundaries");
        check(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"::ffff:192.0.2.1/128\"]}]}}]}").isEmpty(),
                "WireGuard allowedIPs accepts IPv4-mapped IPv6 CIDR");
        check(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"2001:db8:0:1:2:3:4:5/128\"]}]}}]}").isEmpty(),
                "WireGuard allowedIPs accepts an uncompressed eight-group IPv6 CIDR");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"2001:db8::1/129\"]}]}}]}").isEmpty(),
                "WireGuard allowedIPs rejects IPv6 prefixes above 128");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"256.1.2.3:51820\",\"allowedIPs\":[\"256.1.2.0/24\"]}]}}]}").isEmpty(),
                "Xray preflight rejects out-of-range IPv4 WireGuard endpoints and CIDR ranges");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"vpn.example\",\"port\":443,\"password\":\"  \"}]}}]}").isEmpty(),
                "Xray preflight rejects blank outbound server passwords");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"vpn.example\",\"port\":8388,\"method\":\"\"}]}}]}").isEmpty(),
                "Xray preflight rejects blank outbound cipher methods");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"peer.example:51820\",\"preSharedKey\":\"\"}]}}]}").isEmpty(),
                "Xray preflight rejects explicitly empty WireGuard pre-shared keys");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"  \",\"address\":[\"10.0.0.2/32\"]}}]}").isEmpty(),
                "Xray preflight rejects a blank WireGuard secret key");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"address\":[\"10.0.0.2/32\",\"  \"]}}]}").isEmpty(),
                "Xray preflight rejects blank WireGuard interface addresses");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"address\":[\"10.0.0.2/32\",\"fd00::2/128\"]}}]}")),
                "Xray preflight accepts populated WireGuard interface addresses");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"grpc\",\"grpcSettings\":{\"serviceName\":\"edge\",\"idle_timeout\":1.5}}}]}").isEmpty(),
                "Xray preflight rejects fractional gRPC idle timeout values");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"grpc\",\"grpcSettings\":{\"serviceName\":\"edge\",\"health_check_timeout\":-1}}}]}").isEmpty(),
                "Xray preflight rejects negative gRPC health-check timeout values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"grpc\",\"grpcSettings\":{\"serviceName\":\"edge\",\"idle_timeout\":0,\"health_check_timeout\":2147483647}}}]}")),
                "Xray preflight accepts gRPC timeout integer boundaries");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"kcp\",\"kcpSettings\":{\"mtu\":1200.5}}}]}").isEmpty(),
                "Xray preflight rejects fractional KCP MTU values");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"kcp\",\"kcpSettings\":{\"tti\":-1}}}]}").isEmpty(),
                "Xray preflight rejects negative KCP TTI values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"kcp\",\"kcpSettings\":{\"mtu\":1350,\"tti\":20,\"uplinkCapacity\":5,\"downlinkCapacity\":20,\"congestion\":1,\"readBufferSize\":2,\"writeBufferSize\":2}}}]}")),
                "Xray preflight accepts populated integer KCP transport settings");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[not-ipv6]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects malformed bracketed IPv6 peer endpoints");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[2001:db8:::1]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects malformed compressed IPv6 peer endpoints");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"peer host:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects whitespace in peer endpoint hostnames");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[2001:db8::1]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}")),
                "Xray preflight accepts a valid bracketed IPv6 peer endpoint");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[:::1]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects triple-colon IPv6 literals");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[:1:2:3:4:5:6:7]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects a single leading IPv6 colon");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[1:2:3:4:5:6:7:8:]:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects a single trailing IPv6 colon");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[::]:51820\",\"allowedIPs\":[\"::/0\"]}]}}]}")),
                "Xray preflight accepts the IPv6 unspecified address and default route");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[2001:db8:0:1:2:3:4:5]:51820\",\"allowedIPs\":[\"2001:db8::/32\"]}]}}]}")),
                "Xray preflight accepts a full IPv6 address and compressed CIDR");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"192.0.2.1/33\"]}]}}]}").isEmpty(),
                "Xray preflight rejects IPv4 CIDR prefixes above 32");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"2001:db8::/129\"]}]}}]}").isEmpty(),
                "Xray preflight rejects IPv6 CIDR prefixes above 128");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"192.0.2.1/999999999999999999999\"]}]}}]}").isEmpty(),
                "Xray preflight rejects overflowing CIDR prefix values");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"192.0.2.1/-1\"]}]}}]}").isEmpty(),
                "Xray preflight rejects signed CIDR prefix values");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}")),
                "Xray preflight accepts the IPv4 default route");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"192.0.2.1/\"]}]}}]}").isEmpty(),
                "Xray preflight rejects empty CIDR prefix");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"192.0.2.1/32/1\"]}]}}]}").isEmpty(),
                "Xray preflight rejects multiple CIDR separators");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"2001:db8::/129\"]}]}}]}").isEmpty(),
                "Xray preflight rejects IPv6 CIDR prefixes above 128");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"192.0.2.1:51820\",\"allowedIPs\":[\"::/0\"]}]}}]}")),
                "Xray preflight accepts the IPv6 default route");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[::ffff:192.0.2.1]:51820\",\"allowedIPs\":[\"::ffff:192.0.2.1/128\"]}]}}]}")),
                "Xray preflight accepts an IPv4-mapped IPv6 endpoint and CIDR");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[2001:db8::192.0.2.1]:51820\",\"allowedIPs\":[\"2001:db8::192.0.2.1/128\"]}]}}]}")),
                "Xray preflight accepts an IPv4-embedded IPv6 endpoint and CIDR");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[::ffff:192.0.2.999]:51820\",\"allowedIPs\":[\"::/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects an out-of-range embedded IPv4 octet");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[192.0.2.1::ffff]:51820\",\"allowedIPs\":[\"::/0\"]}]}}]}").isEmpty(),
                "Xray preflight rejects an IPv4 dotted-quad outside the final IPv6 position");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"999.0.0.1\",\"port\":1080}]}}]}").isEmpty(),
                "Xray preflight rejects numeric IPv4 endpoint octets above 255");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"192.0.2\",\"port\":1080}]}}]}").isEmpty(),
                "Xray preflight rejects incomplete numeric IPv4 endpoint literals");
        check("".equals(KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"192.0.2.1\",\"port\":1080}]}}]}")),
                "Xray preflight accepts a valid numeric IPv4 endpoint literal");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[::ffff:192.0.2.1]:51820\",\"allowedIPs\":[\"::ffff:192.0.2.1/129\"]}]}}]}").isEmpty(),
                "Xray preflight rejects IPv4-mapped IPv6 CIDR prefixes above 128");
        check(!KingXrayConfigPreflight.validate("{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"[::ffff:192.0.2.1]:51820\",\"allowedIPs\":[\"::ffff:192.0.2.1/-1\"]}]}}]}").isEmpty(),
                "Xray preflight rejects negative IPv4-mapped IPv6 CIDR prefixes");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"10.0.0.0/8\",\"2001:db8::/32\"]}]}}]}").isEmpty(),
                "WireGuard allowedIPs accepts valid IPv4 and IPv6 CIDRs");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"10.0.0.0/33\"]}]}}]}").contains(
                        "allowedIPs[0] must be a valid IPv4 or IPv6 CIDR"),
                "WireGuard allowedIPs rejects IPv4 prefixes above 32");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"peer-key\",\"endpoint\":\"edge.example:443\",\"allowedIPs\":[\"2001:db8::gg/64\"]}]}}]}").contains(
                        "allowedIPs[0] must be a valid IPv4 or IPv6 CIDR"),
                "WireGuard allowedIPs rejects malformed IPv6 literals");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"user-id\"}]}]}}]}").isEmpty(),
                "VMess endpoint accepts a normal DNS hostname");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge host.example\",\"port\":443,\"users\":[{\"id\":\"user-id\"}]}]}}]}").contains(
                        "address must not contain whitespace or control characters"),
                "VMess endpoint rejects embedded whitespace in hostname");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"edge.example\\nattacker\",\"port\":443,\"password\":\"secret\"}]}}]}").contains(
                        "address must not contain whitespace or control characters"),
                "Trojan endpoint rejects control characters in hostname");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"__________________________________________8=\"]}}}]}").isEmpty(),
                "Xray preflight accepts canonical URL-safe Base64 TLS SHA-256 pins");
        check(!KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"//////////////////////////////////////////8=\",\"__________________________________________8=\"]}}}]}").isEmpty(),
                "Xray preflight detects duplicate TLS pins across standard and URL-safe Base64 forms");
        check(!KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"__________________________________________8\",\"__________________________________________8=\"]}}}]}").isEmpty(),
                "Xray preflight detects duplicate TLS pins across padded and unpadded URL-safe Base64 forms");
        System.out.println("KingXrayCoreAdapterCheck: " + checks + " assertions passed");
    }
}
