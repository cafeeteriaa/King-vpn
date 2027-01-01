package com.kingvpn.king_vpn;

import android.app.Service;
import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;

/**
 * Dedicated tests for the three Session 008 owner-pending policies. The current behavior
 * is asserted, not changed:
 *  P1. A state query while a native start or stop is in flight is refused.
 *  P2. stop() on IDLE, STOPPED or FAILED issues no native stop.
 *  P3. start() while the native core is already running (not owned by this attempt) is
 *      refused and leaves the runtime UNCERTAIN.
 */
public final class KingXrayPolicyCheck {
    private static final java.util.concurrent.atomic.AtomicLong TICK =
            new java.util.concurrent.atomic.AtomicLong(1_000_000L);
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static final KingCoreSession SESSION =
            new KingCoreSession("xray", "{\"outbounds\":[]}", "policy", "example.org", "443");

    private static KingXrayCoreAdapter newAdapter(Service s, V2rayServicesListener l) {
        return new KingXrayCoreAdapter(s, l, () -> TICK.addAndGet(3_600_000L), 30_000L, 15_000L, 5_000L);
    }

    private static void reset(V2rayCoreManager m) {
        m.stopThrows = false; m.throwOnStart = false; m.runningThrows = false;
        m.startResult = true; m.running = false;
        m.startDelayMs = 0; m.stopDelayMs = 0; m.queryDelayMs = 0;
        m.maxInFlight = 0; m.inFlight = 0;
        m.startCalls = 0; m.stopCalls = 0;
    }

    public static void main(String[] args) throws Exception {
        Service service = new Service();
        V2rayServicesListener listener = new V2rayServicesListener() {};
        V2rayCoreManager m = V2rayCoreManager.getInstance();

        // ---- P1: query refused while a native stop is in flight -------------------------
        reset(m);
        KingXrayCoreAdapter p1 = newAdapter(service, listener);
        p1.wireOnce();
        check(p1.start(SESSION, 17), "P1 setup start");
        m.stopDelayMs = 400;
        Thread stopper = new Thread(() -> p1.stop());
        stopper.start();
        Thread.sleep(40);
        boolean refused = false;
        try { p1.isRunning(); } catch (IllegalStateException expected) { refused = true; }
        check(refused, "P1 query during in-flight stop is refused");
        check(m.running, "P1 native still running while stop is in flight");
        stopper.join(15_000L);
        check(!stopper.isAlive(), "P1 stop finished");
        check("STOPPED".equals(p1.lifecycleState()), "P1 final state STOPPED");

        // ---- P1b: query refused while a native start is in flight -----------------------
        reset(m);
        KingXrayCoreAdapter p1b = newAdapter(service, listener);
        p1b.wireOnce();
        m.startDelayMs = 400;
        Thread starter = new Thread(() -> p1b.start(SESSION, 17));
        starter.start();
        Thread.sleep(40);
        boolean refusedStart = false;
        try { p1b.isRunning(); } catch (IllegalStateException expected) { refusedStart = true; }
        check(refusedStart, "P1b query during in-flight start is refused");
        starter.join(15_000L);
        check(!starter.isAlive(), "P1b start finished");

        // ---- P2a: stop() on IDLE issues no native stop ----------------------------------
        reset(m);
        KingXrayCoreAdapter p2a = newAdapter(service, listener);
        p2a.wireOnce();
        check("IDLE".equals(p2a.lifecycleState()), "P2a fresh adapter is IDLE");
        int before = m.stopCalls;
        p2a.stop();
        check(m.stopCalls == before, "P2a stop on IDLE issued no native stop (delta "
                + (m.stopCalls - before) + ")");
        check("IDLE".equals(p2a.lifecycleState()), "P2a state remains IDLE after stop");

        // ---- P2b: stop() on STOPPED issues no native stop -------------------------------
        reset(m);
        KingXrayCoreAdapter p2b = newAdapter(service, listener);
        p2b.wireOnce();
        check(p2b.start(SESSION, 17), "P2b setup start");
        p2b.stop();
        check("STOPPED".equals(p2b.lifecycleState()), "P2b reached STOPPED");
        int stoppedBefore = m.stopCalls;
        p2b.stop();
        check(m.stopCalls == stoppedBefore, "P2b stop on STOPPED issued no native stop (delta "
                + (m.stopCalls - stoppedBefore) + ")");
        check("STOPPED".equals(p2b.lifecycleState()), "P2b state remains STOPPED");

        // ---- P2c: stop() on FAILED issues no native stop --------------------------------
        reset(m);
        KingXrayCoreAdapter p2c = newAdapter(service, listener);
        p2c.wireOnce();
        m.startResult = false;
        check(!p2c.start(SESSION, 17), "P2c native start returned false");
        check("FAILED".equals(p2c.lifecycleState()), "P2c verified-stopped failed start is FAILED");
        int failedBefore = m.stopCalls;
        p2c.stop();
        check(m.stopCalls == failedBefore, "P2c stop on FAILED issued no native stop (delta "
                + (m.stopCalls - failedBefore) + ")");
        check("FAILED".equals(p2c.lifecycleState()), "P2c state remains FAILED after stop");

        // ---- P3: start while native already running (not owned) -> refused, UNCERTAIN ---
        reset(m);
        KingXrayCoreAdapter p3 = newAdapter(service, listener);
        p3.wireOnce();
        check("IDLE".equals(p3.lifecycleState()), "P3 adapter IDLE before foreign native core");
        m.running = true; // a native core this adapter did not start
        int startsBefore = m.startCalls;
        check(!p3.start(SESSION, 17), "P3 start refused while native core is already running");
        check(m.startCalls == startsBefore, "P3 no native start issued (delta "
                + (m.startCalls - startsBefore) + ")");
        check("UNCERTAIN".equals(p3.lifecycleState()), "P3 runtime is UNCERTAIN (got "
                + p3.lifecycleState() + ")");
        check(p3.diagnostic().contains("already running"), "P3 refusal diagnosed as already running");
        check(!p3.start(SESSION, 17), "P3 retry is still refused while UNCERTAIN");
        check("UNCERTAIN".equals(p3.lifecycleState()), "P3 UNCERTAIN persists until fresh evidence");

        // JSON numeric nodes retain exact decimal text while participating in Java Number contracts.
        KingJsonNumber maxMark = new KingJsonNumber("4294967295");
        check(maxMark instanceof Number, "JSON numeric node implements Number");
        check(maxMark.longValue() == 4294967295L, "JSON uint32 maximum converts to exact long");
        check(new java.math.BigDecimal(maxMark.toString()).compareTo(
                new java.math.BigDecimal("4294967295")) == 0,
                "JSON uint32 maximum retains its exact decimal lexeme");
        KingJsonNumber fractional = new KingJsonNumber("1.500");
        check(fractional.doubleValue() == 1.5d, "fractional JSON number converts to double");
        check("1.500".equals(fractional.toString()),
                "fractional JSON number preserves original scale and lexeme");

        // ---- Xray routing metadata must not publish an unusable empty ruleTag ----
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"ruleTag\":\"route-main\"}]}}").isEmpty(),
                "non-empty routing ruleTag remains accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"ruleTag\":\"   \"}]}}")
                        .contains("ruleTag must be a non-empty string"),
                "blank routing ruleTag is rejected before JNI");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"ruleTag\":17}]}}")
                        .contains("ruleTag must be a non-empty string"),
                "non-string routing ruleTag is rejected before JNI");

        // Xray sockopt.tproxy is a mode string, not a boolean.
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"tproxy\":\"redirect\"}}}]}")
                        .isEmpty(),
                "string-valued sockopt.tproxy mode is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"tproxy\":true}}}]}")
                        .contains("sockopt.tproxy must be a string"),
                "boolean sockopt.tproxy is rejected with its schema type");

        check(KingXrayConfigPreflight.validate(
                "{\"api\":{\"tag\":\"api-inbound\","
                + "\"services\":[\"HandlerService\",\"StatsService\"]}}").isEmpty(),
                "valid API tag and services are accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"api\":{\"services\":[\"HandlerService\",17]}}")
                        .contains("api.services must be an array of strings"),
                "non-string API service is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"api\":{\"services\":[\"   \"]}}")
                        .contains("api.services[0] must not be empty"),
                "blank API service is rejected");


        // Socket marks and TCP keepalive options are integer kernel values, not arbitrary JSON numbers.
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"mark\":4294967295}}}]}").isEmpty(),
                "sockopt mark accepts uint32 maximum");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"mark\":4294967296}}}]}").contains(
                        "mark must be an integer from 0 to 4294967295"),
                "sockopt mark rejects values above uint32");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"mark\":1.5}}}]}").contains(
                        "mark must be an integer from 0 to 4294967295"),
                "sockopt mark rejects fractional values");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"tcpKeepAliveInterval\":-1}}}]}").contains(
                        "tcpKeepAliveInterval must be a non-negative 32-bit integer"),
                "negative TCP keepalive interval is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"tcpKeepAliveInterval\":30}}}]}").isEmpty(),
                "integer TCP keepalive interval remains accepted");


        // Numeric Xray policy fields are integer-valued; accepting fractions here
        // defers a predictable JNI/native conversion failure until runtime startup.
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"dokodemo-door\","
                + "\"allocate\":{\"refresh\":30,\"concurrency\":4}}]}").isEmpty(),
                "allocate integer values are accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"dokodemo-door\","
                + "\"allocate\":{\"refresh\":1.5}}]}").contains(
                        "allocate.refresh must be a non-negative 32-bit integer"),
                "fractional allocate refresh is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"proxySettings\":{\"userLevel\":4294967296}}]}").contains(
                        "proxySettings.userLevel must be an integer from 0 to 4294967295"),
                "proxy userLevel overflow is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"mux\":{\"concurrency\":2.5}}]}").contains(
                        "mux.concurrency must be a signed 32-bit integer"),
                "fractional mux concurrency is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\","
                + "\"mux\":{\"concurrency\":-1,\"xudpConcurrency\":16}}]}").isEmpty(),
                "signed mux concurrency values remain supported");


        // DNS server objects require an address; an empty object otherwise passes
        // preflight and fails only after the native core starts resolving traffic.
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":53}]}}").isEmpty(),
                "DNS object server with address is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{}]}}").contains(
                        "dns.servers[0].address must be a non-empty string"),
                "DNS object server without address is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"   \"}]}}").contains(
                        "dns.servers[0].address must be a non-empty string"),
                "DNS object server with blank address is rejected");

        // Endpoint identity is required for server-based outbound protocols and WireGuard peers.
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-4000-8000-000000000001\"}]}]}}]}").isEmpty(),
                "VMess vnext with address is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{}]}}]}").contains(
                        "vnext[0].address must be a non-empty string"),
                "VMess vnext without address is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":443,\"password\":\"secret\"}]}}]}").isEmpty(),
                "Trojan server with address is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"port\":443,\"password\":\"secret\"}]}}]}").contains(
                        "servers[0].address must be a non-empty string"),
                "Trojan server without address is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"endpoint\":\"edge.example:443\"}]}}]}").isEmpty(),
                "WireGuard peer with public key and endpoint is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"key\"}]}}]}").contains(
                        "peers[0].endpoint must be a non-empty string"),
                "WireGuard peer without endpoint is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\"}]}}]}").contains(
                        "vnext[0].port must be an integer from 1 to 65535"),
                "VMess vnext without port is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"users\":[]}]}}]}").contains(
                        "servers[0].port must be an integer from 1 to 65535"),
                "SOCKS server without port is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"encryption\":\"none\"}]}]}}]}").isEmpty(),
                "VLESS vnext with a user is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443}]}}]}").contains(
                        "vnext[0].users must be a non-empty array"),
                "VLESS vnext without users is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[]}]}}]}").contains(
                        "vnext[0].users must be a non-empty array"),
                "VMess vnext with empty users is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{}]}]}}]}").contains(
                        "users[0].id must be a non-empty string"),
                "VMess user without an id is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\"}]}]}}]}").contains(
                        "users[0].encryption must be a non-empty string"),
                "VLESS user without encryption is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"edge.example\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-0000-0000-000000000001\",\"encryption\":\"none\"}]}]}}]}").isEmpty(),
                "VLESS user with required identity and encryption is accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"clients\":[{}]}}]}").contains(
                        "clients[0].id must be a non-empty string"),
                "VMess inbound client without id is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"clients\":[{}]}}]}").contains(
                        "clients[0].password must be a non-empty string"),
                "Trojan inbound client without password is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"clients\":[{\"method\":\"aes-128-gcm\",\"password\":\"secret\"}]}}]}").isEmpty(),
                "Shadowsocks inbound client with method and password is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"socks\",\"settings\":{\"accounts\":[{}]}}]}").contains(
                        "accounts[0].user must be a non-empty string"),
                "SOCKS account without username is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":443}]}}]}").contains(
                        "servers[0].password must be a non-empty string"),
                "Trojan outbound server without password is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":443,\"password\":\"secret\"}]}}]}").isEmpty(),
                "Trojan outbound server with password is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":8388,\"password\":\"secret\"}]}}]}").contains(
                        "servers[0].method must be a non-empty string"),
                "Shadowsocks outbound server without method is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"edge.example\",\"port\":8388,\"method\":\"chacha20-ietf-poly1305\",\"password\":\"secret\"}]}}]}").isEmpty(),
                "Shadowsocks outbound server with method and password is accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"vpn.example:51820\"}]}}]}").isEmpty(),
                "WireGuard DNS endpoint with a valid port is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"vpn.example\"}]}}]}").contains(
                        "endpoint must be a host and port from 1 to 65535"),
                "WireGuard endpoint without a port is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"[2001:db8::1]:51820\"}]}}]}").isEmpty(),
                "WireGuard bracketed IPv6 endpoint is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private-key\",\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"vpn.example:70000\"}]}}]}").contains(
                        "endpoint must be a host and port from 1 to 65535"),
                "WireGuard endpoint port above range is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"vpn.example:51820\"}]}}]}").contains(
                        "settings.secretKey must be a non-empty string"),
                "WireGuard outbound without private key is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private\",\"peers\":[]}}]}").contains(
                        "settings.peers must be a non-empty array"),
                "WireGuard outbound without peers is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"private\",\"peers\":[{\"publicKey\":\"key\",\"endpoint\":\"vpn.example:51820\"}]}}]}").isEmpty(),
                "WireGuard outbound with private key and peer is accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":1080,\"users\":[{}]}]}}]}").contains(
                        "users[0].user must be a non-empty string"),
                "SOCKS outbound account without username is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"http\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":8080,\"users\":[{\"user\":\"king\",\"pass\":\"secret\"}]}]}}]}").isEmpty(),
                "HTTP outbound account with username and password is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"proxy.example\",\"port\":1080,\"users\":[{\"user\":\"king\"}]}]}}]}").contains(
                        "users[0].pass must be a non-empty string"),
                "SOCKS outbound account without password is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"\"}]}").contains(
                        "outbounds[0].tag must be a non-empty string"),
                "outbound with an explicitly blank tag is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"socks\",\"tag\":\"local-socks\",\"settings\":{}}]}").isEmpty(),
                "inbound with a non-empty tag remains accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\"}]}").isEmpty(),
                "untagged outbound remains accepted for default routing");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"decryption\":\"\"}}]}").contains(
                        "settings.decryption must not be empty"),
                "outbound with explicitly blank decryption is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"decryption\":\"none\"}}]}").isEmpty(),
                "outbound with explicit VLESS decryption mode is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"\"}}]}").contains(
                        "settings.domainStrategy must be a non-empty string"),
                "freedom outbound with blank domain strategy is rejected");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":null}]}").contains(
                        "streamSettings must be an object"),
                "explicitly null stream settings are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":\"tcp\"}]}").contains(
                        "streamSettings must be an object"),
                "scalar stream settings are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"ws\",\"wsSettings\":{\"path\":\"/tunnel\"}}}]}").isEmpty(),
                "valid WebSocket stream settings remain accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[]} ]}}").contains(
                        "selector must contain at least one outbound tag"),
                "balancer with an empty selector is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-a\",\"proxy-b\"]}]}}").isEmpty(),
                "balancer with multiple outbound selectors remains accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"   \"]}]}}")
                        .contains("selector[0] must not be empty"),
                "balancer rejects a whitespace-only selector prefix");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"   \",\"   \"]}]}}")
                        .contains("selector[0] must not be empty"),
                "balancer diagnoses repeated whitespace prefixes as empty before duplicate checks");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"edge-\",\"   \"]}]}}")
                        .contains("selector[1] must not be empty"),
                "balancer validates each selector prefix for blank content");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"\"}]}}")
                        .contains("fallbackTag must be a non-empty string"),
                "balancer rejects an explicitly blank fallback tag");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":17}]}}")
                        .contains("fallbackTag must be a non-empty string"),
                "balancer rejects a non-string fallback tag before outbound lookup");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-a\",\"proxy-a\"]}]}}")
                        .contains("duplicates another selector"),
                "balancer rejects duplicate selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-a\",\"proxy-a\"]}]}}")
                        .contains("duplicates another selector"),
                "balancer rejects duplicate selectors without requiring a fallback tag");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"selector\":[\"proxy-a\"]}]}}").contains(
                        "balancers[0].tag must be a non-empty string"),
                "balancer without a tag is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-a\"]}]}}").isEmpty(),
                "tagged balancer with selector remains accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"missing\"}]}}")
                        .contains("fallbackTag does not match a declared outbound tag"),
                "balancer fallback rejects an undeclared outbound target");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"direct\"}]}}").isEmpty(),
                "balancer fallback accepts a declared outbound target");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"proxy-a\"}]}}")
                        .contains("fallbackTag must not match its own selector"),
                "balancer fallback cannot point back into its own selected pool");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"future-direct\"}]}}").isEmpty(),
                "balancer fallback remains permissive when outbounds are omitted");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],\"fallbackTag\":\"proxy-future\"}]}}")
                        .contains("fallbackTag must not match its own selector"),
                "balancer fallback cannot match its selector prefix when outbounds are omitted");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"edge-\",\"proxy-\"],\"fallbackTag\":\"proxy-future\"}]}}")
                        .contains("fallbackTag must not match its own selector"),
                "balancer fallback is checked against every selector prefix in partial configs");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"missing\"}]}}")
                        .contains("outboundTag does not match a declared outbound tag"),
                "routing rule rejects an undeclared outbound target");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"direct\"}]}}").isEmpty(),
                "routing rule accepts a declared outbound target");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\"}]}}").isEmpty(),
                "routing rule without outbound table remains valid");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"edge-\"],\"fallbackTag\":\"direct\"}],\"rules\":[{\"type\":\"field\",\"outboundTag\":\"direct\",\"balancerTag\":\"pool\"}]}}")
                        .contains("must not define both outboundTag and balancerTag"),
                "routing rule rejects conflicting outbound and balancer targets");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool-a\",\"selector\":[\"proxy-a\"]},{\"tag\":\"pool-a\",\"selector\":[\"proxy-b\"]}]}}")
                        .contains("duplicates another balancer tag"),
                "duplicate balancer tags are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"balancerTag\":\"missing-pool\"}]}}")
                        .contains("does not match a declared balancer tag"),
                "routing rules cannot target an undeclared balancer");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-a\"]}],\"rules\":[{\"type\":\"field\",\"balancerTag\":\"pool\"}]}}").isEmpty(),
                "routing rules accept a declared balancer target");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool-a\",\"selector\":[\"alpha-\"]},{\"tag\":\"pool-b\",\"selector\":[\"beta-\"]}],\"rules\":[{\"type\":\"field\",\"balancerTag\":\"pool-b\"}]}}").isEmpty(),
                "routing rules may target a later-declared balancer");
                "{\"routing\":{\"balancers\":[{\"tag\":\"pool-a\",\"selector\":[\"alpha-\"]},{\"tag\":\"pool-b\",\"selector\":[\"beta-\"]}],\"rules\":[{\"type\":\"field\",\"balancerTag\":\"pool-b\"}]}}").isEmpty(),


        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"balancerTag\":\"   \"}]}}")
                        .contains("balancerTag must be a non-empty string"),
                "routing rejects blank balancer targets");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"balancerTag\":7}]}}")
                        .contains("balancerTag must be a non-empty string"),
                "routing rejects non-string balancer targets");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"missing\"]}]}}")
                        .contains("does not match any declared outbound tag prefix"),
                "balancer selectors without matching outbound tags are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"]}]}}")
                        .isEmpty(),
                "balancer selectors accept matching outbound tag prefixes");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"fallbackTag\":\"proxy-a\",\"selector\":[7]}]}}")
                        .contains("selector must be an array of strings"),
                "balancer validates selector element types before fallback matching");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"fallbackTag\":\"proxy-a\",\"selector\":{}}]}}")
                        .contains("selector must be an array of strings"),
                "balancer rejects object selectors without throwing");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"},{\"tag\":\"proxy-a\",\"protocol\":\"blackhole\"}]}")
                        .contains("tag duplicates another outbounds tag"),
                "duplicate outbound tags are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"tag\":\"local\",\"protocol\":\"socks\"},{\"tag\":\"local\",\"protocol\":\"http\"}]}")
                        .contains("tag duplicates another inbounds tag"),
                "duplicate inbound tags are rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"tag\":\"local-socks\",\"protocol\":\"socks\"},{\"tag\":\"local-http\",\"protocol\":\"http\"}],\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"},{\"tag\":\"proxy-b\",\"protocol\":\"blackhole\"}]}")
                        .isEmpty(),
                "distinct inbound and outbound tags remain accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"tag\":\"local\",\"protocol\":\"socks\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"missing\"]}]}}")
                        .contains("does not match a declared inbound tag"),
                "routing rejects unknown inbound tag references");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"tag\":\"local\",\"protocol\":\"socks\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"local\"]}]}}")
                        .isEmpty(),
                "routing accepts declared inbound tag references");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"future-inbound\"]}]}}")
                        .isEmpty(),
                "routing remains permissive when inbounds are omitted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"missing\"}]}}")
                        .contains("outboundTag does not match a declared outbound tag"),
                "routing rules reject unknown outbound tags");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"direct\"}]}}").isEmpty(),
                "routing rules accept a declared outbound tag");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"80,443,1000-2000\",\"sourcePort\":\"1-65535\"}]}}")
                        .isEmpty(),
                "routing accepts comma-separated ports and inclusive ranges");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"80,,443\"}]}}")
                        .contains("valid port numbers or ranges"),
                "routing rejects empty port range elements");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"65536\"}]}}")
                        .contains("valid port numbers or ranges"),
                "routing rejects port values above the TCP/UDP port range");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"sourcePort\":\"200-100\"}]}}")
                        .contains("valid port numbers or ranges"),
                "routing rejects descending port ranges");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"80,tcp\"}]}}")
                        .contains("valid port numbers or ranges"),
                "routing rejects malformed port expressions");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\"tcp,udp\"}]}}")
                        .isEmpty(),
                "routing accepts TCP and UDP network selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\"tcp,icmp\"}]}}")
                        .contains("must be tcp or udp"),
                "routing rejects unsupported network selector tokens");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\"tcp,,udp\"}]}}")
                        .contains("must be tcp or udp"),
                "routing rejects empty network selector tokens");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\"tcp,tcp\"}]}}")
                        .contains("contains a duplicate transport"),
                "routing rejects duplicate network selector tokens");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\" TCP \"}]}}")
                        .isEmpty(),
                "routing normalizes whitespace around network selector tokens");

        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"192.0.2.1\",\"198.51.100.0/24\",\"2001:db8::1/128\"]}]}}")
                        .isEmpty(),
                "routing accepts IPv4, IPv4 CIDR and IPv6 CIDR selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"256.1.1.1\"]}]}}")
                        .contains("valid IPv4 or IPv6"),
                "routing rejects out-of-range IPv4 octets");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"192.0.2.1/33\"]}]}}")
                        .contains("valid IPv4 or IPv6"),
                "routing rejects IPv4 CIDR prefixes above 32");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"2001:db8::1/129\"]}]}}")
                        .contains("valid IPv4 or IPv6"),
                "routing rejects IPv6 CIDR prefixes above 128");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"2001:::1\"]}]}}")
                        .contains("valid IPv4 or IPv6"),
                "routing rejects malformed IPv6 selectors");
        check("".equals(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"source\":[\"192.0.2.1/24\",\"2001:db8::/32\"]}]}}")),
                "routing accepts valid IPv4 and IPv6 CIDR source selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"routing\":{\"rules\":[{\"type\":\"field\",\"source\":[\"192.0.2.999/24\"]}]}}")
                        .contains("valid IPv4 or IPv6 address/CIDR"),
                "routing rejects malformed IPv4 CIDR source selectors");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"certificateFile\":\"/cert.pem\"}]}}}]}")
                        .contains("must provide key or keyFile"),
                "TLS certificate without a private key is rejected");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"certificateFile\":\"/cert.pem\",\"keyFile\":\"/key.pem\"}]}}}]}")
                        .isEmpty(),
                "TLS certificate and key file pair is accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"certificate\":[\"-----BEGIN CERTIFICATE-----\",\"-----END CERTIFICATE-----\"],\"key\":\"-----BEGIN PRIVATE KEY-----\"}]}}}]}")
                        .isEmpty(),
                "TLS inline certificate and key pair is accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"serverNames\":[\"example.org\"],\"shortIds\":[\"0123456789abcdef\"]}}}]}")
                        .isEmpty(),
                "Reality inbound server settings accept privateKey and destination");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"server-public-key\",\"shortId\":\"0123456789abcdef\"}}}]}")
                        .isEmpty(),
                "Reality outbound client settings accept publicKey and shortId");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\"}}}]}")
                        .contains("privateKey"),
                "Reality inbound rejects client-only settings without server private key");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"shortId\":\"0123456789abcdef\"}}}]}")
                        .isEmpty(),
                "Reality accepts a full eight-byte hexadecimal client short ID");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"shortId\":\"\"}}}]}")
                        .isEmpty(),
                "Reality accepts the protocol's empty client short ID");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"shortId\":\"0123456789abcde\"}}}]}")
                        .contains("shortId must be an even-length hexadecimal"),
                "Reality rejects odd-length client short IDs");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"shortId\":\"0123456789abcdef0\"}}}]}")
                        .contains("shortId must be an even-length hexadecimal"),
                "Reality rejects client short IDs longer than eight bytes");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"serverNames\":[\"example.org\"],\"shortIds\":[\"0123456789abcdef\",\"a1b2\"]}}}]}")
                        .isEmpty(),
                "Reality accepts valid server short ID lists");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"xver\":2,\"maxTimeDiff\":60000}}}]}")
                        .isEmpty(),
                "Reality accepts supported xver and non-negative maxTimeDiff");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"xver\":3}}}]}")
                        .contains("xver must be an integer from 0 to 2"),
                "Reality rejects unsupported xver values");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"xver\":1.5}}}]}")
                        .contains("xver must be an integer from 0 to 2"),
                "Reality rejects fractional xver values");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"maxTimeDiff\":-1}}}]}")
                        .contains("maxTimeDiff must be a non-negative integer"),
                "Reality rejects negative maxTimeDiff values");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"serverNames\":[\"example.org\"],\"shortIds\":[\"0123456789abcdeg\"]}}}]}")
                        .contains("shortIds[0] must be an even-length hexadecimal"),
                "Reality rejects non-hexadecimal server short IDs");

        check(KingXrayConfigPreflight.validate(
                "{\"observatory\":{\"subjectSelector\":[\"proxy-a\",\"   \"],\"probeURL\":\"https://example.org/\",\"probeInterval\":\"1m\"}}")
                        .contains("subjectSelector[1] must not be empty"),
                "observatory rejects blank outbound selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"observatory\":{\"subjectSelector\":[\"proxy-a\"],\"probeURL\":\"https://example.org/\",\"probeInterval\":\"1m\"}}").isEmpty(),
                "valid observatory selectors and probe settings remain accepted");
        check(KingXrayConfigPreflight.validate(
                "{\"observatory\":{\"probeURL\":\"   \"}}")
                        .contains("probeURL must be a non-empty string"),
                "observatory rejects blank probe URL");
        check(KingXrayConfigPreflight.validate(
                "{\"observatory\":{\"probeInterval\":\"\"}}")
                        .contains("probeInterval must be a non-empty string"),
                "observatory rejects blank probe interval");

        check(KingXrayConfigPreflight.validate(
                "{\"log\":{\"loglevel\":\" \"}}")
                        .contains("log.loglevel must be a non-empty string"),
                "log level rejects whitespace-only values");
        check(KingXrayConfigPreflight.validate(
                "{\"log\":{\"loglevel\":\"verbose\"}}")
                        .contains("log.loglevel must be debug, info, warning, error, or none"),
                "log level rejects unsupported values");
        check(KingXrayConfigPreflight.validate(
                "{\"log\":{\"loglevel\":\"none\"}}").isEmpty(),
                "log level accepts none to disable log output");
        check(KingXrayConfigPreflight.validate(
                "{\"log\":{\"access\":\"none\",\"error\":\"none\",\"loglevel\":\"warning\",\"dnsLog\":false}}").isEmpty(),
                "valid log output settings remain accepted");

        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":5353,\"skipFallback\":true,\"domains\":[\"example.org\"],\"expectIPs\":[\"1.1.1.1\"]}]}}").isEmpty(),
                "DNS server accepts a valid port and typed selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":65536}]}}")
                        .contains("port must be an integer from 1 to 65535"),
                "DNS server rejects out-of-range ports");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"port\":53.5}]}}")
                        .contains("port must be an integer from 1 to 65535"),
                "DNS server rejects fractional ports");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"skipFallback\":\"true\"}]}}")
                        .contains("skipFallback must be a boolean"),
                "DNS server rejects non-boolean skipFallback");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"queryStrategy\":\"PreferIPv4\"}]}}")
                        .contains("dns.servers[0].queryStrategy must be"),
                "DNS server rejects unsupported query strategies");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"queryStrategy\":\"UseIPv6\",\"domains\":[\"example.org\"],\"expectIPs\":[\"2001:db8::1\"}]}}").isEmpty(),
                "DNS server accepts valid query strategy and typed selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"  \"]}]}}")
                        .contains("domains[0] must not be empty"),
                "DNS server rejects blank domain selectors");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"  \"}]}}")
                        .contains("domains[0] must not be empty"),
                "DNS server rejects blank domain selectors");

        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"UseIP\",\"disableCache\":true,\"disableFallback\":false,\"disableFallbackIfMatch\":true,\"clientIp\":\"192.0.2.10\"}}").isEmpty(),
                "DNS accepts valid global query and fallback controls");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"PreferIPv4\"}}")
                        .contains("dns.queryStrategy must be"),
                "DNS rejects unknown global query strategy");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"disableCache\":\"true\"}}")
                        .contains("disableCache must be a boolean"),
                "DNS rejects non-boolean cache controls");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"clientIp\":\"  \"}}")
                        .contains("clientIp must be a non-empty string"),
                "DNS rejects blank client IP");

        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"hosts\":{\"example.org\":\"1.2.3.4\",\"dual.example\":[\"1.1.1.1\",\"2606:4700:4700::1111\"]}}}").isEmpty(),
                "DNS hosts accept scalar and multi-address mappings");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"hosts\":[]}}").contains("dns.hosts must be an object"),
                "DNS hosts rejects non-object mappings");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"hosts\":{\"example.org\":[]}}}")
                        .contains("must contain at least one address"),
                "DNS hosts rejects empty address lists");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"hosts\":{\"example.org\":[\"1.1.1.1\",\"  \"]}}}")
                        .contains("[1] must not be empty"),
                "DNS hosts rejects blank mapped addresses");

        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"UseIPv4\"}}").isEmpty(),
                "DNS accepts IPv4-only query strategy");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"UseIPv6\"}}").isEmpty(),
                "DNS accepts IPv6-only query strategy");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"UseIPv4v6\"}}").isEmpty(),
                "DNS accepts dual-stack query strategy");
        check(KingXrayConfigPreflight.validate(
                "{\"dns\":{\"queryStrategy\":\"PreferIPv4\"}}")
                        .contains("dns.queryStrategy must be"),
                "DNS rejects unsupported query strategy names");

        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"0\":{\"handshake\":10,\"connIdle\":300,\"uplinkOnly\":2,\"downlinkOnly\":5}}}}").isEmpty(),
                "policy level accepts non-negative integer timeouts");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"0\":{\"handshake\":-1}}}}")
                        .contains("handshake must be a non-negative integer"),
                "policy level rejects negative timeout values");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"0\":{\"connIdle\":1.5}}}}")
                        .contains("connIdle must be a non-negative integer"),
                "policy level rejects fractional timeout values");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"0\":{\"uplinkOnly\":2147483648}}}}")
                        .contains("uplinkOnly must be a non-negative integer"),
                "policy level rejects timeout values outside runtime integer range");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"default\":{\"handshake\":10}}}}")
                        .contains("policy.levels keys must be non-negative integer strings"),
                "policy rejects non-numeric level keys");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"-1\":{\"handshake\":10}}}}")
                        .contains("policy.levels keys must be non-negative integer strings"),
                "policy rejects negative level keys");
        check(KingXrayConfigPreflight.validate(
                "{\"policy\":{\"levels\":{\"0\":{\"handshake\":10},\"3\":{\"connIdle\":30}}}}").isEmpty(),
                "policy accepts non-negative numeric level keys");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"tag\":\"proxy-a\",\"protocol\":\"freedom\"}],\"routing\":{\"balancers\":[{\"tag\":\"pool\",\"fallbackTag\":\"proxy-a\",\"selector\":[null]}]}}")
                        .contains("selector must be an array of strings"),
                "malformed nested selectors return validation errors instead of escaping exceptions");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"minVersion\":\"1.3\",\"maxVersion\":\"1.2\"}}}]}")
                        .contains("minVersion must not exceed maxVersion"),
                "TLS rejects an inverted minimum and maximum version range");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"minVersion\":\"1.2\",\"maxVersion\":\"1.3\"}}}]}").isEmpty(),
                "TLS accepts an ordered supported version range");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"maxVersion\":\"1.4\"}}}]}")
                        .contains("maxVersion must be 1.0, 1.1, 1.2, or 1.3"),
                "TLS rejects unsupported version labels");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"fake\",\"request\":{}}}}}]}")
                        .contains("header.type must be none or http"),
                "TCP header rejects unsupported disguise types");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"none\",\"request\":{}}}}}]}")
                        .contains("request/response must not be set when type is none"),
                "TCP header none mode rejects inactive request and response blocks");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{},\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"method\":\"GET\"}}}}}]}").isEmpty(),
                "TCP header accepts HTTP request metadata");

        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"spiderX\":\"/assets\",\"shortId\":\"0123456789abcdef\"}}}]}").isEmpty(),
                "Reality accepts an absolute spiderX path");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"spiderX\":\"assets\",\"shortId\":\"0123456789abcdef\"}}}]}").contains("spiderX must be an absolute path"),
                "Reality rejects a relative spiderX path");
        check(KingXrayConfigPreflight.validate(
                "{\"outbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.org\",\"fingerprint\":\"chrome\",\"publicKey\":\"client-public-key\",\"spiderX\":\"/assets\\nprobe\",\"shortId\":\"0123456789abcdef\"}}}]}").contains("spiderX must be an absolute path"),
                "Reality rejects control characters in spiderX");
        
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"minClientVer\":\"1.8.0\",\"maxClientVer\":\"1.9.2\"}}}]}").isEmpty(),
                "Reality accepts ordered three-part client version bounds");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"minClientVer\":\"1.10.0\",\"maxClientVer\":\"1.9.9\"}}}]}").contains("minClientVer must not exceed maxClientVer"),
                "Reality compares client versions numerically rather than lexicographically");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"minClientVer\":\"1.8\"}}}]}").contains("minClientVer must be a three-part numeric version"),
                "Reality rejects malformed client version bounds");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"minClientVer\":\"999999999999999999999999999.0.0\"}}}]}").contains("minClientVer must be a three-part numeric version"),
                "Reality rejects version components that overflow long during parsing");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"maxClientVer\":\"1.999999999999999999999999999.0\"}}}]}").contains("maxClientVer must be a three-part numeric version"),
                "Reality rejects overflowing maximum client version components");
        
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"serverNames\":[\"example.org\",\"www.example.org\"],\"shortIds\":[\"0123\",\"abcd1234\"]}}}]}").isEmpty(),
                "Reality accepts distinct server names and short IDs");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"serverNames\":[\"example.org\",\"EXAMPLE.ORG\"]}}}]}").contains("serverNames contains duplicate value"),
                "Reality rejects duplicate server names case-insensitively");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"shortIds\":[\"0123\",\"01-3\"]}}}]}").contains("shortIds[1] must be an even-length hexadecimal value"),
                "Reality rejects malformed server short IDs");
        check(KingXrayConfigPreflight.validate(
                "{\"inbounds\":[{\"protocol\":\"vless\",\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"dest\":\"example.org:443\",\"privateKey\":\"server-private-key\",\"shortIds\":[\"0123\",\"0123\"]}}}]}").contains("shortIds contains duplicate value"),
                "Reality rejects duplicate server short IDs");
        
        System.out.println("KingXrayPolicyCheck: " + checks + " assertions passed");
    }
}
