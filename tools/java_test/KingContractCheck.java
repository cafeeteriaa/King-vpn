package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Reads contracts/king_contracts.txt and compares each Java-enforced enum with the real Java enum, name by name and
 * in order. A mismatch in either direction fails the check. Run from the repository root.
 */
public final class KingContractCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static List<String> tokens(Enum<?>[] values) {
        List<String> out = new ArrayList<>();
        for (Enum<?> v : values) out.add(v.name());
        return out;
    }

    /** Parses the contract into name to ordered tokens. Lines starting with '#' and blank lines are ignored. */
    private static java.util.Map<String, List<String>> parse(String path) throws IOException {
        java.util.Map<String, List<String>> out = new java.util.LinkedHashMap<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(path), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] f = line.split(" ");
                check(f.length == 3 && f[0].equals("enum"), "contract line shape: " + line);
                check(!out.containsKey(f[1]), "contract name is unique: " + f[1]);
                out.put(f[1], Arrays.asList(f[2].split(",")));
            }
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        java.util.Map<String, List<String>> contract = parse("contracts/king_contracts.txt");

        java.util.Map<String, List<String>> actual = new java.util.LinkedHashMap<>();
        actual.put("CapabilityState", tokens(KingCapabilityState.State.values()));
        actual.put("LifecycleState", tokens(KingCoreLifecycle.State.values()));
        actual.put("RegistryAddStatus", tokens(KingResourceRegistry.AddStatus.values()));
        actual.put("ResourceKind", tokens(KingResourceRegistry.Kind.values()));
        actual.put("RecoveryStatus", tokens(KingRecoveryQueue.Status.values()));
        actual.put("RecoveryOutcome", tokens(KingRecoveryQueue.Outcome.values()));
        actual.put("RecoveryEnqueueStatus", tokens(KingRecoveryQueue.EnqueueStatus.values()));
        actual.put("StageName", tokens(KingStageBudget.Stage.values()));
        actual.put("GateSource", tokens(KingSelectionGate.Source.values()));

        for (java.util.Map.Entry<String, List<String>> e : actual.entrySet()) {
            List<String> want = contract.get(e.getKey());
            check(want != null, "contract declares " + e.getKey());
            check(want.equals(e.getValue()), e.getKey() + " matches the contract: " + e.getValue() + " vs " + want);
        }
        // String-valued statuses are checked by the Python test; here we make sure they are declared at all.
        check(contract.containsKey("PipelineStatus") && contract.containsKey("DrainStatus"),
                "string-valued statuses are declared");
        check(contract.size() == actual.size() + 2, "every contract enum is accounted for");

        System.out.println("OK KingContractCheck " + checks + " checks");
    }
}
