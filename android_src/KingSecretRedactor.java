package com.kingvpn.king_vpn;

import java.util.regex.Pattern;

/** Removes secrets from any text that might reach a log, an exception message or a report. */
public final class KingSecretRedactor {

    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern URI_USERINFO = Pattern.compile("([A-Za-z][A-Za-z0-9+.-]*://)[^/@\\s]+@");
    private static final Pattern QUOTED_SECRET = Pattern.compile(
            "(?i)(\"(?:id|password|pass|auth|uuid|privatekey|publickey|presharedkey|pbk)\"\\s*:\\s*\")[^\"]*(\")");
    private static final Pattern INI_SECRET = Pattern.compile(
            "(?i)((?:PrivateKey|PresharedKey|password|auth)\\s*=\\s*)\\S+");
    private static final Pattern LONG_TOKEN = Pattern.compile("[A-Za-z0-9+/_-]{40,}={0,2}");

    private KingSecretRedactor() {}

    public static String redact(String text) {
        if (text == null) return "";
        String s = UUID.matcher(text).replaceAll("<uuid>");
        s = URI_USERINFO.matcher(s).replaceAll("$1***@");
        s = QUOTED_SECRET.matcher(s).replaceAll("$1***$2");
        s = INI_SECRET.matcher(s).replaceAll("$1***");
        s = LONG_TOKEN.matcher(s).replaceAll("<token>");
        return s;
    }
}
