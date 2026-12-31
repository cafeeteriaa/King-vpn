package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Strict JSON reader for config intelligence. It rejects trailing data, duplicate object keys,
 * raw control characters, and nesting deeper than MAX_DEPTH. Callers own input admission and memory policy.
 * Values: Map (LinkedHashMap), List, String, KingJsonNumber, Boolean, or null.
 */
public final class KingJsonParser {

    public static final int MAX_DEPTH = 64;

    private final String s;
    private int pos = 0;
    private int depth = 0;

    private KingJsonParser(String s) {
        this.s = s;
    }

    public static Object parse(String text) {
        if (text == null) {
            throw new IllegalArgumentException("json is null");
        }
        KingJsonParser p = new KingJsonParser(text);
        Object v = p.value();
        p.skipWs();
        if (p.pos != p.s.length()) {
            throw new IllegalArgumentException("trailing data after json value");
        }
        return v;
    }

    /**
     * Visits a top-level JSON array one element at a time. Only the current element is
     * materialized; the caller can make a validation pass followed by an application pass
     * without retaining a batch-sized object graph.
     */
    public static void visitArray(String text, Consumer<Object> visitor) {
        if (text == null) throw new IllegalArgumentException("json is null");
        if (visitor == null) throw new IllegalArgumentException("visitor is required");
        KingJsonParser parser = new KingJsonParser(text);
        parser.skipWs();
        if (parser.peek() != '[') throw new IllegalArgumentException("payload must be a json list");
        parser.enter();
        parser.pos++;
        parser.skipWs();
        if (parser.peek() == ']') {
            parser.pos++;
            parser.depth--;
        } else {
            while (true) {
                visitor.accept(parser.value());
                parser.skipWs();
                char separator = parser.peek();
                if (separator == ']') {
                    parser.pos++;
                    break;
                }
                if (separator != ',') throw new IllegalArgumentException("expected comma or closing bracket");
                parser.pos++;
                parser.skipWs();
                if (parser.peek() == ']') {
                    throw new IllegalArgumentException("trailing comma in json array");
                }
            }
            parser.depth--;
        }
        parser.skipWs();
        if (parser.pos != parser.s.length()) {
            throw new IllegalArgumentException("trailing data after json value");
        }
    }

    private Object value() {
        skipWs();
        if (pos >= s.length()) throw new IllegalArgumentException("unexpected end of json");
        char c = s.charAt(pos);
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            case 't': return literal("true", Boolean.TRUE);
            case 'f': return literal("false", Boolean.FALSE);
            case 'n': return literal("null", null);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) return number();
                throw new IllegalArgumentException("unexpected character in json");
        }
    }

    private Map<String, Object> object() {
        enter();
        pos++;
        Map<String, Object> m = new LinkedHashMap<>();
        skipWs();
        if (peek() == '}') {
            pos++;
            depth--;
            return m;
        }
        while (true) {
            skipWs();
            if (peek() != '"') throw new IllegalArgumentException("object key must be a string");
            String key = string();
            if (m.containsKey(key)) throw new IllegalArgumentException("duplicate json key");
            skipWs();
            if (peek() != ':') throw new IllegalArgumentException("expected colon");
            pos++;
            m.put(key, value());
            skipWs();
            char c = peek();
            pos++;
            if (c == '}') break;
            if (c != ',') throw new IllegalArgumentException("expected comma or closing brace");
        }
        depth--;
        return m;
    }

    private List<Object> array() {
        enter();
        pos++;
        List<Object> out = new ArrayList<>();
        skipWs();
        if (peek() == ']') {
            pos++;
            depth--;
            return out;
        }
        while (true) {
            out.add(value());
            skipWs();
            char c = peek();
            pos++;
            if (c == ']') break;
            if (c != ',') throw new IllegalArgumentException("expected comma or closing bracket");
        }
        depth--;
        return out;
    }

    private String string() {
        pos++;
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (pos >= s.length()) throw new IllegalArgumentException("unterminated string");
            char c = s.charAt(pos++);
            if (c == '"') break;
            if (c < 0x20) throw new IllegalArgumentException("control character in string");
            if (c != '\\') {
                if (Character.isHighSurrogate(c)) {
                    if (pos >= s.length() || !Character.isLowSurrogate(s.charAt(pos))) {
                        throw new IllegalArgumentException("unpaired high surrogate in json string");
                    }
                    sb.append(c).append(s.charAt(pos++));
                    continue;
                }
                if (Character.isLowSurrogate(c)) {
                    throw new IllegalArgumentException("unpaired low surrogate in json string");
                }
                sb.append(c);
                continue;
            }
            if (pos >= s.length()) throw new IllegalArgumentException("bad escape");
            char e = s.charAt(pos++);
            switch (e) {
                case '"': sb.append('"'); break;
                case '\\': sb.append('\\'); break;
                case '/': sb.append('/'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'u':
                    char decoded = readUnicodeCodeUnit();
                    if (Character.isHighSurrogate(decoded)) {
                        if (pos + 2 > s.length() || s.charAt(pos) != '\\'
                                || s.charAt(pos + 1) != 'u') {
                            throw new IllegalArgumentException("high surrogate must be followed by a low surrogate escape");
                        }
                        pos += 2;
                        char low = readUnicodeCodeUnit();
                        if (!Character.isLowSurrogate(low)) {
                            throw new IllegalArgumentException("high surrogate must be followed by a low surrogate");
                        }
                        sb.append(decoded).append(low);
                    } else if (Character.isLowSurrogate(decoded)) {
                        throw new IllegalArgumentException("unpaired low surrogate in json escape");
                    } else {
                        sb.append(decoded);
                    }
                    break;
                default:
                    throw new IllegalArgumentException("unknown escape");
            }
        }
        return sb.toString();
    }

    private KingJsonNumber number() {
        int start = pos;
        if (peek() == '-') pos++;
        if (peek() == '0') {
            pos++;
        } else if (peek() >= '1' && peek() <= '9') {
            while (pos < s.length() && isAsciiDigit(s.charAt(pos))) pos++;
        } else {
            throw new IllegalArgumentException("bad number");
        }
        if (pos < s.length() && s.charAt(pos) == '.') {
            pos++;
            if (!(pos < s.length() && isAsciiDigit(s.charAt(pos)))) throw new IllegalArgumentException("bad fraction");
            while (pos < s.length() && isAsciiDigit(s.charAt(pos))) pos++;
        }
        if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
            pos++;
            if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
            if (!(pos < s.length() && isAsciiDigit(s.charAt(pos)))) throw new IllegalArgumentException("bad exponent");
            while (pos < s.length() && isAsciiDigit(s.charAt(pos))) pos++;
        }
        return new KingJsonNumber(s.substring(start, pos));
    }

    private Object literal(String word, Object value) {
        if (!s.startsWith(word, pos)) throw new IllegalArgumentException("bad literal");
        pos += word.length();
        return value;
    }

    /** Reads exactly one four-hex-digit UTF-16 code unit after a unicode escape. */
    private char readUnicodeCodeUnit() {
        if (pos + 4 > s.length()) throw new IllegalArgumentException("bad unicode escape");
        int code = 0;
        for (int i = 0; i < 4; i++) {
            int digit = asciiHexValue(s.charAt(pos++));
            if (digit < 0) throw new IllegalArgumentException("bad unicode escape");
            code = code * 16 + digit;
        }
        return (char) code;
    }

    private static int asciiHexValue(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private void enter() {
        depth++;
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("json nesting too deep");
    }

    private char peek() {
        if (pos >= s.length()) throw new IllegalArgumentException("unexpected end of json");
        return s.charAt(pos);
    }

    private void skipWs() {
        while (pos < s.length()) {
            char c = s.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }
}
