package com.kingvpn.king_vpn;

/** A JSON number kept as its original text, so large integers and exact decimals survive a round trip. */
public final class KingJsonNumber {

    public final String lexeme;

    public KingJsonNumber(String lexeme) {
        if (lexeme == null || lexeme.isEmpty()) throw new IllegalArgumentException("empty number");
        this.lexeme = lexeme;
    }

    public double value() {
        return Double.parseDouble(lexeme);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof KingJsonNumber && ((KingJsonNumber) o).lexeme.equals(lexeme);
    }

    @Override
    public int hashCode() {
        return lexeme.hashCode();
    }

    @Override
    public String toString() {
        return lexeme;
    }
}
