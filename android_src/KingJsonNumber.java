package com.kingvpn.king_vpn;

/** A JSON number kept as its original text, so large integers and exact decimals survive a round trip. */
public final class KingJsonNumber extends Number {

    private static final long serialVersionUID = 1L;

    public final String lexeme;

    public KingJsonNumber(String lexeme) {
        if (lexeme == null || lexeme.isEmpty()) throw new IllegalArgumentException("empty number");
        this.lexeme = lexeme;
    }

    @Override
    public int intValue() {
        return new java.math.BigDecimal(lexeme).intValue();
    }

    @Override
    public long longValue() {
        return new java.math.BigDecimal(lexeme).longValue();
    }

    @Override
    public float floatValue() {
        return Float.parseFloat(lexeme);
    }

    @Override
    public double doubleValue() {
        return Double.parseDouble(lexeme);
    }

    public double value() {
        return doubleValue();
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
