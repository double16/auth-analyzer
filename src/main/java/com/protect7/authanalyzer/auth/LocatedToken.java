package com.protect7.authanalyzer.auth;

/**
 * A token value together with the place it was found: either an HTTP header
 * (optionally carrying a {@code Bearer} scheme) or a cookie. The provenance
 * lets replay write the token back to the same place it came from.
 */
public record LocatedToken(Kind kind, String name, String value, boolean bearerExpected) {

	public enum Kind {
		HEADER, COOKIE
	}

	public LocatedToken {
		if (kind == null) {
			throw new IllegalArgumentException("Kind must not be null");
		}
        if (name == null) {
			throw new IllegalArgumentException("Name must not be null");
		}
        if (value == null) {
			throw new IllegalArgumentException("Value must not be null");
		}
        name = name.trim();
		value = value.trim();
		if (name.isBlank()) {
			throw new IllegalArgumentException("Name must not be blank");
		}
		if (value.isBlank()) {
			throw new IllegalArgumentException("Value must not be blank");
		}
		if (kind == Kind.COOKIE && bearerExpected) {
			throw new IllegalArgumentException("Bearer expectation only applies to header tokens");
		}
	}

	public static LocatedToken header(String name, String value, boolean bearerExpected) {
		return new LocatedToken(Kind.HEADER, name, value, bearerExpected);
	}

	public static LocatedToken cookie(String name, String value) {
		return new LocatedToken(Kind.COOKIE, name, value, false);
	}
}
