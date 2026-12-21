package com.protect7.authanalyzer.auth;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Configuration for an auth flow: the headers and cookies to scan for JWT
 * candidates, and the JWT claim used to identify the user (empty means unset
 * and enables discovery). Either list may be empty, but at least one source
 * overall is required. List order is scan priority. This is the abstraction a
 * future Jython-provided flow will supply; the built-in JWT flow uses
 * {@link #defaults()}.
 */
public record AuthMaterialConfig(Optional<String> usernameClaim, List<HeaderSource> headerSources,
		List<CookieSource> cookieSources) {

	/**
	 * A request header to scan; {@code bearerExpected} marks that the value carries
	 * a {@code Bearer} scheme.
	 */
	public record HeaderSource(String name, boolean bearerExpected) {

		public HeaderSource {
			if (name == null) {
				throw new IllegalArgumentException("Header name must not be null");
			}
            name = name.trim();
			if (name.isBlank()) {
				throw new IllegalArgumentException("Header name must not be blank");
			}
		}
	}

	/** A request cookie to scan. */
	public record CookieSource(String name) {

		public CookieSource {
			if (name == null) {
				throw new IllegalArgumentException("Cookie name must not be null");
			}
            name = name.trim();
			if (name.isBlank()) {
				throw new IllegalArgumentException("Cookie name must not be blank");
			}
		}
	}

	public AuthMaterialConfig {
		if (usernameClaim == null) {
			throw new IllegalArgumentException("Username claim must not be null");
		}
        if (usernameClaim.isPresent() && usernameClaim.get().isBlank()) {
			throw new IllegalArgumentException("Username claim must not be blank");
		}
        if (headerSources == null) {
			throw new IllegalArgumentException("Header sources must not be null");
		}
        if (cookieSources == null) {
			throw new IllegalArgumentException("Cookie sources must not be null");
		}
        usernameClaim = usernameClaim.map(String::trim);
		headerSources = List.copyOf(headerSources);
		cookieSources = List.copyOf(cookieSources);
		requireUniqueNames(headerSources.stream().map(HeaderSource::name).toList(), "Header");
		requireUniqueNames(cookieSources.stream().map(CookieSource::name).toList(), "Cookie");
		if (headerSources.isEmpty() && cookieSources.isEmpty()) {
			throw new IllegalArgumentException("At least one header or cookie source must be specified");
		}
	}

	public static AuthMaterialConfig defaults() {
		return new AuthMaterialConfig(Optional.empty(), List.of(new HeaderSource("Authorization", true)),
				List.of(new CookieSource("refreshToken")));
	}

	public AuthMaterialConfig withUsernameClaim(String claim) {
		if (claim == null || claim.isBlank()) {
			throw new IllegalArgumentException("Username claim must not be blank");
		}
		return new AuthMaterialConfig(Optional.of(claim.trim()), headerSources, cookieSources);
	}

	private static void requireUniqueNames(List<String> names, String kind) {
		Set<String> seen = new HashSet<>();
		for (String name : names) {
			if (!seen.add(name.toLowerCase())) {
				throw new IllegalArgumentException("Duplicate " + kind + " source name: " + name);
			}
		}
	}

	public List<String> headerSourceNames() {
		return headerSources.stream().map(HeaderSource::name).toList();
	}

	public List<String> cookieSourceNames() {
		return cookieSources.stream().map(CookieSource::name).toList();
	}
}
