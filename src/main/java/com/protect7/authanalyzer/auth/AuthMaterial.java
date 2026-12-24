package com.protect7.authanalyzer.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Auth material captured from a live request/response. The username is the
 * identity of the user whose material this is; the refresh and CSRF tokens are
 * optional and each carries the place it was found. Each optional token may
 * also carry the path (and an in-memory copy) of the proxy request that last
 * refreshed it, so the UI can show where the tokens are refreshed.
 * <p>
 * Additional tokens are secondary per-session tokens (headers or cookies)
 * needed for proper authentication or refresh but not identified as the auth,
 * refresh, or CSRF token. They are keyed by location and updated by upsert: a
 * new value for a known location replaces it, absent locations are kept.
 */
public class AuthMaterial {

	private final String username;
	private final LocatedToken authToken;
	private final LocatedToken refreshToken;
	private final LocatedToken csrfHeader;
	private final LocatedToken csrfCookie;
	private final List<LocatedToken> additionalTokens;
	private final Instant lastSeenAt;
	private final String tokenRefreshPath;
	private final HttpRequest tokenRefreshRequest;
	private final String csrfRefreshPath;
	private final HttpRequest csrfRefreshRequest;
	private final String hostKey;

	/**
	 * Legacy string-based constructor; locations default to Authorization/Bearer,
	 * refreshToken cookie and X-CSRF-Token header.
	 */
	public AuthMaterial(String username, String authToken, String csrfToken, String refreshToken, Instant lastSeenAt) {
		this(username, authToken, csrfToken, refreshToken, lastSeenAt, null, null, null, null);
	}

	/**
	 * Legacy string-based constructor; locations default to Authorization/Bearer,
	 * refreshToken cookie and X-CSRF-Token header.
	 */
	public AuthMaterial(String username, String authToken, String csrfToken, String refreshToken, Instant lastSeenAt,
			String tokenRefreshPath, HttpRequest tokenRefreshRequest, String csrfRefreshPath,
			HttpRequest csrfRefreshRequest) {
		this(username, legacyAuth(authToken), legacyRefresh(refreshToken), legacyCsrf(csrfToken), null, lastSeenAt,
				tokenRefreshPath, tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest);
	}

	public AuthMaterial(String username, LocatedToken authToken, LocatedToken refreshToken, LocatedToken csrfHeader,
			LocatedToken csrfCookie, Instant lastSeenAt) {
		this(username, authToken, refreshToken, csrfHeader, csrfCookie, lastSeenAt, null, null, null, null);
	}

	public AuthMaterial(String username, LocatedToken authToken, LocatedToken refreshToken, LocatedToken csrfHeader,
			LocatedToken csrfCookie, Instant lastSeenAt, String tokenRefreshPath, HttpRequest tokenRefreshRequest,
			String csrfRefreshPath, HttpRequest csrfRefreshRequest) {
		this(username, authToken, refreshToken, csrfHeader, csrfCookie, lastSeenAt, tokenRefreshPath,
				tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest, null);
	}

	public AuthMaterial(String username, LocatedToken authToken, LocatedToken refreshToken, LocatedToken csrfHeader,
			LocatedToken csrfCookie, Instant lastSeenAt, String tokenRefreshPath, HttpRequest tokenRefreshRequest,
			String csrfRefreshPath, HttpRequest csrfRefreshRequest, String hostKey) {
		this(username, authToken, refreshToken, csrfHeader, csrfCookie, lastSeenAt, tokenRefreshPath,
				tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest, hostKey, null);
	}

	public AuthMaterial(String username, LocatedToken authToken, LocatedToken refreshToken, LocatedToken csrfHeader,
			LocatedToken csrfCookie, Instant lastSeenAt, String tokenRefreshPath, HttpRequest tokenRefreshRequest,
			String csrfRefreshPath, HttpRequest csrfRefreshRequest, String hostKey,
			List<LocatedToken> additionalTokens) {
		if (username == null || username.isBlank()) {
			throw new IllegalArgumentException("Username must not be blank");
		}
		if (authToken == null) {
			throw new IllegalArgumentException("Auth token must not be null");
		}
		this.username = username;
		this.authToken = authToken;
		this.refreshToken = refreshToken;
		this.csrfHeader = csrfHeader;
		this.csrfCookie = csrfCookie;
		this.additionalTokens = normalizeAdditionalTokens(additionalTokens);
		this.lastSeenAt = lastSeenAt == null ? Instant.now() : lastSeenAt;
		this.tokenRefreshPath = (tokenRefreshPath == null || tokenRefreshPath.isBlank())
				? null
				: tokenRefreshPath.trim();
		this.tokenRefreshRequest = tokenRefreshRequest;
		this.csrfRefreshPath = (csrfRefreshPath == null || csrfRefreshPath.isBlank()) ? null : csrfRefreshPath.trim();
		this.csrfRefreshRequest = csrfRefreshRequest;
		this.hostKey = (hostKey == null || hostKey.isBlank()) ? null : hostKey.trim();
	}

	/** Location identity for additional tokens: kind plus case-insensitive name. */
	static String additionalLocationKey(LocatedToken token) {
		return token.kind() + ":" + token.name().toLowerCase(Locale.ROOT);
	}

	/**
	 * Normalizes additional tokens: null entries dropped, last value per location
	 * wins, sorted by location.
	 */
	static List<LocatedToken> normalizeAdditionalTokens(List<LocatedToken> tokens) {
		if (tokens == null || tokens.isEmpty()) {
			return List.of();
		}
		Map<String, LocatedToken> byLocation = new LinkedHashMap<>();
		for (LocatedToken token : tokens) {
			if (token != null) {
				byLocation.put(additionalLocationKey(token), token);
			}
		}
		List<LocatedToken> normalized = new ArrayList<>(byLocation.values());
		normalized.sort(Comparator.comparing((LocatedToken token) -> token.kind().name())
				.thenComparing(token -> token.name().toLowerCase(Locale.ROOT)));
		return List.copyOf(normalized);
	}

	/**
	 * Upserts {@code update} onto {@code base} by location; absent locations are
	 * kept from the base.
	 */
	static List<LocatedToken> upsertAdditionalTokens(List<LocatedToken> base, List<LocatedToken> update) {
		List<LocatedToken> merged = new ArrayList<>();
		if (base != null) {
			merged.addAll(base);
		}
		if (update != null) {
			merged.addAll(update);
		}
		return normalizeAdditionalTokens(merged);
	}

	private static LocatedToken legacyAuth(String authToken) {
		if (authToken == null || authToken.isBlank()) {
			throw new IllegalArgumentException("Auth token must not be blank");
		}
		return LocatedToken.header("Authorization", authToken, true);
	}

	private static LocatedToken legacyRefresh(String refreshToken) {
		return refreshToken == null || refreshToken.isBlank()
				? null
				: LocatedToken.cookie("refreshToken", refreshToken);
	}

	private static LocatedToken legacyCsrf(String csrfToken) {
		return csrfToken == null || csrfToken.isBlank() ? null : LocatedToken.header("X-CSRF-Token", csrfToken, false);
	}

	public String getUsername() {
		return username;
	}

	public String getAuthToken() {
		return authToken.value();
	}

	public LocatedToken getAuthLocatedToken() {
		return authToken;
	}

	public Optional<String> getCsrfToken() {
		if (csrfHeader != null) {
			return Optional.of(csrfHeader.value());
		}
		return csrfCookie == null ? Optional.empty() : Optional.of(csrfCookie.value());
	}

	public Optional<LocatedToken> getCsrfHeaderToken() {
		return Optional.ofNullable(csrfHeader);
	}

	public Optional<LocatedToken> getCsrfCookieToken() {
		return Optional.ofNullable(csrfCookie);
	}

	public Optional<String> getRefreshToken() {
		return refreshToken == null ? Optional.empty() : Optional.of(refreshToken.value());
	}

	public Optional<LocatedToken> getRefreshLocatedToken() {
		return Optional.ofNullable(refreshToken);
	}

	/**
	 * Secondary per-session tokens, sorted by location; never null and
	 * unmodifiable.
	 */
	public List<LocatedToken> getAdditionalTokens() {
		return additionalTokens;
	}

	public Instant getLastSeenAt() {
		return lastSeenAt;
	}

	/** Path of the proxy request that last refreshed the auth token, if any. */
	public Optional<String> getTokenRefreshPath() {
		return Optional.ofNullable(tokenRefreshPath);
	}

	/** Copy of the proxy request that last refreshed the auth token, if any. */
	public Optional<HttpRequest> getTokenRefreshRequest() {
		return Optional.ofNullable(tokenRefreshRequest);
	}

	/** Path of the proxy request that last refreshed the CSRF token, if any. */
	public Optional<String> getCsrfRefreshPath() {
		return Optional.ofNullable(csrfRefreshPath);
	}

	/** Copy of the proxy request that last refreshed the CSRF token, if any. */
	public Optional<HttpRequest> getCsrfRefreshRequest() {
		return Optional.ofNullable(csrfRefreshRequest);
	}

	/** Host identity (host + port + TLS) this material was seen on, if known. */
	public Optional<String> getHostKey() {
		return Optional.ofNullable(hostKey);
	}

	/** Structural shape: token locations and presence only, never values. */
	public String shapeKey() {
		List<String> parts = new ArrayList<>(
				List.of(location(authToken), location(refreshToken), location(csrfHeader), location(csrfCookie)));
		for (LocatedToken additional : additionalTokens) {
			parts.add(location(additional));
		}
		return String.join("|", parts);
	}

	/** True when both materials carry tokens in the same places. */
	public boolean hasSameShape(AuthMaterial other) {
		return other != null && shapeKey().equals(other.shapeKey());
	}

	private static String location(LocatedToken token) {
		if (token == null) {
			return "-";
		}
		String name = token.kind() == LocatedToken.Kind.HEADER ? token.name().toLowerCase() : token.name();
		return token.kind() + ":" + name + ":" + token.bearerExpected();
	}

	/**
	 * Copy with the given refresh captures; tokens, timestamp and host key are
	 * preserved.
	 */
	public AuthMaterial withRefreshCaptures(String tokenRefreshPath, HttpRequest tokenRefreshRequest,
			String csrfRefreshPath, HttpRequest csrfRefreshRequest) {
		return new AuthMaterial(username, authToken, refreshToken, csrfHeader, csrfCookie, lastSeenAt, tokenRefreshPath,
				tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest, hostKey, additionalTokens);
	}

	/** Copy with the given host key; everything else is preserved. */
	public AuthMaterial withHostKey(String hostKey) {
		return new AuthMaterial(username, authToken, refreshToken, csrfHeader, csrfCookie, lastSeenAt, tokenRefreshPath,
				tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest, hostKey, additionalTokens);
	}

	/**
	 * Merges {@code update} onto {@code base}: present tokens in the update win,
	 * absent ones are kept from the base, and the identity (username) comes from
	 * the update when present. Refresh source paths are preserved from the base
	 * unless explicitly supplied.
	 * <p/>
	 * True if this material belongs to the same user as the other one.
	 */
	public static AuthMaterial merge(AuthMaterial base, AuthMaterial update) {
		return merge(base, update, null, null);
	}

	public static AuthMaterial merge(AuthMaterial base, AuthMaterial update, String tokenRefreshPath,
			String csrfRefreshPath) {
		if (base == null || update == null) {
			throw new IllegalArgumentException("Base and update must not be null");
		}
		// A captured request belongs to the path it was captured from: supplying
		// a different path without a new request must not leave the stale
		// request paired with the new path.
		HttpRequest tokenRefreshRequest = tokenRefreshPath != null
				&& !tokenRefreshPath.equals(base.getTokenRefreshPath().orElse(null))
						? null
						: base.getTokenRefreshRequest().orElse(null);
		HttpRequest csrfRefreshRequest = csrfRefreshPath != null
				&& !csrfRefreshPath.equals(base.getCsrfRefreshPath().orElse(null))
						? null
						: base.getCsrfRefreshRequest().orElse(null);
		return new AuthMaterial(update.getUsername(), update.getAuthLocatedToken(),
				update.getRefreshLocatedToken().orElse(base.getRefreshLocatedToken().orElse(null)),
				update.getCsrfHeaderToken().orElse(base.getCsrfHeaderToken().orElse(null)),
				update.getCsrfCookieToken().orElse(base.getCsrfCookieToken().orElse(null)), null,
				tokenRefreshPath != null ? tokenRefreshPath : base.getTokenRefreshPath().orElse(null),
				tokenRefreshRequest, csrfRefreshPath != null ? csrfRefreshPath : base.getCsrfRefreshPath().orElse(null),
				csrfRefreshRequest, update.getHostKey().orElse(base.getHostKey().orElse(null)),
				upsertAdditionalTokens(base.additionalTokens, update.additionalTokens));
	}

	public boolean isSameUser(AuthMaterial other) {
		return other != null && username.equals(other.username);
	}

	/** Structural identity used to detect that nothing changed. */
	public boolean isSameMaterial(AuthMaterial other) {
		return other != null && username.equals(other.username) && authToken.equals(other.authToken)
				&& Objects.equals(refreshToken, other.refreshToken) && Objects.equals(csrfHeader, other.csrfHeader)
				&& Objects.equals(csrfCookie, other.csrfCookie) && additionalTokens.equals(other.additionalTokens);
	}

	@Override
	public String toString() {
		return "AuthMaterial[" + username + "]";
	}
}
