package com.protect7.authanalyzer.auth;

import java.time.Instant;
import java.util.Optional;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Auth material captured from a live request/response. The username is the
 * identity of the user whose material this is; the CSRF and refresh tokens are
 * optional. Each optional token may also carry the path (and an in-memory copy)
 * of the proxy request that last refreshed it, so the UI can show where the
 * tokens are refreshed.
 */
public class AuthMaterial {

	private final String username;
	private final String authToken;
	private final String csrfToken;
	private final String refreshToken;
	private final Instant lastSeenAt;
	private final String tokenRefreshPath;
	private final HttpRequest tokenRefreshRequest;
	private final String csrfRefreshPath;
	private final HttpRequest csrfRefreshRequest;

	public AuthMaterial(String username, String authToken, String csrfToken, String refreshToken, Instant lastSeenAt) {
		this(username, authToken, csrfToken, refreshToken, lastSeenAt, null, null, null, null);
	}

	public AuthMaterial(String username, String authToken, String csrfToken, String refreshToken, Instant lastSeenAt,
			String tokenRefreshPath, HttpRequest tokenRefreshRequest, String csrfRefreshPath,
			HttpRequest csrfRefreshRequest) {
		if (username == null || username.isBlank()) {
			throw new IllegalArgumentException("Username must not be blank");
		}
		if (authToken == null || authToken.isBlank()) {
			throw new IllegalArgumentException("Auth token must not be blank");
		}
		this.username = username;
		this.authToken = authToken;
		this.csrfToken = (csrfToken == null || csrfToken.isBlank()) ? null : csrfToken;
		this.refreshToken = (refreshToken == null || refreshToken.isBlank()) ? null : refreshToken;
		this.lastSeenAt = lastSeenAt == null ? Instant.now() : lastSeenAt;
		this.tokenRefreshPath = (tokenRefreshPath == null || tokenRefreshPath.isBlank())
				? null
				: tokenRefreshPath.trim();
		this.tokenRefreshRequest = tokenRefreshRequest;
		this.csrfRefreshPath = (csrfRefreshPath == null || csrfRefreshPath.isBlank()) ? null : csrfRefreshPath.trim();
		this.csrfRefreshRequest = csrfRefreshRequest;
	}

	public String getUsername() {
		return username;
	}

	public String getAuthToken() {
		return authToken;
	}

	public Optional<String> getCsrfToken() {
		return Optional.ofNullable(csrfToken);
	}

	public Optional<String> getRefreshToken() {
		return Optional.ofNullable(refreshToken);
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

	/** True if this material belongs to the same user as the other one. */
	public boolean isSameUser(AuthMaterial other) {
		return other != null && username.equals(other.username);
	}

	/** Token-free structural identity used to detect that nothing changed. */
	public boolean isSameMaterial(AuthMaterial other) {
		if (other == null || !username.equals(other.username)) {
			return false;
		}
		if (!authToken.equals(other.authToken)) {
			return false;
		}
		if (isBlank(csrfToken) != isBlank(other.csrfToken)) {
			return false;
		}
		if (csrfToken != null && !csrfToken.equals(other.csrfToken)) {
			return false;
		}
		if (isBlank(refreshToken) != isBlank(other.refreshToken)) {
			return false;
		}
		return refreshToken == null || refreshToken.equals(other.refreshToken);
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	@Override
	public String toString() {
		return "AuthMaterial[" + username + "]";
	}
}
