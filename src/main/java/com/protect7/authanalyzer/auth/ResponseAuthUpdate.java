package com.protect7.authanalyzer.auth;

import java.util.List;
import java.util.Optional;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Auth material harvested from a response alone (no username required): a
 * re-issued auth, refresh, CSRF and/or additional tokens, plus the path and
 * request copy of the proxy request whose response issued them. Used when a
 * response refreshes tokens but the message carries no usable auth token
 * identifying the user, so the update can be held until a request carrying the
 * same refresh token identifies the session. Additional tokens are secondary
 * per-session tokens that are neither the auth, refresh, nor CSRF token.
 */
public record ResponseAuthUpdate(LocatedToken refreshToken, LocatedToken csrfHeader, LocatedToken csrfCookie,
		String sourcePath, HttpRequest sourceRequest, LocatedToken authToken, List<LocatedToken> additionalTokens) {

	public ResponseAuthUpdate(LocatedToken refreshToken, LocatedToken csrfHeader, LocatedToken csrfCookie,
			String sourcePath, HttpRequest sourceRequest) {
		this(refreshToken, csrfHeader, csrfCookie, sourcePath, sourceRequest, null);
	}

	public ResponseAuthUpdate(LocatedToken refreshToken, LocatedToken csrfHeader, LocatedToken csrfCookie,
			String sourcePath, HttpRequest sourceRequest, LocatedToken authToken) {
		this(refreshToken, csrfHeader, csrfCookie, sourcePath, sourceRequest, authToken, null);
	}

	public ResponseAuthUpdate {
		additionalTokens = AuthMaterial.normalizeAdditionalTokens(additionalTokens);
		if (refreshToken == null && csrfHeader == null && csrfCookie == null && authToken == null
				&& additionalTokens.isEmpty()) {
			throw new IllegalArgumentException("At least one token must be present");
		}
		if (sourcePath != null && sourcePath.isBlank()) {
			sourcePath = null;
		}
	}

	/** Value of the auth token issued by this response, if any. */
	public Optional<String> authTokenValue() {
		return authToken == null ? Optional.empty() : Optional.of(authToken.value());
	}

	/** Effective CSRF value issued by this response: header first, else cookie. */
	public Optional<String> csrfToken() {
		if (csrfHeader != null) {
			return Optional.of(csrfHeader.value());
		}
		return csrfCookie == null ? Optional.empty() : Optional.of(csrfCookie.value());
	}
}
