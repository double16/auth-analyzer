package com.protect7.authanalyzer.auth;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Auth material harvested from a response alone (no username required): a
 * re-issued refresh token and/or CSRF tokens, plus the path and request copy of
 * the proxy request whose response issued them. Used when a response refreshes
 * tokens but the message carries no usable auth token identifying the user, so
 * the update can be held until a request carrying the same refresh token
 * identifies the session.
 */
public record ResponseAuthUpdate(LocatedToken refreshToken, LocatedToken csrfHeader, LocatedToken csrfCookie,
		String sourcePath, HttpRequest sourceRequest) {

	public ResponseAuthUpdate {
		if (refreshToken == null && csrfHeader == null && csrfCookie == null) {
			throw new IllegalArgumentException("At least one token must be present");
		}
		if (sourcePath != null && sourcePath.isBlank()) {
			sourcePath = null;
		}
	}
}
