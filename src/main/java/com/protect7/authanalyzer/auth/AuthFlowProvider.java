package com.protect7.authanalyzer.auth;

import java.util.List;
import java.util.Optional;

import burp.api.montoya.http.message.HttpRequestResponse;

/**
 * Extracts the auth material (username + auth token + optional CSRF/refresh
 * tokens) from a request/response. The default implementation handles common
 * JWT-style authentication; a future iteration will allow a Jython file that
 * implements this same contract for app-specific flows.
 */
public interface AuthFlowProvider {

	/** Human-readable name of the flow, e.g. "JWT-style". */
	String name();

	/**
	 * Configuration driving this flow (header/cookie sources and username claim).
	 */
	AuthMaterialConfig config();

	/**
	 * Name fragments matched case-insensitively as substrings against header and
	 * cookie names when searching for CSRF tokens, e.g. {@code ["CSRF", "XSRF"]}.
	 */
	List<String> csrfNameFragments();

	/**
	 * Extracts the session for a single request/response. Returns an empty Optional
	 * when the message does not carry a usable session (no auth token, unparseable
	 * token, unresolvable username, ...). Callers must never treat an empty result
	 * as a change to the registry.
	 */
	Optional<AuthMaterial> extractSession(HttpRequestResponse message);

	/**
	 * The value of the first configured refresh-token cookie carried by the
	 * request, if any. Flows without a request-carried refresh token return empty.
	 */
	default Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
		return Optional.empty();
	}

	/**
	 * Harvests token updates from the response alone (re-issued refresh and/or CSRF
	 * tokens), without requiring a username. Flows that do not harvest from
	 * responses return empty.
	 */
	default Optional<ResponseAuthUpdate> extractResponseUpdate(HttpRequestResponse message) {
		return Optional.empty();
	}
}
