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
	 * Whether this flow can refresh auth/CSRF material (Jython flows, and JWT flows
	 * with a sender and a captured refresh request).
	 */
	default boolean supportsRefresh() {
		return false;
	}

	/**
	 * Whether the failed request/response signals an unauthorized response (by
	 * default a 401/403 status). Script-driven flows may inspect the full request
	 * and response (e.g. a JWT {@code exp} claim) instead of relying on the status
	 * code alone.
	 */
	default boolean isUnauthorized(HttpRequestResponse message) {
		return message != null && message.response() != null
				&& (message.response().statusCode() == 401 || message.response().statusCode() == 403);
	}

	/**
	 * Refreshes the auth token for a failed request; empty when no refresh is
	 * possible.
	 */
	default Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
		return Optional.empty();
	}

	/**
	 * Refreshes the CSRF token for a failed request; empty when no refresh is
	 * possible.
	 */
	default Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
		return Optional.empty();
	}

	/**
	 * URL paths of the flow's own refresh endpoints (never rewritten or retried).
	 */
	default List<String> refreshPaths() {
		return List.of();
	}

	/**
	 * Notified with material whose refresh captures (path and request template) may
	 * have just been discovered, so flows that learn their refresh endpoints from
	 * traffic (rather than from configuration) can exclude them from rewriting and
	 * retrying.
	 */
	default void noteRefreshCapture(AuthMaterial material) {
	}

	/**
	 * Releases flow resources (e.g. a Jython interpreter). Called when
	 * replaced/unloaded.
	 */
	default void close() {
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
