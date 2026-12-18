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

	/** Header name used for the CSRF token (used when building auto tabs). */
	String csrfHeaderName();

	/**
	 * Headers whose values are auth material and which are removed by the auto
	 * "unauth" tab (auth header, CSRF header, cookies, ...). Header names, e.g.
	 * ["Authorization", "X-CSRF-Token", "Cookie"].
	 */
	List<String> authHeadersToRemove();

	/**
	 * Headers replaced with an invalid value by the auto "invalid" tab. Header
	 * names, e.g. ["Authorization", "X-CSRF-Token"]. Cookies are normally left out
	 * so the invalid request still carries the session cookie.
	 */
	List<String> authHeadersToReplace();

	/**
	 * Extracts the session for a single request/response. Returns an empty Optional
	 * when the message does not carry a usable session (no auth token, unparseable
	 * token, unresolvable username, ...). Callers must never treat an empty result
	 * as a change to the registry.
	 */
	Optional<AuthMaterial> extractSession(HttpRequestResponse message);
}
