package com.protect7.authanalyzer.auth;

/**
 * Titles for the auto-managed Analyzer tabs that describe the unauthenticated
 * and invalid-auth cases. These are always present (alongside the per-session
 * auto tabs) and are derived from the registry, never created by hand.
 */
public final class AutoTabTitles {

	/** Tab that removes all auth information from the requests. */
	public static final String UNAUTH = "unauth";

	/** Tab that replaces all auth tokens with invalid data. */
	public static final String INVALID = "invalid";

	private AutoTabTitles() {
	}
}
