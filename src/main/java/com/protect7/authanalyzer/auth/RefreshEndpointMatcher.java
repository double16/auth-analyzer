package com.protect7.authanalyzer.auth;

import java.util.Locale;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Recognizes a flow's own token-refresh and CSRF-refresh endpoints, matched
 * exactly (case-insensitively) against the request path without query string.
 * Unknown or unresolvable paths are not treated as refresh endpoints.
 */
public final class RefreshEndpointMatcher {

	private RefreshEndpointMatcher() {
	}

	public static boolean isRefreshEndpoint(AuthFlowProvider provider, HttpRequest request) {
		if (provider == null || request == null) {
			return false;
		}
		try {
			String path = request.pathWithoutQuery();
			for (String refreshPath : provider.refreshPaths()) {
				if (refreshPath != null && path != null
						&& path.toLowerCase(Locale.ROOT).equals(refreshPath.toLowerCase(Locale.ROOT))) {
					return true;
				}
			}
		} catch (Exception ignored) {
			// Unknown path: not treated as a refresh endpoint.
		}
		return false;
	}
}
