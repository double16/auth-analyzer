package com.protect7.authanalyzer.auth;

import java.util.Locale;
import java.util.Optional;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Resolves auth material for a request and injects it, skipping refresh
 * endpoints.
 */
public final class SessionKeeperRewriter {

	private SessionKeeperRewriter() {
	}

	public static HttpRequest rewrite(SessionRegistry registry, HttpRequest request) {
		if (registry == null || request == null) {
			return request;
		}
		try {
			AuthFlowProvider provider = registry.getProvider();
			if (provider == null || isRefreshEndpoint(provider, request)) {
				return request;
			}
			Optional<AuthMaterial> material = resolveMaterial(registry, provider, request);
			if (material.isEmpty() || registry.isDisabled(material.get().getUsername())) {
				return request;
			}
			return AuthRequestRewriter.apply(request, material.get());
		} catch (Exception e) {
			return request;
		}
	}

	public static Optional<AuthMaterial> resolveMaterial(SessionRegistry registry, AuthFlowProvider provider,
			HttpRequest request) {
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, null);
		try {
			Optional<String> refreshValue = provider.requestRefreshTokenValue(message);
			if (refreshValue.isPresent()) {
				Optional<AuthMaterial> byRefresh = registry.getByRefreshTokenValue(refreshValue.get());
				if (byRefresh.isPresent()) {
					return byRefresh;
				}
			}
		} catch (Exception ignored) {
			// Fall through to extraction.
		}
		try {
			return provider.extractSession(message);
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	private static boolean isRefreshEndpoint(AuthFlowProvider provider, HttpRequest request) {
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
