package com.protect7.authanalyzer.auth;

import java.util.Locale;
import java.util.Optional;
import java.util.function.Supplier;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * On an unauthorized (401/403) response from a flow that supports refresh:
 * refresh the auth token, then the CSRF token (both, in that order), store the
 * merged material, rebuild the original request with it and retry exactly once.
 * Refresh endpoints and non-refresh flows are left untouched, and any refresh
 * or retry failure returns the original response.
 */
public class AuthRefreshCoordinator {

	private final SessionRegistry registry;
	private final Supplier<AuthFlowProvider> providerSupplier;
	private final RequestResender resender;

	public AuthRefreshCoordinator(SessionRegistry registry, Supplier<AuthFlowProvider> providerSupplier,
			RequestResender resender) {
		if (registry == null || providerSupplier == null || resender == null) {
			throw new IllegalArgumentException("Registry, provider supplier and resender must not be null");
		}
		this.registry = registry;
		this.providerSupplier = providerSupplier;
		this.resender = resender;
	}

	public HttpResponse handleUnauthorized(HttpRequestResponse message, ToolType toolType) {
		if (message == null || message.request() == null || message.response() == null) {
			return message == null ? null : message.response();
		}
		HttpResponse original = message.response();
		if (toolType != null && !AffectedToolSettings.isEnabled(toolType)) {
			return original;
		}
		AuthFlowProvider provider;
		try {
			provider = providerSupplier.get();
		} catch (Exception e) {
			return original;
		}
		if (provider == null || !provider.supportsRefresh() || !provider.isUnauthorized(original)
				|| isRefreshEndpoint(provider, message.request())) {
			return original;
		}
		Optional<AuthMaterial> current = resolveCurrent(provider, message);
		if (current.isEmpty() || registry.isDisabled(current.get().getUsername())) {
			return original;
		}
		AuthMaterial updated = current.get();
		boolean changed = false;
		try {
			Optional<AuthMaterial> refreshedAuth = provider.refreshAuthToken(message, updated);
			if (refreshedAuth.isPresent()) {
				AuthMaterial merged = AuthMaterial.merge(updated, refreshedAuth.get(),
						provider.refreshPaths().isEmpty() ? null : provider.refreshPaths().get(0), null);
				// A refresh that returns the material already in use changes nothing:
				// retrying the identical request would just repeat the 401/403.
				if (!merged.isSameMaterial(updated)) {
					updated = merged;
					changed = true;
					registry.updateMaterial(updated);
				}
			}
			Optional<AuthMaterial> refreshedCsrf = provider.refreshCsrfToken(message, updated);
			if (refreshedCsrf.isPresent()) {
				AuthMaterial merged = AuthMaterial.merge(updated, refreshedCsrf.get(), null,
						provider.refreshPaths().size() > 1 ? provider.refreshPaths().get(1) : null);
				if (!merged.isSameMaterial(updated)) {
					updated = merged;
					changed = true;
					registry.updateMaterial(updated);
				}
			}
		} catch (Exception e) {
			return original;
		}
		if (!changed) {
			return original;
		}
		try {
			HttpRequest rebuilt = AuthRequestRewriter.apply(message.request(), updated);
			HttpRequestResponse retried = resender.send(rebuilt);
			if (retried != null && retried.response() != null) {
				return retried.response();
			}
		} catch (Exception e) {
			return original;
		}
		return original;
	}

	private Optional<AuthMaterial> resolveCurrent(AuthFlowProvider provider, HttpRequestResponse message) {
		try {
			Optional<AuthMaterial> extracted = provider.extractSession(message);
			if (extracted.isPresent()) {
				return extracted;
			}
		} catch (Exception ignored) {
			// Fall through to refresh-token lookup.
		}
		try {
			Optional<String> refreshValue = provider.requestRefreshTokenValue(message);
			if (refreshValue.isPresent()) {
				Optional<AuthMaterial> byRefresh = registry.getByRefreshTokenValue(refreshValue.get());
				if (byRefresh.isPresent()) {
					return byRefresh;
				}
			}
		} catch (Exception ignored) {
			// No current material: do not refresh blindly.
		}
		return Optional.empty();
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
