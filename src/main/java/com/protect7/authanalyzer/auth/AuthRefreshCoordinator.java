package com.protect7.authanalyzer.auth;

import java.util.Locale;
import java.util.Optional;
import java.util.function.Supplier;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * On an unauthorized response (as decided by the flow's
 * {@link AuthFlowProvider#isUnauthorized(HttpRequestResponse)}, which for
 * Jython flows is the script's {@code is_unauthorized(request_json,
 * response_json)}): refresh the auth token, then the CSRF token (both, in that
 * order), store the merged material, rebuild the original request with it and
 * retry exactly once. Refresh endpoints and non-refresh flows are left
 * untouched, and any refresh or retry failure returns the original response. A
 * request carrying a refresh token that the registry has already rotated away
 * from is never refreshed with that stale (single-use) token: the original
 * request is simply rebuilt with the registry's current material and retried
 * once. A refresh result that omits the refresh token keeps the current one via
 * {@link AuthMaterial#merge}; a returned one replaces it.
 */
public class AuthRefreshCoordinator {

	private final SessionRegistry registry;
	private final Supplier<AuthFlowProvider> providerSupplier;
	private final RequestResender resender;
	private final ExchangeHistory history;

	public AuthRefreshCoordinator(SessionRegistry registry, Supplier<AuthFlowProvider> providerSupplier,
			RequestResender resender) {
		this(registry, providerSupplier, resender, null);
	}

	public AuthRefreshCoordinator(SessionRegistry registry, Supplier<AuthFlowProvider> providerSupplier,
			RequestResender resender, ExchangeHistory history) {
		if (registry == null || providerSupplier == null || resender == null) {
			throw new IllegalArgumentException("Registry, provider supplier and resender must not be null");
		}
		this.registry = registry;
		this.providerSupplier = providerSupplier;
		this.resender = resender;
		this.history = history;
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
		if (provider == null || !provider.supportsRefresh() || !provider.isUnauthorized(message)
				|| isRefreshEndpoint(provider, message.request())) {
			return original;
		}
		Optional<AuthMaterial> current = resolveCurrent(provider, message);
		if (current.isEmpty() || registry.isDisabled(current.get().getUsername())) {
			return original;
		}
		if (isStaleRefreshToken(provider, message, current.get())) {
			return retryOnce(message, current.get(), original);
		}
		AuthMaterial updated = current.get();
		try {
			Optional<AuthMaterial> refreshedAuth = provider.refreshAuthToken(message, updated);
			if (refreshedAuth.isEmpty()) {
				return original;
			}
			AuthMaterial mergedAuth = AuthMaterial.merge(updated, refreshedAuth.get(),
					provider.refreshPaths().isEmpty() ? null : provider.refreshPaths().get(0), null);
			// A refresh that returns the material already in use changes nothing:
			// retrying the identical request would just repeat the failure, and
			// the auth token was not actually refreshed, so do not try CSRF either.
			if (mergedAuth.isSameMaterial(updated)) {
				return original;
			}
			updated = mergedAuth;
			registry.updateMaterial(updated);
			Optional<AuthMaterial> refreshedCsrf = provider.refreshCsrfToken(message, updated);
			if (refreshedCsrf.isPresent()) {
				AuthMaterial merged = AuthMaterial.merge(updated, refreshedCsrf.get(), null,
						provider.refreshPaths().size() > 1 ? provider.refreshPaths().get(1) : null);
				if (!merged.isSameMaterial(updated)) {
					updated = merged;
					registry.updateMaterial(updated);
				}
			}
		} catch (Exception e) {
			return original;
		}
		return retryOnce(message, updated, original);
	}

	private HttpResponse retryOnce(HttpRequestResponse message, AuthMaterial updated, HttpResponse original) {
		try {
			HttpRequest rebuilt = AuthRequestRewriter.apply(message.request(), updated);
			HttpRequestResponse retried = resender.send(rebuilt);
			if (retried != null && retried.response() != null) {
				recordRetry(updated, original, retried);
				return retried.response();
			}
		} catch (Exception e) {
			return original;
		}
		return original;
	}

	private void recordRetry(AuthMaterial updated, HttpResponse original, HttpRequestResponse retried) {
		if (history == null) {
			return;
		}
		try {
			history.record(ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, updated.getUsername(),
					"Retry of the original request for " + updated.getUsername()
							+ " with the registry's current auth/CSRF material (original response was "
							+ (original == null ? "unknown" : original.statusCode()) + ").",
					retried);
		} catch (Exception ignored) {
			// Recording is best-effort and must never break the retry.
		}
	}

	/**
	 * True when the request carries a refresh token that differs from the resolved
	 * (registry-preferred) material's refresh token: the stored token has already
	 * been rotated, so the request's token is stale and single-use refresh tokens
	 * must not be presented with it again.
	 */
	private boolean isStaleRefreshToken(AuthFlowProvider provider, HttpRequestResponse message, AuthMaterial current) {
		try {
			Optional<String> requestRefresh = provider.requestRefreshTokenValue(message);
			Optional<String> currentRefresh = current.getRefreshToken();
			return requestRefresh.isPresent() && currentRefresh.isPresent()
					&& !requestRefresh.get().equals(currentRefresh.get());
		} catch (Exception ignored) {
			return false;
		}
	}

	private Optional<AuthMaterial> resolveCurrent(AuthFlowProvider provider, HttpRequestResponse message) {
		try {
			Optional<AuthMaterial> extracted = provider.extractSession(message);
			if (extracted.isPresent()) {
				// Registry material is authoritative: it may already hold a
				// rotated refresh token that the failed request does not.
				return Optional.of(registry.get(extracted.get().getUsername()).orElseGet(() -> extracted.get()));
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
