package com.protect7.authanalyzer.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.Supplier;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.util.Setting;
import com.protect7.authanalyzer.util.Setting.Item;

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

	/** How soon before {@code exp} a JWT is proactively refreshed when enabled. */
	public static final Duration EXPIRY_WINDOW = Duration.ofSeconds(60);

	/**
	 * Minimum remaining JWT lifetime before an unauthorized response may trigger a
	 * refresh.
	 */
	public static final Duration UNAUTHORIZED_REFRESH_WINDOW = Duration.ofMinutes(2);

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
		return handleUnauthorized(message, toolType, null);
	}

	/**
	 * As {@link #handleUnauthorized(HttpRequestResponse, ToolType)}, but prefers
	 * registry material for {@code sessionNameHint} (the Analyzer session whose
	 * replay failed) over material extracted from the replayed request, which may
	 * have been substituted with stale Analyzer-session values and carry no
	 * captured refresh template.
	 */
	public HttpResponse handleUnauthorized(HttpRequestResponse message, ToolType toolType, String sessionNameHint) {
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
				|| RefreshEndpointMatcher.isRefreshEndpoint(provider, message.request())) {
			return original;
		}
		// The unauth/invalid Analyzer tabs are deliberate unauthenticated
		// probes: a 401 is their expected outcome, not a refreshable session
		// failure, and refreshing/retrying them would defeat the test.
		if (AutoTabTitles.UNAUTH.equals(sessionNameHint) || AutoTabTitles.INVALID.equals(sessionNameHint)) {
			return original;
		}
		Optional<AuthMaterial> current = resolveCurrent(provider, message, sessionNameHint);
		if (current.isEmpty()) {
			recordRefreshFailure(message, sessionNameHint,
					"No registry material could be resolved for the unauthorized request (original response was "
							+ original.statusCode() + ").");
			return original;
		}
		if (registry.isDisabled(current.get().getUsername())) {
			recordRefreshFailure(message, current.get().getUsername(),
					"The session is disabled, so the unauthorized request was not refreshed (original response was "
							+ original.statusCode() + ").");
			return original;
		}
		if (isStaleRefreshToken(provider, message, current.get())) {
			return retryOnce(message, current.get(), original);
		}
		if (provider instanceof JwtAuthFlowProvider
				&& JwtExpiry.expiresAfter(current.get().getAuthToken(), Instant.now(), UNAUTHORIZED_REFRESH_WINDOW)) {
			return original;
		}
		AuthMaterial updated = current.get();
		try {
			Optional<AuthMaterial> refreshedAuth = provider.refreshAuthToken(message, updated);
			if (refreshedAuth.isEmpty()) {
				recordRefreshFailure(message, updated.getUsername(), updated.getTokenRefreshRequest().isEmpty()
						? "The session has no captured token-refresh request, so the unauthorized request could not be refreshed (original response was "
								+ original.statusCode() + ")."
						: "The refresh attempt returned no new material for the unauthorized request (original response was "
								+ original.statusCode() + ").");
				return original;
			}
			// Keep the paths/request templates already stored on the current
			// material: refreshPaths() is an unordered set of known endpoints
			// (auth and CSRF mixed, in discovery order), so picking get(0) /
			// get(1) can label a CSRF path as the token path and, via
			// AuthMaterial.merge, discard the stored refresh request template.
			AuthMaterial mergedAuth = AuthMaterial.merge(updated, refreshedAuth.get());
			// A refresh that returns the material already in use changes nothing:
			// retrying the identical request would just repeat the failure, and
			// the auth token was not actually refreshed, so do not try CSRF either.
			if (mergedAuth.isSameMaterial(updated)) {
				recordRefreshFailure(message, updated.getUsername(),
						"The refresh returned the material already in use, so the unauthorized request was not retried (original response was "
								+ original.statusCode() + ").");
				return original;
			}
			updated = mergedAuth;
			registry.updateMaterial(updated);
			Optional<AuthMaterial> refreshedCsrf = provider.refreshCsrfToken(message, updated);
			if (refreshedCsrf.isPresent()) {
				AuthMaterial merged = AuthMaterial.merge(updated, refreshedCsrf.get());
				if (!merged.isSameMaterial(updated)) {
					updated = merged;
					registry.updateMaterial(updated);
				}
			}
		} catch (Exception e) {
			recordRefreshFailure(message, updated.getUsername(),
					"The refresh attempt threw an exception for the unauthorized request (original response was "
							+ original.statusCode() + ").");
			return original;
		}
		return retryOnce(message, updated, original);
	}

	private void recordRefreshFailure(HttpRequestResponse message, String username, String reason) {
		if (history == null || username == null || username.isBlank()) {
			return;
		}
		try {
			history.record(ExchangeRecord.Kind.REFRESH_FAILED, ExchangeRecord.Source.COORDINATOR_REFRESH_FAILED,
					username.trim(), reason, message);
		} catch (Exception ignored) {
			// Recording is best-effort and must never break the unauthorized handling.
		}
	}

	/**
	 * Proactively refreshes the auth token (only; never CSRF) when the setting is
	 * enabled, the request is not a refresh endpoint, the provider supports refresh
	 * with a captured token-refresh request, and the resolved registry material's
	 * JWT expires within {@link #EXPIRY_WINDOW} or has already expired. Returns the
	 * updated material, or empty when no refresh was performed; callers then send
	 * with the material already in use. A {@code null} tool type skips the
	 * keep-session tool gate.
	 */
	public Optional<AuthMaterial> refreshExpiringForRequest(HttpRequest request, ToolType toolType) {
		if (request == null || !proactiveRefreshEnabled()
				|| (toolType != null && !AffectedToolSettings.isEnabled(toolType))) {
			return Optional.empty();
		}
		AuthFlowProvider provider = currentProvider();
		if (provider == null || !provider.supportsRefresh()
				|| RefreshEndpointMatcher.isRefreshEndpoint(provider, request)) {
			return Optional.empty();
		}
		return attemptRefresh(provider, request, SessionKeeperRewriter.resolveMaterial(registry, provider, request));
	}

	/**
	 * As {@link #refreshExpiringForRequest(HttpRequest, ToolType)}, but resolves
	 * the material by username from the registry (analyzer replays). Sessions
	 * without registry material are left untouched.
	 */
	public Optional<AuthMaterial> refreshExpiringForSession(String username, HttpRequest request) {
		if (username == null || username.isBlank() || request == null || !proactiveRefreshEnabled()) {
			return Optional.empty();
		}
		AuthFlowProvider provider = currentProvider();
		if (provider == null || !provider.supportsRefresh()
				|| RefreshEndpointMatcher.isRefreshEndpoint(provider, request)) {
			return Optional.empty();
		}
		return attemptRefresh(provider, request, registry.get(username));
	}

	private Optional<AuthMaterial> attemptRefresh(AuthFlowProvider provider, HttpRequest request,
			Optional<AuthMaterial> resolved) {
		if (resolved.isEmpty() || registry.isDisabled(resolved.get().getUsername())
				|| resolved.get().getTokenRefreshRequest().isEmpty()
				|| !JwtExpiry.expiresWithin(resolved.get().getAuthToken(), Instant.now(), EXPIRY_WINDOW)) {
			return Optional.empty();
		}
		try {
			Optional<AuthMaterial> refreshed = provider
					.refreshAuthToken(HttpRequestResponse.httpRequestResponse(request, null), resolved.get());
			if (refreshed.isEmpty()) {
				return Optional.empty();
			}
			AuthMaterial merged = AuthMaterial.merge(resolved.get(), refreshed.get());
			if (merged.isSameMaterial(resolved.get())) {
				return Optional.empty();
			}
			registry.updateMaterial(merged);
			return Optional.of(merged);
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	private AuthFlowProvider currentProvider() {
		try {
			return providerSupplier.get();
		} catch (Exception e) {
			return null;
		}
	}

	private static boolean proactiveRefreshEnabled() {
		try {
			return AuthAnalyzerExtension.api != null && Setting.getValueAsBoolean(Item.PROACTIVE_JWT_REFRESH);
		} catch (Exception e) {
			return false;
		}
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

	private Optional<AuthMaterial> resolveCurrent(AuthFlowProvider provider, HttpRequestResponse message,
			String sessionNameHint) {
		if (sessionNameHint != null && !sessionNameHint.isBlank()) {
			try {
				Optional<AuthMaterial> byHint = registry.get(sessionNameHint.trim());
				if (byHint.isPresent()) {
					return byHint;
				}
			} catch (Exception ignored) {
				// Fall through to extraction.
			}
		}
		AuthMaterial extractedFallback = null;
		try {
			Optional<AuthMaterial> extracted = provider.extractSession(message);
			if (extracted.isPresent()) {
				// Registry material is authoritative: it may already hold a
				// rotated refresh token that the failed request does not.
				Optional<AuthMaterial> byUsername = registry.get(extracted.get().getUsername());
				if (byUsername.isPresent()) {
					return byUsername;
				}
				extractedFallback = extracted.get();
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
		// Last resort: the extracted material itself (e.g. Jython flows refresh
		// from the script, not from a captured template). JWT refreshes with a
		// template-less extraction no-op in the provider, but the refresh-token
		// lookup above has already had its chance to find registry material.
		if (extractedFallback != null) {
			return Optional.of(extractedFallback);
		}
		return Optional.empty();
	}

}
