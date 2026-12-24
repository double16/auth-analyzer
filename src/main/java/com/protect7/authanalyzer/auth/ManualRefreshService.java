package com.protect7.authanalyzer.auth;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Manual JWT refresh triggered from the Burp context menu: the selected request
 * becomes the refresh template (path plus request copy) for every existing
 * session on the same host+port+TLS, and those sessions are then refreshed
 * immediately using the newly captured template. JWT only — other auth flows
 * are ignored. Disabled sessions are included, matching the manual nature of
 * the action. A failed refresh for one session never affects the others, and
 * refresh results are merged onto the captured template so the template and
 * host key are preserved.
 */
public class ManualRefreshService {

	public enum Kind {
		TOKEN, CSRF, BOTH
	}

	private final SessionRegistry registry;
	private final Executor executor;
	private final ExecutorService ownedExecutor;

	public ManualRefreshService(SessionRegistry registry) {
		this(registry, null);
	}

	public ManualRefreshService(SessionRegistry registry, Executor executor) {
		if (registry == null) {
			throw new IllegalArgumentException("Registry must not be null");
		}
		this.registry = registry;
		if (executor != null) {
			this.executor = executor;
			this.ownedExecutor = null;
		} else {
			ThreadFactory factory = runnable -> {
				Thread thread = new Thread(runnable, "auth-analyzer-manual-refresh");
				thread.setDaemon(true);
				return thread;
			};
			this.ownedExecutor = Executors.newSingleThreadExecutor(factory);
			this.executor = this.ownedExecutor;
		}
	}

	/**
	 * Whether the menu should be offered for this message under the current JWT
	 * flow.
	 */
	public boolean hasMatchingSessions(HttpRequestResponse message) {
		if (message == null || !(registry.getProvider() instanceof JwtAuthFlowProvider)) {
			return false;
		}
		Optional<String> hostKey = SessionRegistry.hostKeyOf(message);
		if (hostKey.isEmpty()) {
			return false;
		}
		return !matchingSessions(hostKey.get()).isEmpty();
	}

	/**
	 * Captures the template and refreshes matching sessions on a background thread.
	 */
	public void submit(HttpRequestResponse selected, Kind kind) {
		if (selected == null || kind == null) {
			return;
		}
		try {
			executor.execute(() -> refresh(selected, kind));
		} catch (RejectedExecutionException ignored) {
			// Executor already shut down (extension unloading): drop the request.
		}
	}

	/**
	 * Synchronous capture + refresh, used by tests and safe to call off the EDT.
	 */
	public void refresh(HttpRequestResponse selected, Kind kind) {
		if (selected == null || selected.request() == null || kind == null) {
			return;
		}
		if (!(registry.getProvider() instanceof JwtAuthFlowProvider provider)) {
			return;
		}
		Optional<String> hostKey = SessionRegistry.hostKeyOf(selected);
		if (hostKey.isEmpty()) {
			return;
		}
		List<AuthMaterial> targets = matchingSessions(hostKey.get());
		if (targets.isEmpty()) {
			return;
		}
		String path = requestPath(selected.request());
		for (AuthMaterial target : targets) {
			refreshOne(provider, selected, kind, path, target);
		}
	}

	private void refreshOne(JwtAuthFlowProvider provider, HttpRequestResponse selected, Kind kind, String path,
			AuthMaterial current) {
		boolean tokenKind = kind == Kind.TOKEN || kind == Kind.BOTH;
		boolean csrfKind = kind == Kind.CSRF || kind == Kind.BOTH;
		AuthMaterial captured = current.withRefreshCaptures(
				tokenKind ? path : current.getTokenRefreshPath().orElse(null),
				tokenKind ? selected.request() : current.getTokenRefreshRequest().orElse(null),
				csrfKind ? path : current.getCsrfRefreshPath().orElse(null),
				csrfKind ? selected.request() : current.getCsrfRefreshRequest().orElse(null));
		registry.updateMaterial(captured);
		provider.noteRefreshCapture(captured);
		AuthMaterial updated = captured;
		if (kind == Kind.TOKEN || kind == Kind.BOTH) {
			// JwtAuthFlowProvider refresh methods are fail-safe (empty on error);
			// a failure keeps the captured template and BOTH still tries CSRF.
			Optional<AuthMaterial> refreshed = provider.refreshAuthToken(selected, updated);
			if (refreshed.isPresent()) {
				updated = AuthMaterial.merge(updated, refreshed.get());
				registry.updateMaterial(updated);
			}
		}
		if (kind == Kind.CSRF || kind == Kind.BOTH) {
			final AuthMaterial base = updated;
			provider.refreshCsrfToken(selected, base)
					.ifPresent(refreshed -> registry.updateMaterial(AuthMaterial.merge(base, refreshed)));
		}
	}

	private List<AuthMaterial> matchingSessions(String hostKey) {
		return registry.getSessions().stream().filter(material -> hostKey.equals(material.getHostKey().orElse(null)))
				.toList();
	}

	private static String requestPath(HttpRequest request) {
		return request == null ? null : request.pathWithoutQuery();
	}

	/**
	 * Shuts down the internally owned executor, if any. Safe to call repeatedly.
	 */
	public void close() {
		if (ownedExecutor != null) {
			ownedExecutor.shutdownNow();
		}
	}
}
