package com.protect7.authanalyzer.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Thread-safe registry of the auth sessions discovered from live traffic.
 * <p>
 * The registry is updated by the proxy traffic watchers via
 * {@link #processMessage(HttpRequestResponse)}. UUIDs the Sessions tab and the
 * auto Analyzer tabs observe it and react to changes.
 */
public class SessionRegistry {

	/**
	 * Listener fired synchronously (from the watcher thread) when the registry
	 * changes.
	 */
	public interface Listener {
		void onChange();
	}

	private static final SessionRegistry INSTANCE = new SessionRegistry();

	public static SessionRegistry getInstance() {
		return INSTANCE;
	}

	/**
	 * Minimum interval between freshness-only notifications for an unchanged
	 * material.
	 */
	private static final long FRESHNESS_NOTIFY_INTERVAL_SECONDS = 10;

	private final Map<String, AuthMaterial> sessions = new ConcurrentHashMap<>();
	private final List<Listener> listeners = new CopyOnWriteArrayList<>();
	private volatile AuthFlowProvider provider = new JwtAuthFlowProvider();

	public SessionRegistry() {
	}

	public AuthFlowProvider getProvider() {
		return provider;
	}

	public void setProvider(AuthFlowProvider provider) {
		if (provider == null) {
			throw new IllegalArgumentException("Provider must not be null");
		}
		if (this.provider == provider) {
			return;
		}
		this.provider = provider;
		notifyListeners();
	}

	/**
	 * Extracts a session from one request/response using the configured provider
	 * and stores it under its username. Fires listeners only when the stored
	 * material actually changed.
	 * <p>
	 * A request that re-issues the auth token or the CSRF token is captured (a copy
	 * of the request plus its path) so the table can show where the tokens are
	 * refreshed. The captured copy is kept in memory only.
	 */
	public void processMessage(HttpRequestResponse message) {
		if (message == null) {
			return;
		}
		Optional<AuthMaterial> extracted = provider.extractSession(message);
		if (extracted.isEmpty()) {
			return;
		}
		AuthMaterial fresh = extracted.get();
		AuthMaterial existing = sessions.get(fresh.getUsername());

		String path = requestPath(message);
		HttpRequest requestCopy = message.request();

		boolean tokenRefreshed = existing == null || !existing.getAuthToken().equals(fresh.getAuthToken());
		Optional<String> newCsrf = fresh.getCsrfToken();
		Optional<String> existingCsrf = existing == null ? Optional.empty() : existing.getCsrfToken();
		boolean csrfRefreshed = newCsrf.isPresent() && !newCsrf.equals(existingCsrf);

		String tokenRefreshPath;
		HttpRequest tokenRefreshRequest;
		String csrfRefreshPath;
		HttpRequest csrfRefreshRequest;
		if (tokenRefreshed) {
			tokenRefreshPath = path;
			tokenRefreshRequest = requestCopy;
		} else {
			tokenRefreshPath = existing.getTokenRefreshPath().orElse(null);
			tokenRefreshRequest = existing.getTokenRefreshRequest().orElse(null);
		}
		if (csrfRefreshed) {
			csrfRefreshPath = path;
			csrfRefreshRequest = requestCopy;
		} else if (newCsrf.isPresent()) {
			csrfRefreshPath = existing == null ? null : existing.getCsrfRefreshPath().orElse(null);
			csrfRefreshRequest = existing == null ? null : existing.getCsrfRefreshRequest().orElse(null);
		} else {
			// the CSRF token disappeared: nothing to show anymore
			csrfRefreshPath = null;
			csrfRefreshRequest = null;
		}

		// Always bump lastSeenAt so the UI reflects freshness even for unchanged tokens
		AuthMaterial candidate = new AuthMaterial(fresh.getUsername(), fresh.getAuthToken(),
				fresh.getCsrfToken().orElse(null), fresh.getRefreshToken().orElse(null), Instant.now(),
				tokenRefreshPath, tokenRefreshRequest, csrfRefreshPath, csrfRefreshRequest);
		if (existing != null && existing.isSameMaterial(candidate)) {
			// Only the timestamp changed: update quietly, but notify once in a while
			// so the "last seen" column stays reasonably fresh
			boolean muchOlder = existing.getLastSeenAt() == null || candidate.getLastSeenAt().getEpochSecond()
					- existing.getLastSeenAt().getEpochSecond() >= FRESHNESS_NOTIFY_INTERVAL_SECONDS;
			sessions.put(candidate.getUsername(), candidate);
			if (muchOlder) {
				notifyListeners();
			}
			return;
		}
		sessions.put(candidate.getUsername(), candidate);
		notifyListeners();
	}

	/**
	 * Replaces the whole registry content (used on startup from persisted data).
	 */
	public void replaceAll(List<AuthMaterial> materials) {
		sessions.clear();
		if (materials != null) {
			for (AuthMaterial material : materials) {
				if (material != null) {
					sessions.put(material.getUsername(), material);
				}
			}
		}
		notifyListeners();
	}

	/** Clears every session. Fires listeners only if anything was cleared. */
	public void clear() {
		if (sessions.isEmpty()) {
			return;
		}
		sessions.clear();
		notifyListeners();
	}

	public boolean remove(String username) {
		if (username == null) {
			return false;
		}
		AuthMaterial removed = sessions.remove(username);
		if (removed != null) {
			notifyListeners();
			return true;
		}
		return false;
	}

	public int size() {
		return sessions.size();
	}

	public Optional<AuthMaterial> get(String username) {
		return Optional.ofNullable(sessions.get(username));
	}

	/** Returns the stored materials sorted by username. */
	public List<AuthMaterial> getSessions() {
		List<AuthMaterial> list = new ArrayList<>(sessions.values());
		list.sort(Comparator.comparing(AuthMaterial::getUsername, String.CASE_INSENSITIVE_ORDER));
		return list;
	}

	public void addListener(Listener listener) {
		if (listener != null) {
			listeners.add(listener);
		}
	}

	public void removeListener(Listener listener) {
		listeners.remove(listener);
	}

	private void notifyListeners() {
		for (Listener listener : listeners) {
			listener.onChange();
		}
	}

	private static String requestPath(HttpRequestResponse message) {
		try {
			HttpRequest request = message.request();
			if (request == null) {
				return null;
			}
			return request.pathWithoutQuery();
		} catch (Exception e) {
			return null;
		}
	}
}
