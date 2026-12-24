package com.protect7.authanalyzer.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Collections;
import java.util.Objects;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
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
 * <p>
 * A single session is identified as the baseline. The first session seen
 * becomes the baseline by default; once a baseline is set it is not changed
 * automatically — only by an explicit {@link #setBaselineUsername(String)} call
 * or because the baseline session itself was removed or the registry was
 * cleared (in which case the first remaining session becomes the baseline
 * again).
 * <p>
 * The baseline session is the reference for analysis: requests are never
 * replayed for it (the original request already ran as that user), and its
 * Analyzer table column is hidden, but its auto tab is kept.
 * <p>
 * Sessions can also be enabled or disabled. A disabled session makes no
 * requests and its Analyzer table column is hidden, but its auto tab is kept.
 * The baseline session cannot be disabled.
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
	private final List<String> sessionOrder = new CopyOnWriteArrayList<>();
	private final List<Listener> listeners = new CopyOnWriteArrayList<>();
	private volatile AuthFlowProvider provider = new JwtAuthFlowProvider();
	private volatile String baselineUsername = null;
	private final Set<String> disabledUsernames = ConcurrentHashMap.newKeySet();
	/** Max response updates held keyed by request refresh-token value. */
	private static final int PENDING_MAX_ENTRIES = 64;
	private final Map<String, ResponseAuthUpdate> pendingByRefreshToken = Collections
			.synchronizedMap(new LinkedHashMap<>());
	/** Bounded history of exchanges that supplied or refreshed auth material. */
	private final ExchangeHistory history = new ExchangeHistory();

	public SessionRegistry() {
	}

	public AuthFlowProvider getProvider() {
		return provider;
	}

	/**
	 * Closes the current flow (releasing e.g. a Jython interpreter); errors are
	 * swallowed.
	 */
	public void closeProvider() {
		AuthFlowProvider current = provider;
		if (current != null) {
			try {
				current.close();
			} catch (Exception ignored) {
				// Closing on unload must never break shutdown.
			}
		}
	}

	/** History of exchanges shown under the sessions table. */
	public ExchangeHistory getHistory() {
		return history;
	}

	public void setProvider(AuthFlowProvider provider) {
		if (provider == null) {
			throw new IllegalArgumentException("Provider must not be null");
		}
		AuthFlowProvider previous = this.provider;
		if (previous == provider) {
			return;
		}
		this.provider = provider;
		try {
			previous.close();
		} catch (Exception ignored) {
			// Closing a replaced flow must never break provider switching.
		}
		notifyListeners();
	}

	/**
	 * The session identified as the baseline, or empty when no session exists.
	 */
	public Optional<String> getBaselineUsername() {
		return Optional.ofNullable(baselineUsername);
	}

	/**
	 * Returns true if the session with the given username is the baseline session.
	 * Null and unknown usernames are never the baseline.
	 */
	public boolean isBaseline(String username) {
		return username != null && username.equals(baselineUsername);
	}

	/**
	 * Sets the baseline session by username. Returns true when the baseline changed
	 * (and listeners fired). The username must refer to a registered session;
	 * otherwise the call is a no-op and returns false.
	 */
	public boolean setBaselineUsername(String username) {
		if (username == null || username.isBlank()) {
			return false;
		}
		String normalized = username.trim();
		if (!sessions.containsKey(normalized)) {
			return false;
		}
		if (isDisabled(normalized)) {
			return false;
		}
		if (normalized.equals(baselineUsername)) {
			return false;
		}
		baselineUsername = normalized;
		notifyListeners();
		return true;
	}

	/**
	 * Returns true if the session with the given username is disabled. Unknown
	 * sessions are treated as enabled.
	 */
	public boolean isDisabled(String username) {
		return username != null && disabledUsernames.contains(username);
	}

	/**
	 * Enables or disables the session with the given username. Returns true when
	 * the enabled state changed (and listeners fired). The baseline session cannot
	 * be disabled; the call is a no-op (and returns false) in that case.
	 */
	public boolean setEnabled(String username, boolean enabled) {
		if (username == null || username.isBlank()) {
			return false;
		}
		String normalized = username.trim();
		if (!sessions.containsKey(normalized)) {
			return false;
		}
		boolean currentlyDisabled = disabledUsernames.contains(normalized);
		if (enabled == !currentlyDisabled) {
			return false;
		}
		if (!enabled && normalized.equals(baselineUsername)) {
			return false;
		}
		if (enabled) {
			disabledUsernames.remove(normalized);
		} else {
			disabledUsernames.add(normalized);
		}
		ensureBaselineDefault();
		notifyListeners();
		return true;
	}

	/**
	 * Extracts a session from one request/response using the configured provider
	 * and stores it under its username. Fires listeners only when the stored
	 * material actually changed.
	 * <p>
	 * A request whose response re-issues the auth token or the CSRF token is
	 * captured (a copy of the request plus its path) so the table can show where
	 * the tokens are refreshed. The captured copy is kept in memory only. A token
	 * or CSRF refresh is counted only when a response issues a value different from
	 * the previously stored one; request-carried values and first sightings do not
	 * count, except an initial token exchange that presents a refresh token and
	 * gets the (first) auth token from the response. Not every request carries a
	 * CSRF token, so an absent CSRF header or cookie in a later request retains the
	 * last-seen value for that slot; only a present value (request-carried or
	 * response-issued) replaces it.
	 */
	public void processMessage(HttpRequestResponse message) {
		if (message == null) {
			return;
		}
		Optional<String> requestRefresh = provider.requestRefreshTokenValue(message);
		Optional<AuthMaterial> extracted = provider.extractSession(message);
		if (extracted.isEmpty()) {
			requestRefresh.ifPresent(
					s -> provider.extractResponseUpdate(message).ifPresent(update -> stashPending(s, update)));
			return;
		}
		AuthMaterial fresh = extracted.get();
		ResponseAuthUpdate pending = requestRefresh.map(this::takePending).orElse(null);
		boolean pendingFilledCsrf = false;
		if (pending != null && (fresh.getRefreshToken().isEmpty() || fresh.getCsrfHeaderToken().isEmpty()
				|| fresh.getCsrfCookieToken().isEmpty())) {
			// The pending update only counts as a CSRF refresh when it supplies
			// the effective CSRF value: a header fill always does, a cookie fill
			// only when no header was already present (header wins over cookie).
			boolean filledHeader = fresh.getCsrfHeaderToken().isEmpty() && pending.csrfHeader() != null;
			boolean filledCookieOnly = fresh.getCsrfHeaderToken().isEmpty() && fresh.getCsrfCookieToken().isEmpty()
					&& pending.csrfCookie() != null;
			pendingFilledCsrf = filledHeader || filledCookieOnly;
			LocatedToken refresh = fresh.getRefreshLocatedToken().orElse(pending.refreshToken());
			LocatedToken csrfHeader = fresh.getCsrfHeaderToken().orElse(pending.csrfHeader());
			LocatedToken csrfCookie = fresh.getCsrfCookieToken().orElse(pending.csrfCookie());
			fresh = new AuthMaterial(fresh.getUsername(), fresh.getAuthLocatedToken(), refresh, csrfHeader, csrfCookie,
					null, null, null, null, null, null,
					AuthMaterial.upsertAdditionalTokens(fresh.getAdditionalTokens(), pending.additionalTokens()));
		}
		AuthMaterial existing = sessions.get(fresh.getUsername());
		boolean isNewSession = existing == null;

		String path = requestPath(message);
		HttpRequest requestCopy = message.request();
		String hostKey = hostKey(message);

		ResponseAuthUpdate responseUpdate = provider.extractResponseUpdate(message).orElse(null);
		// A CSRF token re-issued by a response (or held pending) is fresh
		// material: absent slots are not retained, so the issued value wins
		// over a retained one. Only a plain request that carries no CSRF at
		// all retains the last-seen header/cookie values.
		boolean csrfIssued = pendingFilledCsrf || (responseUpdate != null && responseUpdate.csrfToken().isPresent());
		if (existing != null && !csrfIssued
				&& (fresh.getCsrfHeaderToken().isEmpty() || fresh.getCsrfCookieToken().isEmpty())) {
			LocatedToken csrfHeader = fresh.getCsrfHeaderToken().orElse(existing.getCsrfHeaderToken().orElse(null));
			LocatedToken csrfCookie = fresh.getCsrfCookieToken().orElse(existing.getCsrfCookieToken().orElse(null));
			fresh = new AuthMaterial(fresh.getUsername(), fresh.getAuthLocatedToken(),
					fresh.getRefreshLocatedToken().orElse(null), csrfHeader, csrfCookie, null, null, null, null, null,
					null,
					AuthMaterial.upsertAdditionalTokens(existing.getAdditionalTokens(), fresh.getAdditionalTokens()));
		}

		Optional<String> issuedAuth = responseUpdate == null ? Optional.empty() : responseUpdate.authTokenValue();
		boolean initialRefresh = existing == null && issuedAuth.isPresent() && requestRefresh.isPresent()
				&& issuedAuth.equals(Optional.of(fresh.getAuthToken()));
		boolean tokenRefreshed = initialRefresh || (existing != null && issuedAuth.isPresent()
				&& !issuedAuth.equals(Optional.of(existing.getAuthToken())));
		Optional<String> newCsrf = fresh.getCsrfToken();
		Optional<String> existingCsrf = existing == null ? Optional.empty() : existing.getCsrfToken();
		Optional<String> issuedCsrf = pendingFilledCsrf
				? pending.csrfToken()
				: responseUpdate == null ? Optional.empty() : responseUpdate.csrfToken();
		boolean csrfRefreshed = existing != null && existingCsrf.isPresent() && issuedCsrf.isPresent()
				&& !issuedCsrf.equals(existingCsrf);

		String tokenRefreshPath;
		HttpRequest tokenRefreshRequest;
		String csrfRefreshPath;
		HttpRequest csrfRefreshRequest;
		if (tokenRefreshed) {
			tokenRefreshPath = path;
			tokenRefreshRequest = requestCopy;
		} else if (existing != null) {
			tokenRefreshPath = existing.getTokenRefreshPath().orElse(null);
			tokenRefreshRequest = existing.getTokenRefreshRequest().orElse(null);
		} else {
			tokenRefreshPath = null;
			tokenRefreshRequest = null;
		}
		if (csrfRefreshed) {
			csrfRefreshPath = pendingFilledCsrf ? pending.sourcePath() : path;
			csrfRefreshRequest = pendingFilledCsrf ? pending.sourceRequest() : requestCopy;
		} else if (newCsrf.isPresent()) {
			csrfRefreshPath = existing == null ? null : existing.getCsrfRefreshPath().orElse(null);
			csrfRefreshRequest = existing == null ? null : existing.getCsrfRefreshRequest().orElse(null);
		} else {
			// no CSRF token has been seen yet: nothing to show
			csrfRefreshPath = null;
			csrfRefreshRequest = null;
		}
		// Inherit any capture the session still lacks from a peer on the same
		// host with the same auth/refresh token locations. This runs on every
		// sighting, not only the first: a session first seen before its refresh
		// token (or before any peer had refreshed) gains the template as soon
		// as either condition changes, regardless of CSRF/additional-token
		// presence differences.
		if (hostKey != null && (tokenRefreshPath == null || csrfRefreshPath == null)) {
			for (AuthMaterial peer : new ArrayList<>(sessions.values())) {
				if (peer.getUsername().equals(fresh.getUsername()) || !hostKey.equals(peer.getHostKey().orElse(null))
						|| !sameAuthAndRefreshLocations(peer, fresh)) {
					continue;
				}
				if (tokenRefreshPath == null && peer.getTokenRefreshPath().isPresent()) {
					tokenRefreshPath = peer.getTokenRefreshPath().orElse(null);
					tokenRefreshRequest = peer.getTokenRefreshRequest().orElse(null);
				}
				if (csrfRefreshPath == null && peer.getCsrfRefreshPath().isPresent()) {
					csrfRefreshPath = peer.getCsrfRefreshPath().orElse(null);
					csrfRefreshRequest = peer.getCsrfRefreshRequest().orElse(null);
				}
			}
		}

		// Always bump lastSeenAt so the UI reflects freshness even for unchanged tokens
		List<LocatedToken> candidateAdditional = existing == null
				? fresh.getAdditionalTokens()
				: AuthMaterial.upsertAdditionalTokens(existing.getAdditionalTokens(), fresh.getAdditionalTokens());
		if (responseUpdate != null) {
			candidateAdditional = AuthMaterial.upsertAdditionalTokens(candidateAdditional,
					responseUpdate.additionalTokens());
		}
		AuthMaterial candidate = new AuthMaterial(fresh.getUsername(), fresh.getAuthLocatedToken(),
				fresh.getRefreshLocatedToken().orElse(null), fresh.getCsrfHeaderToken().orElse(null),
				fresh.getCsrfCookieToken().orElse(null), Instant.now(), tokenRefreshPath, tokenRefreshRequest,
				csrfRefreshPath, csrfRefreshRequest, hostKey, candidateAdditional);
		provider.noteRefreshCapture(candidate);
		if (existing != null && existing.isSameMaterial(candidate)) {
			// Only the timestamp changed: update quietly, but notify once in a while
			// so the "last seen" column stays reasonably fresh
			boolean muchOlder = existing.getLastSeenAt() == null || candidate.getLastSeenAt().getEpochSecond()
					- existing.getLastSeenAt().getEpochSecond() >= FRESHNESS_NOTIFY_INTERVAL_SECONDS;
			sessions.put(candidate.getUsername(), candidate);
			if (muchOlder || propagateRefreshCaptures(candidate)) {
				notifyListeners();
			}
			return;
		}
		recordProvidedMaterial(message, candidate, existing);
		sessions.put(candidate.getUsername(), candidate);
		if (isNewSession && !sessionOrder.contains(candidate.getUsername())) {
			sessionOrder.add(candidate.getUsername());
		}
		propagateRefreshCaptures(candidate);
		ensureBaselineDefault();
		notifyListeners();
	}

	/**
	 * Records a proxy-observed exchange that created a session or changed its
	 * auth/CSRF/refresh material. Unchanged repeats never reach here (the
	 * {@code isSameMaterial} early return above), so the history is not flooded.
	 */
	private void recordProvidedMaterial(HttpRequestResponse message, AuthMaterial candidate, AuthMaterial existing) {
		if (message == null || message.request() == null) {
			return;
		}
		List<String> changed = new ArrayList<>();
		if (existing == null) {
			changed.add("auth token");
			if (candidate.getCsrfHeaderToken().isPresent()) {
				changed.add("CSRF header token");
			}
			if (candidate.getCsrfCookieToken().isPresent()) {
				changed.add("CSRF cookie token");
			}
			if (candidate.getRefreshToken().isPresent()) {
				changed.add("refresh token");
			}
			if (!candidate.getAdditionalTokens().isEmpty()) {
				changed.add("additional tokens");
			}
			history.record(ExchangeRecord.Kind.PROVIDED_AUTH_MATERIAL, ExchangeRecord.Source.PROXY_OBSERVED,
					candidate.getUsername(), "New session for " + candidate.getUsername()
							+ ": this request provided the " + String.join(", ", changed) + ".",
					message);
		} else {
			if (!existing.getAuthToken().equals(candidate.getAuthToken())) {
				changed.add("auth token");
			}
			if (!Objects.equals(existing.getCsrfHeaderToken(), candidate.getCsrfHeaderToken())) {
				changed.add("CSRF header token");
			}
			if (!Objects.equals(existing.getCsrfCookieToken(), candidate.getCsrfCookieToken())) {
				changed.add("CSRF cookie token");
			}
			if (!Objects.equals(existing.getRefreshLocatedToken(), candidate.getRefreshLocatedToken())) {
				changed.add("refresh token");
			}
			if (!Objects.equals(existing.getAdditionalTokens(), candidate.getAdditionalTokens())) {
				changed.add("additional tokens");
			}
			if (!changed.isEmpty()) {
				history.record(ExchangeRecord.Kind.PROVIDED_AUTH_MATERIAL, ExchangeRecord.Source.PROXY_OBSERVED,
						candidate.getUsername(), "This request changed the " + String.join(" and ", changed) + " for "
								+ candidate.getUsername() + ".",
						message);
			}
		}
	}

	private void stashPending(String refreshTokenValue, ResponseAuthUpdate update) {
		synchronized (pendingByRefreshToken) {
			pendingByRefreshToken.put(refreshTokenValue, update);
			while (pendingByRefreshToken.size() > PENDING_MAX_ENTRIES) {
				pendingByRefreshToken.remove(pendingByRefreshToken.keySet().iterator().next());
			}
		}
	}

	private ResponseAuthUpdate takePending(String refreshTokenValue) {
		if (refreshTokenValue == null) {
			return null;
		}
		// Same lock as stashPending(): remove must be atomic with the put/evict.
		synchronized (pendingByRefreshToken) {
			return pendingByRefreshToken.remove(refreshTokenValue);
		}
	}

	/**
	 * Replaces the whole registry content (used on startup from persisted data).
	 */
	public void replaceAll(List<AuthMaterial> materials) {
		sessions.clear();
		sessionOrder.clear();
		if (materials != null) {
			for (AuthMaterial material : materials) {
				if (material == null) {
					continue;
				}
				String username = material.getUsername();
				sessions.put(username, material);
				if (!sessionOrder.contains(username)) {
					sessionOrder.add(username);
				}
			}
		}
		disabledUsernames.clear();
		pendingByRefreshToken.clear();
		ensureBaselineDefault();
		notifyListeners();
	}

	/** Clears every session. Fires listeners only if anything was cleared. */
	public void clear() {
		if (sessions.isEmpty() && baselineUsername == null && history.size() == 0) {
			return;
		}
		sessions.clear();
		sessionOrder.clear();
		disabledUsernames.clear();
		pendingByRefreshToken.clear();
		baselineUsername = null;
		history.clear();
		notifyListeners();
	}

	public boolean remove(String username) {
		if (username == null) {
			return false;
		}
		AuthMaterial removed = sessions.remove(username);
		if (removed != null) {
			sessionOrder.remove(username);
			disabledUsernames.remove(username);
			ensureBaselineDefault();
			notifyListeners();
			return true;
		}
		return false;
	}

	public int size() {
		return sessions.size();
	}

	/**
	 * Stores refreshed material directly (used by the unauthorized-refresh
	 * coordinator).
	 */
	public void updateMaterial(AuthMaterial material) {
		if (material == null) {
			return;
		}
		AuthMaterial existing = sessions.get(material.getUsername());
		if (existing != null && material.getHostKey().isEmpty() && existing.getHostKey().isPresent()) {
			material = material.withHostKey(existing.getHostKey().orElse(null));
		}
		if (existing != null && existing.isSameMaterial(material)) {
			sessions.put(material.getUsername(), material);
			return;
		}
		sessions.put(material.getUsername(), material);
		if (!sessionOrder.contains(material.getUsername())) {
			sessionOrder.add(material.getUsername());
		}
		ensureBaselineDefault();
		notifyListeners();
	}

	public Optional<AuthMaterial> getByRefreshTokenValue(String refreshTokenValue) {
		if (refreshTokenValue == null || refreshTokenValue.isBlank()) {
			return Optional.empty();
		}
		for (AuthMaterial material : sessions.values()) {
			if (refreshTokenValue.equals(material.getRefreshToken().orElse(null))) {
				return Optional.of(material);
			}
		}
		return Optional.empty();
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

	/**
	 * Makes the baseline point at a valid session. Called after mutations: if the
	 * current baseline is missing (never set or removed), the first session in
	 * first-seen order becomes the baseline. A set baseline is left untouched.
	 */
	private void ensureBaselineDefault() {
		if (baselineUsername != null && sessions.containsKey(baselineUsername) && !isDisabled(baselineUsername)) {
			return;
		}
		baselineUsername = null;
		for (String username : sessionOrder) {
			if (sessions.containsKey(username) && !isDisabled(username)) {
				baselineUsername = username;
				return;
			}
		}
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

	private static String hostKey(HttpRequestResponse message) {
		return hostKeyOf(message).orElse(null);
	}

	/** Host identity (host + port + TLS) of a message, empty when unavailable. */
	public static Optional<String> hostKeyOf(HttpRequestResponse message) {
		try {
			HttpRequest request = message == null ? null : message.request();
			String host = request == null || request.httpService() == null ? null : request.httpService().host();
			if (host == null || host.isBlank()) {
				return Optional.empty();
			}
			return Optional.of(host.trim().toLowerCase() + ":" + request.httpService().port() + ":"
					+ request.httpService().secure());
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	/**
	 * Copies a token/CSRF refresh capture to other sessions on the same host with
	 * the same auth/refresh token locations. Peers that already have a capture of
	 * that kind keep it. Returns true when any peer changed.
	 */
	private boolean propagateRefreshCaptures(AuthMaterial source) {
		if (source.getTokenRefreshRequest().isEmpty() && source.getCsrfRefreshRequest().isEmpty()
				|| source.getHostKey().isEmpty()) {
			return false;
		}
		boolean changed = false;
		for (AuthMaterial peer : new ArrayList<>(sessions.values())) {
			if (peer.getUsername().equals(source.getUsername()) || !source.getHostKey().equals(peer.getHostKey())
					|| !sameAuthAndRefreshLocations(peer, source)) {
				continue;
			}
			String tokenPath = peer.getTokenRefreshPath().orElse(null);
			HttpRequest tokenRequest = peer.getTokenRefreshRequest().orElse(null);
			String csrfPath = peer.getCsrfRefreshPath().orElse(null);
			HttpRequest csrfRequest = peer.getCsrfRefreshRequest().orElse(null);
			boolean filled = false;
			if (tokenPath == null && source.getTokenRefreshPath().isPresent()) {
				tokenPath = source.getTokenRefreshPath().orElse(null);
				tokenRequest = source.getTokenRefreshRequest().orElse(null);
				filled = true;
			}
			if (csrfPath == null && source.getCsrfRefreshPath().isPresent()) {
				csrfPath = source.getCsrfRefreshPath().orElse(null);
				csrfRequest = source.getCsrfRefreshRequest().orElse(null);
				filled = true;
			}
			if (filled) {
				sessions.put(peer.getUsername(),
						peer.withRefreshCaptures(tokenPath, tokenRequest, csrfPath, csrfRequest));
				changed = true;
			}
		}
		return changed;
	}

	private static boolean sameAuthAndRefreshLocations(AuthMaterial first, AuthMaterial second) {
		return sameLocation(first.getAuthLocatedToken(), second.getAuthLocatedToken()) && sameLocation(
				first.getRefreshLocatedToken().orElse(null), second.getRefreshLocatedToken().orElse(null));
	}

	private static boolean sameLocation(LocatedToken first, LocatedToken second) {
		if (first == null || second == null) {
			return first == second;
		}
		return first.kind() == second.kind() && first.name().equalsIgnoreCase(second.name())
				&& first.bearerExpected() == second.bearerExpected();
	}
}
