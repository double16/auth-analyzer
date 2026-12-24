package com.protect7.authanalyzer.auth;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * The default auth flow: common JWT-style authentication, driven by an
 * {@link AuthMaterialConfig}. Candidates are collected from the request
 * (configured headers in list order, then configured cookies in list order); a
 * heuristic picks the auth JWT (first non-refresh candidate carrying the
 * username claim) and the refresh JWT (first refresh-signalled candidate),
 * ignoring stray JWTs. CSRF tokens are discovered by name substring in any
 * request header or cookie and both forms are kept. 2xx responses are also
 * harvested: a JWT with a username claim in a top-level JSON string field is
 * treated as the (re-issued) auth token, configured refresh cookies and
 * fragment-named cookies in {@code Set-Cookie} update the refresh/CSRF tokens,
 * and fragment-named response headers or JSON keys supply CSRF tokens. Response
 * material takes precedence over request material, since responses re-issue
 * tokens. Responses carrying no username are still harvested via
 * {@link #extractResponseUpdate(HttpRequestResponse)}. Nothing here is verified
 * — this is a capture tool, not an auth verifier.
 */
public class JwtAuthFlowProvider implements AuthFlowProvider {

	/**
	 * Common username claims in discovery priority order; the first hit wins.
	 * JWT-only, not part of AuthFlowProvider.
	 */
	public static final List<String> COMMON_USERNAME_CLAIMS = List.of("username", "user", "user_id", "userId", "userID",
			"user_name", "userName", "preferred_username", "login", "email", "sub");
	private static final List<String> CSRF_NAME_FRAGMENTS = List.of("CSRF", "XSRF");
	private static final List<String> TYPE_CLAIMS = List.of("typ", "token_type", "tokenType", "type");

	private final AuthMaterialConfig config;
	private final Function<HttpRequest, HttpRequestResponse> sender;
	private final Consumer<HttpRequestResponse> recordingHook;
	private final Set<String> knownRefreshPaths = Collections.synchronizedSet(new LinkedHashSet<>());
	private volatile String discoveredClaim;
	private volatile Consumer<String> discoveryListener;

	public JwtAuthFlowProvider() {
		this(AuthMaterialConfig.defaults());
	}

	public JwtAuthFlowProvider(String usernameClaim) {
		this(AuthMaterialConfig.defaults().withUsernameClaim(usernameClaim));
	}

	public JwtAuthFlowProvider(AuthMaterialConfig config) {
		this(config, null);
	}

	public JwtAuthFlowProvider(AuthMaterialConfig config, Function<HttpRequest, HttpRequestResponse> sender) {
		this(config, sender, null);
	}

	public JwtAuthFlowProvider(AuthMaterialConfig config, Function<HttpRequest, HttpRequestResponse> sender,
			Consumer<HttpRequestResponse> recordingHook) {
		if (config == null) {
			throw new IllegalArgumentException("Config must not be null");
		}
		this.config = config;
		this.sender = sender;
		this.recordingHook = recordingHook;
	}

	@Override
	public String name() {
		return "JWT-style";
	}

	@Override
	public AuthMaterialConfig config() {
		return config;
	}

	/** Claim discovered from traffic, if discovery has frozen one yet. */
	public Optional<String> discoveredClaim() {
		return Optional.ofNullable(discoveredClaim);
	}

	/**
	 * Registers the single listener fired once when discovery first freezes a
	 * claim; null clears it.
	 */
	public void setDiscoveryListener(Consumer<String> discoveryListener) {
		this.discoveryListener = discoveryListener;
	}

	private void freezeClaim(String claim) {
		Consumer<String> toNotify;
		synchronized (this) {
			if (discoveredClaim != null) {
				return;
			}
			discoveredClaim = claim;
			toNotify = discoveryListener;
		}
		if (toNotify != null) {
			toNotify.accept(claim);
		}
	}

	@Override
	public List<String> csrfNameFragments() {
		return CSRF_NAME_FRAGMENTS;
	}

	@Override
	public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
		if (message == null) {
			return Optional.empty();
		}
		HttpRequest request = message.request();
		if (request == null || request.headers() == null) {
			return Optional.empty();
		}
		ResponseHarvest harvest = harvestResponse(message.response());
		List<CookieEntry> cookies = parseCookies(request.headers());
		List<Candidate> candidates = collectCandidates(request, cookies);
		Candidate auth = harvest.authCandidate();
		if (auth == null) {
			for (Candidate candidate : candidates) {
				if (!candidate.refreshSignalled() && candidate.username() != null) {
					auth = candidate;
					break;
				}
			}
		}
		if (auth == null) {
			return Optional.empty();
		}
		LocatedToken refresh = harvest.refreshToken();
		if (refresh == null) {
			for (Candidate candidate : candidates) {
				if (candidate != auth && candidate.refreshSignalled()) {
					refresh = candidate.token();
					break;
				}
			}
		}
		LocatedToken csrfHeader = harvest.csrfHeader() != null
				? harvest.csrfHeader()
				: findCsrfHeader(request.headers(), config.headerSourceNames());
		LocatedToken csrfCookie = harvest.csrfCookie() != null
				? harvest.csrfCookie()
				: findCsrfCookie(cookies, config.cookieSourceNames());
		if (csrfHeader == null && csrfCookie == null && harvest.csrfBody() != null) {
			csrfHeader = harvest.csrfBody();
		}
		return Optional.of(new AuthMaterial(auth.username(), auth.token(), refresh, csrfHeader, csrfCookie, null));
	}

	@Override
	public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
		if (message == null || message.request() == null || message.request().headers() == null) {
			return Optional.empty();
		}
		List<CookieEntry> cookies = parseCookies(message.request().headers());
		for (AuthMaterialConfig.CookieSource source : config.cookieSources()) {
			for (CookieEntry cookie : cookies) {
				if (cookie.name().equalsIgnoreCase(source.name())) {
					return Optional.of(cookie.value());
				}
			}
		}
		return Optional.empty();
	}

	@Override
	public Optional<ResponseAuthUpdate> extractResponseUpdate(HttpRequestResponse message) {
		if (message == null || message.request() == null) {
			return Optional.empty();
		}
		HttpRequest request = message.request();
		ResponseHarvest harvest = harvestResponse(message.response());
		if (harvest.authCandidate() == null && harvest.refreshToken() == null && harvest.csrfHeader() == null
				&& harvest.csrfCookie() == null && harvest.csrfBody() == null) {
			return Optional.empty();
		}
		LocatedToken csrfHeader = harvest.csrfHeader() != null ? harvest.csrfHeader() : harvest.csrfBody();
		LocatedToken authToken = harvest.authCandidate() == null ? null : harvest.authCandidate().token();
		return Optional.of(new ResponseAuthUpdate(harvest.refreshToken(), csrfHeader, harvest.csrfCookie(),
				responseSourcePath(request), request, authToken,
				collectAdditionalTokens(request, message.response(), harvest)));
	}

	/**
	 * Additional JWTs from a refresh exchange: every parseable JWT in the request
	 * headers/cookies and in the response headers/{@code Set-Cookie} that is not
	 * identified as the auth, refresh, or CSRF token. Response values win over
	 * request values for the same location. Called only when the response re-issues
	 * a primary token.
	 */
	private List<LocatedToken> collectAdditionalTokens(HttpRequest request, HttpResponse response,
			ResponseHarvest harvest) {
		List<CookieEntry> cookies = parseCookies(request.headers());
		Set<String> primaryKeys = new java.util.HashSet<>();
		Set<String> primaryValues = new java.util.HashSet<>();
		addPrimary(primaryKeys, primaryValues,
				harvest.authCandidate() == null ? null : harvest.authCandidate().token());
		addPrimary(primaryKeys, primaryValues, harvest.refreshToken());
		addPrimary(primaryKeys, primaryValues, harvest.csrfHeader());
		addPrimary(primaryKeys, primaryValues, harvest.csrfCookie());
		addPrimary(primaryKeys, primaryValues, harvest.csrfBody());
		Candidate selectedAuth = harvest.authCandidate();
		LocatedToken selectedRefresh = harvest.refreshToken();
		for (Candidate candidate : collectCandidates(request, cookies)) {
			if (selectedAuth == null && !candidate.refreshSignalled() && candidate.username() != null) {
				selectedAuth = candidate;
			} else if (selectedRefresh == null && candidate != selectedAuth && candidate.refreshSignalled()) {
				selectedRefresh = candidate.token();
			}
		}
		addPrimary(primaryKeys, primaryValues, selectedAuth == null ? null : selectedAuth.token());
		addPrimary(primaryKeys, primaryValues, selectedRefresh);
		java.util.Map<String, LocatedToken> found = new java.util.LinkedHashMap<>();
		for (HttpHeader header : request.headers()) {
			if (header == null || header.value() == null || "Cookie".equalsIgnoreCase(header.name())) {
				continue;
			}
			String raw = header.value().trim();
			boolean bearer = raw.regionMatches(true, 0, "Bearer ", 0, 7);
			String value = bearer ? raw.substring(7).trim() : raw;
			putAdditional(found, LocatedToken.header(header.name(), value, bearer), primaryKeys, primaryValues);
		}
		for (CookieEntry cookie : cookies) {
			putAdditional(found, LocatedToken.cookie(cookie.name(), cookie.value()), primaryKeys, primaryValues);
		}
		if (response != null && response.headers() != null) {
			for (HttpHeader header : response.headers()) {
				if (header == null || header.value() == null) {
					continue;
				}
				if (header.name().equalsIgnoreCase("Set-Cookie")) {
					CookieEntry cookie = parseSetCookie(header.value());
					if (cookie != null) {
						putAdditional(found, LocatedToken.cookie(cookie.name(), cookie.value()), primaryKeys,
								primaryValues);
					}
				} else {
					putAdditional(found, LocatedToken.header(header.name(), header.value().trim(), false), primaryKeys,
							primaryValues);
				}
			}
		}
		return AuthMaterial.normalizeAdditionalTokens(new ArrayList<>(found.values()));
	}

	private static void addPrimary(Set<String> keys, Set<String> values, LocatedToken token) {
		if (token != null) {
			keys.add(AuthMaterial.additionalLocationKey(token));
			values.add(token.value());
		}
	}

	private void putAdditional(java.util.Map<String, LocatedToken> found, LocatedToken token, Set<String> primaryKeys,
			Set<String> primaryValues) {
		try {
			if (token.value().isBlank() || primaryKeys.contains(AuthMaterial.additionalLocationKey(token))
					|| primaryValues.contains(token.value()) || matchesCsrfName(token.name())
					|| token.kind() == LocatedToken.Kind.COOKIE && token.name().equalsIgnoreCase("Cookie")) {
				return;
			}
			JsonObject payload = JwtTokenParser.parsePayload(token.value());
			if (!JwtTokenParser.isJwt(token.value()) || isRefreshSignalled(token, payload)) {
				return;
			}
			found.put(AuthMaterial.additionalLocationKey(token), token);
		} catch (IllegalArgumentException ignored) {
			// A malformed candidate is simply not an additional token.
		}
	}

	@Override
	public boolean supportsRefresh() {
		return sender != null;
	}

	@Override
	public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
		if (failed == null || current == null || sender == null) {
			return Optional.empty();
		}
		Optional<HttpRequest> template = current.getTokenRefreshRequest();
		if (template.isEmpty()) {
			return Optional.empty();
		}
		try {
			HttpRequestResponse sent = sendRefresh(template.get(), current, ExchangeRecord.Kind.AUTH_REFRESH);
			if (sent == null || sent.response() == null) {
				return Optional.empty();
			}
			Optional<ResponseAuthUpdate> update = extractResponseUpdate(sent);
			if (update.isEmpty() || !authChanged(update.get(), current) && !csrfChanged(update.get(), current)
					&& !additionalChanged(update.get(), current)) {
				return Optional.empty();
			}
			return Optional.of(merged(current, update.get()));
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	@Override
	public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
		if (failed == null || current == null || sender == null) {
			return Optional.empty();
		}
		Optional<HttpRequest> template = current.getCsrfRefreshRequest();
		if (template.isEmpty()) {
			return Optional.empty();
		}
		try {
			HttpRequestResponse sent = sendRefresh(template.get(), current, ExchangeRecord.Kind.CSRF_REFRESH);
			if (sent == null || sent.response() == null) {
				return Optional.empty();
			}
			Optional<ResponseAuthUpdate> update = extractResponseUpdate(sent);
			if (update.isEmpty() || !csrfChanged(update.get(), current) && !additionalChanged(update.get(), current)) {
				return Optional.empty();
			}
			return Optional.of(merged(current, update.get()));
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	/**
	 * Replays a captured refresh template with the current material, labelling the
	 * send with a {@link RefreshSendContext} and notifying the recording hook (if
	 * any) so the attempt appears in the Sessions history even when the response
	 * issues no changed material. The hook runs while the context is set and never
	 * breaks the send.
	 */
	private HttpRequestResponse sendRefresh(HttpRequest template, AuthMaterial current, ExchangeRecord.Kind kind) {
		RefreshSendContext.set(current.getUsername(), kind);
		try {
			HttpRequestResponse sent = sender.apply(AuthRequestRewriter.apply(template, current));
			if (sent != null && recordingHook != null) {
				try {
					recordingHook.accept(sent);
				} catch (Exception ignored) {
					// Recording is best-effort and must never break the refresh.
				}
			}
			return sent;
		} finally {
			RefreshSendContext.clear();
		}
	}

	@Override
	public List<String> refreshPaths() {
		synchronized (knownRefreshPaths) {
			return List.copyOf(knownRefreshPaths);
		}
	}

	@Override
	public void noteRefreshCapture(AuthMaterial material) {
		if (material == null) {
			return;
		}
		material.getTokenRefreshPath().ifPresent(knownRefreshPaths::add);
		material.getCsrfRefreshPath().ifPresent(knownRefreshPaths::add);
	}

	private static boolean authChanged(ResponseAuthUpdate update, AuthMaterial current) {
		return update.authToken() != null && !update.authToken().value().equals(current.getAuthToken());
	}

	private static boolean csrfChanged(ResponseAuthUpdate update, AuthMaterial current) {
		return slotChanged(update.csrfHeader(), current.getCsrfHeaderToken())
				|| slotChanged(update.csrfCookie(), current.getCsrfCookieToken());
	}

	private static boolean additionalChanged(ResponseAuthUpdate update, AuthMaterial current) {
		java.util.Map<String, LocatedToken> currentByLocation = new java.util.HashMap<>();
		for (LocatedToken token : current.getAdditionalTokens()) {
			currentByLocation.put(AuthMaterial.additionalLocationKey(token), token);
		}
		for (LocatedToken issued : update.additionalTokens()) {
			if (!issued.equals(currentByLocation.get(AuthMaterial.additionalLocationKey(issued)))) {
				return true;
			}
		}
		return false;
	}

	private static boolean slotChanged(LocatedToken issued, Optional<LocatedToken> current) {
		return issued != null && (current.isEmpty() || !issued.value().equals(current.get().value()));
	}

	private AuthMaterial merged(AuthMaterial current, ResponseAuthUpdate update) {
		return new AuthMaterial(current.getUsername(),
				update.authToken() == null ? current.getAuthLocatedToken() : update.authToken(),
				update.refreshToken() == null ? current.getRefreshLocatedToken().orElse(null) : update.refreshToken(),
				update.csrfHeader() == null ? current.getCsrfHeaderToken().orElse(null) : update.csrfHeader(),
				update.csrfCookie() == null ? current.getCsrfCookieToken().orElse(null) : update.csrfCookie(), null,
				current.getTokenRefreshPath().orElse(null), current.getTokenRefreshRequest().orElse(null),
				current.getCsrfRefreshPath().orElse(null), current.getCsrfRefreshRequest().orElse(null),
				current.getHostKey().orElse(null),
				AuthMaterial.upsertAdditionalTokens(current.getAdditionalTokens(), update.additionalTokens()));
	}

	private static String responseSourcePath(HttpRequest request) {
		try {
			return request.pathWithoutQuery();
		} catch (Exception e) {
			return null;
		}
	}

	private ResponseHarvest harvestResponse(HttpResponse response) {
		ResponseHarvest empty = new ResponseHarvest(null, null, null, null, null);
		if (response == null || response.headers() == null) {
			return empty;
		}
		try {
			if (response.statusCode() < 200 || response.statusCode() >= 300) {
				return empty;
			}
		} catch (Exception e) {
			return empty;
		}
		LocatedToken refresh = null;
		LocatedToken csrfCookie = null;
		for (HttpHeader header : response.headers()) {
			if (header == null || header.value() == null || !header.name().equalsIgnoreCase("Set-Cookie")) {
				continue;
			}
			CookieEntry cookie = parseSetCookie(header.value());
			if (cookie == null) {
				continue;
			}
			for (AuthMaterialConfig.CookieSource source : config.cookieSources()) {
				if (cookie.name().equalsIgnoreCase(source.name())) {
					refresh = LocatedToken.cookie(source.name(), cookie.value());
				}
			}
			if (!isExcluded(cookie.name(), config.cookieSourceNames()) && matchesCsrfName(cookie.name())) {
				csrfCookie = LocatedToken.cookie(cookie.name(), cookie.value());
			}
		}
		LocatedToken csrfHeader = findCsrfHeader(response.headers(), config.headerSourceNames());
		JsonObject body = parseJsonBody(response);
		Candidate auth = body == null ? null : findBodyAuthCandidate(body);
		LocatedToken csrfBody = body == null ? null : findBodyCsrf(body);
		return new ResponseHarvest(auth, refresh, csrfHeader, csrfCookie, csrfBody);
	}

	private static CookieEntry parseSetCookie(String headerValue) {
		String first = headerValue.split(";", 2)[0].trim();
		int eq = first.indexOf('=');
		if (eq <= 0) {
			return null;
		}
		String name = stripQuotes(first.substring(0, eq).trim());
		String value = stripQuotes(first.substring(eq + 1).trim());
		return name.isEmpty() || value.isEmpty() ? null : new CookieEntry(name, value);
	}

	private JsonObject parseJsonBody(HttpResponse response) {
		String body;
		try {
			body = response.bodyToString();
		} catch (Exception e) {
			return null;
		}
		if (body == null) {
			return null;
		}
		String trimmed = body.trim();
		boolean jsonType = false;
		for (HttpHeader header : response.headers()) {
			if (header != null && header.name().equalsIgnoreCase("Content-Type") && header.value() != null
					&& header.value().toLowerCase(Locale.ROOT).contains("json")) {
				jsonType = true;
				break;
			}
		}
		if (!jsonType && !trimmed.startsWith("{")) {
			return null;
		}
		try {
			return JsonParser.parseString(trimmed).getAsJsonObject();
		} catch (Exception e) {
			return null;
		}
	}

	private Candidate findBodyAuthCandidate(JsonObject body) {
		if (config.headerSources().isEmpty()) {
			return null;
		}
		AuthMaterialConfig.HeaderSource source = config.headerSources().get(0);
		for (JsonElement element : body.entrySet().stream().map(java.util.Map.Entry::getValue).toList()) {
			if (element == null || !element.isJsonPrimitive()) {
				continue;
			}
			String value = element.getAsString();
			if (value == null || value.isBlank()) {
				continue;
			}
			Candidate candidate = candidateFor(LocatedToken.header(source.name(), value, source.bearerExpected()));
			if (candidate != null && !candidate.refreshSignalled() && candidate.username() != null) {
				return candidate;
			}
		}
		return null;
	}

	private LocatedToken findBodyCsrf(JsonObject body) {
		for (java.util.Map.Entry<String, JsonElement> entry : body.entrySet()) {
			if (!matchesCsrfName(entry.getKey()) || entry.getValue() == null || !entry.getValue().isJsonPrimitive()) {
				continue;
			}
			String value = entry.getValue().getAsString();
			if (value != null && !value.isBlank()) {
				return LocatedToken.header("X-CSRF-Token", value.trim(), false);
			}
		}
		return null;
	}

	private Candidate candidateFor(LocatedToken token) {
		JwtTokenParser.Parsed parsed = JwtTokenParser.parse(token.value());
		return parsed.jwt() ? new Candidate(token, parsed.payload()) : null;
	}

	private List<Candidate> collectCandidates(HttpRequest request, List<CookieEntry> cookies) {
		List<Candidate> candidates = new ArrayList<>();
		for (AuthMaterialConfig.HeaderSource source : config.headerSources()) {
			for (HttpHeader header : request.headers()) {
				if (header == null || !header.name().equalsIgnoreCase(source.name())) {
					continue;
				}
				String value = headerValue(header, source.bearerExpected());
				if (value != null) {
					addCandidate(candidates, LocatedToken.header(source.name(), value, source.bearerExpected()));
				}
			}
		}
		for (AuthMaterialConfig.CookieSource source : config.cookieSources()) {
			for (CookieEntry cookie : cookies) {
				if (cookie.name().equalsIgnoreCase(source.name())) {
					addCandidate(candidates, LocatedToken.cookie(source.name(), cookie.value()));
				}
			}
		}
		return candidates;
	}

	private void addCandidate(List<Candidate> candidates, LocatedToken token) {
		JwtTokenParser.Parsed parsed = JwtTokenParser.parse(token.value());
		if (parsed.jwt()) {
			candidates.add(new Candidate(token, parsed.payload()));
		}
	}

	private String headerValue(HttpHeader header, boolean bearerExpected) {
		String raw = header.value() == null ? "" : header.value().trim();
		if (!bearerExpected) {
			return raw.isEmpty() ? null : raw;
		}
		if (!raw.regionMatches(true, 0, "Bearer ", 0, 7)) {
			return null;
		}
		return raw.substring(7).trim();
	}

	private static List<CookieEntry> parseCookies(List<HttpHeader> headers) {
		List<CookieEntry> cookies = new ArrayList<>();
		for (HttpHeader header : headers) {
			if (header == null || !header.name().equalsIgnoreCase("Cookie") || header.value() == null) {
				continue;
			}
			for (String part : header.value().split(";")) {
				String trimmed = part.trim();
				int eq = trimmed.indexOf('=');
				if (eq <= 0) {
					continue;
				}
				String name = stripQuotes(trimmed.substring(0, eq).trim());
				String value = stripQuotes(trimmed.substring(eq + 1).trim());
				if (!name.isEmpty() && !value.isEmpty()) {
					cookies.add(new CookieEntry(name, value));
				}
			}
		}
		return cookies;
	}

	private LocatedToken findCsrfHeader(List<HttpHeader> headers, List<String> excludedNames) {
		for (HttpHeader header : headers) {
			if (header == null || header.value() == null) {
				continue;
			}
			if (isExcluded(header.name(), excludedNames) || !matchesCsrfName(header.name())) {
				continue;
			}
			String value = header.value().trim();
			if (!value.isEmpty()) {
				return LocatedToken.header(header.name(), value, false);
			}
		}
		return null;
	}

	private LocatedToken findCsrfCookie(List<CookieEntry> cookies, List<String> excludedNames) {
		for (CookieEntry cookie : cookies) {
			if (!isExcluded(cookie.name(), excludedNames) && matchesCsrfName(cookie.name())) {
				return LocatedToken.cookie(cookie.name(), cookie.value());
			}
		}
		return null;
	}

	private boolean matchesCsrfName(String name) {
		String lower = name.toLowerCase(Locale.ROOT);
		for (String fragment : csrfNameFragments()) {
			if (lower.contains(fragment.toLowerCase(Locale.ROOT))) {
				return true;
			}
		}
		return false;
	}

	private static boolean isExcluded(String name, List<String> excludedNames) {
		for (String excluded : excludedNames) {
			if (excluded.equalsIgnoreCase(name)) {
				return true;
			}
		}
		return false;
	}

	private String primitiveClaim(JsonObject payload, String claim) {
		for (java.util.Map.Entry<String, JsonElement> entry : payload.entrySet()) {
			if (!entry.getKey().equalsIgnoreCase(claim)) {
				continue;
			}
			JsonElement element = entry.getValue();
			if (element == null || !element.isJsonPrimitive()) {
				return null;
			}
			String value = element.getAsString();
			return value == null || value.isBlank() ? null : value;
		}
		return null;
	}

	private String resolveUsername(JsonObject payload) {
		Optional<String> fixed = config.usernameClaim();
		if (fixed.isPresent()) {
			return primitiveClaim(payload, fixed.get());
		}
		String discovered = discoveredClaim;
		if (discovered != null) {
			return primitiveClaim(payload, discovered);
		}
		for (String candidate : COMMON_USERNAME_CLAIMS) {
			String value = primitiveClaim(payload, candidate);
			if (value != null) {
				freezeClaim(candidate);
				return value;
			}
		}
		return null;
	}

	private boolean isRefreshSignalled(LocatedToken token, JsonObject payload) {
		if (token.name().toLowerCase(Locale.ROOT).contains("refresh")) {
			return true;
		}
		if (payload == null) {
			return false;
		}
		for (String claim : TYPE_CLAIMS) {
			String value = primitiveClaim(payload, claim);
			if (value != null && value.toLowerCase(Locale.ROOT).contains("refresh")) {
				return true;
			}
		}
		return false;
	}

	private static String stripQuotes(String value) {
		if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
			return value.substring(1, value.length() - 1);
		}
		return value;
	}

	private record ResponseHarvest(Candidate authCandidate, LocatedToken refreshToken, LocatedToken csrfHeader,
			LocatedToken csrfCookie, LocatedToken csrfBody) {
	}

	private record CookieEntry(String name, String value) {
	}

	private final class Candidate {

		private final LocatedToken token;
		private final JsonObject payload;

		Candidate(LocatedToken token, JsonObject payload) {
			this.token = token;
			this.payload = payload;
		}

		LocatedToken token() {
			return token;
		}

		boolean refreshSignalled() {
			return JwtAuthFlowProvider.this.isRefreshSignalled(token, payload);
		}

		String username() {
			return payload == null ? null : JwtAuthFlowProvider.this.resolveUsername(payload);
		}
	}
}
