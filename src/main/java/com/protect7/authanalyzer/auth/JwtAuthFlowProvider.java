package com.protect7.authanalyzer.auth;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * The default auth flow: common JWT-style authentication, driven by an
 * {@link AuthMaterialConfig}. Candidates are collected from the request only
 * (configured headers in list order, then configured cookies in list order); a
 * heuristic picks the auth JWT (first non-refresh candidate carrying the
 * username claim) and the refresh JWT (first refresh-signalled candidate),
 * ignoring stray JWTs. CSRF tokens are discovered by name substring in any
 * request header or cookie and both forms are kept. Nothing here is verified —
 * this is a capture tool, not an auth verifier.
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
	private volatile String discoveredClaim;
	private volatile Consumer<String> discoveryListener;

	public JwtAuthFlowProvider() {
		this(AuthMaterialConfig.defaults());
	}

	public JwtAuthFlowProvider(String usernameClaim) {
		this(AuthMaterialConfig.defaults().withUsernameClaim(usernameClaim));
	}

	public JwtAuthFlowProvider(AuthMaterialConfig config) {
		if (config == null) {
			throw new IllegalArgumentException("Config must not be null");
		}
		this.config = config;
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
		List<CookieEntry> cookies = parseCookies(request.headers());
		List<Candidate> candidates = collectCandidates(request, cookies);
		Candidate auth = null;
		for (Candidate candidate : candidates) {
			if (!candidate.refreshSignalled() && candidate.username() != null) {
				auth = candidate;
				break;
			}
		}
		if (auth == null) {
			return Optional.empty();
		}
		Candidate refresh = null;
		for (Candidate candidate : candidates) {
			if (candidate != auth && candidate.refreshSignalled()) {
				refresh = candidate;
				break;
			}
		}
		LocatedToken csrfHeader = findCsrfHeader(request.headers(), config.headerSourceNames());
		LocatedToken csrfCookie = findCsrfCookie(cookies, config.cookieSourceNames());
		return Optional.of(new AuthMaterial(auth.username(), auth.token(), refresh == null ? null : refresh.token(),
				csrfHeader, csrfCookie, null));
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
		JsonObject payload = parseJwtPayload(token.value());
		if (payload != null) {
			candidates.add(new Candidate(token, payload));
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

	private JsonObject parseJwtPayload(String token) {
		try {
			String[] parts = token.split("\\.");
			if (parts.length != 3) {
				return null;
			}
			if (decodeSegment(parts[0]) == null) {
				return null;
			}
			return decodeSegment(parts[1]);
		} catch (Exception e) {
			return null;
		}
	}

	private JsonObject decodeSegment(String input) {
		try {
			String padded = input + "===".substring(0, (4 - input.length() % 4) % 4);
			String decoded = new String(Base64.getUrlDecoder().decode(padded), StandardCharsets.UTF_8);
			if (decoded.isBlank()) {
				return null;
			}
			return JsonParser.parseString(decoded).getAsJsonObject();
		} catch (Exception e) {
			return null;
		}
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
			return JwtAuthFlowProvider.this.resolveUsername(payload);
		}
	}
}
