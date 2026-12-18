package com.protect7.authanalyzer.auth;

import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * The default auth flow: common JWT-style authentication.
 * <ul>
 * <li>Auth token: the bearer token from the request {@code Authorization}
 * header ({@code Authorization: Bearer <jwt>}).</li>
 * <li>Username: a claim from the JWT payload (configurable, default
 * {@code username}).</li>
 * <li>CSRF token: the configured response header (default
 * {@code X-CSRF-Token}).</li>
 * <li>Refresh token: the configured cookie (default {@code refreshToken})
 * parsed from {@code Set-Cookie} headers, or the configured JSON response field
 * (default {@code refreshToken}).</li>
 * </ul>
 * Nothing here is verified — this is a capture tool, not an auth verifier.
 */
public class JwtAuthFlowProvider implements AuthFlowProvider {

	public static final String DEFAULT_USERNAME_CLAIM = "username";
	public static final String AUTH_HEADER_NAME = "Authorization";
	public static final String DEFAULT_CSRF_HEADER_NAME = "X-CSRF-Token";
	public static final String DEFAULT_REFRESH_COOKIE_NAME = "refreshToken";
	public static final String DEFAULT_REFRESH_JSON_FIELD = "refreshToken";
	/** Header whose value is the session cookie. */
	public static final String COOKIE_HEADER_NAME = "Cookie";

	private final String usernameClaim;
	private final String authHeaderName;
	private final String csrfHeaderName;
	private final String refreshCookieName;
	private final String refreshJsonField;

	public JwtAuthFlowProvider() {
		this(DEFAULT_USERNAME_CLAIM);
	}

	public JwtAuthFlowProvider(String usernameClaim) {
		this(usernameClaim, AUTH_HEADER_NAME, DEFAULT_CSRF_HEADER_NAME, DEFAULT_REFRESH_COOKIE_NAME,
				DEFAULT_REFRESH_JSON_FIELD);
	}

	public JwtAuthFlowProvider(String usernameClaim, String authHeaderName, String csrfHeaderName,
			String refreshCookieName, String refreshJsonField) {
		if (usernameClaim == null || usernameClaim.isBlank()) {
			throw new IllegalArgumentException("Username claim must not be blank");
		}
		this.usernameClaim = usernameClaim.trim();
		this.authHeaderName = authHeaderName;
		this.csrfHeaderName = csrfHeaderName;
		this.refreshCookieName = refreshCookieName;
		this.refreshJsonField = refreshJsonField;
	}

	@Override
	public String name() {
		return "JWT-style";
	}

	@Override
	public String csrfHeaderName() {
		return csrfHeaderName;
	}

	@Override
	public List<String> authHeadersToRemove() {
		return List.of(authHeaderName, csrfHeaderName, COOKIE_HEADER_NAME);
	}

	@Override
	public List<String> authHeadersToReplace() {
		return List.of(authHeaderName, csrfHeaderName);
	}

	@Override
	public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
		if (message == null) {
			return Optional.empty();
		}
		HttpRequest request = message.request();
		HttpResponse response = message.response();
		if (request == null) {
			return Optional.empty();
		}
		String authToken = bearerToken(request);
		if (authToken == null) {
			return Optional.empty();
		}
		String username = usernameFromJwt(authToken);
		if (username == null || username.isBlank()) {
			return Optional.empty();
		}
		String csrfToken = extractCsrfToken(response);
		String refreshToken = extractRefreshToken(response);
		return Optional.of(new AuthMaterial(username, authToken, csrfToken, refreshToken, null));
	}

	private String bearerToken(HttpRequest request) {
		if (request == null || request.headers() == null) {
			return null;
		}
		for (HttpHeader header : request.headers()) {
			if (header == null) {
				continue;
			}
			if (!header.name().isBlank() && header.name().equalsIgnoreCase(authHeaderName)) {
				String value = header.value().trim();
				if (value.regionMatches(true, 0, "Bearer ", 0, 7)) {
					String token = value.substring(7).trim();
					if (!token.isEmpty()) {
						return token;
					}
				}
			}
		}
		return null;
	}

	/**
	 * Decodes the JWT payload (without verifying the signature) and reads the
	 * username claim.
	 */
	private String usernameFromJwt(String token) {
		try {
			String[] parts = token.split("\\.");
			if (parts.length != 3) {
				return null;
			}
			String payload = decodeBase64Url(parts[1]);
			if (payload == null || payload.isBlank()) {
				return null;
			}
			JsonObject json = JsonParser.parseString(payload).getAsJsonObject();
			if (json == null || !json.has(usernameClaim) || json.get(usernameClaim) == null) {
				return null;
			}
			com.google.gson.JsonElement element = json.get(usernameClaim);
			if (!element.isJsonPrimitive()) {
				return null;
			}
			String claim = element.getAsString();
			return claim == null || claim.isBlank() ? null : claim;
		} catch (Exception e) {
			return null;
		}
	}

	private static String decodeBase64Url(String input) {
		try {
			String padded = input + "===".substring(0, (4 - input.length() % 4) % 4);
			return new String(Base64.getUrlDecoder().decode(padded), java.nio.charset.StandardCharsets.UTF_8);
		} catch (Exception e) {
			return null;
		}
	}

	private String extractCsrfToken(HttpResponse response) {
		if (response == null || response.headers() == null) {
			return null;
		}
		for (HttpHeader header : response.headers()) {
			if (header == null) {
				continue;
			}
			if (header.name().equalsIgnoreCase(csrfHeaderName)) {
				String value = header.value().trim();
				if (!value.isEmpty()) {
					return value;
				}
			}
		}
		return null;
	}

	private String extractRefreshToken(HttpResponse response) {
		if (response == null) {
			return null;
		}
		// Set-Cookie: refreshToken=...; Path=/ ...
		if (response.headers() != null) {
			for (HttpHeader header : response.headers()) {
				if (header == null) {
					continue;
				}
				if ("Set-Cookie".equalsIgnoreCase(header.name())) {
					String token = cookieValue(header.value(), refreshCookieName);
					if (token != null) {
						return token;
					}
				}
			}
		}
		// Fallback: JSON response field
		try {
			String body = response.body() == null
					? null
					: new String(response.body().getBytes(), java.nio.charset.StandardCharsets.UTF_8);
			if (body == null || body.isBlank()) {
				return null;
			}
			JsonObject json = JsonParser.parseString(body).getAsJsonObject();
			if (json == null || !json.has(refreshJsonField) || json.get(refreshJsonField) == null) {
				return null;
			}
			com.google.gson.JsonElement element = json.get(refreshJsonField);
			if (!element.isJsonPrimitive()) {
				return null;
			}
			String value = element.getAsString();
			return value == null || value.isBlank() ? null : value;
		} catch (Exception e) {
			return null;
		}
	}

	private static String stripQuotes(String value) {
		if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
			return value.substring(1, value.length() - 1);
		}
		return value;
	}

	private static String cookieValue(String setCookieValue, String cookieName) {
		if (setCookieValue == null) {
			return null;
		}
		for (String part : setCookieValue.split(";")) {
			String trimmed = part.trim();
			int eq = trimmed.indexOf('=');
			if (eq <= 0) {
				continue;
			}
			String name = stripQuotes(trimmed.substring(0, eq).trim());
			if (!name.equalsIgnoreCase(cookieName)) {
				continue;
			}
			String value = stripQuotes(trimmed.substring(eq + 1).trim());
			if (value.isEmpty()) {
				return null;
			}
			return value;
		}
		return null;
	}
}
