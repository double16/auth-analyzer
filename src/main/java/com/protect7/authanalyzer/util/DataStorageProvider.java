package com.protect7.authanalyzer.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.AutoTabTitles;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.gui.main.MainPanel;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class DataStorageProvider {

	private static final String SETUP_KEY = "setup";
	private static final String SITEMAP_HOST = "authanalyzer.storage.local";
	private static final String SETTINGS_PATH = "/settings";
	private static final HttpService HTTPSERVICE = HttpService.httpService(SITEMAP_HOST, 443, true);
	private static final String SETTINGS_URL = "https://" + SITEMAP_HOST + SETTINGS_PATH;
	private static final String PREFIX = SETTINGS_URL;

	public static String getSetupAsJsonString() {
		Set<String> autoTabNames = autoTabNames();
		JsonArray sessionArray = new JsonArray();
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			// Auto-managed sessions are re-created from the authSessions array on load
			if (autoTabNames.contains(session.getName())) {
				continue;
			}
			Gson gson = new GsonBuilder().setExclusionStrategies(session.getExclusionStrategy()).create();
			String sessionJsonAsString = gson.toJson(session);
			JsonObject sessionElement = JsonParser.parseString(sessionJsonAsString).getAsJsonObject();
			sessionElement.addProperty("name", session.getName());
			sessionArray.add(sessionElement);
		}

		JsonObject sessionsObject = new JsonObject();
		sessionsObject.add("sessions", sessionArray);

		JsonArray filterArray = new JsonArray();
		for (RequestFilter filter : CurrentConfig.getCurrentConfig().getRequestFilterList()) {
			JsonObject filterElement = JsonParser.parseString(filter.toJson()).getAsJsonObject();
			filterArray.add(filterElement);
		}
		JsonArray authSessionArray = new JsonArray();
		for (AuthMaterial material : SessionRegistry.getInstance().getSessions()) {
			JsonObject element = new JsonObject();
			element.addProperty("username", material.getUsername());
			element.addProperty("authToken", material.getAuthToken());
			writeLocated(element, "authToken", material.getAuthLocatedToken());
			material.getCsrfHeaderToken().ifPresent(token -> {
				element.addProperty("csrfToken", token.value());
				element.addProperty("csrfHeaderToken", token.value());
				writeLocated(element, "csrfHeader", token);
			});
			material.getCsrfCookieToken().ifPresent(token -> {
				element.addProperty("csrfCookieToken", token.value());
				writeLocated(element, "csrfCookie", token);
			});
			material.getRefreshLocatedToken().ifPresent(token -> {
				element.addProperty("refreshToken", token.value());
				writeLocated(element, "refreshToken", token);
			});
			if (!material.getAdditionalTokens().isEmpty()) {
				JsonArray additionalArray = new JsonArray();
				for (LocatedToken token : material.getAdditionalTokens()) {
					JsonObject entry = new JsonObject();
					entry.addProperty("value", token.value());
					writeLocated(entry, "additionalToken", token);
					additionalArray.add(entry);
				}
				element.add("additionalTokens", additionalArray);
			}
			if (material.getTokenRefreshPath().isPresent()) {
				element.addProperty("tokenRefreshPath", material.getTokenRefreshPath().get());
			}
			if (material.getCsrfRefreshPath().isPresent()) {
				element.addProperty("csrfRefreshPath", material.getCsrfRefreshPath().get());
			}
			if (material.getHostKey().isPresent()) {
				element.addProperty("hostKey", material.getHostKey().get());
			}
			element.addProperty("enabled", !SessionRegistry.getInstance().isDisabled(material.getUsername()));
			element.addProperty("lastSeen", material.getLastSeenAt().toString());
			authSessionArray.add(element);
		}
		sessionsObject.add("authSessions", authSessionArray);

		java.util.Optional<String> baselineUsername = SessionRegistry.getInstance().getBaselineUsername();
		if (baselineUsername.isPresent()) {
			sessionsObject.addProperty("baselineUsername", baselineUsername.get());
		}

		JsonArray autoTabOverrides = new JsonArray();
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			if (session.isManualOverride() && isAutoTabName(session.getName())) {
				Gson gson = new GsonBuilder().setExclusionStrategies(session.getExclusionStrategy()).create();
				JsonObject element = JsonParser.parseString(gson.toJson(session)).getAsJsonObject();
				element.addProperty("name", session.getName());
				autoTabOverrides.add(element);
			}
		}
		if (!autoTabOverrides.isEmpty()) {
			sessionsObject.add("autoTabOverrides", autoTabOverrides);
		}

		sessionsObject.add("filters", filterArray);
		return sessionsObject.toString();
	}

	/**
	 * Names of the auto-managed Analyzer tabs (unauth/invalid and one per
	 * discovered session). These are persisted via the authSessions array and must
	 * not be written again as regular sessions.
	 */
	private static Set<String> autoTabNames() {
		Set<String> names = new HashSet<>(Arrays.asList(AutoTabTitles.UNAUTH, AutoTabTitles.INVALID));
		MainPanel mainPanel = AuthAnalyzerExtension.mainPanel;
		if (mainPanel != null) {
			names.addAll(mainPanel.getConfigurationPanel().getAutoSessionNames());
			return names;
		}
		for (AuthMaterial material : SessionRegistry.getInstance().getSessions()) {
			names.add(material.getUsername());
		}
		return names;
	}

	public static void saveSetup() {
		PersistedObject extensionData = extensionDataOrNull();
		if (extensionData != null) {
			extensionData.setString(SETUP_KEY, getSetupAsJsonString());
			return;
		}
		HttpRequestResponse message = getSettingsMessage();
		AuthAnalyzerExtension.api.siteMap().add(message);
	}

	public static String loadSetup() {
		PersistedObject extensionData = extensionDataOrNull();
		if (extensionData != null) {
			return extensionData.getString(SETUP_KEY);
		}
		String prefix = PREFIX;
		String lastBody = null;
		for (HttpRequestResponse message : AuthAnalyzerExtension.api.siteMap().requestResponses()) {
			if (message.request().url().startsWith(prefix)) {
				try {
					lastBody = new String(message.response().body().getBytes());
				} catch (Exception e) {
					AuthAnalyzerExtension.api.logging()
							.logToError("Could not load saved setup body: " + e.getMessage());
				}
			}
		}
		return lastBody;
	}

	/**
	 * The project-scoped extension data store, or {@code null} when it is
	 * unavailable (e.g. Burp Community Edition, where {@code PersistedObject} is
	 * Professional-only). Callers fall back to the legacy sitemap entry.
	 */
	private static PersistedObject extensionDataOrNull() {
		try {
			return AuthAnalyzerExtension.api.persistence().extensionData();
		} catch (RuntimeException e) {
			return null;
		}
	}

	/** Loads the auth sessions persisted alongside the saved setup. */
	public static java.util.List<AuthMaterial> loadAuthSessions() {
		java.util.List<AuthMaterial> result = new java.util.ArrayList<>();
		try {
			String storedData = loadSetup();
			if (storedData == null || storedData.trim().isEmpty()) {
				return result;
			}
			JsonObject root = JsonParser.parseString(storedData).getAsJsonObject();
			if (!root.has("authSessions") || !root.get("authSessions").isJsonArray()) {
				return result;
			}
			for (JsonElement element : root.get("authSessions").getAsJsonArray()) {
				try {
					JsonObject item = element.getAsJsonObject();
					String username = item.has("username") && item.get("username").isJsonPrimitive()
							? item.get("username").getAsString()
							: null;
					String authToken = item.has("authToken") && item.get("authToken").isJsonPrimitive()
							? item.get("authToken").getAsString()
							: null;
					if (username == null || username.isBlank() || authToken == null || authToken.isBlank()) {
						continue;
					}
					LocatedToken authLocated = readLocated(item, "authToken", "authTokenLocation", "authTokenName",
							"authTokenBearer", LocatedToken.Kind.HEADER, "Authorization", true);
					LocatedToken csrfHeader = readLocated(item, "csrfHeaderToken", "csrfHeaderLocation",
							"csrfHeaderName", "csrfHeaderBearer", LocatedToken.Kind.HEADER, "X-CSRF-Token", false,
							"csrfToken");
					LocatedToken csrfCookie = readLocated(item, "csrfCookieToken", "csrfCookieLocation",
							"csrfCookieName", "csrfCookieBearer", LocatedToken.Kind.COOKIE, null, false);
					LocatedToken refreshLocated = readLocated(item, "refreshToken", "refreshTokenLocation",
							"refreshTokenName", "refreshTokenBearer", LocatedToken.Kind.COOKIE, "refreshToken", false);
					java.time.Instant lastSeen = null;
					if (item.has("lastSeen") && item.get("lastSeen").isJsonPrimitive()
							&& item.get("lastSeen").getAsString() != null) {
						try {
							lastSeen = java.time.Instant.parse(item.get("lastSeen").getAsString());
						} catch (Exception ignored) {
							lastSeen = null;
						}
					}
					String tokenRefreshPath = item.has("tokenRefreshPath")
							&& item.get("tokenRefreshPath").isJsonPrimitive()
									? item.get("tokenRefreshPath").getAsString()
									: null;
					String csrfRefreshPath = item.has("csrfRefreshPath")
							&& item.get("csrfRefreshPath").isJsonPrimitive()
									? item.get("csrfRefreshPath").getAsString()
									: null;
					String hostKey = item.has("hostKey") && item.get("hostKey").isJsonPrimitive()
							? item.get("hostKey").getAsString()
							: null;
					java.util.List<LocatedToken> additionalTokens = new java.util.ArrayList<>();
					if (item.has("additionalTokens") && item.get("additionalTokens").isJsonArray()) {
						for (JsonElement entryElement : item.get("additionalTokens").getAsJsonArray()) {
							if (entryElement != null && entryElement.isJsonObject()) {
								LocatedToken additional = readLocated(entryElement.getAsJsonObject(), "value",
										"additionalTokenLocation", "additionalTokenName", "additionalTokenBearer",
										LocatedToken.Kind.HEADER, null, false, null);
								if (additional != null) {
									additionalTokens.add(additional);
								}
							}
						}
					}
					result.add(new AuthMaterial(username, authLocated, refreshLocated, csrfHeader, csrfCookie,
							lastSeen == null ? java.time.Instant.now() : lastSeen, tokenRefreshPath, null,
							csrfRefreshPath, null, hostKey, additionalTokens));
				} catch (Exception e) {
					AuthAnalyzerExtension.api.logging()
							.logToError("Could not parse saved auth session entry: " + e.getMessage());
				}
			}
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging().logToError("Could not load saved auth sessions: " + e.getMessage());
		}
		return result;
	}

	private static void writeLocated(JsonObject element, String prefix, LocatedToken token) {
		element.addProperty(prefix + "Location", token.kind() == LocatedToken.Kind.COOKIE ? "cookie" : "header");
		element.addProperty(prefix + "Name", token.name());
		if (token.kind() == LocatedToken.Kind.HEADER) {
			element.addProperty(prefix + "Bearer", token.bearerExpected());
		}
	}

	private static LocatedToken readLocated(JsonObject item, String valueKey, String locationKey, String nameKey,
			String bearerKey, LocatedToken.Kind defaultKind, String defaultName, boolean defaultBearer) {
		return readLocated(item, valueKey, locationKey, nameKey, bearerKey, defaultKind, defaultName, defaultBearer,
				null);
	}

	private static LocatedToken readLocated(JsonObject item, String valueKey, String locationKey, String nameKey,
			String bearerKey, LocatedToken.Kind defaultKind, String defaultName, boolean defaultBearer,
			String fallbackValueKey) {
		String value = primitiveString(item, valueKey);
		if (value == null && fallbackValueKey != null) {
			value = primitiveString(item, fallbackValueKey);
		}
		if (value == null || value.isBlank()) {
			return null;
		}
		String location = primitiveString(item, locationKey);
		LocatedToken.Kind kind = "cookie".equalsIgnoreCase(location)
				? LocatedToken.Kind.COOKIE
				: "header".equalsIgnoreCase(location) ? LocatedToken.Kind.HEADER : defaultKind;
		String name = primitiveString(item, nameKey);
		if (name == null || name.isBlank()) {
			name = defaultName;
		}
		if (name == null || name.isBlank()) {
			return null;
		}
		boolean bearer = kind == LocatedToken.Kind.HEADER && booleanValue(item.get(bearerKey), defaultBearer);
		return kind == LocatedToken.Kind.COOKIE
				? LocatedToken.cookie(name, value)
				: LocatedToken.header(name, value, bearer);
	}

	/**
	 * Reads a persisted boolean flag: a JSON boolean, or the string {@code "true"}
	 * / {@code "false"} (case-insensitive). Anything else falls back instead of
	 * throwing or being coerced, so a hand-edited or legacy value cannot drop the
	 * whole entry.
	 */
	private static boolean booleanValue(JsonElement element, boolean fallback) {
		if (element == null || !element.isJsonPrimitive()) {
			return fallback;
		}
		JsonPrimitive primitive = element.getAsJsonPrimitive();
		if (primitive.isBoolean()) {
			return primitive.getAsBoolean();
		}
		if (primitive.isString()) {
			String text = primitive.getAsString();
			if ("true".equalsIgnoreCase(text)) {
				return true;
			}
			if ("false".equalsIgnoreCase(text)) {
				return false;
			}
		}
		return fallback;
	}

	private static String primitiveString(JsonObject item, String key) {
		return item.has(key) && item.get(key).isJsonPrimitive() ? item.get(key).getAsString() : null;
	}

	/**
	 * Usernames of the auth sessions persisted as disabled alongside the saved
	 * setup (empty when none).
	 */
	public static List<String> loadDisabledUsernames() {
		java.util.List<String> result = new java.util.ArrayList<>();
		try {
			String storedData = loadSetup();
			if (storedData == null || storedData.trim().isEmpty()) {
				return result;
			}
			JsonObject root = JsonParser.parseString(storedData).getAsJsonObject();
			if (!root.has("authSessions") || !root.get("authSessions").isJsonArray()) {
				return result;
			}
			for (JsonElement element : root.get("authSessions").getAsJsonArray()) {
				try {
					JsonObject item = element.getAsJsonObject();
					boolean enabled = booleanValue(item.get("enabled"), true);
					if (!enabled) {
						String username = item.has("username") && item.get("username").isJsonPrimitive()
								? item.get("username").getAsString()
								: null;
						if (username != null && !username.isBlank()) {
							result.add(username.trim());
						}
					}
				} catch (Exception e) {
					AuthAnalyzerExtension.api.logging()
							.logToError("Could not parse saved auth session entry: " + e.getMessage());
				}
			}
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging().logToError("Could not load disabled auth sessions: " + e.getMessage());
		}
		return result;
	}

	/**
	 * Loads the baseline username persisted alongside the saved setup (or null).
	 */
	public static String loadBaselineUsername() {
		try {
			String storedData = loadSetup();
			if (storedData == null || storedData.trim().isEmpty()) {
				return null;
			}
			JsonObject root = JsonParser.parseString(storedData).getAsJsonObject();
			if (!root.has("baselineUsername") || !root.get("baselineUsername").isJsonPrimitive()) {
				return null;
			}
			String baseline = root.get("baselineUsername").getAsString();
			return (baseline == null || baseline.isBlank()) ? null : baseline.trim();
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging().logToError("Could not load baseline username: " + e.getMessage());
			return null;
		}
	}

	public static void saveMessage(int id, String session, HttpRequestResponse message) {

	}

	/**
	 * Saved manual overrides for frozen auto tabs ({@code unauth}, {@code invalid}
	 * and per-session tabs), empty when none. Entries are validated again by the
	 * caller, which only restores those whose panel currently exists.
	 */
	public static List<JsonObject> loadAutoTabOverrides() {
		List<JsonObject> result = new ArrayList<>();
		try {
			String storedData = loadSetup();
			if (storedData == null || storedData.trim().isEmpty()) {
				return result;
			}
			JsonObject root = JsonParser.parseString(storedData).getAsJsonObject();
			if (!root.has("autoTabOverrides") || !root.get("autoTabOverrides").isJsonArray()) {
				return result;
			}
			for (JsonElement element : root.getAsJsonArray("autoTabOverrides")) {
				if (!element.isJsonObject()) {
					continue;
				}
				JsonObject item = element.getAsJsonObject();
				if (item.has("name") && item.get("name").isJsonPrimitive()) {
					String name = item.get("name").getAsString();
					if (isAutoTabName(name)) {
						result.add(item);
					}
				}
			}
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging()
					.logToError("Could not load saved auto tab overrides: " + e.getMessage());
		}
		return result;
	}

	/**
	 * Whether {@code name} denotes an auto tab: {@code unauth}/{@code invalid} or
	 * the username of a session currently known to the registry.
	 */
	private static boolean isAutoTabName(String name) {
		if (AutoTabTitles.UNAUTH.equals(name) || AutoTabTitles.INVALID.equals(name)) {
			return true;
		}
		return SessionRegistry.getInstance().getSessions().stream()
				.anyMatch(material -> name.equals(material.getUsername()));
	}

	public HttpRequestResponse loadMessage(int id, String session) {
		return null;
	}

	private static HttpRequestResponse getSettingsMessage() {
		HttpRequest request = HttpRequest.httpRequestFromUrl(SETTINGS_URL);
		String responseJson = getSetupAsJsonString();
		String rawResponse = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + responseJson;
		HttpResponse response = HttpResponse.httpResponse(rawResponse);
		return HttpRequestResponse.httpRequestResponse(request, response);
	}
}
