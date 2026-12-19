package com.protect7.authanalyzer.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.auth.AuthMaterial;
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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class DataStorageProvider {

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
			if (material.getCsrfToken().isPresent()) {
				element.addProperty("csrfToken", material.getCsrfToken().get());
			}
			if (material.getRefreshToken().isPresent()) {
				element.addProperty("refreshToken", material.getRefreshToken().get());
			}
			if (material.getTokenRefreshPath().isPresent()) {
				element.addProperty("tokenRefreshPath", material.getTokenRefreshPath().get());
			}
			if (material.getCsrfRefreshPath().isPresent()) {
				element.addProperty("csrfRefreshPath", material.getCsrfRefreshPath().get());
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
			for (String name : mainPanel.getConfigurationPanel().getAutoSessionNames()) {
				names.add(name);
			}
			return names;
		}
		for (AuthMaterial material : SessionRegistry.getInstance().getSessions()) {
			names.add(material.getUsername());
		}
		return names;
	}

	public static void saveSetup() {
		HttpRequestResponse message = getSettingsMessage();
		AuthAnalyzerExtension.api.siteMap().add(message);
	}

	public static String loadSetup() {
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
					String csrfToken = item.has("csrfToken") && item.get("csrfToken").isJsonPrimitive()
							? item.get("csrfToken").getAsString()
							: null;
					String refreshToken = item.has("refreshToken") && item.get("refreshToken").isJsonPrimitive()
							? item.get("refreshToken").getAsString()
							: null;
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
					result.add(new AuthMaterial(username, authToken, csrfToken, refreshToken,
							lastSeen == null ? java.time.Instant.now() : lastSeen, tokenRefreshPath, null,
							csrfRefreshPath, null));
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
					boolean enabled = !item.has("enabled") || !item.get("enabled").isJsonPrimitive()
							|| item.get("enabled").getAsBoolean();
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
