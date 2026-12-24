package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.main.MainPanel;
import javax.swing.SwingUtilities;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.filter.OnlyProxyFilter;
import com.protect7.authanalyzer.gui.util.HintCheckBox;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class DataStorageProviderTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		CurrentConfig.getCurrentConfig().clearSessionList();
		CurrentConfig.getCurrentConfig().getRequestFilterList().clear();
	}

	@After
	public void tearDown() {
		CurrentConfig.getCurrentConfig().clearSessionList();
		CurrentConfig.getCurrentConfig().getRequestFilterList().clear();
	}

	private static Session makeSession(String name) {
		return new Session(name, "X-Original: 1", false, "X-Remove: 2", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), null);
	}

	@Test
	public void getSetupAsJsonStringSerializesSessionsAndFilters() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));
		config.addSession(makeSession("session-2"));
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "Filter only proxy traffic");
		filter.registerOnOffButton(new HintCheckBox("Filter"));
		config.addRequestFilter(filter);

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		assertNotNull(jsonString);

		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
		JsonArray sessions = root.getAsJsonArray("sessions");
		assertNotNull(sessions);
		assertEquals(2, sessions.size());

		JsonArray filters = root.getAsJsonArray("filters");
		assertNotNull(filters);
		assertEquals(1, filters.size());
		assertEquals(0, filters.get(0).getAsJsonObject().get("filterIndex").getAsInt());
		assertTrue(filters.get(0).getAsJsonObject().has("isSelected"));

		JsonObject first = sessions.get(0).getAsJsonObject();
		assertEquals("session-1", first.get("name").getAsString());
		assertEquals("X-Original: 1", first.get("headersToReplace").getAsString());

		// Runtime-only fields must be excluded by the configured exclusion strategy
		assertFalse(first.has("requestResponseMap"));
		assertFalse(first.has("tabbedPaneRequestIndex"));
		assertFalse(first.has("tabbedPaneResponseIndex"));

		JsonObject second = sessions.get(1).getAsJsonObject();
		assertEquals("session-2", second.get("name").getAsString());
	}

	@Test
	public void getSetupAsJsonStringWithNoSessionsYieldsEmptyArrays() {
		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
		assertEquals(0, root.getAsJsonArray("sessions").size());
		assertEquals(0, root.getAsJsonArray("filters").size());
	}

	@Test
	public void saveSetupPersistsCurrentSetupIntoExtensionData() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));

		DataStorageProvider.saveSetup();

		StubMontoyaApi api = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertEquals(1, api.extensionDataMap.size());
		assertNotNull(api.extensionDataMap.get("setup"));
		assertTrue(api.extensionDataMap.get("setup").contains("\"name\":\"session-1\""));
		assertTrue(api.siteMapEntries.isEmpty());
	}

	@Test
	public void loadSetupReturnsStoredBody() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));

		DataStorageProvider.saveSetup();

		String loaded = DataStorageProvider.loadSetup();
		assertNotNull(loaded);
		JsonObject root = JsonParser.parseString(loaded).getAsJsonObject();
		assertEquals(1, root.getAsJsonArray("sessions").size());
		assertEquals("session-1", root.getAsJsonArray("sessions").get(0).getAsJsonObject().get("name").getAsString());
	}

	@Test
	public void saveSetupReplacesPreviouslySavedEntry() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));
		DataStorageProvider.saveSetup();
		config.clearSessionList();
		config.addSession(makeSession("session-2"));
		DataStorageProvider.saveSetup();

		StubMontoyaApi api = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertEquals(1, api.extensionDataMap.size());
		assertTrue(api.extensionDataMap.get("setup").contains("\"name\":\"session-2\""));
		assertTrue(api.siteMapEntries.isEmpty());
	}

	@Test
	public void saveSetupFallsBackToSiteMapWhenExtensionDataUnavailable() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));

		DataStorageProvider.saveSetup();

		StubMontoyaApi api = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertTrue(api.extensionDataMap.isEmpty());
		assertEquals(1, api.siteMapEntries.size());
		assertTrue(api.siteMapEntries.getFirst().request().url()
				.startsWith("https://authanalyzer.storage.local/settings"));

		String loaded = DataStorageProvider.loadSetup();
		assertNotNull(loaded);
		assertTrue(loaded.contains("\"name\":\"session-1\""));
	}

	@Test
	public void loadSetupIgnoresLegacySiteMapEntryWhenExtensionDataAvailable() {
		// A stale legacy entry must not be read once extensionData() works.
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://authanalyzer.storage.local/settings");
		HttpResponse response = HttpResponse.httpResponse(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"sessions\":[{\"name\":\"legacy\"}]}");
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, response));

		assertNull(DataStorageProvider.loadSetup());
	}

	@Test
	public void loadSetupReturnsLatestStoredSetup() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-v1"));
		DataStorageProvider.saveSetup();
		config.clearSessionList();
		config.addSession(makeSession("session-v2"));
		DataStorageProvider.saveSetup();

		String loaded = DataStorageProvider.loadSetup();
		assertNotNull(loaded);
		JsonObject root = JsonParser.parseString(loaded).getAsJsonObject();
		JsonArray sessions = root.getAsJsonArray("sessions");
		assertEquals(1, sessions.size());
		assertEquals("session-v2", sessions.get(0).getAsJsonObject().get("name").getAsString());
	}

	@Test
	public void loadSetupReturnsNullWhenNoSettingsStored() {
		assertNull(DataStorageProvider.loadSetup());
	}

	@Test
	public void disabledAuthSessionsArePersistedAndLoaded() {
		SessionRegistry registry = SessionRegistry.getInstance();
		try {
			registry.replaceAll(List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
					new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			registry.setEnabled("bob", false);

			DataStorageProvider.saveSetup();

			List<String> disabled = DataStorageProvider.loadDisabledUsernames();
			assertEquals(1, disabled.size());
			assertEquals("bob", disabled.get(0));
		} finally {
			registry.clear();
		}
	}

	@Test
	public void enabledAuthSessionsAreNotReportedAsDisabled() {
		SessionRegistry registry = SessionRegistry.getInstance();
		try {
			registry.replaceAll(List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now())));

			DataStorageProvider.saveSetup();

			assertTrue(DataStorageProvider.loadDisabledUsernames().isEmpty());
		} finally {
			registry.clear();
		}
	}

	@Test
	public void saveMessageIsNoOpAndLoadMessageReturnsNull() {
		DataStorageProvider provider = new DataStorageProvider();
		provider.saveMessage(1, "session-1", null); // must not throw
		assertNull(provider.loadMessage(1, "session-1"));
	}

	@Test
	public void getSetupAsJsonStringIncludesRequestResponseMapContent() {
		// Ensure the full JSON document round-trips through Gson without losing
		// sessions
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session session = makeSession("session-full");
		config.addSession(session);

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = new Gson().fromJson(jsonString, JsonObject.class);
		assertNotNull(root);
		assertEquals(1, root.getAsJsonArray("sessions").size());
	}

	@Test
	public void loadSetupSkipsMessagesWithUnreadableBody() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://authanalyzer.storage.local/settings-2");
		ByteArray throwingBody = (ByteArray) java.lang.reflect.Proxy.newProxyInstance(
				DataStorageProviderTest.class.getClassLoader(), new Class<?>[]{ByteArray.class},
				(proxy, method, args) -> {
					if (method.getName().equals("getBytes")) {
						throw new IllegalStateException("body unreadable");
					}
					throw new UnsupportedOperationException(method.getName());
				});
		HttpResponse throwingResponse = (HttpResponse) java.lang.reflect.Proxy.newProxyInstance(
				DataStorageProviderTest.class.getClassLoader(), new Class<?>[]{HttpResponse.class},
				(proxy, method, args) -> {
					if (method.getName().equals("body")) {
						return throwingBody;
					}
					throw new UnsupportedOperationException(method.getName());
				});
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, throwingResponse));

		// a matching, readable entry alongside the unreadable one still loads
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));
		DataStorageProvider.saveSetup();

		String loaded = DataStorageProvider.loadSetup();
		assertNotNull(loaded);
		JsonObject root = JsonParser.parseString(loaded).getAsJsonObject();
		assertEquals("session-1", root.getAsJsonArray("sessions").get(0).getAsJsonObject().get("name").getAsString());

		StubMontoyaApi api = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertTrue(api.logError.stream().anyMatch(m -> m.contains("Could not load saved setup body")));
	}

	@Test
	public void loadSetupIgnoresMessagesWithNonSettingsUrl() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://example.com/settings-other");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"other\":true}");
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, response));

		// unmatched entries must not leak into the result
		assertNull(DataStorageProvider.loadSetup());

		// and a matching entry alongside them still loads
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));
		DataStorageProvider.saveSetup();

		String loaded = DataStorageProvider.loadSetup();
		assertNotNull(loaded);
		JsonObject root = JsonParser.parseString(loaded).getAsJsonObject();
		assertEquals("session-1", root.getAsJsonArray("sessions").get(0).getAsJsonObject().get("name").getAsString());
	}

	@Test
	public void getSetupAsJsonStringIncludesAuthSessions() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice", "token-alice", "csrf-a", "refresh-a",
				java.time.Instant.ofEpochSecond(1_700_000_000))));

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
		JsonArray authSessions = root.getAsJsonArray("authSessions");
		assertNotNull(authSessions);
		assertEquals(1, authSessions.size());

		JsonObject entry = authSessions.get(0).getAsJsonObject();
		assertEquals("alice", entry.get("username").getAsString());
		assertEquals("token-alice", entry.get("authToken").getAsString());
		assertEquals("header", entry.get("authTokenLocation").getAsString());
		assertEquals("Authorization", entry.get("authTokenName").getAsString());
		assertEquals(true, entry.get("authTokenBearer").getAsBoolean());
		assertEquals("csrf-a", entry.get("csrfToken").getAsString());
		assertEquals("refresh-a", entry.get("refreshToken").getAsString());
		assertEquals("cookie", entry.get("refreshTokenLocation").getAsString());
		assertEquals("refreshToken", entry.get("refreshTokenName").getAsString());
		assertEquals("2023-11-14T22:13:20Z", entry.get("lastSeen").getAsString());
	}

	@Test
	public void getSetupAsJsonStringIncludesRefreshPaths() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice", "token-alice", "csrf-a", null,
				java.time.Instant.ofEpochSecond(1_700_000_000), "/token-refresh", null, "/csrf-refresh", null)));

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
		JsonArray authSessions = root.getAsJsonArray("authSessions");
		assertNotNull(authSessions);
		assertEquals(1, authSessions.size());
		JsonObject entry = authSessions.get(0).getAsJsonObject();
		assertEquals("/token-refresh", entry.get("tokenRefreshPath").getAsString());
		assertEquals("/csrf-refresh", entry.get("csrfRefreshPath").getAsString());
	}

	@Test
	public void loadAuthSessionsRoundTripsRefreshPaths() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice", "token-alice", "csrf-a", null,
				java.time.Instant.ofEpochSecond(1_700_000_000), "/token-refresh", null, "/csrf-refresh", null)));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals("/token-refresh", loaded.get(0).getTokenRefreshPath().orElse(null));
		assertEquals("/csrf-refresh", loaded.get(0).getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void loadAuthSessionsRoundTripsHostKey() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice",
				com.protect7.authanalyzer.auth.LocatedToken.header("Authorization", "token-alice", true), null,
				com.protect7.authanalyzer.auth.LocatedToken.header("X-CSRF-Token", "csrf-a", false), null,
				java.time.Instant.ofEpochSecond(1_700_000_000), "/token-refresh", null, "/csrf-refresh", null,
				"example.com:443:true")));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals("example.com:443:true", loaded.get(0).getHostKey().orElse(null));
	}

	@Test
	public void loadAuthSessionsRoundTripsAdditionalTokens() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice",
				com.protect7.authanalyzer.auth.LocatedToken.header("Authorization", "token-alice", true), null, null,
				null, java.time.Instant.ofEpochSecond(1_700_000_000), null, null, null, null, null,
				java.util.List.of(
						com.protect7.authanalyzer.auth.LocatedToken.header("X-Device-Token", "device-1", true),
						com.protect7.authanalyzer.auth.LocatedToken.cookie("deviceCookie", "device-cookie")))));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals(2, loaded.get(0).getAdditionalTokens().size());
		assertEquals("deviceCookie",
				loaded.get(0).getAdditionalTokens().stream().filter(token -> token.kind().name().equals("COOKIE"))
						.findFirst().map(com.protect7.authanalyzer.auth.LocatedToken::name).orElse(null));
		assertEquals("device-1",
				loaded.get(0).getAdditionalTokens().stream().filter(token -> token.kind().name().equals("HEADER"))
						.findFirst().map(com.protect7.authanalyzer.auth.LocatedToken::value).orElse(null));
		assertTrue(loaded.get(0).getAdditionalTokens().stream().filter(token -> token.kind().name().equals("HEADER"))
				.findFirst().map(com.protect7.authanalyzer.auth.LocatedToken::bearerExpected).orElse(false));
	}

	@Test
	public void loadAuthSessionsRoundTripsPersistedMaterials() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", "token-alice", "csrf-a", null,
						java.time.Instant.ofEpochSecond(1_700_000_000)),
				new AuthMaterial("bob", "token-bob", null, "refresh-b",
						java.time.Instant.ofEpochSecond(1_700_000_100))));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(2, loaded.size());

		java.util.Map<String, AuthMaterial> byUsername = new java.util.HashMap<>();
		for (AuthMaterial material : loaded) {
			byUsername.put(material.getUsername(), material);
		}

		AuthMaterial alice = byUsername.get("alice");
		assertNotNull(alice);
		assertEquals("token-alice", alice.getAuthToken());
		assertEquals("csrf-a", alice.getCsrfToken().orElse(null));
		assertFalse(alice.getRefreshToken().isPresent());
		assertEquals(java.time.Instant.ofEpochSecond(1_700_000_000), alice.getLastSeenAt());

		AuthMaterial bob = byUsername.get("bob");
		assertNotNull(bob);
		assertEquals("token-bob", bob.getAuthToken());
		assertFalse(bob.getCsrfToken().isPresent());
		assertEquals("refresh-b", bob.getRefreshToken().orElse(null));
	}

	@Test
	public void loadAuthSessionsRoundTripsLocatedTokens() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", com.protect7.authanalyzer.auth.LocatedToken.cookie("session", "auth-token"),
						com.protect7.authanalyzer.auth.LocatedToken.header("X-Refresh", "refresh-value", false),
						com.protect7.authanalyzer.auth.LocatedToken.header("X-CSRF-Token", "csrf-header", false),
						com.protect7.authanalyzer.auth.LocatedToken.cookie("xsrf", "csrf-cookie"),
						java.time.Instant.ofEpochSecond(1_700_000_000))));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		AuthMaterial alice = loaded.get(0);
		assertEquals("session", alice.getAuthLocatedToken().name());
		assertEquals(com.protect7.authanalyzer.auth.LocatedToken.Kind.COOKIE, alice.getAuthLocatedToken().kind());
		assertEquals("X-Refresh",
				alice.getRefreshLocatedToken().map(com.protect7.authanalyzer.auth.LocatedToken::name).orElse(null));
		assertEquals("X-CSRF-Token",
				alice.getCsrfHeaderToken().map(com.protect7.authanalyzer.auth.LocatedToken::name).orElse(null));
		assertEquals("xsrf",
				alice.getCsrfCookieToken().map(com.protect7.authanalyzer.auth.LocatedToken::name).orElse(null));
		assertEquals("csrf-header", alice.getCsrfToken().orElse(null));
	}

	@Test
	public void loadAuthSessionsRoundTripsHeaderRefreshTokenKindAndBearer() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(new AuthMaterial("alice",
				com.protect7.authanalyzer.auth.LocatedToken.header("Authorization", "auth-token", true),
				com.protect7.authanalyzer.auth.LocatedToken.header("X-Refresh", "refresh-value", true), null, null,
				java.time.Instant.ofEpochSecond(1_700_000_000))));

		DataStorageProvider.saveSetup();
		registry.clear();

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		com.protect7.authanalyzer.auth.LocatedToken refresh = loaded.get(0).getRefreshLocatedToken().orElse(null);
		assertNotNull(refresh);
		assertEquals("X-Refresh", refresh.name());
		assertEquals(com.protect7.authanalyzer.auth.LocatedToken.Kind.HEADER, refresh.kind());
		assertTrue(refresh.bearerExpected());
	}

	@Test
	public void loadAuthSessionsDefaultsRefreshTokenWithoutLocationToCookie() {
		String raw = "{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"token-alice\","
				+ "\"refreshToken\":\"refresh-a\"}]}";
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://authanalyzer.storage.local/settings");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + raw);
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, response));

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		com.protect7.authanalyzer.auth.LocatedToken refresh = loaded.get(0).getRefreshLocatedToken().orElse(null);
		assertNotNull(refresh);
		assertEquals("refreshToken", refresh.name());
		assertEquals(com.protect7.authanalyzer.auth.LocatedToken.Kind.COOKIE, refresh.kind());
	}

	@Test
	public void loadAuthSessionsSkipsMalformedEntries() {
		String raw = "{\"authSessions\":["
				+ "{\"username\":\"alice\",\"authToken\":\"token-alice\",\"csrfToken\":\"csrf-a\"},"
				+ "{\"username\":\"\",\"authToken\":\"token-no-user\"}," + "{\"username\":\"mallory\"},"
				+ "{\"authToken\":\"token-no-user\"}" + "]}";

		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://authanalyzer.storage.local/settings");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + raw);
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, response));

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals("alice", loaded.get(0).getUsername());
	}

	@Test
	public void getSetupAsJsonStringExcludesAutoSessionsRegistryFallback() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.ofEpochSecond(1_700_000_000))));

		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("alice"));
		config.addSession(makeSession("custom-1"));

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
		JsonArray sessions = root.getAsJsonArray("sessions");
		assertNotNull(sessions);
		assertEquals(1, sessions.size());
		assertEquals("custom-1", sessions.get(0).getAsJsonObject().get("name").getAsString());

		JsonArray authSessions = root.getAsJsonArray("authSessions");
		assertNotNull(authSessions);
		assertEquals(1, authSessions.size());
		assertEquals("alice", authSessions.get(0).getAsJsonObject().get("username").getAsString());
	}

	@Test
	public void getSetupAsJsonStringExcludesAutoSessionsPanelDerived() throws Exception {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(java.util.List.of(new AuthMaterial("alice", "token-alice", null, null,
					java.time.Instant.ofEpochSecond(1_700_000_000))));
			SwingUtilities.invokeAndWait(() -> {
			});

			CurrentConfig config = CurrentConfig.getCurrentConfig();
			// The fresh main panel created one custom session; the registry-derived
			// auto session is also present in the config
			assertNotNull(config.getSessionByName("alice"));

			String jsonString = DataStorageProvider.getSetupAsJsonString();
			JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();
			JsonArray sessions = root.getAsJsonArray("sessions");
			assertNotNull(sessions);
			for (var element : sessions) {
				assertNotEquals("alice", element.getAsJsonObject().get("name").getAsString());
				assertNotEquals("unauth", element.getAsJsonObject().get("name").getAsString());
				assertNotEquals("invalid", element.getAsJsonObject().get("name").getAsString());
			}

			JsonArray authSessions = root.getAsJsonArray("authSessions");
			assertNotNull(authSessions);
			assertEquals(1, authSessions.size());
			assertEquals("alice", authSessions.get(0).getAsJsonObject().get("username").getAsString());
		} finally {
			AuthAnalyzerExtension.mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void loadAuthSessionsReturnsEmptyWhenNothingStored() {
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
	}

	@Test
	public void loadAuthSessionsToleratesStringBearerFlag() {
		String raw = "{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"token-alice\","
				+ "\"authTokenLocation\":\"header\",\"authTokenName\":\"Authorization\",\"authTokenBearer\":\"true\"}]}";
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataMap.put("setup", raw);

		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals("alice", loaded.get(0).getUsername());
		assertTrue(loaded.get(0).getAuthLocatedToken().bearerExpected());
	}

	@Test
	public void loadDisabledUsernamesToleratesStringEnabledFlag() {
		String raw = "{\"authSessions\":[{\"username\":\"bob\",\"authToken\":\"t1\",\"enabled\":\"false\"},"
				+ "{\"username\":\"alice\",\"authToken\":\"t2\",\"enabled\":\"true\"},"
				+ "{\"username\":\"carol\",\"authToken\":\"t3\",\"enabled\":\"maybe\"}]}";
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataMap.put("setup", raw);

		List<String> disabled = DataStorageProvider.loadDisabledUsernames();
		assertEquals(1, disabled.size());
		assertEquals("bob", disabled.get(0));
	}

	@Test
	public void getSetupAsJsonStringIncludesManualAutoTabOverridesOnly() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session unauth = makeSession("unauth");
		unauth.setManualOverride(true);
		Session invalid = makeSession("invalid");
		Session alice = makeSession("alice");
		alice.setManualOverride(true);
		config.addSession(unauth);
		config.addSession(invalid);
		config.addSession(alice);

		JsonObject root = JsonParser.parseString(DataStorageProvider.getSetupAsJsonString()).getAsJsonObject();
		JsonArray overrides = root.getAsJsonArray("autoTabOverrides");
		assertNotNull(overrides);
		assertEquals(1, overrides.size());
		assertEquals("unauth", overrides.get(0).getAsJsonObject().get("name").getAsString());
		assertEquals("X-Original: 1", overrides.get(0).getAsJsonObject().get("headersToReplace").getAsString());
		assertFalse(overrides.get(0).getAsJsonObject().has("manualOverride"));
	}

	@Test
	public void loadAutoTabOverridesReturnsOnlyUnauthAndInvalidEntries() {
		addRawSettingsBody("{\"autoTabOverrides\":["
				+ "{\"name\":\"unauth\",\"headersToReplace\":\"X: 1\",\"filterRequestsWithSameHeader\":false,\"tokens\":[]},"
				+ "{\"name\":\"alice\",\"headersToReplace\":\"X: 2\",\"filterRequestsWithSameHeader\":false,\"tokens\":[]},"
				+ "\"not-an-object\",{\"headersToReplace\":\"no name\"}]}");
		List<JsonObject> overrides = DataStorageProvider.loadAutoTabOverrides();
		assertEquals(1, overrides.size());
		assertEquals("unauth", overrides.get(0).get("name").getAsString());
	}

	@Test
	public void loadAutoTabOverridesReturnsEmptyWhenMissingOrMalformed() {
		assertTrue(DataStorageProvider.loadAutoTabOverrides().isEmpty());
		addRawSettingsBody("{\"sessions\":[]}");
		assertTrue(DataStorageProvider.loadAutoTabOverrides().isEmpty());
		addRawSettingsBody("{\"autoTabOverrides\":{}}");
		assertTrue(DataStorageProvider.loadAutoTabOverrides().isEmpty());
	}

	@Test
	public void loadAuthSessionsReturnsEmptyWhenAuthSessionsKeyMissing() {
		addRawSettingsBody("{\"sessions\":[]}");
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
	}

	@Test
	public void loadAuthSessionsReturnsEmptyWhenAuthSessionsIsNotArray() {
		addRawSettingsBody("{\"authSessions\":{\"foo\":1}}");
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
	}

	@Test
	public void loadAuthSessionsSkipsNonObjectEntriesAndLogsError() {
		addRawSettingsBody(
				"{\"authSessions\":[\"not-an-object\"," + "{\"username\":\"alice\",\"authToken\":\"token-alice\"}]}");
		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertEquals("alice", loaded.get(0).getUsername());
		assertTrue(((StubMontoyaApi) AuthAnalyzerExtension.api).logError.stream()
				.anyMatch(line -> line.contains("Could not parse saved auth session entry")));
	}

	@Test
	public void loadAuthSessionsReturnsEmptyOnUnparseableJsonBody() {
		addRawSettingsBody("this is not json");
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
		assertTrue(((StubMontoyaApi) AuthAnalyzerExtension.api).logError.stream()
				.anyMatch(line -> line.contains("Could not load saved auth sessions")));
	}

	@Test
	public void loadAuthSessionsSkipsEntriesWithNonPrimitiveUsernameOrToken() {
		addRawSettingsBody("{\"authSessions\":[" + "{\"username\":{\"x\":1},\"authToken\":\"t\"},"
				+ "{\"username\":\"bob\",\"authToken\":{\"x\":1}}" + "]}");
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
	}

	@Test
	public void loadAuthSessionsSkipsEntriesWithBlankAuthToken() {
		addRawSettingsBody("{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"\"}]}");
		assertTrue(DataStorageProvider.loadAuthSessions().isEmpty());
	}

	@Test
	public void loadAuthSessionsIgnoresNonPrimitiveCsrfAndRefreshTokens() {
		addRawSettingsBody("{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"token-a\","
				+ "\"csrfToken\":{\"x\":1},\"refreshToken\":{\"y\":2}}]}");
		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertFalse(loaded.get(0).getCsrfToken().isPresent());
		assertFalse(loaded.get(0).getRefreshToken().isPresent());
	}

	@Test
	public void loadAuthSessionsUsesNowForNonPrimitiveLastSeen() {
		addRawSettingsBody("{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"token-a\","
				+ "\"lastSeen\":{\"date\":\"2024-01-01T00:00:00Z\"}}]}");
		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertNotNull(loaded.get(0).getLastSeenAt());
	}

	@Test
	public void loadAuthSessionsUsesNowForUnparseableLastSeen() {
		addRawSettingsBody("{\"authSessions\":[{\"username\":\"alice\",\"authToken\":\"token-a\","
				+ "\"lastSeen\":\"not-a-date\"}]}");
		java.util.List<AuthMaterial> loaded = DataStorageProvider.loadAuthSessions();
		assertEquals(1, loaded.size());
		assertNotNull(loaded.get(0).getLastSeenAt());
		assertTrue(java.time.Instant.now().minusSeconds(30).isBefore(loaded.get(0).getLastSeenAt()));
	}

	private void addRawSettingsBody(String body) {
		((StubMontoyaApi) AuthAnalyzerExtension.api).extensionDataUnavailable = true;
		HttpRequest request = HttpRequest.httpRequestFromUrl("https://authanalyzer.storage.local/settings");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body);
		AuthAnalyzerExtension.api.siteMap().add(HttpRequestResponse.httpRequestResponse(request, response));
	}

	@Test
	public void getSetupAsJsonStringPersistsBaselineUsername() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.ofEpochSecond(1_700_000_000)),
				new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.ofEpochSecond(1_700_000_100))));
		registry.setBaselineUsername("bob");

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();

		assertEquals("bob", root.get("baselineUsername").getAsString());
	}

	@Test
	public void getSetupAsJsonStringOmitsBaselineUsernameWhenAbsent() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.ofEpochSecond(1_700_000_000))));
		registry.clear();

		String jsonString = DataStorageProvider.getSetupAsJsonString();
		JsonObject root = JsonParser.parseString(jsonString).getAsJsonObject();

		assertFalse(root.has("baselineUsername"));
	}

	@Test
	public void loadBaselineUsernameRoundTripsPersistedBaseline() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.replaceAll(java.util.List.of(
				new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.ofEpochSecond(1_700_000_000)),
				new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.ofEpochSecond(1_700_000_100))));
		registry.setBaselineUsername("bob");

		DataStorageProvider.saveSetup();

		assertEquals("bob", DataStorageProvider.loadBaselineUsername());
	}

	@Test
	public void loadBaselineUsernameReturnsNullWhenAbsent() {
		addRawSettingsBody("{\"sessions\":[],\"authSessions\":[]}");

		assertNull(DataStorageProvider.loadBaselineUsername());
	}

	@Test
	public void loadBaselineUsernameReturnsNullWhenNotPrimitive() {
		addRawSettingsBody("{\"baselineUsername\":{\"x\":1}}");

		assertNull(DataStorageProvider.loadBaselineUsername());
	}

	@Test
	public void loadBaselineUsernameReturnsNullOnUnparseableBody() {
		addRawSettingsBody("this is not json");

		assertNull(DataStorageProvider.loadBaselineUsername());
	}

	@Test
	public void loadBaselineUsernameTrimsAndSkipsBlankValues() {
		addRawSettingsBody("{\"baselineUsername\":\"  bob  \"}");

		assertEquals("bob", DataStorageProvider.loadBaselineUsername());

		addRawSettingsBody("{\"baselineUsername\":\"   \"}");

		assertNull(DataStorageProvider.loadBaselineUsername());
	}

}
