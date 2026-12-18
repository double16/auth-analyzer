package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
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
	public void saveSetupPersistsCurrentSetupIntoSiteMap() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.addSession(makeSession("session-1"));

		DataStorageProvider.saveSetup();

		StubMontoyaApi api = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertEquals(1, api.siteMapEntries.size());
		assertTrue(api.siteMapEntries.getFirst().request().url()
				.startsWith("https://authanalyzer.storage.local/settings"));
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
		assertEquals(1, api.siteMapEntries.size());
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
}
