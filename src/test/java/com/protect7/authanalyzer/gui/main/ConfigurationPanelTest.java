package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.auth.JwtAuthFlowProvider;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.entity.StatusPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import javax.swing.SwingUtilities;
import javax.swing.JComponent;
import javax.swing.JPanel;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.swing.JLabel;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;

import java.util.Collections;
import java.util.List;

public class ConfigurationPanelTest extends AbstractTest {

	private ConfigurationPanel panel;
	private CurrentConfig config;

	private static final String VALID_SETUP_JSON = """
			{
			 "sessions": [
			  {
			   "name": "sess1",
			   "headersToReplace": "Cookie: session=abc",
			   "filterRequestsWithSameHeader": true,
			   "removeHeaders": true,
			   "headersToRemove": "Authorization:",
			   "restrictToScope": true,
			   "scopeUrl": "https://example.com/",
			   "testCors": true,
			   "addIfMissing": true,
			   "matchAndReplaceList": [
			    {"match": "foo", "replace": "bar", "regex": false},
			    {"match": 123}
			   ],
			   "tokens": [
			    {
			     "name": "token-a",
			     "remove": false,
			     "autoExtract": true,
			     "staticValue": false,
			     "fromToString": false,
			     "promptForInput": false,
			     "extractName": "extract-123",
			     "tokenLocationSet": ["PATH", "COOKIE"],
			     "autoExtractLocationSet": ["JSON"],
			     "fromToExtractLocationSet": ["HEADER"],
			     "addIfNotExists": true,
			     "urlEncoded": true,
			     "caseSensitiveTokenName": true
			    },
			    {
			     "name": "token-b",
			     "remove": false,
			     "autoExtract": false,
			     "staticValue": true,
			     "fromToString": false,
			     "promptForInput": false,
			     "value": "static-value-1"
			    }
			   ]
			  }
			 ],
			 "filters": [
			  {"filterIndex": 0, "isSelected": false},
			  {"filterIndex": 5, "isSelected": true, "stringLiterals": ["/skip-me", "/nope"]}
			 ]
			}
			""";

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		panel = AuthAnalyzerExtension.mainPanel.getConfigurationPanel();
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(null);
	}

	private JsonObject filterJson(int filterIndex) {
		return JsonParser.parseString(config.getRequestFilterAt(filterIndex).toJson()).getAsJsonObject();
	}

	@Test
	public void validSetupLoadsSessionsTokensAndFilters() {
		panel.loadSetup(VALID_SETUP_JSON);

		assertEquals(Collections.singletonList("sess1"), panel.getSessionNames());
		assertNull(panel.getSessionPanelByName("user1"));

		var sessionPanel = panel.getSessionPanelByName("sess1");
		assertNotNull(sessionPanel);
		assertEquals("Cookie: session=abc", sessionPanel.getHeadersToReplaceText());
		assertTrue(sessionPanel.isFilterRequestsWithSameHeader());
		assertTrue(sessionPanel.isRemoveHeaders());
		assertEquals("Authorization:", sessionPanel.getHeadersToRemoveText());
		assertTrue(sessionPanel.isRestrictToScope());
		assertNotNull(sessionPanel.getScopeUrl());
		assertEquals("https://example.com/", sessionPanel.getScopeUrl().toString());
		assertTrue(sessionPanel.isTestCors());
		assertTrue(sessionPanel.isAddIfMissing());
		assertEquals(1, sessionPanel.getMatchAndReplaceList().size());

		assertEquals(2, sessionPanel.getTokenPanelList().size());
		var tokenA = sessionPanel.getTokenPanelList().get(0);
		assertEquals("token-a", tokenA.getTokenName());
		assertFalse(tokenA.isRemoveToken());
		assertTrue(tokenA.isAutoExtract());
		assertEquals("token-a", tokenA.getAutoExtractFieldName());
		assertEquals(2, tokenA.getTokenLocationSet().size());
		assertEquals(1, tokenA.getAutoExtractLocationSet().size());
		assertEquals(1, tokenA.getFromToExtractLocationSet().size());
		assertTrue(tokenA.isAddTokenIfNotExists());
		assertTrue(tokenA.isUrlEncoded());
		assertTrue(tokenA.isCaseSensitiveTokenName());

		var tokenB = sessionPanel.getTokenPanelList().get(1);
		assertEquals("token-b", tokenB.getTokenName());
		assertFalse(tokenB.isRemoveToken());
		assertTrue(tokenB.isStaticValue());
		assertEquals("static-value-1", tokenB.getStaticTokenValue());

		JsonObject filter0 = filterJson(0);
		assertFalse(filter0.get("isSelected").getAsBoolean());
		assertFalse(filter0.has("stringLiterals"));
		JsonObject filter5 = filterJson(5);
		assertTrue(filter5.get("isSelected").getAsBoolean());
		assertEquals(2, filter5.getAsJsonArray("stringLiterals").size());
	}

	@Test
	public void failedLoadLeavesUiUntouched() {
		List<String> namesBefore = panel.getSessionNames();
		assertEquals(Collections.singletonList("user1"), namesBefore);

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("{ not json"));
		assertEquals(namesBefore, panel.getSessionNames());
		assertNotNull(panel.getSessionPanelByName("user1"));

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("[1,2,3]"));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup(""));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("{\"filters\": []}"));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class,
				() -> panel.loadSetup("{\"sessions\": [\"nope\"], \"filters\": []}"));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("""
				{
				 "sessions": [{"headersToReplace": "", "filterRequestsWithSameHeader": false, "tokens": []}],
				 "filters": []
				}
				"""));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup(
				"""
						{
						 "sessions": [{
						   "name": "ok",
						   "headersToReplace": "",
						   "filterRequestsWithSameHeader": false,
						   "tokens": [{"name": "t", "autoExtract": false, "staticValue": false, "fromToString": false, "promptForInput": false}]
						  }],
						 "filters": []
						}
						"""));
		assertEquals(namesBefore, panel.getSessionNames());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("""
				{
				 "sessions": [],
				 "filters": [{"filterIndex": 99, "isSelected": true}]
				}
				"""));
		assertEquals(namesBefore, panel.getSessionNames());
	}

	@Test
	public void failedLoadDoesNotMutateFilterState() {
		assertNull(config.getRequestFilterAt(0).getFilterStringLiterals());

		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup("garbage"));

		assertNull(config.getRequestFilterAt(0).getFilterStringLiterals());
	}

	@Test
	public void validSetupDefersAnyMutationUntilParsingCompletes() {
		// The throw happens after a fully-parsed valid session and before the
		// filters are validated, so nothing may be applied.
		String json = """
				{
				 "sessions": [
				  {"name": "first", "headersToReplace": "", "filterRequestsWithSameHeader": false, "tokens": []}
				 ],
				 "filters": [{"filterIndex": 99, "isSelected": true}]
				}
				""";
		assertThrows(IllegalArgumentException.class, () -> panel.loadSetup(json));
		assertEquals(Collections.singletonList("user1"), panel.getSessionNames());
		assertNotNull(panel.getSessionPanelByName("user1"));
	}

	@Test
	public void autoTabsAreCreatedOnLoad() {
		List<String> names = panel.getAutoSessionNames();
		assertTrue(names.contains("unauth"));
		assertTrue(names.contains("invalid"));

		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertNotNull(unauth);
		assertTrue(unauth.isAutoManagedMode());
		assertTrue(unauth.isRemoveHeaders());
		assertEquals("", unauth.getHeadersToRemoveText());
		assertEquals("", unauth.getHeadersToReplaceText());

		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		assertTrue(invalid.isAutoManagedMode());
		assertEquals("", invalid.getHeadersToReplaceText());

		// Auto tabs are reflected in the config as well
		assertNotNull(config.getSessionByName("unauth"));
		assertNotNull(config.getSessionByName("invalid"));
	}

	@Test
	public void editingUnauthMarksItManualAndFreezesItFromRegistryUpdates() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertNotNull(unauth);
		assertFalse(unauth.isManualOverride());
		// Typeable before any edit, but not yet frozen
		assertTrue(unauth.isEditable());
		assertTrue(unauth.getRevertToAutoButton().isVisible());
		assertFalse(unauth.getRevertToAutoButton().isEnabled());

		unauth.setHeadersToReplaceText("X-Custom: 1");
		assertTrue(unauth.isManualOverride());
		assertTrue(unauth.isEditable());
		assertTrue(unauth.getRevertToAutoButton().isVisible());
		assertTrue(unauth.getRevertToAutoButton().isEnabled());
		assertTrue(config.getSessionByName("unauth").isManualOverride());

		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();

		// Manual tab is frozen; the still-auto invalid tab keeps updating
		assertEquals("X-Custom: 1", unauth.getHeadersToReplaceText());
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		assertFalse(invalid.isManualOverride());
		assertTrue(invalid.getHeadersToReplaceText().startsWith("Authorization: Bearer X"));
	}

	@Test
	public void addingTokenToInvalidMarksItManualAndSyncsSessionTokens() {
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		invalid.addToken("tok");
		assertTrue(invalid.isManualOverride());
		assertEquals(1, invalid.getTokenPanelList().size());
		assertEquals(1, config.getSessionByName("invalid").getTokens().size());
		assertEquals("tok", config.getSessionByName("invalid").getTokens().get(0).getName());
	}

	@Test
	public void automaticRegistryUpdatesDoNotMarkTabsManual() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		assertFalse(panel.getAutoSessionPanelByName("unauth").isManualOverride());
		assertFalse(panel.getAutoSessionPanelByName("invalid").isManualOverride());
		assertFalse(config.getSessionByName("unauth").isManualOverride());
	}

	@Test
	public void revertAutoTabRegeneratesFromRegistryAndClearsManualState() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		var unauth = panel.getAutoSessionPanelByName("unauth");
		unauth.setHeadersToReplaceText("X-Custom: 1");
		assertTrue(unauth.isManualOverride());

		panel.revertAutoTab("unauth");

		assertFalse(unauth.isManualOverride());
		// Auto again, but still typeable so the next edit can freeze it
		assertTrue(unauth.isEditable());
		assertEquals("", unauth.getHeadersToReplaceText());
		assertTrue(unauth.getHeadersToRemoveText().contains("Authorization:"));
		assertTrue(unauth.getRevertToAutoButton().isVisible());
		assertFalse(unauth.getRevertToAutoButton().isEnabled());
		assertFalse(config.getSessionByName("unauth").isManualOverride());
	}

	@Test
	public void addIfMissingDefaultsUncheckedOnAutoTabsAndTogglingFreezes() throws Exception {
		var unauth = panel.getAutoSessionPanelByName("unauth");
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(unauth);
		assertNotNull(invalid);
		assertFalse(unauth.isAddIfMissing());
		assertFalse(invalid.isAddIfMissing());
		assertFalse(unauth.isManualOverride());

		unauth.setAddIfMissing(true);
		assertTrue(unauth.isManualOverride());
		assertTrue(unauth.getRevertToAutoButton().isEnabled());
		assertTrue(config.getSessionByName("unauth").isAddIfMissing());

		// Unchecking a frozen tab does not unfreeze it
		unauth.setAddIfMissing(false);
		assertTrue(unauth.isManualOverride());
		assertTrue(unauth.getRevertToAutoButton().isEnabled());

		panel.revertAutoTab("unauth");
		assertFalse(unauth.isManualOverride());
		assertFalse(unauth.isAddIfMissing());
		assertFalse(unauth.getRevertToAutoButton().isEnabled());
	}

	@Test
	public void applyAutoTabOverridesRestoresAddIfMissing() {
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		JsonObject override = JsonParser.parseString(
				"{\"name\":\"invalid\",\"headersToReplace\":\"X-Custom: 9\",\"filterRequestsWithSameHeader\":false,"
						+ "\"removeHeaders\":false,\"headersToRemove\":\"\",\"restrictToScope\":false,\"testCors\":false,"
						+ "\"addIfMissing\":true,\"matchAndReplaceList\":[],\"tokens\":[]}")
				.getAsJsonObject();
		panel.applyAutoTabOverrides(java.util.List.of(override));

		assertTrue(invalid.isManualOverride());
		assertTrue(invalid.isAddIfMissing());
		assertTrue(config.getSessionByName("invalid").isAddIfMissing());
	}

	@Test
	public void loadSetupWithoutAddIfMissingDefaultsUnchecked() {
		panel.loadSetup("""
				{
				 "sessions": [{
				   "name": "plain",
				   "headersToReplace": "",
				   "filterRequestsWithSameHeader": false,
				   "tokens": []
				  }],
				 "filters": []
				}
				""");
		var sessionPanel = panel.getSessionPanelByName("plain");
		assertNotNull(sessionPanel);
		assertFalse(sessionPanel.isAddIfMissing());
	}

	@Test
	public void loadSetupRestoresUrlDecodedAndAliases() {
		panel.loadSetup("""
				{
				 "sessions": [{
				   "name": "plain",
				   "headersToReplace": "",
				   "filterRequestsWithSameHeader": false,
				   "tokens": [{
				     "name": "tok",
				     "remove": false, "autoExtract": false, "staticValue": true,
				     "fromToString": false, "promptForInput": false,
				     "value": "a%20b", "urlEncoded": false, "urlDecoded": true,
				     "aliases": "alias1,alias2"
				   }]
				  }],
				 "filters": []
				}
				""");
		var sessionPanel = panel.getSessionPanelByName("plain");
		assertNotNull(sessionPanel);
		assertEquals(1, sessionPanel.getTokenPanelList().size());
		var tokenPanel = sessionPanel.getTokenPanelList().get(0);
		assertTrue(tokenPanel.isUrlDecoded());
		assertEquals("alias1,alias2", tokenPanel.getAliases());
	}

	@Test
	public void createSessionObjectsPreservesUrlDecodedAndAliases() {
		var sessionPanel = panel.getSessionPanelByName("user1");
		assertNotNull(sessionPanel);
		var tokenPanel = sessionPanel.addToken("tok");
		tokenPanel.setStaticTokenValue("a%20b");
		tokenPanel.setUrlEncoded(false);
		tokenPanel.setUrlDecoded(true);
		tokenPanel.setAliases("alias1,alias2");

		panel.sessionListChanged = true;
		panel.createSessionObjects(false);

		var session = config.getSessionByName("user1");
		assertNotNull(session);
		assertEquals(1, session.getTokens().size());
		assertEquals("a b", session.getTokens().get(0).getValue());
		assertEquals("alias1,alias2", session.getTokens().get(0).getAliases());
	}

	@Test
	public void createSessionObjectsPreservesRawAutoExtractValueWithoutDoubleEncoding() {
		var sessionPanel = panel.getSessionPanelByName("user1");
		assertNotNull(sessionPanel);
		var tokenPanel = sessionPanel.addToken("tok");
		assertTrue(tokenPanel.isAutoExtract());
		assertTrue(tokenPanel.isUrlEncoded());

		panel.sessionListChanged = true;
		panel.createSessionObjects(false);

		var session = config.getSessionByName("user1");
		assertNotNull(session);
		session.getTokens().get(0).setValue("a b&c");

		panel.sessionListChanged = false;
		panel.createSessionObjects(false);

		var rebuilt = config.getSessionByName("user1");
		assertEquals(1, rebuilt.getTokens().size());
		assertEquals("a b&c", rebuilt.getTokens().get(0).getRawValue());
		assertEquals("a+b%26c", rebuilt.getTokens().get(0).getValue());
	}

	@Test
	public void addTokenFromTokenShowsRawStaticValue() {
		var sessionPanel = panel.getSessionPanelByName("user1");
		assertNotNull(sessionPanel);
		var token = new com.protect7.authanalyzer.entities.TokenBuilder().setName("rawtok").setValue("a b&c")
				.setIsStaticValue(true).setIsUrlEncoded(true).build();
		var tokenPanel = sessionPanel.addToken(token);
		assertEquals("a b&c", tokenPanel.getStaticTokenValue());
	}

	@Test
	public void revertToAutoButtonAlwaysShownButDisabledUnlessFrozen() throws Exception {
		// Custom (non-auto) tab: shown but disabled, other buttons remain enabled
		var custom = panel.getSessionPanelByName("user1");
		assertNotNull(custom);
		assertTrue(custom.getRevertToAutoButton().isVisible());
		assertFalse(custom.getRevertToAutoButton().isEnabled());
		assertTrue(custom.getAddTokenButton().isEnabled());
		assertTrue(custom.getMatchAndReplaceButton().isEnabled());

		// Unfrozen special auto tabs: shown but disabled
		for (String name : List.of("unauth", "invalid")) {
			var auto = panel.getAutoSessionPanelByName(name);
			assertNotNull(auto);
			assertTrue(auto.getRevertToAutoButton().isVisible());
			assertFalse(auto.getRevertToAutoButton().isEnabled());
		}

		// Per-session auto tab: shown but disabled, and read-only buttons disabled
		SessionRegistry.getInstance().processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		var alice = panel.getAutoSessionPanelByName("alice");
		assertNotNull(alice);
		assertTrue(alice.getRevertToAutoButton().isVisible());
		assertFalse(alice.getRevertToAutoButton().isEnabled());
		assertFalse(alice.getAddTokenButton().isEnabled());
		assertFalse(alice.getMatchAndReplaceButton().isEnabled());
	}

	@Test
	public void applyAutoTabOverridesRestoresManualStateWithoutBeingRegenerated() throws Exception {
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		JsonObject override = JsonParser.parseString(
				"{\"name\":\"invalid\",\"headersToReplace\":\"X-Custom: 9\",\"filterRequestsWithSameHeader\":false,"
						+ "\"removeHeaders\":false,\"headersToRemove\":\"\",\"restrictToScope\":false,\"testCors\":true,"
						+ "\"matchAndReplaceList\":[],\"tokens\":[{\"name\":\"saved\",\"remove\":false,"
						+ "\"autoExtract\":false,\"staticValue\":true,\"fromToString\":false,\"promptForInput\":false,"
						+ "\"value\":\"v1\"}]}")
				.getAsJsonObject();
		panel.applyAutoTabOverrides(java.util.List.of(override));

		assertTrue(invalid.isManualOverride());
		assertEquals("X-Custom: 9", invalid.getHeadersToReplaceText());
		assertTrue(invalid.isTestCors());
		assertEquals(1, invalid.getTokenPanelList().size());
		assertEquals("v1", invalid.getTokenPanelList().get(0).getStaticTokenValue());
		assertTrue(config.getSessionByName("invalid").isManualOverride());
		assertEquals(1, config.getSessionByName("invalid").getTokens().size());

		// A later registry update must not overwrite the restored manual tab
		SessionRegistry.getInstance().processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		assertEquals("X-Custom: 9", invalid.getHeadersToReplaceText());
		assertTrue(invalid.isManualOverride());
	}

	@Test
	public void autoTabAppearsAndDisappearsWithRegistrySessions() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();

		assertTrue(panel.getAutoSessionNames().contains("alice"));
		var alicePanel = panel.getAutoSessionPanelByName("alice");
		assertNotNull(alicePanel);
		assertTrue(alicePanel.isAutoManagedMode());
		assertFalse(alicePanel.isEditable());
		assertTrue(alicePanel.getHeadersToReplaceText().startsWith("Authorization: Bearer "));

		// Auto session is reflected in the config
		assertNotNull(config.getSessionByName("alice"));

		registry.remove("alice");
		flushEvents();

		assertFalse(panel.getAutoSessionNames().contains("alice"));
		assertNull(config.getSessionByName("alice"));
	}

	@Test
	public void togglingAddIfMissingFreezesPerSessionAutoTab() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		var alice = panel.getAutoSessionPanelByName("alice");
		assertNotNull(alice);
		assertFalse(alice.isAddIfMissing());
		assertFalse(alice.isManualOverride());
		assertFalse(alice.getRevertToAutoButton().isEnabled());

		alice.setAddIfMissing(true);
		assertTrue(alice.isManualOverride());
		assertTrue(alice.getRevertToAutoButton().isEnabled());
		assertTrue(config.getSessionByName("alice").isAddIfMissing());

		// Frozen: a registry update must not regenerate the tab or reset the flag
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		assertTrue(alice.isManualOverride());
		assertTrue(alice.isAddIfMissing());

		panel.revertAutoTab("alice");
		assertFalse(alice.isManualOverride());
		assertFalse(alice.isAddIfMissing());
		assertFalse(alice.getRevertToAutoButton().isEnabled());
	}

	@Test
	public void togglingRemoveHeadersFreezesPerSessionAutoTab() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		var alice = panel.getAutoSessionPanelByName("alice");
		assertNotNull(alice);
		assertFalse(alice.isRemoveHeaders());
		assertFalse(alice.isManualOverride());

		alice.setRemoveHeaders(true);
		assertTrue(alice.isManualOverride());
		assertTrue(alice.getRevertToAutoButton().isEnabled());
		assertTrue(config.getSessionByName("alice").isRemoveHeaders());

		// Untoggling a frozen tab does not unfreeze it
		alice.setRemoveHeaders(false);
		assertTrue(alice.isManualOverride());

		panel.revertAutoTab("alice");
		assertFalse(alice.isManualOverride());
		assertFalse(alice.isRemoveHeaders());
		assertFalse(alice.getRevertToAutoButton().isEnabled());
	}

	@Test
	public void applyAutoTabOverridesRestoresPerSessionManualState() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();
		var alice = panel.getAutoSessionPanelByName("alice");
		assertNotNull(alice);
		JsonObject override = JsonParser.parseString(
				"{\"name\":\"alice\",\"headersToReplace\":\"Authorization: Bearer manual\",\"filterRequestsWithSameHeader\":false,"
						+ "\"removeHeaders\":true,\"headersToRemove\":\"Cookie: stale\",\"restrictToScope\":false,\"testCors\":false,"
						+ "\"addIfMissing\":true,\"matchAndReplaceList\":[],\"tokens\":[]}")
				.getAsJsonObject();
		panel.applyAutoTabOverrides(java.util.List.of(override));

		assertTrue(alice.isManualOverride());
		assertEquals("Authorization: Bearer manual", alice.getHeadersToReplaceText());
		assertTrue(alice.isRemoveHeaders());
		assertTrue(alice.isAddIfMissing());
		assertTrue(config.getSessionByName("alice").isManualOverride());
		assertTrue(config.getSessionByName("alice").isAddIfMissing());
	}

	@Test
	public void autoTabYieldsToCustomTabWithSameTitle() throws Exception {
		// A custom session with the same title as a discovered session must win
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessage("{\"username\":\"user1\"}"));
		flushEvents();

		assertFalse(panel.getAutoSessionNames().contains("user1"));
		assertNotNull(panel.getSessionPanelByName("user1"));
		assertNull(panel.getAutoSessionPanelByName("user1"));
	}

	@Test
	public void startingRebuildsComparePanesWhenOutOfSyncEvenIfSessionListUnchanged() throws Exception {
		panel.sessionListChanged = true;
		panel.createSessionObjects(false);
		CenterPanel centerPanel = AuthAnalyzerExtension.mainPanel.getCenterPanel();
		centerPanel.initCenterPanel();
		assertFalse(centerPanel.comparePanesOutOfSync());
		var tableModelBefore = config.getTableModel();
		assertNotNull(tableModelBefore);

		// Simulate a compare pane that missed a session: drop one pane entry
		// without touching the config or the sessionListChanged flag.
		Field tabbedPanelField = CenterPanel.class.getDeclaredField("tabbedPanel1");
		tabbedPanelField.setAccessible(true);
		RequestResponsePanel tabbedPanel1 = (RequestResponsePanel) tabbedPanelField.get(centerPanel);
		Field paneMapField = RequestResponsePanel.class.getDeclaredField("sessionTabbedPaneMap");
		paneMapField.setAccessible(true);
		@SuppressWarnings("unchecked")
		var panes = (java.util.Map<String, javax.swing.JTabbedPane>) paneMapField.get(tabbedPanel1);
		panes.remove("user1");
		int index = tabbedPanel1.indexOfTab("user1");
		if (index >= 0) {
			tabbedPanel1.removeTabAt(index);
		}
		assertTrue(centerPanel.comparePanesOutOfSync());

		panel.sessionListChanged = false;
		panel.startStopButtonPressed();

		assertFalse(centerPanel.comparePanesOutOfSync());
		assertTrue(config.isRunning());
		assertNotSame(tableModelBefore, config.getTableModel());
		assertTrue(tabbedPanel1.indexOfTab("user1") >= 0);
	}

	@Test
	public void rebuildingSessionObjectsThenRegistryUpdateDoesNotDuplicateAutoColumns() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		// Simulate starting the analyzer: sessionListChanged forces a rebuild of
		// every Session object, including the auto-managed ones.
		panel.sessionListChanged = true;
		panel.createSessionObjects(false);

		// The first request after the rebuild triggers a registry sync.
		registry.processMessage(jwtMessage("{\"username\":\"alice\"}"));
		flushEvents();

		assertExactlyOneSessionPerName("unauth");
		assertExactlyOneSessionPerName("invalid");
		assertExactlyOneSessionPerName("alice");
		assertExactlyOneSessionPerName("user1");
		assertAutoColumnNamesExactlyOnce();

		// Further requests must not add more columns.
		registry.processMessage(jwtMessage("{\"username\":\"bob\"}"));
		flushEvents();
		assertExactlyOneSessionPerName("unauth");
		assertExactlyOneSessionPerName("invalid");
		assertExactlyOneSessionPerName("alice");
		assertExactlyOneSessionPerName("bob");
		assertExactlyOneSessionPerName("user1");
		assertAutoColumnNamesExactlyOnce();
	}

	private void assertExactlyOneSessionPerName(String name) {
		long count = config.getSessions().stream().filter(session -> session.getName().equals(name)).count();
		assertEquals("expected exactly one session named " + name, 1, count);
	}

	private void assertAutoColumnNamesExactlyOnce() {
		RequestTableModel model = new RequestTableModel();
		for (String name : java.util.List.of("unauth", "invalid")) {
			long count = 0;
			for (int column = 0; column < model.getColumnCount(); column++) {
				if (name.equals(model.getColumnName(column))) {
					count++;
				}
			}
			assertEquals("expected exactly one table column named " + name, 1, count);
		}
	}

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static HttpRequestResponse jwtMessage(String payloadJson) {
		return jwtMessageWithHeaders(payloadJson, "");
	}

	private static HttpRequestResponse jwtMessageWithHeaders(String payloadJson, String extraRequestHeaders) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		String token = jwt(payloadJson);
		StringBuilder requestText = new StringBuilder(
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token + "\r\n");
		if (!extraRequestHeaders.isEmpty()) {
			requestText.append(extraRequestHeaders).append("\r\n");
		}
		requestText.append("\r\n");
		HttpRequest request = HttpRequest.httpRequest(service, requestText.toString());
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	@Test
	public void autoTabStatusPanelSummaryRefreshesWithNewTokens() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();

		String token1 = jwt("{\"username\":\"alice\",\"v\":\"1\"}");
		String token2 = jwt("{\"username\":\"alice\",\"v\":\"2\"}");

		try {
			registry.processMessage(jwtMessage("{\"username\":\"alice\",\"v\":\"1\"}"));
			flushEvents();

			assertTrue(statusPanelSummaryText().contains(token1));

			registry.processMessage(jwtMessage("{\"username\":\"alice\",\"v\":\"2\"}"));
			flushEvents();

			String summary = statusPanelSummaryText();
			assertTrue(summary.contains(token2));
			assertFalse(summary.contains(token1));
		} finally {
			registry.remove("alice");
			flushEvents();
		}
	}

	private String statusPanelSummaryText() throws Exception {
		var autoPanel = panel.getAutoSessionPanelByName("alice");
		assertNotNull(autoPanel);
		Field field = StatusPanel.class.getDeclaredField("headerToReplaceValue");
		field.setAccessible(true);
		return ((javax.swing.JTextArea) field.get(autoPanel.getStatusPanel())).getText();
	}

	@Test
	public void cookieAuthSessionWritesTokenBackToCookie() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.setProvider(new JwtAuthFlowProvider(
				new com.protect7.authanalyzer.auth.AuthMaterialConfig(java.util.Optional.of("username"), List.of(),
						List.of(new com.protect7.authanalyzer.auth.AuthMaterialConfig.CookieSource("session")))));
		flushEvents();

		String token = jwt("{\"username\":\"cookie-user\"}");
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nCookie: session=" + token
						+ "\r\nX-CSRF-Token: csrf-123\r\n\r\n");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		registry.processMessage(HttpRequestResponse.httpRequestResponse(request, response));
		flushEvents();

		var cookiePanel = panel.getAutoSessionPanelByName("cookie-user");
		assertNotNull(cookiePanel);
		assertEquals("Cookie: session=" + token + "\nX-CSRF-Token: csrf-123", cookiePanel.getHeadersToReplaceText());
	}

	@Test
	public void unauthAndInvalidTabsAdjustToDiscoveredCsrfNames() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(
				jwtMessageWithHeaders("{\"username\":\"alice\"}", "X-Custom-CSRF: csrf-1\r\nCookie: xsrf=csrf-2"));
		flushEvents();

		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertNotNull(unauth);
		assertEquals("Authorization:\nX-Custom-CSRF:\nCookie: xsrf", unauth.getHeadersToRemoveText());
		assertEquals("", unauth.getHeadersToReplaceText());

		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		assertEquals("Authorization: Bearer X\nX-Custom-CSRF: X\nCookie: xsrf=X", invalid.getHeadersToReplaceText());
	}

	@Test
	public void unauthAndInvalidTabsDeduplicateDiscoveredCsrfNames() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessageWithHeaders("{\"username\":\"alice\"}", "X-Custom-CSRF: csrf-1"));
		registry.processMessage(jwtMessageWithHeaders("{\"username\":\"bob\"}", "x-custom-csrf: csrf-2"));
		flushEvents();

		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertEquals(1, unauth.getHeadersToRemoveText().split("X-Custom-CSRF:", -1).length - 1);
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertEquals(1, invalid.getHeadersToReplaceText().split("X-Custom-CSRF: X", -1).length - 1);
	}

	@Test
	public void unauthAndInvalidTabsListOnlyDiscoveredRefreshCookies() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.processMessage(jwtMessageWithHeaders("{\"username\":\"alice\"}",
				"Cookie: refreshToken=" + jwt("{\"typ\":\"refresh\"}")));
		flushEvents();

		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertNotNull(unauth);
		assertEquals("Authorization:\nCookie: refreshToken", unauth.getHeadersToRemoveText());
		assertEquals("", unauth.getHeadersToReplaceText());

		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		assertEquals("Authorization: Bearer X\nCookie: refreshToken=X", invalid.getHeadersToReplaceText());
	}

	@Test
	public void providerChangeRepopulatesUnauthAndInvalidHeadersFromDiscovery() throws Exception {
		SessionRegistry registry = SessionRegistry.getInstance();

		registry.setProvider(new JwtAuthFlowProvider(new com.protect7.authanalyzer.auth.AuthMaterialConfig(
				java.util.Optional.of("username"),
				List.of(new com.protect7.authanalyzer.auth.AuthMaterialConfig.HeaderSource("X-Auth-Token", false)),
				List.of(new com.protect7.authanalyzer.auth.AuthMaterialConfig.CookieSource("sessionCookie")))));
		flushEvents();

		// No discovery yet: configured sources alone must not populate the tabs
		var unauth = panel.getAutoSessionPanelByName("unauth");
		assertNotNull(unauth);
		assertEquals("", unauth.getHeadersToRemoveText());
		assertEquals("", unauth.getHeadersToReplaceText());
		var invalid = panel.getAutoSessionPanelByName("invalid");
		assertNotNull(invalid);
		assertEquals("", invalid.getHeadersToReplaceText());

		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nX-Auth-Token: " + jwt("{\"username\":\"dave\"}")
						+ "\r\nCookie: sessionCookie=" + jwt("{\"typ\":\"refresh\"}") + "\r\n\r\n");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		registry.processMessage(HttpRequestResponse.httpRequestResponse(request, response));
		flushEvents();

		assertEquals("X-Auth-Token:\nCookie: sessionCookie", unauth.getHeadersToRemoveText());
		assertEquals("", unauth.getHeadersToReplaceText());
		assertEquals("X-Auth-Token: X\nCookie: sessionCookie=X", invalid.getHeadersToReplaceText());
	}

	private static void flushEvents() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	@Test
	public void topRowPinsControlsLeftFiltersRightAndSessionsAbsorbSpareWidth() throws Exception {
		Field filterField = ConfigurationPanel.class.getDeclaredField("filterPanel");
		filterField.setAccessible(true);
		JPanel filterPanel = (JPanel) filterField.get(panel);
		Field sessionsField = ConfigurationPanel.class.getDeclaredField("sessionTabbedPane");
		sessionsField.setAccessible(true);
		JComponent sessionsPane = (JComponent) sessionsField.get(panel);
		JComponent controlsPanel = (JComponent) panel.getComponent(0);

		panel.setSize(1600, 500);
		panel.doLayout();

		assertEquals("controls must sit at the left inset, not centred with a gutter", 20, controlsPanel.getX());
		assertEquals("filters must sit at the right inset, not centred with a gutter", 1600 - 25,
				filterPanel.getX() + filterPanel.getWidth());
		assertEquals(40, sessionsPane.getX() - (controlsPanel.getX() + controlsPanel.getWidth()));
		assertEquals(40, filterPanel.getX() - (sessionsPane.getX() + sessionsPane.getWidth()));

		int wideSessionsWidth = sessionsPane.getWidth();
		panel.setSize(1200, 500);
		panel.doLayout();
		assertTrue("widening the panel must widen the Sessions pane, not create gutters",
				sessionsPane.getWidth() < wideSessionsWidth);
		assertEquals(20, controlsPanel.getX());
		assertEquals(1200 - 25, filterPanel.getX() + filterPanel.getWidth());
	}

	@Test
	public void sessionPanelFormStaysLeftAlignedWhenTabWidened() throws Exception {
		com.protect7.authanalyzer.gui.entity.SessionPanel sessionPanel = new com.protect7.authanalyzer.gui.entity.SessionPanel(
				"layout-check", AuthAnalyzerExtension.mainPanel);
		sessionPanel.setSize(1200, 400);
		sessionPanel.doLayout();

		Field formField = com.protect7.authanalyzer.gui.entity.SessionPanel.class.getDeclaredField("sessionPanel");
		formField.setAccessible(true);
		JComponent form = (JComponent) formField.get(sessionPanel);
		assertEquals(0, form.getX());
	}
}
