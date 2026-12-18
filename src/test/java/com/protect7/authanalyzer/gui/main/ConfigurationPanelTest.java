package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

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
}
