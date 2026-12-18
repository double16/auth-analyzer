package com.protect7.authanalyzer.gui.entity;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class StatusPanelTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	private static Session makeSession(String name, String... autoExtractTokenNames) {
		List<Token> tokens = new ArrayList<>();
		for (String tokenName : autoExtractTokenNames) {
			tokens.add(new TokenBuilder().setName(tokenName).setExtractName(tokenName).setIsAutoExtract(true).build());
		}
		return new Session(name, "", false, "", false, false, null, false, tokens, new ArrayList<>(), null);
	}

	@SuppressWarnings("unchecked")
	private static Map<String, ?> readMap(StatusPanel panel, String fieldName) throws Exception {
		Field field = StatusPanel.class.getDeclaredField(fieldName);
		field.setAccessible(true);
		return (Map<String, ?>) field.get(panel);
	}

	@Test
	public void initClearsTokenMapsFromPreviousSession() throws Exception {
		StatusPanel panel = new StatusPanel();
		panel.init(makeSession("sess-1", "alpha", "beta"));

		panel.init(makeSession("sess-2", "gamma"));

		Map<String, ?> tokenLabels = readMap(panel, "tokenLabelMap");
		Map<String, ?> refreshButtons = readMap(panel, "refreshButtonMap");
		Map<String, ?> eraseButtons = readMap(panel, "eraseButtonMap");

		assertEquals(1, tokenLabels.size());
		assertTrue(tokenLabels.containsKey("gamma"));
		assertFalse(tokenLabels.containsKey("alpha"));
		assertFalse(tokenLabels.containsKey("beta"));
		assertEquals(1, refreshButtons.size());
		assertTrue(refreshButtons.containsKey("gamma"));
		assertEquals(1, eraseButtons.size());
		assertTrue(eraseButtons.containsKey("gamma"));
	}

	@Test
	public void initRetainsOnlyCurrentSessionTokens() throws Exception {
		StatusPanel panel = new StatusPanel();
		panel.init(makeSession("sess-1", "alpha"));
		panel.init(makeSession("sess-2", "beta", "gamma"));

		Map<String, ?> tokenLabels = readMap(panel, "tokenLabelMap");

		assertEquals(2, tokenLabels.size());
		assertTrue(tokenLabels.containsKey("beta"));
		assertTrue(tokenLabels.containsKey("gamma"));
		assertFalse(tokenLabels.containsKey("alpha"));
	}
}
