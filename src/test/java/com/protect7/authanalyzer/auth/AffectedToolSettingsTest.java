package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.Before;
import org.junit.Test;

public class AffectedToolSettingsTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		AffectedToolSettings.load();
	}

	@Test
	public void defaultsToRepeaterOnlyWhenUnset() {
		assertFalse(AffectedToolSettings.isEnabled(ToolType.PROXY));
		assertTrue(AffectedToolSettings.isEnabled(ToolType.REPEATER));
		assertFalse(AffectedToolSettings.isEnabled(ToolType.SCANNER));
		assertFalse(AffectedToolSettings.isEnabled(ToolType.INTRUDER));
		assertFalse(AffectedToolSettings.isEnabled(ToolType.SEQUENCER));
		assertFalse(AffectedToolSettings.isEnabled(null));
	}

	@Test
	public void loadParsesPersistedNamesAndIgnoresUnknown() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put("SESSION_KEEPER_TOOLS",
				"proxy, SCANNER, BOGUS");
		AffectedToolSettings.load();
		assertTrue(AffectedToolSettings.isEnabled(ToolType.PROXY));
		assertTrue(AffectedToolSettings.isEnabled(ToolType.SCANNER));
		assertFalse(AffectedToolSettings.isEnabled(ToolType.REPEATER));
	}

	@Test
	public void loadPersistedEmptyEnablesNone() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put("SESSION_KEEPER_TOOLS", "");
		AffectedToolSettings.load();
		assertTrue(AffectedToolSettings.getEnabled().isEmpty());
	}

	@Test
	public void setEnabledPersistsInToolOrder() {
		AffectedToolSettings.setEnabled(ToolType.SCANNER, true);
		AffectedToolSettings.setEnabled(ToolType.REPEATER, false);
		assertTrue(AffectedToolSettings.isEnabled(ToolType.SCANNER));
		assertFalse(AffectedToolSettings.isEnabled(ToolType.PROXY));
		assertEquals("SCANNER",
				((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.get("SESSION_KEEPER_TOOLS"));
	}

	@Test
	public void setEnabledRejectsUnknownTool() {
		assertThrows(IllegalArgumentException.class, () -> AffectedToolSettings.setEnabled(ToolType.LOGGER, true));
	}
}
