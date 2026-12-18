package com.protect7.authanalyzer.gui.entity;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class TokenPanelTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	@Test
	public void setFromToStringSetsFromToPlaceholderAndParsesFromToValue() {
		TokenPanel panel = new TokenPanel();

		panel.setFromToString("hello", "world");

		assertTrue(panel.isFromToString());
		assertFalse(panel.isStaticValue());
		assertEquals("from [] to []", panel.getGenericTextFieldPlaceholder());
		assertEquals("hello", panel.getGrepFromString());
		assertEquals("world", panel.getGrepToString());
	}

	@Test
	public void setFromToStringDoesNotRetainStaticValuePlaceholder() {
		TokenPanel panel = new TokenPanel();

		panel.setFromToString("a", "b");

		assertFalse(panel.getGenericTextFieldPlaceholder().contains("Static"));
	}

	@Test
	public void setStaticTokenValueKeepsStaticValuePlaceholder() {
		TokenPanel panel = new TokenPanel();

		panel.setStaticTokenValue("abc");

		assertTrue(panel.isStaticValue());
		assertFalse(panel.isFromToString());
		assertEquals("Enter Static Value...", panel.getGenericTextFieldPlaceholder());
	}
}
