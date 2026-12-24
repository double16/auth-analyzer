package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertThrows;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.AbstractTest;

public class SettingTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	@Test
	public void getValueAsArrayDefaultsToDefaultValue() {
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals("token", values[0]);
		assertTrue(values.length >= 8);
	}

	@Test
	public void getValueAsArrayReadsPersistedValueAndTrims() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.toString(), " token , code ,");
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals(2, values.length);
		assertEquals("token", values[0]);
		assertEquals("code", values[1]);
	}

	@Test
	public void getValueAsArrayReturnsEmptyArrayWhenPersistedValueIsEmpty() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.toString(), "");
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals(0, values.length);
	}

	@Test
	public void getValueAsArrayDropsEmptySegments() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.toString(), "token,, code ,  ,csrf");
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals(3, values.length);
		assertEquals("token", values[0]);
		assertEquals("code", values[1]);
		assertEquals("csrf", values[2]);
	}

	@Test
	public void getValueAsArrayReturnsEmptyArrayWhenPersistedValueIsBlankOnly() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.toString(), "   ,  ,");
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals(0, values.length);
	}

	@Test
	public void getValueAsArrayReturnsEmptyForNonArrayType() {
		String[] values = Setting.getValueAsArray(Setting.Item.NUMBER_OF_THREADS);
		assertEquals(0, values.length);
	}

	@Test
	public void getValueAsBooleanReadsPersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString(), "true");
		assertTrue(Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT));
	}

	@Test
	public void getValueAsBooleanFallsBackToDefault() {
		assertTrue(Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)); // default true
		assertFalse(Setting.getValueAsBoolean(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT)); // default false
	}

	@Test
	public void getValueAsBooleanReturnsFalseForNonBooleanType() {
		assertFalse(Setting.getValueAsBoolean(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void getValueAsIntegerReadsPersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(),
				"12");
		assertEquals(12, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void getValueAsIntegerFallsBackToDefault() {
		assertEquals(5, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS)); // default 5
	}

	@Test
	public void getValueAsIntegerFallsBackToDefaultOnUnparseablePersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(),
				"not-a-number");
		assertEquals(5, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS)); // default 5
	}

	@Test
	public void getValueAsIntegerFallsBackToDefaultOnBlankPersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(),
				"   ");
		assertEquals(5, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS)); // default 5
	}

	@Test
	public void getValueAsIntegerReturnsMinusOneForNonIntegerType() {
		assertEquals(-1, Setting.getValueAsInteger(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT));
	}

	@Test
	public void getValueAsStringReadsDefault() {
		assertEquals("true", Setting.getValueAsString(Setting.Item.STATUS_SAME_RESPONSE_CODE));
	}

	@Test
	public void setValuePersistsAndIsReadBack() {
		Setting.setValue(Setting.Item.NUMBER_OF_THREADS, "9");
		assertEquals("9", ((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.get(Setting.Item.NUMBER_OF_THREADS.toString()));
		assertEquals(9, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void itemEnumExposesMetadata() {
		assertEquals("5", Setting.Item.NUMBER_OF_THREADS.getDefaultValue());
		assertEquals(Setting.Type.INTEGER, Setting.Item.NUMBER_OF_THREADS.getType());
		assertEquals("Number of Threads (for Request Processing)", Setting.Item.NUMBER_OF_THREADS.getDescription());
		assertEquals(1, Setting.Item.NUMBER_OF_THREADS.getRange().minimum());
		assertEquals(50, Setting.Item.NUMBER_OF_THREADS.getRange().maximum());
		assertEquals("token,code,user,mail,pass,key,csrf,xsrf",
				Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.getDefaultValue());
		assertEquals(Setting.Type.ARRAY, Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.getType());
		assertEquals("ARRAY", Setting.Type.ARRAY.toString());
	}

	@Test
	public void getValueAsIntegerClampsBelowRangeMinimum() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(), "0");
		assertEquals(1, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH.toString(), "0");
		assertEquals(1, Setting.getValueAsInteger(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH));
	}

	@Test
	public void getValueAsIntegerClampsAboveRangeMaximum() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(),
				"999");
		assertEquals(50, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH.toString(), "200");
		assertEquals(100, Setting.getValueAsInteger(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH));
	}

	@Test
	public void getValueAsIntegerClampsNegativeValues() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.DELAY_BETWEEN_REQUESTS.toString(),
				"-5");
		assertEquals(0, Setting.getValueAsInteger(Setting.Item.DELAY_BETWEEN_REQUESTS));
	}

	@Test
	public void noJythonLoginCredentialSettings() {
		for (Setting.Item item : Setting.Item.values()) {
			assertFalse("Jython login credentials must not be host settings: " + item,
					item.name().contains("JYTHON_LOGIN"));
		}
		assertThrows(IllegalArgumentException.class, () -> Setting.Item.valueOf("JYTHON_LOGIN_USERNAME"));
	}

}
