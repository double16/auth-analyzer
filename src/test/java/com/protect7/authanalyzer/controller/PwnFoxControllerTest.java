package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.CurrentConfig;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.util.concurrent.TimeUnit;

public class PwnFoxControllerTest extends AbstractTest {

	private StubMontoyaApi api;
	private CurrentConfig config;
	private PwnFoxController controller;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setRunning(false);
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		controller = new PwnFoxController();
	}

	@After
	public void tearDown() {
		config.setRunning(false);
		config.clearSessionList();
	}

	private void enable() {
		api.preferencesMap.put("PWNFOX_AUTO_SESSION", "true");
	}

	private static Annotations annotations(HighlightColor color) {
		return (Annotations) Proxy.newProxyInstance(PwnFoxControllerTest.class.getClassLoader(),
				new Class<?>[]{Annotations.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "hasHighlightColor" :
							return color != HighlightColor.NONE;
						case "highlightColor" :
							return color;
						case "hasNotes" :
							return false;
						case "notes" :
							return "";
						case "setNotes" :
							return null;
						case "setHighlightColor" :
							return null;
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
	}

	private HttpRequestToBeSent request(String raw, Annotations annotations) {
		HttpRequest delegate = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), raw);
		return (HttpRequestToBeSent) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[]{HttpRequestToBeSent.class}, (proxy, method, args) -> {
					if (method.getName().equals("annotations")) {
						return annotations;
					}
					if (method.getName().equals("toolSource")) {
						return null;
					}
					try {
						java.lang.reflect.Method delegateMethod = delegate.getClass().getMethod(method.getName(),
								method.getParameterTypes());
						delegateMethod.setAccessible(true);
						return delegateMethod.invoke(delegate, args);
					} catch (java.lang.reflect.InvocationTargetException e) {
						throw e.getCause();
					}
				});
	}

	private void flushEdt() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	@Test
	public void disabledByDefaultDoesNothing() {
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: red\r\nAuthorization: Bearer a\r\n\r\n",
				null));
		assertFalse(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("red"));
	}

	@Test
	public void nullRequestIsToleratedWhenEnabled() {
		enable();
		controller.process(null);
	}

	@Test
	public void createsSessionForValidColorHeader() throws Exception {
		enable();
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: red\r\nAuthorization: Bearer a\r\nCookie: s=1\r\n\r\n",
				null));
		flushEdt();
		assertTrue(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("red"));
		assertTrue(api.logOutput.stream().anyMatch(line -> line.contains("Created session 'red'")));
		// Same headers again: deduped via lastHeadersByColor, no duplicate log
		int logCount = api.logOutput.size();
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: red\r\nAuthorization: Bearer a\r\nCookie: s=1\r\n\r\n",
				null));
		flushEdt();
		assertEquals(logCount, api.logOutput.size());
	}

	@Test
	public void invalidAndOriginalColorsAreIgnored() throws Exception {
		enable();
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: Original\r\nAuthorization: Bearer a\r\n\r\n",
				null));
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: bad color!\r\nAuthorization: Bearer a\r\n\r\n",
				null));
		flushEdt();
		assertFalse(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("Original"));
		assertFalse(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("bad color!"));
	}

	@Test
	public void highlightColorFallbackCreatesSession() throws Exception {
		enable();
		controller.process(request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer a\r\n\r\n",
				annotations(HighlightColor.BLUE)));
		flushEdt();
		assertTrue(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("blue"));
	}

	@Test
	public void nonPwnFoxHighlightAndNoHeadersDoNothing() throws Exception {
		enable();
		controller.process(request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", annotations(HighlightColor.GREEN)));
		// GREEN is a PwnFox color but there are no extractable headers -> nothing
		// created
		flushEdt();
		assertFalse(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("green"));
	}

	@Test
	public void runningAnalyzerBlocksNewSessionCreation() throws Exception {
		enable();
		config.setRunning(true);
		try {
			controller.process(request(
					"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: pink\r\nAuthorization: Bearer a\r\n\r\n",
					null));
			flushEdt();
			assertFalse(AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionNames().contains("pink"));
			assertTrue(api.logOutput.stream().anyMatch(line -> line.contains("while the Auth Analyzer is running")));
		} finally {
			config.setRunning(false);
		}
	}

	@Test
	public void changedHeadersUpdateExistingSession() throws Exception {
		enable();
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: red\r\nAuthorization: Bearer one\r\n\r\n",
				null));
		flushEdt();
		controller.process(request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nX-PwnFox-Color: red\r\nAuthorization: Bearer two\r\n\r\n",
				null));
		flushEdt();
		var panel = AuthAnalyzerExtension.mainPanel.getConfigurationPanel().getSessionPanelByName("red");
		assertTrue(panel.getHeadersToReplaceText().contains("Bearer two"));
	}
}
