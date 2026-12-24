package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.ManualRefreshService;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.entity.SessionPanel;
import com.protect7.authanalyzer.gui.entity.TokenPanel;
import com.protect7.authanalyzer.gui.main.ConfigurationPanel;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.CurrentConfig;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class ContextMenuControllerTest extends AbstractTest {

	private ConfigurationPanel panel;
	private ContextMenuController controller;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		panel = AuthAnalyzerExtension.mainPanel.getConfigurationPanel();
		controller = new ContextMenuController(panel);
		// A session with one token panel, for the per-token menus
		SessionPanel sessionPanel = panel.createSession("TestSession", "Authorization: Bearer X");
		assertNotNull(sessionPanel);
		TokenPanel tokenPanel = sessionPanel.addToken("mytoken");
		assertNotNull(tokenPanel);
	}

	@After
	public void tearDown() {
		CurrentConfig.getCurrentConfig().clearSessionList();
	}

	private static HttpRequestResponse message(String rawRequest, String rawResponse) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), rawRequest);
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(rawResponse));
	}

	@Test
	public void responseSelectionWithoutResponseDoesNotThrow() {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		HttpRequestResponse noResponse = HttpRequestResponse.httpRequestResponse(request, null);
		var components = controller.provideMenuItems(
				event(List.of(), editor(noResponse, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, 0, 4)));
		assertTrue(components.isEmpty());
	}

	private ContextMenuEvent event(List<HttpRequestResponse> selected, MessageEditorHttpRequestResponse editor) {
		return (ContextMenuEvent) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[]{ContextMenuEvent.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "selectedRequestResponses" :
							return selected;
						case "messageEditorRequestResponse" :
							return editor == null ? Optional.empty() : Optional.of(editor);
						case "selectedIssues" :
							return List.of();
						case "toString" :
							return "TestContextMenuEvent";
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
	}

	private MessageEditorHttpRequestResponse editor(HttpRequestResponse message,
			MessageEditorHttpRequestResponse.SelectionContext context, int start, int end) {
		return (MessageEditorHttpRequestResponse) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[]{MessageEditorHttpRequestResponse.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "selectionContext" :
							return context;
						case "selectionOffsets" :
							return start < 0 ? Optional.empty() : Optional.of(Range.range(start, end));
						case "requestResponse" :
							return message;
						case "caretPosition" :
							return start;
						case "setRequest" :
						case "setResponse" :
							return null;
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
	}

	private static JMenu topMenu(List<?> components) {
		assertEquals(1, components.size());
		return (JMenu) components.get(0);
	}

	private static JMenuItem findItem(java.awt.Component[] elements, String text) {
		for (java.awt.Component element : elements) {
			if (element instanceof javax.swing.JMenu menu) {
				JMenuItem found = findItem(menu.getMenuComponents(), text);
				if (found != null) {
					return found;
				}
				if (text.equals(menu.getText())) {
					return menu;
				}
			} else if (element instanceof JMenuItem item && text.equals(item.getText())) {
				return item;
			}
		}
		return null;
	}

	private static void click(JMenu top, String text) {
		JMenuItem item = findItem(top.getMenuComponents(), text);
		assertNotNull("menu item not found: " + text, item);
		item.doClick();
	}

	private static void clickPath(JMenu top, String... path) {
		java.awt.Component[] components = top.getMenuComponents();
		JMenuItem target = null;
		for (int depth = 0; depth < path.length; depth++) {
			target = null;
			for (java.awt.Component component : components) {
				if (component instanceof javax.swing.JMenu menu && path[depth].equals(menu.getText())) {
					target = menu;
					components = menu.getMenuComponents();
					break;
				}
				if (depth == path.length - 1 && component instanceof JMenuItem item
						&& path[depth].equals(item.getText())) {
					target = item;
					break;
				}
			}
			assertNotNull("menu path not found at depth " + depth + ": " + path[depth], target);
			if (depth == path.length - 1) {
				target.doClick();
				return;
			}
		}
	}

	private static int countItems(java.awt.Component[] elements) {
		int count = 0;
		for (java.awt.Component element : elements) {
			count++;
			if (element instanceof javax.swing.JMenu menu) {
				count += countItems(menu.getMenuComponents());
			}
		}
		return count;
	}

	@Test
	public void emptyEventYieldsNoMenu() {
		assertTrue(controller.provideMenuItems(event(List.of(), null)).isEmpty());
		assertTrue(controller.provideMenuItems(event(null, null)).isEmpty());
	}

	@Test
	public void singleSelectionOffersRepeatAndAutoSet() {
		HttpRequestResponse msg = message("GET /x?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(event(List.of(msg), null)));
		assertNotNull(findItem(top.getMenuComponents(), "Repeat Request (1)"));
		assertNotNull(findItem(top.getMenuComponents(), "Set Parameters Automatically"));
		// Auto-set for an existing session extracts the token parameter
		click(top, "Session: TestSession");
		TokenPanel tokenPanel = panel.getSessionPanelByName("TestSession").getTokenPanelList().stream()
				.filter(p -> "token".equals(p.getTokenName())).findFirst().orElse(null);
		assertNotNull(tokenPanel);
	}

	@Test
	public void multipleSelectionsOfferRepeatWithOptions() {
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(event(List.of(msg, msg), null)));
		assertNotNull(findItem(top.getMenuComponents(), "Repeat All Requests (2)"));
		assertNotNull(findItem(top.getMenuComponents(), "Repeat Requests with Filter Options"));
	}

	@Test
	public void autoSetCreateNewSessionExtractsTokens() {
		HttpRequestResponse msg = message("GET /x?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(event(List.of(msg), null)));
		click(top, "Create New Session");
		assertTrue(panel.getSessionNames().contains("Session 1"));
		assertFalse(panel.getSessionPanelByName("Session 1").getTokenPanelList().isEmpty());
	}

	@Test
	public void requestHeaderSelectionOffersHeaderMenus() {
		String raw = "GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer abc\r\n\r\n";
		HttpRequestResponse msg = message(raw, "HTTP/1.1 200 OK\r\n\r\n{}");
		int start = raw.indexOf("Authorization");
		int end = raw.indexOf("\r\n", start);
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, start, end))));
		assertNotNull(findItem(top.getMenuComponents(), "Set Header"));
		click(top, "Session: TestSession");
		assertTrue(panel.getSessionPanelByName("TestSession").getHeadersToReplaceText()
				.contains("Authorization: Bearer abc"));
		// Append header for the same session
		JMenu top2 = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, start, end))));
		assertNotNull(findItem(top2.getMenuComponents(), "Append Header"));
		// Create a new session from the header
		click(top2, "Create New Session");
		assertTrue(panel.getSessionNames().contains("Session 1"));
	}

	@Test
	public void requestNonHeaderSelectionOffersTokenMenus() {
		String raw = "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n";
		HttpRequestResponse msg = message(raw, "HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, 0, 6))));
		assertNotNull(findItem(top.getMenuComponents(), "Set as Parameter Name"));
		assertNotNull(findItem(top.getMenuComponents(), "Set Static Value"));
		clickPath(top, "Set as Parameter Name", "Session: TestSession", "Parameter: mytoken");
		TokenPanel tokenPanel = panel.getSessionPanelByName("TestSession").getTokenPanelList().get(0);
		assertEquals("GET /x", tokenPanel.getTokenName());
		// Create New Parameter under the session
		clickPath(top, "Set as Parameter Name", "Session: TestSession", "Create New Parameter");
		assertTrue(panel.getSessionPanelByName("TestSession").getTokenPanelList().size() >= 2);
		// Create New Session -> Create New Parameter
		clickPath(top, "Set as Parameter Name", "Create New Session", "Create New Parameter");
		assertTrue(panel.getSessionNames().contains("Session 1"));
	}

	@Test
	public void responseSelectionOffersTokenMenusIncludingFromTo() {
		String body = "pre;abcdefghijSTART-SECRETVALUE-ENDpost";
		String rawResponse = "HTTP/1.1 200 OK\r\n\r\n" + body;
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", rawResponse);
		int start = rawResponse.indexOf("SECRETVALUE");
		int end = start + "SECRETVALUE".length();
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, start, end))));
		assertNotNull(findItem(top.getMenuComponents(), "Set as Extract Field Name"));
		assertNotNull(findItem(top.getMenuComponents(), "Set as From-To Extract"));
		clickPath(top, "Set as Extract Field Name", "Session: TestSession", "Parameter: mytoken");
		TokenPanel tokenPanel = panel.getSessionPanelByName("TestSession").getTokenPanelList().get(0);
		assertTrue(tokenPanel.isAutoExtract());
		JMenu top2 = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, start, end))));
		clickPath(top2, "Set as From-To Extract", "Session: TestSession", "Parameter: mytoken");
		assertEquals("abcdefghijSTART-", tokenPanel.getGrepFromString());
		assertEquals("-ENDpost", tokenPanel.getGrepToString());
	}

	@Test
	public void multilineResponseSelectionSkipsFromToMenu() {
		String rawResponse = "HTTP/1.1 200 OK\r\n\r\nline one\nline two";
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", rawResponse);
		int start = rawResponse.indexOf("line one");
		java.util.List<?> comps = controller.provideMenuItems(event(List.of(),
				editor(msg, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, start, start + 13)));
		JMenu top = topMenu(comps);
		assertTrue(findItem(top.getMenuComponents(), "Set as From-To Extract") == null);
	}

	@Test
	public void editorWithoutSelectionOrWithEmptySelectionYieldsNoMenu() {
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n{}");
		assertTrue(
				controller
						.provideMenuItems(event(List.of(),
								editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, -1, -1)))
						.isEmpty());
		assertTrue(controller
				.provideMenuItems(
						event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, 3, 3)))
				.isEmpty());
	}

	@Test
	public void staticValueClickSetsTokenValue() {
		String rawResponse = "HTTP/1.1 200 OK\r\n\r\nSTATIC-VALUE";
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", rawResponse);
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, 19, 31))));
		click(top, "Token: mytoken");
		assertEquals("STATIC-VALUE",
				panel.getSessionPanelByName("TestSession").getTokenPanelList().get(0).getStaticTokenValue());
	}

	@Test
	public void fromToWithShortPrefixAndLongSuffixUsesDelimiterCut() {
		String body = "xx;abcdef SECRETTOKEN zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
		String rawResponse = "HTTP/1.1 200 OK\r\n\r\n" + body;
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", rawResponse);
		int start = rawResponse.indexOf("SECRETTOKEN");
		JMenu top = topMenu(controller.provideMenuItems(event(List.of(),
				editor(msg, MessageEditorHttpRequestResponse.SelectionContext.RESPONSE, start, start + 11))));
		clickPath(top, "Set as From-To Extract", "Session: TestSession", "Parameter: mytoken");
		TokenPanel tokenPanel = panel.getSessionPanelByName("TestSession").getTokenPanelList().get(0);
		assertTrue(tokenPanel.getGrepFromString() != null && !tokenPanel.getGrepFromString().isBlank());
		assertTrue(countItems(top.getMenuComponents()) > 0);
	}

	@Test
	public void sessionWithNoTokensStillOffersCreateParameterOnly() {
		SessionPanel empty = panel.createSession("EmptySession", "");
		assertNotNull(empty);
		assertTrue(empty.getTokenPanelList().isEmpty());
		String raw = "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n";
		HttpRequestResponse msg = message(raw, "HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, 0, 6))));
		// Static value menu only appears for sessions with tokens, so no EmptySession
		// entry there;
		// the test mainly ensures no NPE when a session has no token panels.
		assertNotNull(findItem(top.getMenuComponents(), "Set as Parameter Name"));
	}

	@Test
	public void appendHeaderClickAppendsToSession() {
		String raw = "GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer abc\r\n\r\n";
		HttpRequestResponse msg = message(raw, "HTTP/1.1 200 OK\r\n\r\n{}");
		int start = raw.indexOf("Authorization");
		int end = raw.indexOf("\r\n", start);
		JMenu top = topMenu(controller.provideMenuItems(
				event(List.of(), editor(msg, MessageEditorHttpRequestResponse.SelectionContext.REQUEST, start, end))));
		clickPath(top, "Append Header", "Session: TestSession");
		assertTrue(panel.getSessionPanelByName("TestSession").getHeadersToReplaceText()
				.contains("Authorization: Bearer abc"));
	}

	@Test
	public void getNewSessionNameSkipsExistingNames() throws Exception {
		assertNotNull(panel.createSession("Session 1", ""));
		java.lang.reflect.Method method = ContextMenuController.class.getDeclaredMethod("getNewSessionName");
		method.setAccessible(true);
		assertEquals("Session 2", method.invoke(controller));
	}

	@Test
	public void getFromStringCutsAtDelimiterAndLastLine() throws Exception {
		java.lang.reflect.Method from = ContextMenuController.class.getDeclaredMethod("getFromString", String.class,
				int.class);
		from.setAccessible(true);
		String text = "x".repeat(40) + ";" + "y".repeat(25) + "TOKEN";
		assertEquals("y".repeat(25), from.invoke(controller, text, 66));
		String multi = "firstline\n" + "secondline-content-here" + "TOKEN";
		assertEquals("secondline-content-here", from.invoke(controller, multi, 33));
	}

	@Test
	public void getToStringCutsAtDelimiterAndFirstLine() throws Exception {
		java.lang.reflect.Method to = ContextMenuController.class.getDeclaredMethod("getToString", String.class,
				int.class);
		to.setAccessible(true);
		assertEquals("z".repeat(60), to.invoke(controller, "TOKEN" + "z".repeat(70), 5));
		assertEquals("abc;", to.invoke(controller, "abc;" + "z".repeat(70), 0));
		assertEquals("line1", to.invoke(controller, "line1\n" + "line2".repeat(20), 0));
	}

	@Test
	public void refreshMenuHiddenWithoutMatchingSession() {
		HttpRequestResponse msg = message("POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(controller.provideMenuItems(event(List.of(msg), null)));
		assertNull(findItem(top.getMenuComponents(), "Refresh Token"));
	}

	@Test
	public void refreshMenuShownForMatchingJwtSessionAndClickCapturesTemplate() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, null, null, null, null, "example.com:443:true"));
		ContextMenuController refreshController = new ContextMenuController(panel,
				new ManualRefreshService(registry, Runnable::run));
		HttpRequestResponse msg = message("POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(refreshController.provideMenuItems(event(List.of(msg), null)));
		assertNotNull(findItem(top.getMenuComponents(), "Refresh Sessions for example.com:443 (TLS)"));
		assertNotNull(findItem(top.getMenuComponents(), "Refresh CSRF Token"));
		assertNotNull(findItem(top.getMenuComponents(), "Refresh Token and CSRF Token"));
		click(top, "Refresh Token");
		AuthMaterial stored = registry.get("alice").get();
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().orElse(null));
		assertFalse(stored.getCsrfRefreshPath().isPresent());
	}

	@Test
	public void refreshMenuHiddenForOtherHost() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true), null,
				null, null, null, null, null, null, null, "other.com:443:true"));
		ContextMenuController refreshController = new ContextMenuController(panel,
				new ManualRefreshService(registry, Runnable::run));
		HttpRequestResponse msg = message("POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n{}");
		JMenu top = topMenu(refreshController.provideMenuItems(event(List.of(msg), null)));
		assertNull(findItem(top.getMenuComponents(), "Refresh Token"));
	}
}
