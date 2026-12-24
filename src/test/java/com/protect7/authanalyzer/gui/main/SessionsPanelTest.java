package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.auth.AffectedToolSettings;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;

public class SessionsPanelTest extends AbstractTest {

	private SessionRegistry registry;
	private SessionsPanel panel;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		registry = new SessionRegistry();
		panel = new SessionsPanel(registry);
	}

	@After
	public void tearDown() {
		panel.dispose();
		registry.clear();
	}

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static String jwtWithExp(String username, long expSeconds) {
		return jwt("{\"username\":\"" + username + "\",\"exp\":" + expSeconds + "}");
	}

	private static String expiredJwt(String username) {
		return jwtWithExp(username, Instant.now().getEpochSecond() - 3600);
	}

	private static String validJwt(String username) {
		return jwtWithExp(username, Instant.now().getEpochSecond() + 3600);
	}

	private static String masked(String token) {
		return token.substring(0, 4) + "..." + token.substring(token.length() - 4);
	}

	private String cellValue(int row, int column) {
		return (String) ((DefaultTableModel) findTable().getModel()).getValueAt(row, column);
	}

	private static JTable findTable(SessionsPanel target) {
		for (java.awt.Component component : target.getComponents()) {
			JTable found = findTableRecursively(component);
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	private static HttpRequestResponse messageWith(String token) {
		return messageWith(token, "");
	}

	private static HttpRequestResponse messageWith(String token, String extraRequestHeaders) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		StringBuilder requestText = new StringBuilder(
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token + "\r\n");
		if (!extraRequestHeaders.isEmpty()) {
			requestText.append(extraRequestHeaders).append("\r\n");
		}
		requestText.append("\r\n");
		HttpRequest request = HttpRequest.httpRequest(service, requestText.toString());
		HttpResponse httpResponse = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, httpResponse);
	}

	private static HttpRequestResponse messageWithResponseCsrf(String token, String csrf) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token + "\r\n\r\n");
		HttpResponse httpResponse = HttpResponse.httpResponse(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: " + csrf + "\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, httpResponse);
	}

	private static void flushEvents() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	@Test
	public void constructorRegistersListenerAndStartsEmpty() {
		// table starts empty
		JTable table = findTable();
		assertNotNull(table);
		assertEquals(0, ((DefaultTableModel) table.getModel()).getRowCount());
	}

	@Test
	public void refreshTableShowsExtractedSessions() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("alice", model.getValueAt(0, 2));
	}

	@Test
	public void removingSelectedSessionClearsRow() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		flushEvents();

		// simulate a click on Remove selected via direct registry removal
		registry.remove("alice");
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(0, model.getRowCount());
	}

	@Test
	public void clearAllRemovesAllRows() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));
		flushEvents();

		registry.clear();
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(0, model.getRowCount());
	}

	@Test
	public void showsMaskedAuthToken() throws Exception {
		String token = jwt("{\"username\":\"carol\"}");
		registry.processMessage(messageWith(token));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		String authCell = (String) model.getValueAt(0, 3);
		assertEquals(token.substring(0, 4) + "..." + token.substring(token.length() - 4), authCell);
		assertFalse(authCell.contains(token.substring(4, token.length() - 4)));
		assertEquals("—", model.getValueAt(0, 4));
		assertEquals("—", model.getValueAt(0, 5));
		assertEquals("—", model.getValueAt(0, 6));
	}

	@Test
	public void showsMaskedCsrfAndRefreshTokensWhenPresent() throws Exception {
		String csrf = "csrf-token-abcdefg-1234567890";
		String refresh = jwt("{\"typ\":\"refresh\"}");
		String headers = "X-CSRF-Token: " + csrf + "\r\nCookie: refreshToken=" + refresh;
		registry.processMessage(messageWith(jwt("{\"username\":\"dave\"}"), headers));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals(csrf.substring(0, 4) + "..." + csrf.substring(csrf.length() - 4), model.getValueAt(0, 4));
		assertEquals("—", model.getValueAt(0, 5));
		assertEquals(refresh.substring(0, 4) + "..." + refresh.substring(refresh.length() - 4), model.getValueAt(0, 6));
	}

	@Test
	public void showsBothCsrfHeaderAndCookie() throws Exception {
		String headers = "X-CSRF-Token: header-csrf-abcdefg\r\nCookie: xsrf=cookie-csrf-abcdefg";
		registry.processMessage(messageWith(jwt("{\"username\":\"zoe\"}"), headers));
		flushEvents();

		DefaultTableModel model = (DefaultTableModel) findTable().getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("head...defg", model.getValueAt(0, 4));
		assertEquals("cook...defg", model.getValueAt(0, 5));
	}

	@Test
	public void showsTokenAndCsrfRefreshPaths() throws Exception {
		String headers = "X-CSRF-Token: csrf-token-abcdefg-1234567890";
		registry.processMessage(messageWith(jwt("{\"username\":\"ivan\"}"), headers));
		registry.processMessage(messageWithResponseCsrf(jwt("{\"username\":\"ivan\"}"), "csrf-token-xyz-1234567890"));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		// Only the CSRF path is set: the second message re-issues the CSRF token
		// but carries the same auth token, so no token refresh is recorded.
		assertEquals("—", model.getValueAt(0, 7));
		assertEquals("—", model.getValueAt(0, 8));
		assertEquals("/protected", model.getValueAt(0, 9));
	}

	@Test
	public void showsDashesForMissingRefreshPaths() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"judy\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("—", model.getValueAt(0, 7));
		assertEquals("—", model.getValueAt(0, 8));
		assertEquals("—", model.getValueAt(0, 9));
	}

	@Test
	public void showsMaskedAdditionalTokensCapturedOnRefresh() throws Exception {
		String oldAuth = jwt("{\"username\":\"kate\"}");
		String newAuth = jwt("{\"username\":\"kate\",\"exp\":9999999999}");
		String device = jwt("{\"device\":\"d1\"}");
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"POST /refresh HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + oldAuth + "\r\n\r\n");
		HttpResponse httpResponse = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Device-Token: " + device
						+ "\r\n\r\n{\"token\":\"" + newAuth + "\"}");
		registry.processMessage(HttpRequestResponse.httpRequestResponse(request, httpResponse));
		flushEvents();

		DefaultTableModel model = (DefaultTableModel) findTable().getModel();
		assertEquals(1, model.getRowCount());
		String additional = (String) model.getValueAt(0, 7);
		assertTrue(additional.startsWith("eyJh") && additional.contains("..."));
	}

	@Test
	public void hidesShortCsrfTokensEntirely() throws Exception {
		String headers = "X-CSRF-Token: short1\r\nCookie: xsrf=short2";
		registry.processMessage(messageWith(jwt("{\"username\":\"erin\"}"), headers));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("**** (6 chars)", model.getValueAt(0, 4));
		assertEquals("**** (6 chars)", model.getValueAt(0, 5));
		assertEquals("—", model.getValueAt(0, 6));
	}

	@Test
	public void firstSessionDefaultsToBaseline() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals(Boolean.TRUE, model.getValueAt(0, 0));
	}

	@Test
	public void newSessionDoesNotStealBaseline() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(2, model.getRowCount());
		// alice stays the baseline (she was seen first), bob is not
		int aliceRow = rowIndexOf(model, "alice");
		int bobRow = rowIndexOf(model, "bob");
		assertEquals(Boolean.TRUE, model.getValueAt(aliceRow, 0));
		assertEquals(Boolean.FALSE, model.getValueAt(bobRow, 0));
	}

	@Test
	public void clickingBaselineColumnSelectsThatSession() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));
		flushEvents();

		// switch the baseline to bob directly through the registry API, as the
		// radio click handler does
		registry.setBaselineUsername("bob");
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		int aliceRow = rowIndexOf(model, "alice");
		int bobRow = rowIndexOf(model, "bob");
		assertEquals(Boolean.FALSE, model.getValueAt(aliceRow, 0));
		assertEquals(Boolean.TRUE, model.getValueAt(bobRow, 0));
	}

	@Test
	public void enabledColumnIsCheckedByDefault() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals(Boolean.TRUE, model.getValueAt(0, 1));
	}

	@Test
	public void disablingSessionUnchecksEnabledColumn() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));
		flushEvents();

		registry.setEnabled("bob", false);
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		int bobRow = rowIndexOf(model, "bob");
		assertEquals(Boolean.FALSE, model.getValueAt(bobRow, 1));
		int aliceRow = rowIndexOf(model, "alice");
		assertEquals(Boolean.TRUE, model.getValueAt(aliceRow, 1));
	}

	@Test
	public void reEnablingSessionChecksEnabledColumn() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));
		registry.setEnabled("bob", false);
		flushEvents();

		registry.setEnabled("bob", true);
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		int bobRow = rowIndexOf(model, "bob");
		assertEquals(Boolean.TRUE, model.getValueAt(bobRow, 1));
	}

	@Test
	public void baselineSessionCannotBeDisabled() {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"bob\"}")));

		// alice is the default baseline and cannot be disabled
		assertFalse(registry.setEnabled("alice", false));
		assertFalse(registry.isDisabled("alice"));

		// bob can be disabled; the baseline stays alice
		assertTrue(registry.setEnabled("bob", false));
		assertFalse(registry.isDisabled("alice"));
	}

	private static int rowIndexOf(DefaultTableModel model, String username) {
		for (int row = 0; row < model.getRowCount(); row++) {
			if (username.equals(model.getValueAt(row, 2))) {
				return row;
			}
		}
		return -1;
	}

	@Test
	public void startsUnsetAndDiscoversClaim() throws Exception {
		assertFalse(registry.getProvider().config().usernameClaim().isPresent());
		assertEquals("", claimField().getText());

		registry.processMessage(messageWith(jwt("{\"user_id\":\"42\"}")));
		flushEvents();

		assertEquals(1, registry.size());
		assertEquals("42", registry.getSessions().get(0).getUsername());
		assertEquals("user_id", claimField().getText());
		assertEquals("user_id", ((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.get("USERNAME_CLAIM"));
	}

	@Test
	public void clearingClaimRearmsDiscovery() throws Exception {
		registry.processMessage(messageWith(jwt("{\"user_id\":\"42\"}")));
		flushEvents();
		assertEquals("user_id", claimField().getText());

		claimField().setText("");
		claimField().getActionListeners()[0].actionPerformed(null);
		assertFalse(registry.getProvider().config().usernameClaim().isPresent());

		registry.processMessage(messageWith(jwt("{\"user\":\"bob\"}")));
		flushEvents();

		assertEquals("bob",
				registry.getSessions().stream().filter(m -> m.getUsername().equals("bob")).count() == 1 ? "bob" : "");
		assertEquals("user", claimField().getText());
		assertEquals("user", ((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.get("USERNAME_CLAIM"));
	}

	@Test
	public void expiredAuthTokenShowsTombstoneAndValidDoesNot() throws Exception {
		registry.processMessage(messageWith(expiredJwt("alice")));
		flushEvents();
		assertEquals(masked(expiredJwt("alice")) + " 💀", cellValue(0, 3));

		registry.processMessage(messageWith(validJwt("alice")));
		flushEvents();
		assertEquals(masked(validJwt("alice")), cellValue(0, 3));
	}

	@Test
	public void expiredReplacementKeepsTombstone() throws Exception {
		registry.processMessage(messageWith(expiredJwt("alice")));
		flushEvents();
		registry.processMessage(messageWith(expiredJwt("alice")));
		flushEvents();
		assertEquals(masked(expiredJwt("alice")) + " 💀", cellValue(0, 3));
	}

	@Test
	public void expiredRefreshAndCsrfJwtsShowTombstoneButOpaqueCsrfDoesNot() throws Exception {
		long past = Instant.now().getEpochSecond() - 3600;
		String refresh = jwt("{\"typ\":\"refresh\",\"exp\":" + past + "}");
		String csrfJwt = jwt("{\"exp\":" + past + "}");
		registry.processMessage(
				messageWith(expiredJwt("alice"), "X-CSRF-Token: " + csrfJwt + "\r\nCookie: refreshToken=" + refresh));
		flushEvents();
		assertEquals(masked(csrfJwt) + " 💀", cellValue(0, 4));
		assertEquals("—", cellValue(0, 5));
		assertEquals(masked(refresh) + " 💀", cellValue(0, 6));

		registry.processMessage(messageWith(validJwt("alice"), "X-CSRF-Token: opaque-csrf-token-12345"));
		flushEvents();
		assertEquals("opaque-csrf-token-12345".substring(0, 4) + "..."
				+ "opaque-csrf-token-12345".substring("opaque-csrf-token-12345".length() - 4), cellValue(0, 4));
	}

	@Test
	public void tokenWithoutExpShowsNoTombstone() throws Exception {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(messageWith(token));
		flushEvents();
		assertEquals(masked(token), cellValue(0, 3));
	}

	@Test
	public void expiryTimerAddsTombstoneWhenTokenExpires() throws Exception {
		SessionsPanel timerPanel = new SessionsPanel(registry, 25);
		try {
			long expSeconds = Instant.now().getEpochSecond() + 1;
			registry.processMessage(messageWith(jwtWithExp("alice", expSeconds)));
			flushEvents();
			assertEquals(masked(jwtWithExp("alice", expSeconds)),
					(String) ((DefaultTableModel) findTable(timerPanel).getModel()).getValueAt(0, 3));
			long deadline = System.currentTimeMillis() + 4000;
			boolean tombstoneSeen = false;
			while (System.currentTimeMillis() < deadline && !tombstoneSeen) {
				Thread.sleep(50);
				flushEvents();
				tombstoneSeen = ((String) ((DefaultTableModel) findTable(timerPanel).getModel()).getValueAt(0, 3))
						.endsWith("💀");
			}
			assertTrue("Timer should add the tombstone once the token expires", tombstoneSeen);
		} finally {
			timerPanel.dispose();
		}
	}

	@Test
	public void disposeStopsExpiryTimer() throws Exception {
		panel.dispose();
		var field = SessionsPanel.class.getDeclaredField("expiryTimer");
		field.setAccessible(true);
		assertFalse(((javax.swing.Timer) field.get(panel)).isRunning());
	}

	private JTextField claimField() throws Exception {
		var field = SessionsPanel.class.getDeclaredField("claimField");
		field.setAccessible(true);
		return (JTextField) field.get(panel);
	}

	private JTable findTable() {
		for (java.awt.Component component : panel.getComponents()) {
			JTable found = findTableRecursively(component);
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	private static JTable findTableRecursively(java.awt.Component component) {
		if (component instanceof JTable) {
			return (JTable) component;
		}
		if (component instanceof java.awt.Container) {
			for (java.awt.Component child : ((java.awt.Container) component).getComponents()) {
				JTable found = findTableRecursively(child);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	@Test
	public void keeperCheckBoxesReflectAndPersistSelection() {
		AffectedToolSettings.load();
		SessionsPanel keeperPanel = new SessionsPanel(registry);
		try {
			assertFalse(keeperPanel.toolCheckBox(ToolType.PROXY).isSelected());
			assertTrue(keeperPanel.toolCheckBox(ToolType.REPEATER).isSelected());
			assertFalse(keeperPanel.toolCheckBox(ToolType.SCANNER).isSelected());
			keeperPanel.toolCheckBox(ToolType.SCANNER).doClick();
			assertTrue(AffectedToolSettings.isEnabled(ToolType.SCANNER));
			assertTrue(((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.get("SESSION_KEEPER_TOOLS")
					.contains("SCANNER"));
		} finally {
			keeperPanel.dispose();
			AffectedToolSettings.setEnabled(ToolType.SCANNER, false);
		}
	}

	@Test
	public void keeperCheckBoxesRestorePersistedSelectionWithoutExplicitLoad() {
		// Regression test: the panel must load the persisted selection itself,
		// as production startup previously built the UI before calling load().
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put("SESSION_KEEPER_TOOLS", "PROXY,SCANNER");
		SessionsPanel keeperPanel = new SessionsPanel(registry);
		try {
			assertTrue(keeperPanel.toolCheckBox(ToolType.PROXY).isSelected());
			assertFalse(keeperPanel.toolCheckBox(ToolType.REPEATER).isSelected());
			assertTrue(keeperPanel.toolCheckBox(ToolType.SCANNER).isSelected());
			assertFalse(keeperPanel.toolCheckBox(ToolType.INTRUDER).isSelected());
			assertFalse(keeperPanel.toolCheckBox(ToolType.SEQUENCER).isSelected());
		} finally {
			keeperPanel.dispose();
			((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.remove("SESSION_KEEPER_TOOLS");
			AffectedToolSettings.load();
		}
	}

	@Test
	public void keeperCheckBoxesRestorePersistedEmptySelection() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put("SESSION_KEEPER_TOOLS", "");
		SessionsPanel keeperPanel = new SessionsPanel(registry);
		try {
			for (ToolType tool : AffectedToolSettings.TOOLS) {
				assertFalse("Expected " + tool + " to be unchecked", keeperPanel.toolCheckBox(tool).isSelected());
			}
		} finally {
			keeperPanel.dispose();
			((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.remove("SESSION_KEEPER_TOOLS");
			AffectedToolSettings.load();
		}
	}

	@Test
	public void historyTableShowsProvidedMaterialExchanges() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\",\"x\":2}")));
		flushEvents();

		javax.swing.table.DefaultTableModel model = (javax.swing.table.DefaultTableModel) panel.historyTable()
				.getModel();
		assertEquals(2, model.getRowCount());
		assertEquals("alice", model.getValueAt(0, 1));
		assertEquals("Provided auth material", model.getValueAt(0, 2));
		assertEquals("GET", model.getValueAt(0, 3));
		assertEquals("example.com", model.getValueAt(0, 4));
		assertEquals("/protected", model.getValueAt(0, 5));
		assertEquals("200", model.getValueAt(0, 6));
	}

	@Test
	public void selectingHistoryRowShowsReasonAndEditors() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"alice\"}")));
		flushEvents();

		javax.swing.SwingUtilities.invokeAndWait(() -> panel.historyTable().setRowSelectionInterval(0, 0));
		flushEvents();

		assertTrue(panel.historyReasonArea().getText().contains("New session for alice"));
		StubMontoyaApi stub = (StubMontoyaApi) AuthAnalyzerExtension.api;
		assertNotNull(stub.lastHttpRequestEditor);
		assertNotNull(stub.lastHttpRequestEditor.getRequest());
		assertNotNull(stub.lastHttpResponseEditor);
		assertEquals(200, stub.lastHttpResponseEditor.getResponse().statusCode());
	}

	@Test
	public void historyTableEmptyInitially() {
		assertEquals(0, ((DefaultTableModel) panel.historyTable().getModel()).getRowCount());
	}

	@Test
	public void headingsArePlainBoldText() {
		int[] boldHeadings = {0};
		collectHeadingLabels(panel, boldHeadings);
		assertTrue("expected bold plain-text headings in the panel", boldHeadings[0] >= 4);
	}

	private static void collectHeadingLabels(java.awt.Container container, int[] count) {
		for (java.awt.Component component : container.getComponents()) {
			if (component instanceof javax.swing.JLabel label && label.getText() != null) {
				assertFalse("heading must not use HTML markup: " + label.getText(),
						label.getText().startsWith("<html>"));
				if (label.getFont() != null && label.getFont().isBold()) {
					count[0]++;
				}
			}
			if (component instanceof java.awt.Container child) {
				collectHeadingLabels(child, count);
			}
		}
	}

	@Test
	public void historyTableHasBoundedColumnWidths() {
		javax.swing.table.TableColumnModel columns = panel.historyTable().getColumnModel();
		assertEquals(140, columns.getColumn(0).getPreferredWidth());
		assertEquals(70, columns.getColumn(3).getPreferredWidth());
		assertEquals(60, columns.getColumn(6).getPreferredWidth());
		assertEquals(70, columns.getColumn(7).getPreferredWidth());
	}

	@Test
	public void historyTableIsBoundedAboveReasonAndEditors() {
		assertNotNull(panel.historySplit());
		assertEquals(0.35, panel.historySplit().getResizeWeight(), 0.001);
		assertEquals(140, panel.historySplit().getDividerLocation());
		assertEquals(160, panel.historyScroll().getMaximumSize().height);
	}

	@Test
	public void mainSplitStartsHighEnoughForSixSessions() {
		assertNotNull(panel.mainSplit());
		assertEquals(380, panel.mainSplit().getDividerLocation());
	}
}
