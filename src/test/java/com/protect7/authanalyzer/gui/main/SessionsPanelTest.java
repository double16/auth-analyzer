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
		registry.clear();
	}

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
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
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("/protected", model.getValueAt(0, 7));
		assertEquals("/protected", model.getValueAt(0, 8));
	}

	@Test
	public void showsTokenRefreshPathWithDashForMissingCsrfPath() throws Exception {
		registry.processMessage(messageWith(jwt("{\"username\":\"judy\"}")));
		flushEvents();

		JTable table = findTable();
		DefaultTableModel model = (DefaultTableModel) table.getModel();
		assertEquals(1, model.getRowCount());
		assertEquals("/protected", model.getValueAt(0, 7));
		assertEquals("—", model.getValueAt(0, 8));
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

	private JTable findTableRecursively(java.awt.Component component) {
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
}
