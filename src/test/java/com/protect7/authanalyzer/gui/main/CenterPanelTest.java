package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.swing.JLabel;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.TableRowSorter;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.CurrentConfig;

public class CenterPanelTest extends AbstractTest {

	private CurrentConfig config;
	private MainPanel mainPanel;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
	}

	@After
	public void tearDown() {
		if (mainPanel != null) {
			mainPanel.dispose();
			mainPanel = null;
		}
		config.clearSessionList();
		config.getRequestFilterList().clear();
	}

	private static Session makeSession(String name) {
		return new Session(name, "", false, "", false, false, null, false, new ArrayList<>(), new ArrayList<>(), null);
	}

	private static OriginalRequestResponse makeOriginal(int id) {
		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET /path HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		return new OriginalRequestResponse(id, message, "GET", "/path", "info", 200, 100);
	}

	private MainPanel newMainPanelWithSession(String sessionName) throws Exception {
		config.addSession(makeSession(sessionName));
		MainPanel panel = new MainPanel();
		return panel;
	}

	private static Object getField(Object obj, String fieldName) throws Exception {
		Field field = obj.getClass().getDeclaredField(fieldName);
		field.setAccessible(true);
		return field.get(obj);
	}

	@SuppressWarnings("unchecked")
	private Map<String, JTabbedPane> sessionTabbedPaneMap(RequestResponsePanel tabbedPanel) throws Exception {
		return (Map<String, JTabbedPane>) getField(tabbedPanel, "sessionTabbedPaneMap");
	}

	@SuppressWarnings("unchecked")
	private Map<String, JTabbedPane> tabbedPanel1Map() throws Exception {
		CenterPanel centerPanel = mainPanel.getCenterPanel();
		RequestResponsePanel tabbedPanel1 = (RequestResponsePanel) getField(centerPanel, "tabbedPanel1");
		return sessionTabbedPaneMap(tabbedPanel1);
	}

	@Test
	public void selectingRowWithNoSessionEntryRendersPlaceholder() throws Exception {
		mainPanel = newMainPanelWithSession("user1");
		CenterPanel centerPanel = mainPanel.getCenterPanel();

		// add the row the user will select
		OriginalRequestResponse original = makeOriginal(1);
		config.getTableModel().addNewRequestResponse(original);
		config.getTableModel().fireTableDataChanged();

		JTable table = (JTable) getField(centerPanel, "table");
		table.setRowSorter(new TableRowSorter<>((RequestTableModel) table.getModel()));
		table.getSelectionModel().setSelectionInterval(0, 0);

		// the placeholder is rendered even though the session has no entry for the row
		Map<String, JTabbedPane> panes = tabbedPanel1Map();
		JTabbedPane sessionPane = panes.get("user1");
		assertNotNull(sessionPane);
		assertEquals(2, sessionPane.getTabCount());
		Object requestComponent = sessionPane.getComponentAt(0);
		assertNotNull(requestComponent);
		assertTrue(requestComponent instanceof JLabel);
		assertEquals("(No response)", ((JLabel) requestComponent).getText());
		Object responseComponent = sessionPane.getComponentAt(1);
		assertNotNull(responseComponent);
		assertTrue(responseComponent instanceof JLabel);
		assertEquals("(No response)", ((JLabel) responseComponent).getText());
	}

	@Test
	public void missingRowRendersPlaceholderForAllPanes() throws Exception {
		mainPanel = newMainPanelWithSession("user1");
		CenterPanel centerPanel = mainPanel.getCenterPanel();

		// render the missing-row placeholder the same way the render path does
		Method method = CenterPanel.class.getDeclaredMethod("renderMissingRowPlaceholder", boolean.class);
		method.setAccessible(true);
		method.invoke(centerPanel, false);

		Map<String, JTabbedPane> panes = tabbedPanel1Map();
		JTabbedPane originalPane = panes.get("Original");
		assertNotNull(originalPane);
		Object originalRequestComponent = originalPane.getComponentAt(0);
		assertTrue(originalRequestComponent instanceof JLabel);
		assertEquals("(No response)", ((JLabel) originalRequestComponent).getText());
		Object originalResponseComponent = originalPane.getComponentAt(1);
		assertTrue(originalResponseComponent instanceof JLabel);
		assertEquals("(No response)", ((JLabel) originalResponseComponent).getText());
		JTabbedPane sessionPane = panes.get("user1");
		assertNotNull(sessionPane);
		assertEquals("(No response)", ((JLabel) sessionPane.getComponentAt(0)).getText());
		assertEquals("(No response)", ((JLabel) sessionPane.getComponentAt(1)).getText());
	}

	@Test
	public void searchInResponseFindsMatchWhenEarlierSessionHasNoResponse() throws Exception {
		config.addSession(makeSession("first"));
		config.addSession(makeSession("second"));
		mainPanel = new MainPanel();
		CenterPanel centerPanel = mainPanel.getCenterPanel();
		JTable table = (JTable) getField(centerPanel, "table");
		var filterText = (com.protect7.authanalyzer.gui.util.PlaceholderTextField) getField(centerPanel, "filterText");
		var searchInResponse = (javax.swing.JCheckBox) getField(centerPanel, "searchInResponse");
		searchInResponse.setSelected(true);
		filterText.setText("needle-in-second");

		OriginalRequestResponse original = makeOriginal(7);
		config.getTableModel().addNewRequestResponse(original);
		// First session has a filtered entry with no message; second has a match.
		config.getSessions().get(0).putRequestResponse(7,
				new com.protect7.authanalyzer.entities.AnalyzerRequestResponse(null,
						com.protect7.authanalyzer.util.BypassConstants.NA, "Filtered", -1, -1));
		burp.api.montoya.http.HttpService service = burp.api.montoya.http.HttpService.httpService("example.com", 80,
				false);
		HttpRequest request = HttpRequest.httpRequest(service,
				burp.api.montoya.core.ByteArray.byteArray("GET /path HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\nneedle-in-second");
		config.getSessions().get(1).putRequestResponse(7,
				new com.protect7.authanalyzer.entities.AnalyzerRequestResponse(
						burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, response),
						com.protect7.authanalyzer.util.BypassConstants.DIFFERENT, null, 200, 16));
		config.getTableModel().fireTableDataChanged();
		pumpEdt();

		assertEquals(1, table.getRowCount());
	}

	private static int findColumnByHeader(JTable table, String header) {
		for (int i = 0; i < table.getColumnModel().getColumnCount(); i++) {
			Object value = table.getColumnModel().getColumn(i).getHeaderValue();
			if (value != null && value.toString().equals(header)) {
				return i;
			}
		}
		return -1;
	}

	private static RequestResponsePanel tabbedPanel(CenterPanel centerPanel, String fieldName) throws Exception {
		return (RequestResponsePanel) getField(centerPanel, fieldName);
	}

	private static List<String> visibleTitles(RequestResponsePanel pane) {
		List<String> titles = new ArrayList<>();
		for (int i = 0; i < pane.getTabCount(); i++) {
			titles.add(pane.getTitleAt(i));
		}
		return titles;
	}

	private static void pumpEdt() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	@Test
	public void disablingSessionKeepsAutoTabButHidesColumn() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			SwingUtilities.invokeAndWait(() -> {
			});
			SwingUtilities.invokeAndWait(() -> {
			});

			registry.setEnabled("bob", false);
			SwingUtilities.invokeAndWait(() -> {
			});
			SwingUtilities.invokeAndWait(() -> {
			});

			// the auto tab for the disabled session is kept
			assertTrue(mainPanel.getConfigurationPanel().getAutoSessionNames().contains("bob"));

			CenterPanel centerPanel = mainPanel.getCenterPanel();
			JTable table = (JTable) getField(centerPanel, "table");
			int bobCol = findColumnByHeader(table, "bob");
			assertTrue(bobCol != -1);

			// the disabled session's column is hidden, the enabled one (baseline) is hidden
			// too
			assertEquals(0, table.getColumnModel().getColumn(bobCol).getMaxWidth());

			// re-enabling shows the column again
			registry.setEnabled("bob", true);
			SwingUtilities.invokeAndWait(() -> {
			});
			SwingUtilities.invokeAndWait(() -> {
			});
			int bobColAfter = findColumnByHeader(table, "bob");
			assertTrue(table.getColumnModel().getColumn(bobColAfter).getMaxWidth() > 0);
		} finally {
			SessionRegistry.getInstance().clear();
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void baselineSessionColumnIsHiddenKeepingAutoTabs() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			SwingUtilities.invokeAndWait(() -> {
			});
			SwingUtilities.invokeAndWait(() -> {
			});

			// auto tabs kept for both sessions
			assertTrue(mainPanel.getConfigurationPanel().getAutoSessionNames().contains("alice"));
			assertTrue(mainPanel.getConfigurationPanel().getAutoSessionNames().contains("bob"));

			CenterPanel centerPanel = mainPanel.getCenterPanel();
			JTable table = (JTable) getField(centerPanel, "table");

			int aliceCol = findColumnByHeader(table, "alice");
			int bobCol = findColumnByHeader(table, "bob");
			assertTrue(aliceCol != -1);
			assertTrue(bobCol != -1);

			// default baseline is the first session seen
			assertEquals(0, table.getColumnModel().getColumn(aliceCol).getMaxWidth());
			assertTrue(table.getColumnModel().getColumn(bobCol).getMaxWidth() > 0);

			// switching the baseline hides the other column
			registry.setBaselineUsername("bob");
			SwingUtilities.invokeAndWait(() -> {
			});
			SwingUtilities.invokeAndWait(() -> {
			});

			assertTrue(table.getColumnModel().getColumn(findColumnByHeader(table, "alice")).getMaxWidth() > 0);
			assertEquals(0, table.getColumnModel().getColumn(findColumnByHeader(table, "bob")).getMaxWidth());
		} finally {
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void baselineTabHiddenInBothPanesKeepingOriginal() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			pumpEdt();

			CenterPanel centerPanel = mainPanel.getCenterPanel();
			centerPanel.initCenterPanel();

			// default baseline is the first session seen (alice): hidden in both
			// panes, Original and bob remain
			assertEquals(List.of("Original", "unauth", "invalid", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			// the baseline pane is retained in the map, only its tab is hidden
			assertTrue(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).containsKey("alice"));
			assertTrue(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel2")).containsKey("alice"));
		} finally {
			SessionRegistry.getInstance().clear();
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void baselineTabVisibilityFollowsBaselineChanges() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now()),
							new AuthMaterial("carol", "token-carol", null, null, java.time.Instant.now())));
			pumpEdt();

			CenterPanel centerPanel = mainPanel.getCenterPanel();
			centerPanel.initCenterPanel();
			assertEquals(List.of("Original", "unauth", "invalid", "bob", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "bob", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));

			// selecting a non-baseline tab is preserved when an unrelated session
			// becomes the baseline
			RequestResponsePanel firstPane = tabbedPanel(centerPanel, "tabbedPanel1");
			RequestResponsePanel secondPane = tabbedPanel(centerPanel, "tabbedPanel2");
			SwingUtilities.invokeAndWait(() -> {
				firstPane.setSelectedIndex(firstPane.indexOfTab("bob"));
				secondPane.setSelectedIndex(secondPane.indexOfTab("bob"));
			});
			registry.setBaselineUsername("carol");
			pumpEdt();
			assertEquals(List.of("Original", "unauth", "invalid", "alice", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "alice", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			assertEquals("bob", tabbedPanel(centerPanel, "tabbedPanel1").getSelectedSession());
			assertEquals("bob", tabbedPanel(centerPanel, "tabbedPanel2").getSelectedSession());

			// when the selected tab becomes the baseline it falls back to Original
			registry.setBaselineUsername("bob");
			pumpEdt();
			assertEquals(List.of("Original", "unauth", "invalid", "alice", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "alice", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			assertEquals("Original", tabbedPanel(centerPanel, "tabbedPanel1").getSelectedSession());
			assertEquals("Original", tabbedPanel(centerPanel, "tabbedPanel2").getSelectedSession());

			// clearing the registry drops the discovered sessions from the config,
			// so their compare panes are pruned too
			registry.clear();
			pumpEdt();
			assertEquals(List.of("Original", "unauth", "invalid"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
		} finally {
			SessionRegistry.getInstance().clear();
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void newSessionAppearsInBothComparePanesWithoutReinit() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			pumpEdt();
			CenterPanel centerPanel = mainPanel.getCenterPanel();
			centerPanel.initCenterPanel();
			assertEquals(List.of("Original", "unauth", "invalid", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			Object bobPane = sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).get("bob");

			// A new user arrives while running: no manual initCenterPanel().
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now()),
							new AuthMaterial("carol", "token-carol", null, null, java.time.Instant.now())));
			pumpEdt();

			assertEquals(List.of("Original", "unauth", "invalid", "bob", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "bob", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			assertSame(bobPane, sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).get("bob"));

			// A duplicate notification adds no duplicate tab.
			registry.updateMaterial(new AuthMaterial("carol", "token-carol", null, null, java.time.Instant.now()));
			pumpEdt();
			assertEquals(List.of("Original", "unauth", "invalid", "bob", "carol"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));

			// Clearing the registry prunes the discovered sessions' panes.
			registry.clear();
			pumpEdt();
			assertEquals(List.of("Original", "unauth", "invalid"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			assertFalse(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).containsKey("carol"));
			assertFalse(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel2")).containsKey("bob"));
		} finally {
			SessionRegistry.getInstance().clear();
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void newBaselineSessionIsRetainedButHiddenInBothComparePanes() throws Exception {
		mainPanel = new MainPanel();
		try {
			SessionRegistry registry = SessionRegistry.getInstance();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now())));
			pumpEdt();
			CenterPanel centerPanel = mainPanel.getCenterPanel();
			centerPanel.initCenterPanel();

			registry.setBaselineUsername("alice");
			pumpEdt();
			registry.replaceAll(
					java.util.List.of(new AuthMaterial("alice", "token-alice", null, null, java.time.Instant.now()),
							new AuthMaterial("bob", "token-bob", null, null, java.time.Instant.now())));
			pumpEdt();

			// bob is discovered live; alice is the baseline, so only bob is visible
			// beyond the shared tabs, but both panes retain the baseline pane.
			assertEquals(List.of("Original", "unauth", "invalid", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel1")));
			assertEquals(List.of("Original", "unauth", "invalid", "bob"),
					visibleTitles(tabbedPanel(centerPanel, "tabbedPanel2")));
			assertTrue(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).containsKey("alice"));
			assertTrue(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel2")).containsKey("alice"));
		} finally {
			SessionRegistry.getInstance().clear();
			mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
	}

	@Test
	public void comparePanesOutOfSyncUntilInitRebuildsStalePanes() throws Exception {
		mainPanel = newMainPanelWithSession("user1");
		pumpEdt();
		CenterPanel centerPanel = mainPanel.getCenterPanel();
		assertFalse(centerPanel.comparePanesOutOfSync());

		config.addSession(makeSession("user2"));
		assertTrue(centerPanel.comparePanesOutOfSync());

		centerPanel.initCenterPanel();
		assertFalse(centerPanel.comparePanesOutOfSync());
		assertTrue(sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).containsKey("user2"));

		config.getSessions().removeIf(session -> session.getName().equals("user2"));
		centerPanel.initCenterPanel();
		assertFalse(centerPanel.comparePanesOutOfSync());
		java.util.Set<String> expected = new java.util.LinkedHashSet<>();
		expected.add("Original");
		for (Session session : config.getSessions()) {
			expected.add(session.getName());
		}
		assertEquals(expected, sessionTabbedPaneMap(tabbedPanel(centerPanel, "tabbedPanel1")).keySet());
	}

	@Test
	public void disposedMainPanelDoesNotRebuildConfigSessionsOnRegistryChange() throws Exception {
		MainPanel panel = new MainPanel();
		panel.dispose();
		pumpEdt();
		config.clearSessionList();
		// A still-registered panel would schedule refreshAutoTabs() on the EDT
		// here and rebuild CurrentConfig sessions from its auto tabs.
		SessionRegistry.getInstance().updateMaterial(
				new AuthMaterial("alice", LocatedToken.header("Authorization", "alice", true), null, null, null, null));
		pumpEdt();
		assertTrue(config.getSessions().isEmpty());
	}

}
