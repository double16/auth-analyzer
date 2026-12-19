package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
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

	private static int findColumnByHeader(JTable table, String header) {
		for (int i = 0; i < table.getColumnModel().getColumnCount(); i++) {
			Object value = table.getColumnModel().getColumn(i).getHeaderValue();
			if (value != null && value.toString().equals(header)) {
				return i;
			}
		}
		return -1;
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

}
