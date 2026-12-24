package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.TableRowSorter;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;

public class RequestTableModelTest extends AbstractTest {

	private CurrentConfig config;
	private RequestTableModel model;
	private OriginalRequestResponse original;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		model = new RequestTableModel();
		original = buildOriginal(1, "GET", "/path", 200, "body");
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.getRequestFilterList().clear();
	}

	private static Session makeSession(String name) {
		return new Session(name, "", false, "", false, false, null, false, new ArrayList<>(), new ArrayList<>(), null);
	}

	private OriginalRequestResponse buildOriginal(int id, String method, String path, int statusCode, String body) {
		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray((method + " " + path + " HTTP/1.1\r\n\r\n").getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 " + statusCode + " OK\r\n\r\n" + body);
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		return new OriginalRequestResponse(id, message, method, path, "info", statusCode, body.getBytes().length);
	}

	private void addRow() {
		model.addNewRequestResponse(original);
	}

	private void installAnalyzerResponse(Session session, int sessionId, int statusCode, String body,
			BypassConstants status) {
		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray(("GET /path HTTP/1.1\r\n\r\n").getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 " + statusCode + " OK\r\n\r\n" + body);
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		session.putRequestResponse(sessionId,
				new AnalyzerRequestResponse(message, status, "info", statusCode, body.getBytes().length));
	}

	private void installResponse(Session session, BypassConstants status, int statusCode, String body) {
		installAnalyzerResponse(session, original.getId(), statusCode, body, status);
	}

	@Test
	public void nullSafeColumnsWhenResponseMissing() {
		config.addSession(makeSession("sess"));
		addRow();

		assertEquals("N/A (—)", model.getValueAt(0, 5));
		assertTrue(model.getOriginalRequestResponseList().size() == 1);
		assertEquals(1, original.getId());
		assertEquals("GET", model.getValueAt(0, 1));
		assertEquals("example.com", model.getValueAt(0, 2));
		assertEquals("/path", model.getValueAt(0, 3));
		assertEquals(200, model.getValueAt(0, 4));
		assertEquals("", model.getValueAt(0, 6));
	}

	@Test
	public void rowRendersWhenSessionMapHasNoEntry() {
		config.addSession(makeSession("sess"));
		original.setComment("info");
		addRow();

		assertEquals(1, model.getRowCount());

		for (int column = 0; column < model.getColumnCount(); column++) {
			model.getValueAt(0, column);
			model.getColumnClass(column);
		}

		assertEquals("N/A (—)", model.getValueAt(0, 5));
		assertEquals("info", model.getValueAt(0, 6));

		assertEquals(Integer.class, model.getColumnClass(0));
		assertEquals(Integer.class, model.getColumnClass(4));
		assertEquals(String.class, model.getColumnClass(5));
		assertEquals(String.class, model.getColumnClass(6));
	}

	@Test
	public void populatedColumnsWhenResponsePresent() {
		Session session = makeSession("sess");
		config.addSession(session);
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.SAME, 200, "body");
		addRow();

		assertEquals("SAME (content)", model.getValueAt(0, 5));
		assertEquals(7, model.getColumnCount());
		assertEquals("sess", model.getColumnName(5));
		assertEquals("Comment", model.getColumnName(6));
	}

	@Test
	public void signalContentWhenBodiesEqual() {
		Session session = makeSession("sess");
		config.addSession(session);
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.SAME, 200, "body");
		addRow();

		assertEquals("SAME (content)", model.getValueAt(0, 5));
	}

	@Test
	public void signalStatusCodeWhenContentDiffersButCodesEqual() {
		Session session = makeSession("sess");
		config.addSession(session);
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.SIMILAR, 200, "different body");
		addRow();

		assertEquals("SIMILAR (200)", model.getValueAt(0, 5));
	}

	@Test
	public void signalLengthWhenOnlyLengthMatches() {
		original = buildOriginal(1, "GET", "/path", 200, "a".repeat(50));
		config.addSession(makeSession("sess"));
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.DIFFERENT, 201, "b".repeat(51));
		addRow();

		assertEquals("DIFFERENT (length)", model.getValueAt(0, 5));
	}

	@Test
	public void signalNoneWhenNothingMatches() {
		original = buildOriginal(1, "GET", "/path", 200, "a".repeat(50));
		config.addSession(makeSession("sess"));
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.DIFFERENT, 201, "b".repeat(10));
		addRow();

		assertEquals("DIFFERENT (none)", model.getValueAt(0, 5));
	}

	@Test
	public void signalLengthRangeIsPercentNotDivisor() {
		config.setDerivationForSimilarStatus(51);
		try {
			original = buildOriginal(1, "GET", "/path", 200, "a".repeat(1000));
			config.addSession(makeSession("sess"));
			Session installed = config.getSessionByName("sess");
			installResponse(installed, BypassConstants.DIFFERENT, 201, "b".repeat(480));
			addRow();

			assertEquals("DIFFERENT (none)", model.getValueAt(0, 5));
		} finally {
			config.setDerivationForSimilarStatus(5);
		}
	}

	@Test
	public void signalNAWhenStatusIsNA() {
		Session session = makeSession("sess");
		config.addSession(session);
		Session installed = config.getSessionByName("sess");
		installResponse(installed, BypassConstants.NA, 200, "body");
		addRow();

		assertEquals("N/A (—)", model.getValueAt(0, 5));
	}

	@Test
	public void outOfBoundsRowReturnsNull() {
		addRow();
		assertNull(model.getValueAt(1, 0));
		assertNull(model.getValueAt(-1, 0));
	}

	@Test
	public void staleColumnIndexesDoNotThrowWhenSessionsShrink() {
		config.addSession(makeSession("one"));
		config.addSession(makeSession("two"));
		addRow();
		assertEquals(String.class, model.getColumnClass(7));
		config.clearSessionList();
		assertEquals(6, model.getColumnCount());
		assertEquals(String.class, model.getColumnClass(6));
		assertEquals(String.class, model.getColumnClass(99));
		assertEquals("", model.getColumnName(6));
		assertNull(model.getValueAt(0, 6));
		assertNull(model.getValueAt(0, 99));
	}

	@Test
	public void deferredInsertAfterDeleteBeforeEdtPumpDoesNotThrowOnEdt() throws Exception {
		OriginalRequestResponse first = buildOriginal(1, "GET", "/first", 200, "one");
		OriginalRequestResponse second = buildOriginal(2, "GET", "/second", 200, "two");
		List<Throwable> edtExceptions = new CopyOnWriteArrayList<>();
		captureEdtExceptions(edtExceptions, () -> {
			JTable table = new JTable(model);
			table.setRowSorter(new TableRowSorter<>(model));
			model.addNewRequestResponse(first);
			model.addNewRequestResponse(second);
			// Removal lands before the deferred rowsInserted events run on the EDT.
			model.deleteRequestResponse(first);
			pumpEdt();
			assertTrue(edtExceptions.isEmpty());
			assertEquals(1, model.getRowCount());
			assertEquals(1, table.getRowCount());
			assertEquals(0, table.convertRowIndexToModel(0));
		});
		assertTrue("EDT threw while applying deferred inserts: " + edtExceptions, edtExceptions.isEmpty());
	}

	@Test
	public void deferredInsertAfterClearBeforeEdtPumpDoesNotThrowOnEdt() throws Exception {
		List<Throwable> edtExceptions = new CopyOnWriteArrayList<>();
		captureEdtExceptions(edtExceptions, () -> {
			JTable table = new JTable(model);
			table.setRowSorter(new TableRowSorter<>(model));
			model.addNewRequestResponse(original);
			model.clearRequestMap();
			pumpEdt();
			assertEquals(0, model.getRowCount());
			assertEquals(0, table.getRowCount());
			model.addNewRequestResponse(buildOriginal(2, "GET", "/after-clear", 200, "two"));
			pumpEdt();
			assertEquals(1, table.getRowCount());
			assertEquals(0, table.convertRowIndexToModel(0));
		});
		assertTrue("EDT threw while applying deferred inserts: " + edtExceptions, edtExceptions.isEmpty());
	}

	@Test
	public void refreshBeforeEdtPumpDoesNotThrowOnEdt() throws Exception {
		List<Throwable> edtExceptions = new CopyOnWriteArrayList<>();
		captureEdtExceptions(edtExceptions, () -> {
			JTable table = new JTable(model);
			table.setRowSorter(new TableRowSorter<>(model));
			// Both notifications are deferred to the EDT; refresh() must queue
			// behind the deferred insert instead of firing concurrently with it.
			model.addNewRequestResponse(original);
			model.refresh();
			pumpEdt();
			assertEquals(1, model.getRowCount());
			assertEquals(1, table.getRowCount());
			assertEquals(0, table.convertRowIndexToModel(0));
		});
		assertTrue("EDT threw while applying refresh: " + edtExceptions, edtExceptions.isEmpty());
	}

	private static void pumpEdt() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	/**
	 * Runs {@code body} with EDT uncaught exceptions captured instead of printed.
	 */
	private static void captureEdtExceptions(List<Throwable> exceptions, RunnableEx body) throws Exception {
		Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
		Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> exceptions.add(throwable));
		try {
			body.run();
		} finally {
			Thread.setDefaultUncaughtExceptionHandler(previous);
		}
	}

	@FunctionalInterface
	private interface RunnableEx {
		void run() throws Exception;
	}
}
