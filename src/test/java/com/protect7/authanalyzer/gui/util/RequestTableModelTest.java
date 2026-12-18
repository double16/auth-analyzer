package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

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
		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		original = new OriginalRequestResponse(1, message, "GET", "/path", "info", 200, 100);
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.getRequestFilterList().clear();
	}

	private static Session makeSession(String name) {
		return new Session(name, "", false, "", false, false, null, false, new ArrayList<>(), new ArrayList<>(), null);
	}

	private void addRow() {
		model.addNewRequestResponse(original);
	}

	@Test
	public void nullSafeColumnsWhenResponseMissing() {
		config.addSession(makeSession("sess"));
		addRow();

		assertNull(model.getValueAt(0, 5));
		assertNull(model.getValueAt(0, 7));
		assertNull(model.getValueAt(0, 8));
		assertNull(model.getValueAt(0, 9));
		assertTrue(model.getOriginalRequestResponseList().size() == 1);
		assertEquals(1, original.getId());
		assertEquals("GET", model.getValueAt(0, 1));
		assertEquals("example.com", model.getValueAt(0, 2));
		assertEquals("/path", model.getValueAt(0, 3));
		assertEquals(200, model.getValueAt(0, 4));
		assertEquals(100, model.getValueAt(0, 6));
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

		assertNull(model.getValueAt(0, 5));
		assertNull(model.getValueAt(0, 7));
		assertNull(model.getValueAt(0, 8));
		assertNull(model.getValueAt(0, 9));
		assertEquals("info", model.getValueAt(0, 10));

		assertEquals(Integer.class, model.getColumnClass(5));
		assertEquals(Integer.class, model.getColumnClass(7));
		assertEquals(Integer.class, model.getColumnClass(8));
		assertEquals(BypassConstants.class, model.getColumnClass(9));
		assertEquals(String.class, model.getColumnClass(10));
	}

	@Test
	public void populatedColumnsWhenResponsePresent() {
		Session session = makeSession("sess");
		config.addSession(session);
		Session installed = config.getSessionByName("sess");
		HttpRequestResponse message = original.getRequestResponse();
		installed.putRequestResponse(1, new AnalyzerRequestResponse(message, BypassConstants.NA, "info", 200, 120));
		addRow();

		assertEquals(200, model.getValueAt(0, 5));
		assertEquals(120, model.getValueAt(0, 7));
		assertEquals(-20, model.getValueAt(0, 8));
		assertEquals(BypassConstants.NA, model.getValueAt(0, 9));
	}

	@Test
	public void outOfBoundsRowReturnsNull() {
		addRow();
		assertNull(model.getValueAt(1, 0));
		assertNull(model.getValueAt(-1, 0));
	}
}
