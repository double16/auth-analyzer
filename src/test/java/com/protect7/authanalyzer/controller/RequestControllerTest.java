package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.gui.entity.StatusPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class RequestControllerTest extends AbstractTest {

	private CurrentConfig config;
	private StubMontoyaApi api;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setTableModel(new RequestTableModel());
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.setTableModel(null);
	}

	private static Session makeSession(String name) {
		return new Session(name, "Authorization: Bearer X", false, "", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), new StatusPanel());
	}

	private static HttpRequestResponse messageWith(String token) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token + "\r\n\r\n");
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nOK");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static List<AnalyzerRequestResponse> resultsFor(Session session) {
		return new ArrayList<>(session.getRequestResponseMap().values());
	}

	@Test
	public void disabledSessionMakesNoRequest() {
		Session session = makeSession("bob");
		session.setDisabled(true);
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		// the stub response was never consumed: no request was sent
		assertEquals(1, api.sendRequestResponses.size());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertEquals(BypassConstants.NA, results.get(0).status());
		assertEquals("Session disabled.", results.get(0).infoText());
	}

	@Test
	public void enabledSessionMakesRequest() {
		Session session = makeSession("carol");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		// the stub response was consumed: a request was sent
		assertTrue(api.sendRequestResponses.isEmpty());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertNotEquals("Session disabled.", results.get(0).infoText());
		assertEquals(BypassConstants.SAME, results.get(0).status());
	}
}
