package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

public class MontoyaHttpSenderTest extends AbstractTest {

	private static HttpRequestResponse queuedResponse() {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service, "GET /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"));
	}

	@Test
	public void sendsAndInvokesRecordingHookWithFullExchange() {
		StubMontoyaApi api = new StubMontoyaApi();
		api.sendRequestResponses.add(queuedResponse());
		List<HttpRequestResponse> recorded = new ArrayList<>();
		MontoyaHttpSender sender = new MontoyaHttpSender(api, recorded::add);

		String json = JythonMessageCodec
				.requestJson(HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
						"POST /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n"));
		String result = sender.sendRequest(json);

		assertNotNull(result);
		assertEquals(1, recorded.size());
		assertEquals(200, recorded.get(0).response().statusCode());
	}

	@Test
	public void recordingHookFailureDoesNotBreakSend() {
		StubMontoyaApi api = new StubMontoyaApi();
		api.sendRequestResponses.add(queuedResponse());
		MontoyaHttpSender sender = new MontoyaHttpSender(api, sent -> {
			throw new RuntimeException("boom");
		});
		String result = sender.sendRequest(JythonMessageCodec
				.requestJson(HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
						"GET /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n")));
		assertNotNull(result);
	}

	@Test
	public void returnsNullWhenNoResponseQueued() {
		StubMontoyaApi api = new StubMontoyaApi();
		MontoyaHttpSender sender = new MontoyaHttpSender(api);
		assertTrue(sender.sendRequest("not-json") == null);
	}

	@Test
	public void returnsNullForNullApiAndMissingResponse() {
		MontoyaHttpSender nullApi = new MontoyaHttpSender(null);
		assertTrue(nullApi.sendRequest("{}") == null);
		StubMontoyaApi api = new StubMontoyaApi();
		MontoyaHttpSender sender = new MontoyaHttpSender(api);
		String result = sender.sendRequest(JythonMessageCodec
				.requestJson(HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
						"GET /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n")));
		assertTrue(result == null);
	}
}
