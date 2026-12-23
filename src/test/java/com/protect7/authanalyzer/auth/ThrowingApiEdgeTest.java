package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertThrows;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.logging.Logging;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.After;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

public class ThrowingApiEdgeTest extends AbstractTest {

	private MontoyaApi throwingApi(Class<?> throwingInterface) {
		return (MontoyaApi) Proxy.newProxyInstance(ThrowingApiEdgeTest.class.getClassLoader(),
				new Class<?>[]{MontoyaApi.class}, (proxy, method, args) -> {
					if (throwingInterface == Http.class && method.getName().equals("http")) {
						return Proxy.newProxyInstance(ThrowingApiEdgeTest.class.getClassLoader(),
								new Class<?>[]{Http.class}, (p2, m2, a2) -> {
									throw new RuntimeException("send boom");
								});
					}
					if (throwingInterface == Persistence.class && method.getName().equals("persistence")) {
						throw new RuntimeException("persistence unavailable");
					}
					if (method.getName().equals("logging")) {
						return new StubMontoyaApi().logging();
					}
					throw new UnsupportedOperationException(method.getName());
				});
	}

	@After
	public void resetApi() {
		AuthAnalyzerExtension.api = null;
	}

	@Test
	public void montoyaSenderReturnsNullWhenHttpThrows() {
		MontoyaHttpSender sender = new MontoyaHttpSender(throwingApi(Http.class));
		String json = JythonMessageCodec.requestJson(HttpRequest.httpRequest(
				HttpService.httpService("example.com", 443, true), "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"));
		assertNull(sender.sendRequest(json));
	}

	@Test
	public void montoyaSenderWithNullHookStillSends() {
		StubMontoyaApi api = new StubMontoyaApi();
		HttpRequestResponse queued = null;
		// Queue a response via the stub's sendRequestResponses
		HttpRequest req = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		queued = burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(req,
				burp.api.montoya.http.message.responses.HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		api.sendRequestResponses.add(queued);
		assertTrue(new MontoyaHttpSender(api).sendRequest(JythonMessageCodec.requestJson(req)) != null);
	}

	@Test
	public void affectedToolSettingsLoadDefaultsWhenApiIsNull() {
		AuthAnalyzerExtension.api = null;
		List<ToolType> enabled = new ArrayList<>(AffectedToolSettings.load());
		assertTrue(enabled.contains(ToolType.REPEATER));
		assertFalse(enabled.contains(ToolType.PROXY));
	}

	@Test
	public void affectedToolSettingsLoadDefaultsWhenPersistenceThrows() {
		AuthAnalyzerExtension.api = throwingApi(Persistence.class);
		assertTrue(AffectedToolSettings.load().contains(ToolType.REPEATER));
	}

	@Test
	public void affectedToolSettingsSetEnabledSwallowsPersistenceFailure() {
		AuthAnalyzerExtension.api = throwingApi(Persistence.class);
		AffectedToolSettings.setEnabled(ToolType.SCANNER, true); // must not throw
		assertTrue(AffectedToolSettings.isEnabled(ToolType.SCANNER));
	}

	@Test
	public void affectedToolSettingsSetEnabledRejectsNull() {
		assertThrows(IllegalArgumentException.class, () -> AffectedToolSettings.setEnabled(null, true));
	}

	@Test
	public void montoyaSenderReturnsNullWhenSendRequestReturnsNull() {
		MontoyaApi nullReturningApi = (MontoyaApi) Proxy.newProxyInstance(ThrowingApiEdgeTest.class.getClassLoader(),
				new Class<?>[]{MontoyaApi.class}, (proxy, method, args) -> {
					if (method.getName().equals("http")) {
						return Proxy.newProxyInstance(ThrowingApiEdgeTest.class.getClassLoader(),
								new Class<?>[]{Http.class}, (p2, m2, a2) -> {
									if (m2.getName().equals("sendRequest")) {
										return null;
									}
									throw new UnsupportedOperationException(m2.getName());
								});
					}
					throw new UnsupportedOperationException(method.getName());
				});
		String json = JythonMessageCodec.requestJson(HttpRequest.httpRequest(
				HttpService.httpService("example.com", 443, true), "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"));
		assertNull(new MontoyaHttpSender(nullReturningApi).sendRequest(json));
	}
}
