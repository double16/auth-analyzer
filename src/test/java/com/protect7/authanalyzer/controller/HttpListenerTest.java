package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class HttpListenerTest extends AbstractTest {

	private SessionRegistry registry;
	private HttpListener listener;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		registry = SessionRegistry.getInstance();
		registry.clear();
		listener = new HttpListener();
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

	private static HttpRequest requestWithAuth(String rawAuthHeader) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		return HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\n" + rawAuthHeader + "\r\n\r\n");
	}

	private static ToolSource toolSource(ToolType type) {
		return (ToolSource) Proxy.newProxyInstance(HttpListenerTest.class.getClassLoader(),
				new Class<?>[]{ToolSource.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "toolType" :
							return type;
						case "isFromTool" :
							for (Object arg : (ToolType[]) args[0]) {
								if (arg == type) {
									return true;
								}
							}
							return false;
						case "toString" :
							return "ToolSource[" + type + "]";
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
	}

	private static HttpResponseReceived proxyResponse(HttpRequest request, String rawResponse, ToolType toolType) {
		HttpResponse realResponse = HttpResponse.httpResponse(rawResponse);
		ToolSource toolSource = toolSource(toolType);
		return (HttpResponseReceived) Proxy.newProxyInstance(HttpListenerTest.class.getClassLoader(),
				new Class<?>[]{HttpResponseReceived.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "initiatingRequest" :
							return request;
						case "toolSource" :
							return toolSource;
						case "messageId" :
							return 1;
						case "annotations" :
							return null;
						default :
							try {
								return realResponse.getClass().getMethod(method.getName(), method.getParameterTypes())
										.invoke(realResponse, args);
							} catch (java.lang.reflect.InvocationTargetException e) {
								throw e.getCause();
							}
					}
				});
	}

	@Test
	public void proxyTrafficIsAddedToRegistry() {
		String token = jwt("{\"username\":\"alice\"}");
		HttpRequest request = requestWithAuth("Authorization: Bearer " + token);
		HttpResponseReceived response = proxyResponse(request,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}", ToolType.PROXY);

		listener.handleHttpResponseReceived(response);

		assertTrue(registry.get("alice").isPresent());
		assertEquals(token, registry.get("alice").get().getAuthToken());
	}

	@Test
	public void nonProxyTrafficIsNotExtracted() {
		String token = jwt("{\"username\":\"alice\"}");
		HttpRequest request = requestWithAuth("Authorization: Bearer " + token);
		HttpResponseReceived response = proxyResponse(request,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}", ToolType.REPEATER);

		listener.handleHttpResponseReceived(response);

		assertFalse(registry.get("alice").isPresent());
	}

	@Test
	public void nullResponseIsTolerated() {
		listener.handleHttpResponseReceived(null); // must not throw
		assertTrue(registry.getSessions().isEmpty());
	}
}
