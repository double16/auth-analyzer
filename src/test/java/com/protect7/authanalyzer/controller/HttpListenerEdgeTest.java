package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.MessageToBeSentAction;
import burp.api.montoya.proxy.http.InterceptedRequest;
import com.protect7.authanalyzer.auth.AffectedToolSettings;
import com.protect7.authanalyzer.auth.AuthFlowProvider;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.AuthMaterialConfig;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.filter.RequestFilter;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.CurrentConfig;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.protect7.authanalyzer.util.Setting;

public class HttpListenerEdgeTest extends AbstractTest {

	private SessionRegistry registry;
	private StubMontoyaApi api;
	private HttpListener listener;
	private CurrentConfig config;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		registry = SessionRegistry.getInstance();
		registry.clear();
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(new RequestTableModel());
		config.setRunning(false);
		listener = new HttpListener();
	}

	@After
	public void tearDown() {
		config.setRunning(false);
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(null);
		registry.clear();
		AffectedToolSettings.setEnabled(ToolType.PROXY, false);
		AffectedToolSettings.setEnabled(ToolType.REPEATER, true);
	}

	private static ToolSource toolSource(ToolType type) {
		if (type == null) {
			return null;
		}
		return (ToolSource) Proxy.newProxyInstance(HttpListenerEdgeTest.class.getClassLoader(),
				new Class<?>[]{ToolSource.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "toolType" :
							return type;
						case "isFromTool" :
							return args != null && args[0] instanceof ToolType[]
									&& List.of((ToolType[]) args[0]).contains(type);
						case "toString" :
							return "ToolSource[" + type + "]";
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
	}

	private static <T> T delegating(Class<T> iface, Object delegate, ToolSource source) {
		InvocationHandler handler = (proxy, method, args) -> {
			if (method.getName().equals("toolSource")) {
				return source;
			}
			if (method.getName().equals("annotations")) {
				return null;
			}
			try {
				java.lang.reflect.Method delegateMethod = delegate.getClass().getMethod(method.getName(),
						method.getParameterTypes());
				delegateMethod.setAccessible(true);
				return delegateMethod.invoke(delegate, args);
			} catch (java.lang.reflect.InvocationTargetException e) {
				throw e.getCause();
			}
		};
		return iface.cast(
				Proxy.newProxyInstance(HttpListenerEdgeTest.class.getClassLoader(), new Class<?>[]{iface}, handler));
	}

	private static HttpRequest rawRequest(String line, String headers) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				line + "\r\nHost: example.com\r\n" + headers + "\r\n\r\n");
	}

	private static HttpRequestResponse queuedResponse(HttpRequest request) {
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
	}

	@Test
	public void requestToBeSentWithNullToolSourcePassesThrough() {
		HttpRequestToBeSent request = delegating(HttpRequestToBeSent.class, rawRequest("GET /x HTTP/1.1", ""), null);
		assertSame(request, listener.handleHttpRequestToBeSent(request).request());
	}

	@Test
	public void requestToBeSentFromProxyIsNotRewrittenWhenProxyDisabled() {
		// Seed material that would rewrite a matching request, so the gate (not
		// the absence of material) is what keeps the proxy request untouched.
		AffectedToolSettings.setEnabled(ToolType.PROXY, false);
		AuthMaterial alice = new AuthMaterial("alice", LocatedToken.header("Authorization", "fresh", true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null);
		registry.updateMaterial(alice);
		HttpRequestToBeSent request = delegating(HttpRequestToBeSent.class,
				rawRequest("GET /x HTTP/1.1", "Authorization: Bearer stale\r\nCookie: refreshToken=r1"),
				toolSource(ToolType.PROXY));
		HttpRequest result = listener.handleHttpRequestToBeSent(request).request();
		assertSame(request, result);
		assertEquals("Bearer stale", result.headerValue("Authorization"));
		assertEquals("refreshToken=r1", result.headerValue("Cookie"));
	}

	@Test
	public void requestToBeSentFromRepeaterIsRewrittenFromRegistry() {
		AuthMaterial alice = new AuthMaterial("alice", LocatedToken.header("Authorization", "fresh", true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null);
		registry.updateMaterial(alice);
		HttpRequestToBeSent request = delegating(HttpRequestToBeSent.class,
				rawRequest("GET /x HTTP/1.1", "Authorization: Bearer stale\r\nCookie: refreshToken=r1"),
				toolSource(ToolType.REPEATER));
		HttpRequest rewritten = listener.handleHttpRequestToBeSent(request).request();
		assertEquals("Bearer fresh", rewritten.headerValue("Authorization"));
	}

	@Test
	public void requestToBeSentFromDisabledToolPassesThrough() {
		HttpRequestToBeSent request = delegating(HttpRequestToBeSent.class, rawRequest("GET /x HTTP/1.1", ""),
				toolSource(ToolType.SCANNER));
		assertSame(request, listener.handleHttpRequestToBeSent(request).request());
	}

	@Test
	public void responseWithNullToolSourceReturnsOriginal() {
		HttpRequest request = rawRequest("GET /x HTTP/1.1", "");
		HttpResponseReceived response = delegating(HttpResponseReceived.class,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"), null);
		// initiatingRequest is delegated to the HttpResponse impl which does not have
		// it; use a dedicated proxy
		HttpResponseReceived wrapped = (HttpResponseReceived) Proxy.newProxyInstance(
				HttpListenerEdgeTest.class.getClassLoader(), new Class<?>[]{HttpResponseReceived.class},
				(proxy, method, args) -> {
					if (method.getName().equals("initiatingRequest")) {
						return request;
					}
					if (method.getName().equals("toolSource")) {
						return null;
					}
					if (method.getName().equals("annotations")) {
						return null;
					}
					try {
						return HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}").getClass()
								.getMethod(method.getName(), method.getParameterTypes())
								.invoke(HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"), args);
					} catch (Exception e) {
						throw new RuntimeException(e);
					}
				});
		assertEquals(200, listener.handleHttpResponseReceived(wrapped).response().statusCode());
		assertTrue(registry.getSessions().isEmpty());
	}

	private static AuthFlowProvider refreshableProvider(AuthMaterial old) {
		return new AuthFlowProvider() {
			@Override
			public String name() {
				return "stub";
			}

			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}

			@Override
			public List<String> csrfNameFragments() {
				return List.of("CSRF");
			}

			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.of(old);
			}

			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				return Optional.of("old-refresh");
			}

			@Override
			public boolean supportsRefresh() {
				return true;
			}

			@Override
			public boolean isUnauthorized(HttpRequestResponse message) {
				return true;
			}

			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
						LocatedToken.cookie("refreshToken", "new-refresh"), null, null, null));
			}

			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.empty();
			}
		};
	}

	private static HttpResponseReceived unauthorizedResponse(HttpRequest request, ToolType toolType) {
		return (HttpResponseReceived) Proxy.newProxyInstance(HttpListenerEdgeTest.class.getClassLoader(),
				new Class<?>[]{HttpResponseReceived.class}, (proxy, method, args) -> {
					if (method.getName().equals("initiatingRequest")) {
						return request;
					}
					if (method.getName().equals("toolSource")) {
						return toolSource(toolType);
					}
					if (method.getName().equals("annotations")) {
						return null;
					}
					HttpResponse delegate = HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n");
					try {
						return delegate.getClass().getMethod(method.getName(), method.getParameterTypes())
								.invoke(delegate, args);
					} catch (java.lang.reflect.InvocationTargetException e) {
						throw e.getCause();
					}
				});
	}

	@Test
	public void proxyUnauthorizedResponseIsNotRefreshedWhenProxyDisabled() {
		AffectedToolSettings.setEnabled(ToolType.PROXY, false);
		AuthMaterial old = new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null);
		registry.updateMaterial(old);
		registry.setProvider(refreshableProvider(old));
		HttpRequest request = rawRequest("GET /protected HTTP/1.1",
				"Authorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh");
		api.sendRequestResponses.add(queuedResponse(request));
		HttpResponseReceived response = unauthorizedResponse(request, ToolType.PROXY);
		assertEquals(401, listener.handleHttpResponseReceived(response).response().statusCode());
		assertEquals(1, api.sendRequestResponses.size());
		assertEquals("old-auth", registry.get("alice").get().getAuthToken());
	}

	@Test
	public void proxyUnauthorizedResponseIsRefreshedAndRetriedWhenProxyEnabled() {
		AffectedToolSettings.setEnabled(ToolType.PROXY, true);
		AuthMaterial old = new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null);
		registry.updateMaterial(old);
		registry.setProvider(refreshableProvider(old));
		HttpRequest request = rawRequest("GET /protected HTTP/1.1",
				"Authorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh");
		api.sendRequestResponses.add(queuedResponse(request));
		HttpResponseReceived response = unauthorizedResponse(request, ToolType.PROXY);
		assertEquals(200, listener.handleHttpResponseReceived(response).response().statusCode());
		assertTrue(api.sendRequestResponses.isEmpty());
	}

	@Test
	public void unauthorizedResponseIsRefreshedAndRetriedThroughApi() {
		AuthMaterial old = new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null);
		registry.updateMaterial(old);
		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "stub";
			}
			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}
			@Override
			public List<String> csrfNameFragments() {
				return List.of("CSRF");
			}
			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.of(old);
			}
			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				return Optional.of("old-refresh");
			}
			@Override
			public boolean supportsRefresh() {
				return true;
			}
			@Override
			public boolean isUnauthorized(HttpRequestResponse message) {
				return true;
			}
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
						LocatedToken.cookie("refreshToken", "new-refresh"), null, null, null));
			}
			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.empty();
			}
		});
		HttpRequest request = rawRequest("GET /protected HTTP/1.1",
				"Authorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh");
		api.sendRequestResponses.add(queuedResponse(request));
		HttpResponseReceived response = (HttpResponseReceived) Proxy.newProxyInstance(
				HttpListenerEdgeTest.class.getClassLoader(), new Class<?>[]{HttpResponseReceived.class},
				(proxy, method, args) -> {
					if (method.getName().equals("initiatingRequest")) {
						return request;
					}
					if (method.getName().equals("toolSource")) {
						return toolSource(ToolType.REPEATER);
					}
					if (method.getName().equals("annotations")) {
						return null;
					}
					HttpResponse delegate = HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n");
					try {
						return delegate.getClass().getMethod(method.getName(), method.getParameterTypes())
								.invoke(delegate, args);
					} catch (java.lang.reflect.InvocationTargetException e) {
						throw e.getCause();
					}
				});
		assertEquals(200, listener.handleHttpResponseReceived(response).response().statusCode());
	}

	@Test
	public void runningResponseIsAnalyzedAsynchronously() throws Exception {
		config.setRunning(true);
		try {
			HttpRequest request = rawRequest("GET /x HTTP/1.1", "");
			HttpResponseReceived response = (HttpResponseReceived) Proxy.newProxyInstance(
					HttpListenerEdgeTest.class.getClassLoader(), new Class<?>[]{HttpResponseReceived.class},
					(proxy, method, args) -> {
						if (method.getName().equals("initiatingRequest")) {
							return request;
						}
						if (method.getName().equals("toolSource")) {
							return toolSource(ToolType.REPEATER);
						}
						if (method.getName().equals("annotations")) {
							return null;
						}
						HttpResponse delegate = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}");
						try {
							return delegate.getClass().getMethod(method.getName(), method.getParameterTypes())
									.invoke(delegate, args);
						} catch (java.lang.reflect.InvocationTargetException e) {
							throw e.getCause();
						}
					});
			listener.handleHttpResponseReceived(response);
			long deadline = System.currentTimeMillis() + 5000;
			while (config.getTableModel().getOriginalRequestResponseList().isEmpty()
					&& System.currentTimeMillis() < deadline) {
				TimeUnit.MILLISECONDS.sleep(25);
			}
			assertFalse(config.getTableModel().getOriginalRequestResponseList().isEmpty());
		} finally {
			config.setRunning(false);
		}
	}

	@Test
	public void handleRequestReceivedPassesThrough() {
		InterceptedRequest request = delegating(InterceptedRequest.class, rawRequest("GET /x HTTP/1.1", ""), null);
		assertSame(request, listener.handleRequestReceived(request).request());
	}

	@Test
	public void proxyRequestToBeSentDropsOriginalWhenRunningAndUnfiltered() throws Exception {
		config.setRunning(true);
		config.setDropOriginal(true);
		try {
			InterceptedRequest request = delegating(InterceptedRequest.class, rawRequest("GET /x HTTP/1.1", ""), null);
			assertEquals(MessageToBeSentAction.DROP, listener.handleRequestToBeSent(request).action());
			long deadline = System.currentTimeMillis() + 5000;
			while (config.getTableModel().getOriginalRequestResponseList().isEmpty()
					&& System.currentTimeMillis() < deadline) {
				TimeUnit.MILLISECONDS.sleep(25);
			}
			assertFalse(config.getTableModel().getOriginalRequestResponseList().isEmpty());
		} finally {
			config.setRunning(false);
		}
	}

	@Test
	public void proxyRequestToBeSentContinuesWhenFilteredOrNotRunning() {
		InterceptedRequest request = delegating(InterceptedRequest.class, rawRequest("GET /x HTTP/1.1", ""), null);
		assertEquals(MessageToBeSentAction.CONTINUE, listener.handleRequestToBeSent(request).action());
		config.setRunning(true);
		config.setDropOriginal(true);
		try {
			config.addRequestFilter(new RequestFilter(99, "test") {
				@Override
				public boolean filterRequest(ToolType toolType, HttpRequest request, HttpResponse response) {
					return true;
				}
				@Override
				public boolean hasStringLiterals() {
					return false;
				}
			});
			assertEquals(MessageToBeSentAction.CONTINUE, listener.handleRequestToBeSent(request).action());
		} finally {
			config.setRunning(false);
		}
	}
	@Test
	public void proxyRequestToBeSentForwardsSameRequestWhenStopped() {
		config.setRunning(false);
		InterceptedRequest request = delegating(InterceptedRequest.class, rawRequest("GET /x HTTP/1.1", ""), null);
		var action = listener.handleRequestToBeSent(request);
		assertEquals(MessageToBeSentAction.CONTINUE, action.action());
		assertSame(request, action.request());
	}

	private static String jwtAt(long exp) {
		var b64 = Base64.getUrlEncoder().withoutPadding();
		return b64.encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
				+ b64.encodeToString(("{\"username\":\"alice\",\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8))
				+ "." + b64.encodeToString("sig".getBytes(StandardCharsets.UTF_8));
	}

	private static class ProactiveProvider implements AuthFlowProvider {
		final AtomicInteger refreshCalls = new AtomicInteger();
		final AuthMaterial refreshed;

		ProactiveProvider(AuthMaterial refreshed) {
			this.refreshed = refreshed;
		}

		@Override
		public String name() {
			return "stub";
		}

		@Override
		public AuthMaterialConfig config() {
			return AuthMaterialConfig.defaults();
		}

		@Override
		public List<String> csrfNameFragments() {
			return List.of("CSRF");
		}

		@Override
		public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
			return Optional.empty();
		}

		@Override
		public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
			return Optional.of("old-refresh");
		}

		@Override
		public boolean supportsRefresh() {
			return true;
		}

		@Override
		public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
			refreshCalls.incrementAndGet();
			return Optional.of(refreshed);
		}

		@Override
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh");
		}
	}

	private HttpRequestToBeSent expiringRepeaterRequest(String expiring) {
		return delegating(HttpRequestToBeSent.class,
				rawRequest("GET /x HTTP/1.1",
						"Authorization: Bearer " + expiring + "\r\nCookie: refreshToken=old-refresh"),
				toolSource(ToolType.REPEATER));
	}

	@Test
	public void repeaterRequestRefreshesExpiringJwtBeforeRewrite() {
		long now = Instant.now().getEpochSecond();
		String expiring = jwtAt(now + 30);
		String fresh = jwtAt(now + 3600);
		HttpRequest template = rawRequest("POST /api/auth/refresh HTTP/1.1", "Cookie: refreshToken=old-refresh");
		AuthMaterial oldMaterial = new AuthMaterial("alice", LocatedToken.header("Authorization", expiring, true),
				LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null, "/api/auth/refresh", template,
				null, null);
		ProactiveProvider provider = new ProactiveProvider(new AuthMaterial("alice",
				LocatedToken.header("Authorization", fresh, true), LocatedToken.cookie("refreshToken", "old-refresh"),
				null, null, null, "/api/auth/refresh", template, null, null));
		registry.setProvider(provider);
		registry.updateMaterial(oldMaterial);
		api.preferencesMap.put(Setting.Item.PROACTIVE_JWT_REFRESH.toString(), "true");
		AffectedToolSettings.setEnabled(ToolType.REPEATER, true);

		HttpRequest rewritten = listener.handleHttpRequestToBeSent(expiringRepeaterRequest(expiring)).request();

		assertEquals("Bearer " + fresh, rewritten.headerValue("Authorization"));
		assertEquals(1, provider.refreshCalls.get());
	}

	@Test
	public void repeaterRequestDoesNotRefreshWhenSettingDisabled() {
		long now = Instant.now().getEpochSecond();
		String expiring = jwtAt(now + 30);
		HttpRequest template = rawRequest("POST /api/auth/refresh HTTP/1.1", "Cookie: refreshToken=old-refresh");
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", expiring, true),
				LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null, "/api/auth/refresh", template,
				null, null));
		ProactiveProvider provider = new ProactiveProvider(
				new AuthMaterial("alice", LocatedToken.header("Authorization", jwtAt(now + 3600), true),
						LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null, "/api/auth/refresh",
						template, null, null));
		registry.setProvider(provider);
		api.preferencesMap.put(Setting.Item.PROACTIVE_JWT_REFRESH.toString(), "false");
		AffectedToolSettings.setEnabled(ToolType.REPEATER, true);

		HttpRequest rewritten = listener.handleHttpRequestToBeSent(expiringRepeaterRequest(expiring)).request();

		assertEquals("Bearer " + expiring, rewritten.headerValue("Authorization"));
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void proxyRequestToBeSentContinuesRefreshEndpointsEvenWhenDroppingOriginal() {
		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "stub";
			}

			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}

			@Override
			public List<String> csrfNameFragments() {
				return List.of("CSRF");
			}

			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.empty();
			}

			@Override
			public List<String> refreshPaths() {
				return List.of("/api/auth/refresh", "/api/auth/csrf");
			}
		});
		config.setRunning(true);
		config.setDropOriginal(true);
		try {
			InterceptedRequest refresh = delegating(InterceptedRequest.class,
					rawRequest("POST /api/auth/refresh HTTP/1.1", ""), null);
			var refreshAction = listener.handleRequestToBeSent(refresh);
			assertEquals(MessageToBeSentAction.CONTINUE, refreshAction.action());
			assertSame(refresh, refreshAction.request());

			InterceptedRequest csrf = delegating(InterceptedRequest.class,
					rawRequest("GET /API/AUTH/CSRF?next=/home HTTP/1.1", ""), null);
			assertEquals(MessageToBeSentAction.CONTINUE, listener.handleRequestToBeSent(csrf).action());
		} finally {
			config.setRunning(false);
		}
	}

}
