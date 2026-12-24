package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.lang.reflect.Proxy;

public class ManualRefreshServiceTest extends AbstractTest {

	private static String jwt(String payloadJson) {
		String b64 = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
		String header = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
		return header + "." + b64 + "." + b64;
	}

	private static HttpRequestResponse request(String host, int port, boolean secure, String requestLine) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService(host, port, secure),
				requestLine + "\r\nHost: " + host + "\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
	}

	private static AuthMaterial material(String username, String hostKey) {
		return new AuthMaterial(username,
				LocatedToken.header("Authorization", jwt("{\"username\":\"" + username + "\"}"), true),
				LocatedToken.cookie("refreshToken", "old-refresh-" + username),
				LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null, null, null, null, null, hostKey);
	}

	private static JwtAuthFlowProvider refreshingProvider(List<String> sentPaths) {
		return refreshingProvider(sentPaths, false);
	}

	private static JwtAuthFlowProvider refreshingProvider(List<String> sentPaths, boolean includeCsrf) {
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		return new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> {
			sentPaths.add(request.pathWithoutQuery());
			String body = "/api/auth/refresh".equals(request.pathWithoutQuery())
					? "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
							+ (includeCsrf ? "X-CSRF-Token: new-csrf\r\n" : "") + "\r\n{\"token\":\"" + newAuth + "\"}"
					: "HTTP/1.1 200 OK\r\nX-CSRF-Token: new-csrf\r\n\r\n{}";
			return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(body));
		});
	}

	private static ManualRefreshService direct(SessionRegistry registry) {
		return new ManualRefreshService(registry, Runnable::run);
	}

	@Test
	public void tokenOnlyCapturesTemplateAndRefreshesAuthPreservingTemplate() {
		SessionRegistry registry = new SessionRegistry();
		List<String> sent = new ArrayList<>();
		registry.setProvider(refreshingProvider(sent));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		direct(registry).refresh(selected, ManualRefreshService.Kind.TOKEN);

		AuthMaterial stored = registry.get("alice").get();
		assertEquals(jwt("{\"username\":\"alice\",\"exp\":9999999999}"), stored.getAuthToken());
		assertEquals("old-csrf", stored.getCsrfToken().orElse(null));
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().orElse(null));
		assertEquals("/api/auth/refresh", stored.getTokenRefreshRequest().get().pathWithoutQuery());
		assertFalse(stored.getCsrfRefreshPath().isPresent());
		assertEquals("example.com:443:true", stored.getHostKey().orElse(null));
		assertEquals(List.of("/api/auth/refresh"), registry.getProvider().refreshPaths());
		assertEquals(List.of("/api/auth/refresh"), sent);
	}

	@Test
	public void csrfOnlyCapturesCsrfTemplateAndKeepsAuth() {
		SessionRegistry registry = new SessionRegistry();
		List<String> sent = new ArrayList<>();
		registry.setProvider(refreshingProvider(sent));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "GET /api/auth/csrf HTTP/1.1");

		direct(registry).refresh(selected, ManualRefreshService.Kind.CSRF);

		AuthMaterial stored = registry.get("alice").get();
		assertEquals(jwt("{\"username\":\"alice\"}"), stored.getAuthToken());
		assertEquals("new-csrf", stored.getCsrfToken().orElse(null));
		assertFalse(stored.getTokenRefreshPath().isPresent());
		assertEquals("/api/auth/csrf", stored.getCsrfRefreshPath().orElse(null));
		assertEquals(List.of("/api/auth/csrf"), sent);
	}

	@Test
	public void bothRefreshesTokenThenCsrf() {
		SessionRegistry registry = new SessionRegistry();
		List<String> sent = new ArrayList<>();
		registry.setProvider(refreshingProvider(sent, true));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		direct(registry).refresh(selected, ManualRefreshService.Kind.BOTH);

		assertEquals(List.of("/api/auth/refresh", "/api/auth/refresh"), sent);
		AuthMaterial stored = registry.get("alice").get();
		assertEquals(jwt("{\"username\":\"alice\",\"exp\":9999999999}"), stored.getAuthToken());
		assertEquals("new-csrf", stored.getCsrfToken().orElse(null));
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().orElse(null));
		assertEquals("/api/auth/refresh", stored.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void tokenRefreshAppliesToAllMatchingSessions() {
		SessionRegistry registry = new SessionRegistry();
		List<String> sent = new ArrayList<>();
		registry.setProvider(refreshingProvider(sent));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		registry.updateMaterial(material("bob", "example.com:443:true"));

		direct(registry).refresh(request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1"),
				ManualRefreshService.Kind.TOKEN);

		assertEquals(2, sent.size());
		assertTrue(registry.get("alice").get().getTokenRefreshPath().isPresent());
		assertTrue(registry.get("bob").get().getTokenRefreshPath().isPresent());
	}

	@Test
	public void onlyHostPortTlsMatchesAreCaptured() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(refreshingProvider(new ArrayList<>()));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		registry.updateMaterial(material("wrong-port", "example.com:8443:true"));
		registry.updateMaterial(material("plain", "example.com:443:false"));
		registry.updateMaterial(material("other-host", "other.com:443:true"));
		registry.updateMaterial(material("no-key", null));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		ManualRefreshService service = direct(registry);
		assertTrue(service.hasMatchingSessions(selected));
		service.refresh(selected, ManualRefreshService.Kind.TOKEN);

		assertTrue(registry.get("alice").get().getTokenRefreshPath().isPresent());
		assertFalse(registry.get("wrong-port").get().getTokenRefreshPath().isPresent());
		assertFalse(registry.get("plain").get().getTokenRefreshPath().isPresent());
		assertFalse(registry.get("other-host").get().getTokenRefreshPath().isPresent());
		assertFalse(registry.get("no-key").get().getTokenRefreshPath().isPresent());
	}

	@Test
	public void disabledSessionsAreIncluded() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(refreshingProvider(new ArrayList<>()));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		registry.updateMaterial(material("bob", "example.com:443:true"));
		registry.setBaselineUsername("bob");
		assertTrue(registry.setEnabled("alice", false));

		direct(registry).refresh(request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1"),
				ManualRefreshService.Kind.TOKEN);

		assertTrue(registry.get("alice").get().getTokenRefreshPath().isPresent());
		assertTrue(registry.get("bob").get().getTokenRefreshPath().isPresent());
	}

	@Test
	public void capturesTemplateWithoutSenderAndKeepsTokens() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new JwtAuthFlowProvider());
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		direct(registry).refresh(selected, ManualRefreshService.Kind.TOKEN);

		AuthMaterial stored = registry.get("alice").get();
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().orElse(null));
		assertEquals(jwt("{\"username\":\"alice\"}"), stored.getAuthToken());
	}

	@Test
	public void failedRefreshKeepsCapturedTemplateAndTokens() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> null));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		direct(registry).refresh(selected, ManualRefreshService.Kind.BOTH);

		AuthMaterial stored = registry.get("alice").get();
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().orElse(null));
		assertEquals("/api/auth/refresh", stored.getCsrfRefreshPath().orElse(null));
		assertEquals(jwt("{\"username\":\"alice\"}"), stored.getAuthToken());
		assertEquals("old-csrf", stored.getCsrfToken().orElse(null));
	}

	@Test
	public void nonJwtProviderIsIgnored() {
		SessionRegistry registry = new SessionRegistry();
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
		});
		registry.updateMaterial(material("alice", "example.com:443:true"));
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		assertFalse(direct(registry).hasMatchingSessions(selected));
		direct(registry).refresh(selected, ManualRefreshService.Kind.BOTH);
		assertFalse(registry.get("alice").get().getTokenRefreshPath().isPresent());
	}

	@Test
	public void submitRunsOnDirectExecutorAndNullsAreSafe() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new JwtAuthFlowProvider());
		registry.updateMaterial(material("alice", "example.com:443:true"));
		ManualRefreshService service = direct(registry);
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");

		service.submit(selected, ManualRefreshService.Kind.TOKEN);
		assertTrue(registry.get("alice").get().getTokenRefreshPath().isPresent());
		service.submit(null, ManualRefreshService.Kind.TOKEN);
		service.submit(selected, null);
		service.refresh(null, ManualRefreshService.Kind.TOKEN);
		service.refresh(selected, null);
		assertFalse(service.hasMatchingSessions(null));
		assertFalse(SessionRegistry.hostKeyOf(null).isPresent());
		service.close();
		service.close();
	}

	@Test
	public void nullRegistryRejected() {
		assertThrows(IllegalArgumentException.class, () -> new ManualRefreshService(null));
	}

	@Test
	public void hostKeyOfNormalizesHostAndReportsTls() {
		assertEquals(Optional.of("example.com:80:false"),
				SessionRegistry.hostKeyOf(request(" Example.COM ", 80, false, "GET / HTTP/1.1")));
	}

	@Test
	public void defaultExecutorRunsAsyncAndSubmitAfterCloseIsDropped() throws Exception {
		SessionRegistry registry = new SessionRegistry();
		CountDownLatch done = new CountDownLatch(1);
		registry.setProvider(new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> {
			done.countDown();
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		}));
		registry.updateMaterial(material("alice", "example.com:443:true"));
		ManualRefreshService service = new ManualRefreshService(registry);
		HttpRequestResponse selected = request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1");
		service.submit(selected, ManualRefreshService.Kind.TOKEN);
		assertTrue("async refresh should run", done.await(10, TimeUnit.SECONDS));
		service.close();
		service.submit(selected, ManualRefreshService.Kind.TOKEN);
		assertTrue(registry.get("alice").get().getTokenRefreshPath().isPresent());
	}

	@Test
	public void refreshWithNoTargetsOrNoHostKeyIsNoOp() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new JwtAuthFlowProvider());
		ManualRefreshService service = direct(registry);
		service.refresh(request("example.com", 443, true, "POST /api/auth/refresh HTTP/1.1"),
				ManualRefreshService.Kind.BOTH);
		HttpRequest proxyRequest = (HttpRequest) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[]{HttpRequest.class}, (proxy, method, args) -> switch (method.getName()) {
					case "httpService" -> null;
					case "pathWithoutQuery" -> "/api/auth/refresh";
					default -> null;
				});
		HttpRequestResponse proxyMessage = (HttpRequestResponse) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[]{HttpRequestResponse.class}, (proxy, method, args) -> switch (method.getName()) {
					case "request" -> proxyRequest;
					default -> null;
				});
		assertFalse(service.hasMatchingSessions(proxyMessage));
		service.refresh(proxyMessage, ManualRefreshService.Kind.BOTH);
	}
}
