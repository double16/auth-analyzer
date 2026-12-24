package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public class AuthRefreshCoordinatorJwtGateTest extends AbstractTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static String jwtWithExp(long exp) {
		return jwt("{\"username\":\"alice\",\"exp\":" + exp + "}");
	}

	private static HttpRequest refreshTemplate() {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\nCookie: refreshToken=stale-template\r\n\r\n");
	}

	private static AuthMaterial currentMaterial(String authToken) {
		return new AuthMaterial("alice", LocatedToken.header("Authorization", authToken, true),
				LocatedToken.cookie("refreshToken", "current-refresh"), null, null, null, "/api/auth/refresh",
				refreshTemplate(), null, null);
	}

	private static HttpRequestResponse failedRequest(String authToken, String refreshTokenValue) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + authToken
						+ "\r\nCookie: refreshToken=" + refreshTokenValue + "\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n"));
	}

	private static class Fixture {
		final SessionRegistry registry = new SessionRegistry();
		final AtomicInteger sends = new AtomicInteger();
		final AtomicInteger retries = new AtomicInteger();
		final AtomicReference<HttpRequest> retriedRequest = new AtomicReference<>();
		final JwtAuthFlowProvider provider;
		final AuthRefreshCoordinator coordinator;

		Fixture(String authToken) {
			registry.updateMaterial(currentMaterial(authToken));
			String newAuth = jwtWithExp(Instant.now().getEpochSecond() + 3600);
			provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> {
				sends.incrementAndGet();
				return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken=new-refresh; Path=/\r\n\r\n{\"token\":\""
								+ newAuth + "\"}"));
			});
			coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
				retries.incrementAndGet();
				retriedRequest.set(request);
				return HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
			});
		}
	}

	@Test
	public void doesNotRefreshJwtWithMoreThanTwoMinutesLeft() {
		Fixture fixture = new Fixture(jwtWithExp(Instant.now().getEpochSecond() + 300));
		HttpRequestResponse failed = failedRequest(fixture.registry.get("alice").get().getAuthToken(),
				"current-refresh");
		assertSame(failed.response(), fixture.coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertEquals(0, fixture.sends.get());
		assertEquals(0, fixture.retries.get());
	}

	@Test
	public void refreshesJwtWithLessThanTwoMinutesLeft() {
		Fixture fixture = new Fixture(jwtWithExp(Instant.now().getEpochSecond() + 60));
		HttpRequestResponse failed = failedRequest(fixture.registry.get("alice").get().getAuthToken(),
				"current-refresh");
		HttpResponse result = fixture.coordinator.handleUnauthorized(failed, ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals(1, fixture.sends.get());
		assertEquals(1, fixture.retries.get());
	}

	@Test
	public void refreshesJwtWithoutExp() {
		Fixture fixture = new Fixture(jwt("{\"username\":\"alice\"}"));
		HttpRequestResponse failed = failedRequest(fixture.registry.get("alice").get().getAuthToken(),
				"current-refresh");
		HttpResponse result = fixture.coordinator.handleUnauthorized(failed, ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals(1, fixture.sends.get());
	}

	@Test
	public void staleRefreshTokenStillRetriesWithoutRefreshingWhenJwtHasLongLifetime() {
		String authToken = jwtWithExp(Instant.now().getEpochSecond() + 300);
		Fixture fixture = new Fixture(authToken);
		HttpRequestResponse failed = failedRequest(authToken, "rotated-away-refresh");
		HttpResponse result = fixture.coordinator.handleUnauthorized(failed, ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals(0, fixture.sends.get());
		assertEquals(1, fixture.retries.get());
		assertEquals("Bearer " + authToken, fixture.retriedRequest.get().headerValue("Authorization"));
	}
}
