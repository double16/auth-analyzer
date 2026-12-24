package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

public class AuthRefreshCoordinatorTest extends AbstractTest {

	private static final AuthMaterial OLD = new AuthMaterial("alice",
			LocatedToken.header("Authorization", "old-auth", true), LocatedToken.cookie("refreshToken", "old-refresh"),
			LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null);

	private static final AuthMaterial NEW = new AuthMaterial("alice",
			LocatedToken.header("Authorization", "new-auth", true), LocatedToken.cookie("refreshToken", "new-refresh"),
			LocatedToken.header("X-CSRF-Token", "new-csrf", false), LocatedToken.cookie("csrfToken", "new-csrf-cookie"),
			null);

	private static HttpRequestResponse message(String requestLine, String statusLine) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service, requestLine
				+ "\r\nHost: example.com\r\nAuthorization: Bearer old-auth\r\nX-CSRF-Token: old-csrf\r\nCookie: refreshToken=old-refresh; csrfToken=old-csrf-cookie\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(statusLine + "\r\n\r\n"));
	}

	private static class StubProvider implements AuthFlowProvider {
		boolean refreshFails = false;
		boolean refreshCalled = false;
		boolean csrfCalled = false;
		AuthMaterial extracted = OLD;
		Optional<String> refreshValue = Optional.of("old-refresh");
		AuthMaterial seenCurrent;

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
			return Optional.ofNullable(extracted);
		}

		@Override
		public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
			return refreshValue;
		}

		@Override
		public boolean supportsRefresh() {
			return true;
		}

		@Override
		public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
			refreshCalled = true;
			seenCurrent = current;
			return refreshFails
					? Optional.empty()
					: Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
							LocatedToken.cookie("refreshToken", "new-refresh"), null, null, null));
		}

		@Override
		public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
			csrfCalled = true;
			return refreshFails
					? Optional.empty()
					: Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
							null, LocatedToken.header("X-CSRF-Token", "new-csrf", false),
							LocatedToken.cookie("csrfToken", "new-csrf-cookie"), null));
		}

		@Override
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh", "/api/auth/csrf");
		}
	}

	@Test
	public void refreshesBothAndRetriesOnceOn401() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		AtomicReference<HttpRequest> retried = new AtomicReference<>();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			retried.set(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
		});
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("Bearer new-auth", retried.get().headerValue("Authorization"));
		assertEquals("new-csrf", retried.get().headerValue("X-CSRF-Token"));
		assertTrue(retried.get().headerValue("Cookie").contains("refreshToken=new-refresh"));
		assertTrue(retried.get().headerValue("Cookie").contains("csrfToken=new-csrf-cookie"));
		assertEquals("new-auth", registry.get("alice").get().getAuthToken());
	}

	@Test
	public void doesNotRefreshOn200OrRefreshEndpoints() {
		SessionRegistry registry = new SessionRegistry();
		StubProvider provider = new StubProvider();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry");
		});
		HttpResponse ok = message("GET /protected HTTP/1.1", "HTTP/1.1 200 OK").response();
		assertSame(ok,
				coordinator.handleUnauthorized(
						HttpRequestResponse.httpRequestResponse(
								message("GET /protected HTTP/1.1", "HTTP/1.1 200 OK").request(), ok),
						ToolType.REPEATER));
		HttpRequestResponse refreshFailed = message("POST /api/auth/refresh HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertEquals(401, coordinator.handleUnauthorized(refreshFailed, ToolType.REPEATER).statusCode());
	}

	@Test
	public void doesNotRefreshWhenToolDisabled() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(), request -> {
			throw new AssertionError("must not retry for disabled tool");
		});
		AffectedToolSettings.setEnabled(ToolType.REPEATER, false);
		try {
			HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
			assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		} finally {
			AffectedToolSettings.setEnabled(ToolType.REPEATER, true);
		}
	}

	@Test
	public void nullToolTypeBypassesGate() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		AffectedToolSettings.setEnabled(ToolType.REPEATER, false);
		try {
			HttpResponse result = coordinator
					.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), null);
			assertEquals(200, result.statusCode());
		} finally {
			AffectedToolSettings.setEnabled(ToolType.REPEATER, true);
		}
	}

	@Test
	public void doesNotRefreshWhenSessionDisabled() {
		SessionRegistry registry = new SessionRegistry();
		// Bob first so alice is not the baseline (baselines cannot be disabled).
		registry.updateMaterial(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true),
				LocatedToken.cookie("refreshToken", "bob-refresh"), null, null, null));
		registry.updateMaterial(OLD);
		registry.setEnabled("alice", false);
		StubProvider provider = new StubProvider();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry for disabled session");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertFalse(provider.refreshCalled);
	}

	@Test
	public void refreshFailureReturnsOriginalResponse() {
		SessionRegistry registry = new SessionRegistry();
		StubProvider provider = new StubProvider();
		provider.refreshFails = true;
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry when refresh fails");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 403 Forbidden");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
	}

	@Test
	public void doesNotRetryWhenRefreshReturnsIdenticalMaterial() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(OLD);
			}

			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(OLD);
			}
		};
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry with unchanged material");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
	}

	@Test
	public void refreshWithoutCapturedTemplateRecordsFailure() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		provider.refreshFails = true;
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry when refresh fails");
		}, history);
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertEquals(1, history.size());
		ExchangeRecord record = history.snapshot().get(0);
		assertEquals(ExchangeRecord.Kind.REFRESH_FAILED, record.kind());
		assertEquals("alice", record.username());
		assertTrue(record.reason().contains("no captured token-refresh request"));
	}

	@Test
	public void refreshReturningNoNewMaterialRecordsFailure() {
		SessionRegistry registry = new SessionRegistry();
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "old-refresh"),
				LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null, "/api/auth/refresh", template, null,
				null));
		StubProvider provider = new StubProvider();
		provider.refreshFails = true;
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry when refresh fails");
		}, history);
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.REFRESH_FAILED, history.snapshot().get(0).kind());
		assertTrue(history.snapshot().get(0).reason().contains("no new material"));
	}

	@Test
	public void unchangedAuthRefreshRecordsFailure() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(OLD);
			}
		};
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry with unchanged material");
		}, history);
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.REFRESH_FAILED, history.snapshot().get(0).kind());
		assertTrue(history.snapshot().get(0).reason().contains("already in use"));
	}

	@Test
	public void successfulRefreshRecordsRetryButNoFailure() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")),
				history);
		assertEquals(200, coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER)
				.statusCode());
		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.RETRY, history.snapshot().get(0).kind());
	}

	@Test
	public void disabledSessionRefreshRecordsFailure() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true),
				LocatedToken.cookie("refreshToken", "bob-refresh"), null, null, null));
		registry.updateMaterial(OLD);
		registry.setEnabled("alice", false);
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(), request -> {
			throw new AssertionError("must not retry for disabled session");
		}, history);
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.REFRESH_FAILED, history.snapshot().get(0).kind());
		assertEquals("alice", history.snapshot().get(0).username());
	}

	@Test
	public void retriesWithCsrfOnlyAuthRefresh() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
						LocatedToken.cookie("refreshToken", "old-refresh"),
						LocatedToken.header("X-CSRF-Token", "new-csrf", false), null, null));
			}

			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.empty();
			}
		};
		AtomicReference<HttpRequest> retried = new AtomicReference<>();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			retried.set(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
		});
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("Bearer old-auth", retried.get().headerValue("Authorization"));
		assertEquals("new-csrf", retried.get().headerValue("X-CSRF-Token"));
		assertEquals("new-csrf", registry.get("alice").get().getCsrfToken().orElse(null));
	}

	@Test
	public void doesNotRefreshWhenProviderSaysNotUnauthorized() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public boolean isUnauthorized(HttpRequestResponse message) {
				return message != null && message.response() != null && message.response().statusCode() == 401;
			}
		};
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry when provider says not unauthorized");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 403 Forbidden");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertFalse(provider.refreshCalled);
		assertFalse(provider.csrfCalled);
	}

	@Test
	public void staleRefreshTokenRetriesWithRegistryWithoutRefreshing() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(NEW);
		StubProvider provider = new StubProvider();
		AtomicReference<HttpRequest> retried = new AtomicReference<>();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			retried.set(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
		});
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("Bearer new-auth", retried.get().headerValue("Authorization"));
		assertTrue(retried.get().headerValue("Cookie").contains("refreshToken=new-refresh"));
		assertFalse(provider.refreshCalled);
		assertFalse(provider.csrfCalled);
	}

	@Test
	public void unchangedAuthRefreshSkipsCsrfAndRetry() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(OLD);
			}
		};
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			throw new AssertionError("must not retry when auth refresh is unchanged");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
		assertFalse(provider.csrfCalled);
	}

	@Test
	public void refreshWithoutNewRefreshTokenKeepsCurrentOne() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
						null, null, null, null));
			}
		};
		AtomicReference<HttpRequest> retried = new AtomicReference<>();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			retried.set(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
		});
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("Bearer new-auth", retried.get().headerValue("Authorization"));
		assertTrue(retried.get().headerValue("Cookie").contains("refreshToken=old-refresh"));
		assertEquals("old-refresh", registry.get("alice").get().getRefreshToken().orElse(null));
	}

	@Test
	public void retryFailureReturnsOriginalResponse() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(), request -> {
			throw new RuntimeException("resend failed");
		});
		HttpRequestResponse failed = message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, ToolType.REPEATER));
	}

	@Test
	public void resolvesCurrentViaRefreshTokenWhenExtractionFails() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				throw new RuntimeException("extraction failed");
			}
		};
		AtomicReference<HttpRequest> retried = new AtomicReference<>();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> {
			retried.set(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
		});
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("Bearer new-auth", retried.get().headerValue("Authorization"));
	}

	@Test
	public void staleCheckFailureFallsThroughToNormalRefresh() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider() {
			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				throw new RuntimeException("cookie parsing failed");
			}
		};
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider,
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertTrue(provider.refreshCalled);
	}

	@Test
	public void retryRecordsHistoryEntryWhenHistoryWired() {
		ExchangeHistory history = new ExchangeHistory();
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")),
				history);
		coordinator.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"),
				ToolType.REPEATER);

		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.RETRY, history.snapshot().get(0).kind());
		assertEquals("alice", history.snapshot().get(0).username());
		assertTrue(history.snapshot().get(0).reason().contains("401"));
	}

	@Test
	public void noRetryRecordsNoHistory() {
		ExchangeHistory history = new ExchangeHistory();
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new StubProvider(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")),
				history);
		coordinator.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 200 OK"), ToolType.REPEATER);
		assertEquals(0, history.size());
	}

	@Test
	public void hintResolvesRegistryMaterialWhenExtractedUsernameDiffers() {
		// Analyzer replays are substituted with Analyzer-session values, so the
		// extracted username may not match the registry identity; the hint must win.
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		provider.extracted = new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true), null, null,
				null, null);
		provider.refreshValue = Optional.empty();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider,
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		HttpResponse result = coordinator.handleUnauthorized(
				message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER, "alice");
		assertEquals(200, result.statusCode());
		assertTrue(provider.refreshCalled);
		assertEquals("alice", provider.seenCurrent.getUsername());
		assertEquals("old-auth", provider.seenCurrent.getAuthToken());
	}

	@Test
	public void refreshTokenLookupResolvesRegistryMaterialAheadOfExtractedFallback() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		provider.extracted = new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true), null, null,
				null, null);
		// refreshValue stays "old-refresh", which only alice holds in the registry.
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider,
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		HttpResponse result = coordinator
				.handleUnauthorized(message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER);
		assertEquals(200, result.statusCode());
		assertEquals("alice", provider.seenCurrent.getUsername());
	}

	@Test
	public void unknownHintFallsBackToExtractedMaterial() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		provider.extracted = new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true), null, null,
				null, null);
		provider.refreshValue = Optional.empty();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider,
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		HttpResponse result = coordinator.handleUnauthorized(
				message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER, "unknown");
		assertEquals(200, result.statusCode());
		assertEquals("bob", provider.seenCurrent.getUsername());
	}

	@Test
	public void blankHintIsIgnored() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		StubProvider provider = new StubProvider();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider,
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		HttpResponse result = coordinator.handleUnauthorized(
				message("GET /protected HTTP/1.1", "HTTP/1.1 401 Unauthorized"), ToolType.REPEATER, "  ");
		assertEquals(200, result.statusCode());
		assertEquals("alice", provider.seenCurrent.getUsername());
	}
}
