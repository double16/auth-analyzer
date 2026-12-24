package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertNull;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Before;
import org.junit.Test;

import java.util.List;
import java.util.Optional;
import java.util.Arrays;

public class SessionKeeperRewriterEdgeTest extends AbstractTest {

	private SessionRegistry registry;

	@Before
	public void setUp() {
		registry = SessionRegistry.getInstance();
		registry.clear();
	}

	private static HttpRequest request(String raw) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), raw);
	}

	private AuthMaterial alice() {
		return new AuthMaterial("alice", LocatedToken.header("Authorization", "fresh", true),
				LocatedToken.cookie("refreshToken", "r-fresh"), null, null, null);
	}

	private AuthFlowProvider provider(Optional<String> refreshValue, Optional<AuthMaterial> extracted,
			List<String> refreshPaths) {
		return new AuthFlowProvider() {
			@Override
			public String name() {
				return "Test";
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
				return extracted;
			}
			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				return refreshValue;
			}
			@Override
			public List<String> refreshPaths() {
				return refreshPaths;
			}
		};
	}

	@Test
	public void nullRegistryOrRequestReturnsRequest() {
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, SessionKeeperRewriter.rewrite(null, request));
		assertNull(SessionKeeperRewriter.rewrite(registry, null));
	}

	@Test
	public void refreshEndpointIsNotRewrittenCaseInsensitively() {
		registry.setProvider(provider(Optional.empty(), Optional.of(alice()), List.of("/api/refresh")));
		HttpRequest request = request("POST /API/Refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, SessionKeeperRewriter.rewrite(registry, request));
	}

	@Test
	public void extractedMaterialIsApplied() {
		registry.setProvider(provider(Optional.empty(), Optional.of(alice()), List.of()));
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer stale\r\n\r\n");
		assertEquals("Bearer fresh", SessionKeeperRewriter.rewrite(registry, request).headerValue("Authorization"));
	}

	@Test
	public void refreshTokenLookupWinsAndDisabledSessionIsSkipped() {
		registry.updateMaterial(
				new AuthMaterial("bob", LocatedToken.header("Authorization", "bob", true), null, null, null, null));
		registry.updateMaterial(alice());
		registry.setProvider(provider(Optional.of("r-fresh"), Optional.empty(), List.of()));
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer stale\r\n\r\n");
		assertEquals("Bearer fresh", SessionKeeperRewriter.rewrite(registry, request).headerValue("Authorization"));
		registry.setEnabled("alice", false);
		assertSame(request, SessionKeeperRewriter.rewrite(registry, request));
	}

	@Test
	public void noMaterialLeavesRequestUntouched() {
		registry.setProvider(provider(Optional.empty(), Optional.empty(), List.of()));
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, SessionKeeperRewriter.rewrite(registry, request));
	}

	@Test
	public void throwingProviderFallsThroughToExtractionThenEmpty() {
		AuthFlowProvider refreshThrowsExtractOk = new AuthFlowProvider() {
			@Override
			public String name() {
				return "Throwing";
			}
			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}
			@Override
			public List<String> csrfNameFragments() {
				return List.of();
			}
			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.of(alice());
			}
			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				throw new RuntimeException("refresh boom");
			}
		};
		registry.setProvider(refreshThrowsExtractOk);
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertTrue(SessionKeeperRewriter.resolveMaterial(registry, refreshThrowsExtractOk, request).isPresent());

		AuthFlowProvider bothThrow = new AuthFlowProvider() {
			@Override
			public String name() {
				return "Throwing";
			}
			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}
			@Override
			public List<String> csrfNameFragments() {
				return List.of();
			}
			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				throw new RuntimeException("extract boom");
			}
			@Override
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				throw new RuntimeException("refresh boom");
			}
		};
		assertTrue(SessionKeeperRewriter.resolveMaterial(registry, bothThrow, request).isEmpty());
		registry.setProvider(bothThrow);
		assertSame(request, SessionKeeperRewriter.rewrite(registry, request));
	}

	@Test
	public void throwingProviderLookupReturnsRequest() {
		SessionRegistry throwingRegistry = new SessionRegistry() {
			@Override
			public AuthFlowProvider getProvider() {
				throw new RuntimeException("provider lookup boom");
			}
		};
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, SessionKeeperRewriter.rewrite(throwingRegistry, request));
	}

	@Test
	public void throwingRefreshPathsIsNotTreatedAsRefreshEndpoint() {
		AuthFlowProvider provider = new AuthFlowProvider() {
			@Override
			public String name() {
				return "ThrowingPaths";
			}
			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}
			@Override
			public List<String> csrfNameFragments() {
				return List.of();
			}
			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.of(alice());
			}
			@Override
			public List<String> refreshPaths() {
				throw new RuntimeException("paths boom");
			}
		};
		registry.setProvider(provider);
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer stale\r\n\r\n");
		assertEquals("Bearer fresh", SessionKeeperRewriter.rewrite(registry, request).headerValue("Authorization"));
	}

	@Test
	public void unknownRefreshValueFallsThroughToExtraction() {
		registry.setProvider(provider(Optional.of("unknown-refresh"), Optional.of(alice()), List.of()));
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer stale\r\n\r\n");
		assertEquals("Bearer fresh", SessionKeeperRewriter.rewrite(registry, request).headerValue("Authorization"));
	}

	@Test
	public void nullRefreshPathEntryIsSkippedBeforeMatch() {
		registry.setProvider(provider(Optional.empty(), Optional.of(alice()), Arrays.asList(null, "/api/refresh")));
		HttpRequest request = request("POST /api/refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, SessionKeeperRewriter.rewrite(registry, request));
		HttpRequest other = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer stale\r\n\r\n");
		assertEquals("Bearer fresh", SessionKeeperRewriter.rewrite(registry, other).headerValue("Authorization"));
	}
}
