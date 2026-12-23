package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;

public class SessionKeeperActionEdgeTest extends AbstractTest {

	@Test
	public void rejectsNullRegistry() {
		assertThrows(IllegalArgumentException.class, () -> new SessionKeeperAction(null));
	}

	@Test
	public void nullActionDataYieldsNullRequestResult() {
		assertNull(new SessionKeeperAction(new SessionRegistry()).performAction(null).request());
	}

	@Test
	public void nullRequestInActionDataPassesThrough() {
		SessionHandlingActionData data = new burp.api.montoya.http.sessions.SessionHandlingActionData() {
			@Override
			public HttpRequest request() {
				return null;
			}
			@Override
			public List<burp.api.montoya.http.message.HttpRequestResponse> macroRequestResponses() {
				return List.of();
			}
			@Override
			public burp.api.montoya.core.Annotations annotations() {
				return null;
			}
		};
		assertNull(new SessionKeeperAction(new SessionRegistry()).performAction(data).request());
	}

	@Test
	public void throwingRegistryProviderPassesThroughOriginal() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "Boom";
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
			public java.util.Optional<AuthMaterial> extractSession(
					burp.api.montoya.http.message.HttpRequestResponse message) {
				throw new RuntimeException("boom");
			}
		});
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertEquals(request, new SessionKeeperAction(registry)
				.performAction(new burp.api.montoya.http.sessions.SessionHandlingActionData() {
					@Override
					public HttpRequest request() {
						return request;
					}
					@Override
					public List<burp.api.montoya.http.message.HttpRequestResponse> macroRequestResponses() {
						return List.of();
					}
					@Override
					public burp.api.montoya.core.Annotations annotations() {
						return null;
					}
				}).request());
	}
}
