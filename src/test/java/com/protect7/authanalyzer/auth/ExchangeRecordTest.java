package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.time.Instant;

public class ExchangeRecordTest extends AbstractTest {

	private static HttpRequest request() {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
	}

	@Test
	public void validatesAllFields() {
		ExchangeRecord valid = new ExchangeRecord(1, Instant.EPOCH, "alice", ExchangeRecord.Kind.RETRY,
				ExchangeRecord.Source.COORDINATOR_RETRY, "why", request(), null);
		assertEquals(1, valid.id());
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, null, "alice",
				ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "why", request(), null));
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, Instant.EPOCH, " ",
				ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "why", request(), null));
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, Instant.EPOCH, "alice", null,
				ExchangeRecord.Source.COORDINATOR_RETRY, "why", request(), null));
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, Instant.EPOCH, "alice",
				ExchangeRecord.Kind.RETRY, null, "why", request(), null));
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, Instant.EPOCH, "alice",
				ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, " ", request(), null));
		assertThrows(IllegalArgumentException.class, () -> new ExchangeRecord(1, Instant.EPOCH, "alice",
				ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "why", null, null));
	}

	@Test
	public void kindLabels() {
		assertEquals("Auth refresh", ExchangeRecord.Kind.AUTH_REFRESH.label());
		assertEquals("CSRF refresh", ExchangeRecord.Kind.CSRF_REFRESH.label());
		assertEquals("Retry", ExchangeRecord.Kind.RETRY.label());
		assertEquals("Provided auth material", ExchangeRecord.Kind.PROVIDED_AUTH_MATERIAL.label());
	}
}
