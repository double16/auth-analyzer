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

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class ExchangeHistoryTest extends AbstractTest {

	private static HttpRequestResponse message() {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service, "GET /protected HTTP/1.1\r\nHost: example.com\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\nhello"));
	}

	@Test
	public void recordsNewestFirstAndFiresListener() {
		ExchangeHistory history = new ExchangeHistory();
		AtomicInteger notifications = new AtomicInteger();
		history.addListener(notifications::incrementAndGet);

		history.record(ExchangeRecord.Kind.PROVIDED_AUTH_MATERIAL, ExchangeRecord.Source.PROXY_OBSERVED, "alice",
				"first", message());
		history.record(ExchangeRecord.Kind.AUTH_REFRESH, ExchangeRecord.Source.SCRIPT_SEND, "alice", "second",
				message());

		assertEquals(2, notifications.get());
		assertEquals(2, history.size());
		List<ExchangeRecord> snapshot = history.snapshot();
		assertEquals("second", snapshot.get(0).reason());
		assertEquals("first", snapshot.get(1).reason());
		assertTrue(snapshot.get(0).id() > snapshot.get(1).id());
		assertEquals("alice", snapshot.get(0).username());
		assertEquals(ExchangeRecord.Kind.AUTH_REFRESH, snapshot.get(0).kind());
	}

	@Test
	public void evictsOldestBeyondMaxEntries() {
		ExchangeHistory history = new ExchangeHistory();
		for (int i = 0; i < ExchangeHistory.MAX_ENTRIES + 5; i++) {
			history.record(ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "alice", "r" + i,
					message());
		}
		assertEquals(ExchangeHistory.MAX_ENTRIES, history.size());
		assertEquals("r" + (ExchangeHistory.MAX_ENTRIES + 4), history.snapshot().get(0).reason());
		assertEquals("r5", history.snapshot().get(history.snapshot().size() - 1).reason());
	}

	@Test
	public void clearEmptiesAndFiresOnlyWhenNonEmpty() {
		ExchangeHistory history = new ExchangeHistory();
		AtomicInteger notifications = new AtomicInteger();
		history.addListener(notifications::incrementAndGet);
		history.clear();
		assertEquals(0, notifications.get());
		history.record(ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "alice", "x", message());
		history.clear();
		assertEquals(0, history.size());
		assertEquals(2, notifications.get());
	}

	@Test
	public void snapshotIsUnmodifiableAndRejectsInvalidRecords() {
		ExchangeHistory history = new ExchangeHistory();
		history.record(ExchangeRecord.Kind.RETRY, ExchangeRecord.Source.COORDINATOR_RETRY, "alice", "x", message());
		assertThrows(UnsupportedOperationException.class, () -> history.snapshot().clear());
		assertThrows(IllegalArgumentException.class, () -> history.record(ExchangeRecord.Kind.RETRY,
				ExchangeRecord.Source.COORDINATOR_RETRY, " ", "x", message()));
		assertThrows(IllegalArgumentException.class, () -> history.record(ExchangeRecord.Kind.RETRY,
				ExchangeRecord.Source.COORDINATOR_RETRY, "alice", " ", message()));
		assertThrows(IllegalArgumentException.class, () -> history.record(ExchangeRecord.Kind.RETRY,
				ExchangeRecord.Source.COORDINATOR_RETRY, "alice", "x", (HttpRequestResponse) null));
		assertThrows(IllegalArgumentException.class, () -> history.record(ExchangeRecord.Kind.RETRY,
				ExchangeRecord.Source.COORDINATOR_RETRY, "alice", "x", (HttpRequest) null, null));
		assertFalse(history.snapshot().isEmpty());
	}

	@Test
	public void refreshSendContextValidatesKindAndClears() {
		assertThrows(IllegalArgumentException.class, () -> RefreshSendContext.set("alice", ExchangeRecord.Kind.RETRY));
		RefreshSendContext.set("alice", ExchangeRecord.Kind.CSRF_REFRESH);
		assertEquals(ExchangeRecord.Kind.CSRF_REFRESH, RefreshSendContext.current().get().kind());
		assertEquals("alice", RefreshSendContext.current().get().username());
		RefreshSendContext.clear();
		assertFalse(RefreshSendContext.current().isPresent());
	}
}
