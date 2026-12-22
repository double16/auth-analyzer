package com.protect7.authanalyzer.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * Bounded, in-memory, thread-safe history of the exchanges shown under the
 * sessions table. The newest {@link #MAX_ENTRIES} entries are kept; older
 * entries are evicted. Nothing is persisted, so the history is empty on
 * restart. Listeners are fired synchronously on add/clear.
 */
public class ExchangeHistory {

	public static final int MAX_ENTRIES = 100;

	public interface Listener {
		void onChange();
	}

	private final AtomicLong nextId = new AtomicLong(1);
	private final List<ExchangeRecord> records = new CopyOnWriteArrayList<>();
	private final List<Listener> listeners = new CopyOnWriteArrayList<>();

	/**
	 * Records one exchange and returns it. The exchange is dropped when its request
	 * is null; callers that cannot guarantee a request should check first. A null
	 * response is allowed (request captured, response pending).
	 */
	public ExchangeRecord record(ExchangeRecord.Kind kind, ExchangeRecord.Source source, String username, String reason,
			HttpRequest request, HttpResponse response) {
		ExchangeRecord record = new ExchangeRecord(nextId.getAndIncrement(), Instant.now(), username, kind, source,
				reason, request, response);
		records.add(record);
		while (records.size() > MAX_ENTRIES) {
			records.remove(0);
		}
		notifyListeners();
		return record;
	}

	public ExchangeRecord record(ExchangeRecord.Kind kind, ExchangeRecord.Source source, String username, String reason,
			HttpRequestResponse message) {
		if (message == null) {
			throw new IllegalArgumentException("Message must not be null");
		}
		return record(kind, source, username, reason, message.request(), message.response());
	}

	/** Newest-first, unmodifiable snapshot of the retained exchanges. */
	public List<ExchangeRecord> snapshot() {
		List<ExchangeRecord> copy = new ArrayList<>(records);
		Collections.reverse(copy);
		return Collections.unmodifiableList(copy);
	}

	public int size() {
		return records.size();
	}

	public void clear() {
		if (records.isEmpty()) {
			return;
		}
		records.clear();
		notifyListeners();
	}

	public void addListener(Listener listener) {
		if (listener != null) {
			listeners.add(listener);
		}
	}

	public void removeListener(Listener listener) {
		listeners.remove(listener);
	}

	private void notifyListeners() {
		for (Listener listener : listeners) {
			listener.onChange();
		}
	}
}
