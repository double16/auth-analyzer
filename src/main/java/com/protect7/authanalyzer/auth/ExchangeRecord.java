package com.protect7.authanalyzer.auth;

import java.time.Instant;

import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * One request/response exchange kept for display in the Sessions tab: either a
 * proxy-observed exchange that supplied (or changed) auth material, an
 * extension-made request issued while refreshing auth/CSRF material, the
 * coordinator's retry of a failed request, or a refresh that was attempted but
 * did not produce new material. The reason text is fixed at capture time so the
 * UI never has to re-derive why the exchange was kept.
 */
public record ExchangeRecord(long id, Instant capturedAt, String username, Kind kind, Source source, String reason,
		HttpRequest request, HttpResponse response) {

	public ExchangeRecord {
		if (capturedAt == null) {
			throw new IllegalArgumentException("Captured-at must not be null");
		}
		if (username == null || username.isBlank()) {
			throw new IllegalArgumentException("Username must not be blank");
		}
		if (kind == null) {
			throw new IllegalArgumentException("Kind must not be null");
		}
		if (source == null) {
			throw new IllegalArgumentException("Source must not be null");
		}
		if (reason == null || reason.isBlank()) {
			throw new IllegalArgumentException("Reason must not be blank");
		}
		if (request == null) {
			throw new IllegalArgumentException("Request must not be null");
		}
	}

	public enum Kind {
		AUTH_REFRESH("Auth refresh"), CSRF_REFRESH("CSRF refresh"), RETRY("Retry"), PROVIDED_AUTH_MATERIAL(
				"Provided auth material"), REFRESH_FAILED("Refresh failed");

		private final String label;

		Kind(String label) {
			this.label = label;
		}

		public String label() {
			return label;
		}
	}

	public enum Source {
		PROXY_OBSERVED, SCRIPT_SEND, JWT_SEND, COORDINATOR_RETRY, COORDINATOR_REFRESH_FAILED
	}
}
