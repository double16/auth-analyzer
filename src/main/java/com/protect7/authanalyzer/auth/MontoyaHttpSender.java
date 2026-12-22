package com.protect7.authanalyzer.auth;

import java.util.function.Consumer;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * {@link HttpSender} backed by {@code api.http().sendRequest(...)}; never
 * throws.
 */
public class MontoyaHttpSender implements HttpSender {

	private final MontoyaApi api;
	private final Consumer<HttpRequestResponse> recordingHook;

	public MontoyaHttpSender(MontoyaApi api) {
		this(api, null);
	}

	public MontoyaHttpSender(MontoyaApi api, Consumer<HttpRequestResponse> recordingHook) {
		this.api = api;
		this.recordingHook = recordingHook;
	}

	@Override
	public String sendRequest(String requestJson) {
		try {
			HttpRequest request = JythonMessageCodec.buildRequest(requestJson);
			if (request == null || api == null) {
				return null;
			}
			HttpRequestResponse sent = api.http().sendRequest(request);
			if (sent == null || sent.response() == null) {
				return null;
			}
			notifyRecordingHook(sent);
			HttpResponse response = sent.response();
			return JythonMessageCodec.responseJson(response);
		} catch (Exception e) {
			return null;
		}
	}

	/** Invokes the recording hook, if any, without ever breaking the send. */
	private void notifyRecordingHook(HttpRequestResponse sent) {
		if (recordingHook == null) {
			return;
		}
		try {
			recordingHook.accept(sent);
		} catch (Exception ignored) {
			// Recording is best-effort and must never break the script send.
		}
	}
}
