package com.protect7.authanalyzer.auth;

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

	public MontoyaHttpSender(MontoyaApi api) {
		this.api = api;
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
			HttpResponse response = sent.response();
			return JythonMessageCodec.responseJson(response);
		} catch (Exception e) {
			return null;
		}
	}
}
