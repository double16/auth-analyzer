package com.protect7.authanalyzer.auth;

/**
 * Sends one request (JSON form, see {@link JythonMessageCodec}) and returns the
 * response JSON, or null on failure.
 */
public interface HttpSender {
	String sendRequest(String requestJson);
}
