package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;

import burp.api.montoya.http.HttpService;

import com.protect7.authanalyzer.support.AbstractTest;

public class TokenRequestTest extends AbstractTest {

	@Test
	public void constructorStoresAllAttributes() {
		HttpService service = HttpService.httpService("example.com", 8080, true);
		byte[] request = "GET / HTTP/1.1\r\n\r\n".getBytes();

		TokenRequest tokenRequest = new TokenRequest(42, request, service, 7);

		assertEquals(42, tokenRequest.id());
		assertArrayEquals(request, tokenRequest.request());
		assertEquals(service, tokenRequest.httpService());
		assertEquals(7, tokenRequest.priority());
	}

	@Test
	public void handlesNullRequestAndService() {
		TokenRequest tokenRequest = new TokenRequest(1, null, null, 0);

		assertEquals(1, tokenRequest.id());
		assertEquals(null, tokenRequest.request());
		assertEquals(null, tokenRequest.httpService());
		assertEquals(0, tokenRequest.priority());
	}
}
