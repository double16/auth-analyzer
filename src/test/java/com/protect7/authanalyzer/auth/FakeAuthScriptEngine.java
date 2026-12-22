package com.protect7.authanalyzer.auth;

import java.util.Arrays;
import java.util.HashMap;
import java.nio.file.Path;
import java.util.Map;

public class FakeAuthScriptEngine implements AuthScriptEngine {

	public final Map<String, String> responses = new HashMap<>();
	public final Map<String, String[]> lastArguments = new HashMap<>();
	public boolean available = true;
	public boolean loaded = false;
	public String loadedFunction = null;
	public int callCount = 0;

	public FakeAuthScriptEngine() {
		responses.put("get_config",
				"{\"name\":\"Fake\",\"username_claim\":\"username\","
						+ "\"header_sources\":[{\"name\":\"Authorization\",\"bearer_expected\":true}],"
						+ "\"cookie_sources\":[{\"name\":\"refreshToken\"}],"
						+ "\"csrf_name_fragments\":[\"CSRF\"],\"refresh_auth_path\":\"/api/auth/refresh\","
						+ "\"refresh_csrf_path\":\"/api/auth/csrf\"}");
		responses.put("refresh_paths", "[\"/api/auth/refresh\",\"/api/auth/csrf\"]");
		responses.put("extract_session",
				"{\"username\":\"alice\",\"auth_token\":{\"kind\":\"HEADER\",\"name\":\"Authorization\",\"value\":\"old-auth\",\"bearer_expected\":true},"
						+ "\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"refreshToken\",\"value\":\"old-refresh\"},"
						+ "\"csrf_header\":{\"kind\":\"HEADER\",\"name\":\"X-CSRF-Token\",\"value\":\"old-csrf\",\"bearer_expected\":false},"
						+ "\"csrf_cookie\":null}");
		responses.put("extract_response_update", null);
		responses.put("refresh_auth_token",
				"{\"username\":\"alice\",\"auth_token\":{\"kind\":\"HEADER\",\"name\":\"Authorization\",\"value\":\"new-auth\",\"bearer_expected\":true},"
						+ "\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"refreshToken\",\"value\":\"new-refresh\"},"
						+ "\"csrf_header\":null,\"csrf_cookie\":null}");
		responses.put("refresh_csrf_token",
				"{\"username\":\"alice\",\"auth_token\":{\"kind\":\"HEADER\",\"name\":\"Authorization\",\"value\":\"new-auth\",\"bearer_expected\":true},"
						+ "\"refresh_token\":null,"
						+ "\"csrf_header\":{\"kind\":\"HEADER\",\"name\":\"X-CSRF-Token\",\"value\":\"new-csrf\",\"bearer_expected\":false},"
						+ "\"csrf_cookie\":{\"kind\":\"COOKIE\",\"name\":\"csrfToken\",\"value\":\"new-csrf-cookie\"}}");
		responses.put("login_credentials", "{\"username\":\"script-user\",\"password\":\"script-pass\"}");
		responses.put("is_unauthorized", "true");
	}

	@Override
	public boolean isAvailable() {
		return available;
	}

	@Override
	public void load(Path file, HttpSender sender) {
		loaded = true;
	}

	@Override
	public String callJson(String functionName, String... jsonArguments) {
		callCount++;
		loadedFunction = functionName;
		lastArguments.put(functionName,
				jsonArguments == null ? new String[0] : Arrays.copyOf(jsonArguments, jsonArguments.length));
		return responses.get(functionName);
	}

	@Override
	public void close() {
		loaded = false;
	}

	@Override
	public String lastError() {
		return null;
	}
}
