package com.protect7.authanalyzer.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Auth flow driven by a user-supplied Jython file. The file implements the
 * contract in {@code .agents/skills/jython-auth-flow/references/contract.md}:
 * JSON-in/JSON-out functions for config, extraction, response harvesting and
 * auth/CSRF refresh. All script calls are fail-safe: a script error or
 * malformed result yields an empty Optional and never breaks message handling.
 */
public class JythonAuthFlowProvider implements AuthFlowProvider {

	private final AuthScriptEngine engine;
	private final Supplier<Map<String, String>> persistedCredentials;
	private final AuthMaterialConfig config;
	private final List<String> csrfFragments;
	private final List<String> refreshPaths;
	private volatile String flowName;

	public JythonAuthFlowProvider(Path file, AuthScriptEngine engine) {
		this(file, engine, null, Map::of);
	}

	public JythonAuthFlowProvider(Path file, AuthScriptEngine engine, HttpSender sender,
			Supplier<Map<String, String>> persistedCredentials) {
		if (file == null) {
			throw new IllegalArgumentException("Jython file must not be null");
		}
		if (!Files.isRegularFile(file)) {
			throw new IllegalArgumentException("Jython file does not exist: " + file);
		}
		if (engine == null || !engine.isAvailable()) {
			throw new IllegalStateException(
					"Jython runtime is not available in this Burp install; falling back to the JWT flow");
		}
		this.engine = engine;
		this.persistedCredentials = persistedCredentials == null ? Map::of : persistedCredentials;
		this.engine.load(file, sender);
		String configJson = engine.callJson("get_config");
		JsonObject configObject = JythonMessageCodec.parseObject(configJson);
		if (configObject == null) {
			throw new IllegalStateException("Jython flow did not return a valid get_config() result"
					+ (engine.lastError() == null ? "" : ": " + engine.lastError()));
		}
		this.flowName = JythonMessageCodec.stringValue(configObject, "name");
		this.config = parseConfig(configObject);
		this.csrfFragments = parseFragments(configObject);
		List<String> paths = new ArrayList<>();
		String authPath = JythonMessageCodec.stringValue(configObject, "refresh_auth_path");
		String csrfPath = JythonMessageCodec.stringValue(configObject, "refresh_csrf_path");
		if (authPath != null) {
			paths.add(authPath);
		}
		if (csrfPath != null && !paths.contains(csrfPath)) {
			paths.add(csrfPath);
		}
		String scriptPaths = engine.callJson("refresh_paths");
		if (scriptPaths != null) {
			for (String path : JythonMessageCodec.parseStringArray(scriptPaths)) {
				if (!paths.contains(path)) {
					paths.add(path);
				}
			}
		}
		this.refreshPaths = List.copyOf(paths);
		validateRequiredFunctions();
	}

	private void validateRequiredFunctions() {
		// Probing with no usable input must not throw; a missing function surfaces
		// here as a null call, but scripts are expected to define all functions.
		// We only enforce that the script loaded: required functions are checked
		// lazily by their call sites returning empty on error.
		if (!engine.isAvailable()) {
			throw new IllegalStateException("Jython runtime became unavailable while loading the flow");
		}
	}

	@Override
	public String name() {
		return flowName == null ? "Jython file" : flowName;
	}

	@Override
	public AuthMaterialConfig config() {
		return config;
	}

	@Override
	public List<String> csrfNameFragments() {
		return csrfFragments;
	}

	@Override
	public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
		if (message == null || message.request() == null) {
			return Optional.empty();
		}
		String result = engine.callJson("extract_session", JythonMessageCodec.requestJson(message.request()),
				JythonMessageCodec.responseJson(message.response()));
		return JythonMessageCodec.parseMaterial(result);
	}

	@Override
	public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
		if (message == null || message.request() == null || config.cookieSources().isEmpty()) {
			return Optional.empty();
		}
		for (burp.api.montoya.http.message.HttpHeader header : message.request().headers()) {
			if (header == null || !"Cookie".equalsIgnoreCase(header.name()) || header.value() == null) {
				continue;
			}
			for (AuthMaterialConfig.CookieSource source : config.cookieSources()) {
				for (String pair : header.value().split(";")) {
					int eq = pair.indexOf('=');
					if (eq > 0 && source.name().equalsIgnoreCase(pair.substring(0, eq).trim())
							&& !pair.substring(eq + 1).trim().isEmpty()) {
						return Optional.of(pair.substring(eq + 1).trim());
					}
				}
			}
		}
		return Optional.empty();
	}

	@Override
	public Optional<ResponseAuthUpdate> extractResponseUpdate(HttpRequestResponse message) {
		if (message == null || message.request() == null || message.response() == null) {
			return Optional.empty();
		}
		String result = engine.callJson("extract_response_update", JythonMessageCodec.requestJson(message.request()),
				JythonMessageCodec.responseJson(message.response()));
		return JythonMessageCodec.parseResponseUpdate(result, message);
	}

	@Override
	public boolean supportsRefresh() {
		return true;
	}

	@Override
	public boolean isUnauthorized(HttpRequestResponse message) {
		if (message == null || message.request() == null || message.response() == null) {
			return false;
		}
		try {
			String scriptResult = engine.callJson("is_unauthorized", JythonMessageCodec.requestJson(message.request()),
					JythonMessageCodec.responseJson(message.response()));
			if (scriptResult != null) {
				return JythonMessageCodec.parseBoolean(scriptResult);
			}
		} catch (Exception ignored) {
			// Fall through to the default 401/403 rule.
		}
		try {
			return message.response().statusCode() == 401 || message.response().statusCode() == 403;
		} catch (Exception ignored) {
			return false;
		}
	}

	@Override
	public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
		return refresh(failed, current, "refresh_auth_token");
	}

	@Override
	public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
		return refresh(failed, current, "refresh_csrf_token");
	}

	private Optional<AuthMaterial> refresh(HttpRequestResponse failed, AuthMaterial current, String function) {
		if (failed == null || current == null) {
			return Optional.empty();
		}
		ExchangeRecord.Kind kind = "refresh_auth_token".equals(function)
				? ExchangeRecord.Kind.AUTH_REFRESH
				: ExchangeRecord.Kind.CSRF_REFRESH;
		RefreshSendContext.set(current.getUsername(), kind);
		try {
			String result = engine.callJson(function, JythonMessageCodec.requestJson(failed.request()),
					JythonMessageCodec.responseJson(failed.response()), JythonMessageCodec.materialJson(current),
					credentialsJson());
			return JythonMessageCodec.parseMaterial(result);
		} catch (Exception e) {
			return Optional.empty();
		} finally {
			RefreshSendContext.clear();
		}
	}

	@Override
	public List<String> refreshPaths() {
		return refreshPaths;
	}

	@Override
	public Map<String, String> loginCredentials() {
		Map<String, String> merged = new LinkedHashMap<>();
		try {
			merged.putAll(JythonMessageCodec.parseCredentials(engine.callJson("login_credentials")));
		} catch (Exception ignored) {
			// Persisted credentials below are the fallback.
		}
		try {
			Map<String, String> persisted = persistedCredentials.get();
			if (persisted != null) {
				merged.putAll(persisted);
			}
		} catch (Exception ignored) {
			// No persisted credentials available.
		}
		return merged;
	}

	private String credentialsJson() {
		return new com.google.gson.Gson().toJson(loginCredentials());
	}

	@Override
	public void close() {
		try {
			engine.close();
		} catch (Exception ignored) {
			// Best-effort interpreter shutdown.
		}
	}

	private static AuthMaterialConfig parseConfig(JsonObject obj) {
		Optional<String> claim = Optional.ofNullable(JythonMessageCodec.stringValue(obj, "username_claim"));
		List<AuthMaterialConfig.HeaderSource> headers = new ArrayList<>();
		List<AuthMaterialConfig.CookieSource> cookies = new ArrayList<>();
		try {
			if (obj.has("header_sources") && obj.get("header_sources").isJsonArray()) {
				for (JsonElement element : obj.get("header_sources").getAsJsonArray()) {
					if (element.isJsonObject()) {
						String name = JythonMessageCodec.stringValue(element.getAsJsonObject(), "name");
						if (name != null) {
							headers.add(new AuthMaterialConfig.HeaderSource(name,
									JythonMessageCodec.booleanValue(element.getAsJsonObject(), "bearer_expected")));
						}
					}
				}
			}
			if (obj.has("cookie_sources") && obj.get("cookie_sources").isJsonArray()) {
				for (JsonElement element : obj.get("cookie_sources").getAsJsonArray()) {
					if (element.isJsonObject()) {
						String name = JythonMessageCodec.stringValue(element.getAsJsonObject(), "name");
						if (name != null) {
							cookies.add(new AuthMaterialConfig.CookieSource(name));
						}
					}
				}
			}
		} catch (Exception e) {
			throw new IllegalStateException("Invalid header_sources/cookie_sources in Jython get_config()", e);
		}
		try {
			return new AuthMaterialConfig(claim, headers, cookies);
		} catch (IllegalArgumentException e) {
			throw new IllegalStateException("Invalid Jython get_config(): " + e.getMessage(), e);
		}
	}

	private static List<String> parseFragments(JsonObject obj) {
		if (obj.has("csrf_name_fragments") && obj.get("csrf_name_fragments").isJsonArray()) {
			List<String> fragments = new ArrayList<>();
			for (JsonElement element : obj.get("csrf_name_fragments").getAsJsonArray()) {
				if (element.isJsonPrimitive() && !element.getAsString().isBlank()) {
					fragments.add(element.getAsString());
				}
			}
			return fragments.isEmpty() ? List.of("CSRF", "XSRF") : List.copyOf(fragments);
		}
		return List.of("CSRF", "XSRF");
	}

}
