package com.protect7.authanalyzer.auth;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * JSON bridge between Montoya messages and a Jython flow file. Requests and
 * responses are plain objects with ordered {@code headers} pairs (duplicate
 * {@code Set-Cookie} preserved); tokens are {@code located} objects and full
 * material is a {@code material} object. See
 * {@code .agents/skills/jython-auth-flow/references/contract.md}.
 */
public final class JythonMessageCodec {

	private static final Gson GSON = new Gson();

	private JythonMessageCodec() {
	}

	public static String requestJson(HttpRequest request) {
		if (request == null) {
			return "null";
		}
		JsonObject obj = new JsonObject();
		obj.addProperty("method", safe(request::method));
		obj.addProperty("url", safe(request::url));
		obj.addProperty("path", safe(request::path));
		obj.addProperty("http_version", safe(request::httpVersion));
		try {
			HttpService service = request.httpService();
			JsonObject svc = new JsonObject();
			svc.addProperty("host", service.host());
			svc.addProperty("port", service.port());
			svc.addProperty("secure", service.secure());
			obj.add("service", svc);
		} catch (Exception ignored) {
			// Service is best-effort; the script can fall back to the URL.
		}
		obj.add("headers", headersJson(request.headers()));
		obj.addProperty("body", bodyToString(request));
		return GSON.toJson(obj);
	}

	public static String responseJson(HttpResponse response) {
		if (response == null) {
			return "null";
		}
		JsonObject obj = new JsonObject();
		try {
			obj.addProperty("status", response.statusCode());
		} catch (Exception ignored) {
			obj.addProperty("status", 0);
		}
		obj.addProperty("reason", safe(response::reasonPhrase));
		obj.addProperty("http_version", safe(response::httpVersion));
		obj.add("headers", headersJson(response.headers()));
		obj.addProperty("body", bodyToString(response));
		return GSON.toJson(obj);
	}

	public static String messageJson(burp.api.montoya.http.message.HttpRequestResponse message) {
		return message == null ? "null" : requestJson(message.request()) + "\n" + responseJson(message.response());
	}

	public static String materialJson(AuthMaterial material) {
		if (material == null) {
			return "null";
		}
		JsonObject obj = new JsonObject();
		obj.addProperty("username", material.getUsername());
		obj.add("auth_token", locatedJson(material.getAuthLocatedToken()));
		obj.add("refresh_token", locatedJson(material.getRefreshLocatedToken().orElse(null)));
		obj.add("csrf_header", locatedJson(material.getCsrfHeaderToken().orElse(null)));
		obj.add("csrf_cookie", locatedJson(material.getCsrfCookieToken().orElse(null)));
		JsonArray additional = new JsonArray();
		for (LocatedToken token : material.getAdditionalTokens()) {
			additional.add(locatedJson(token));
		}
		obj.add("additional_tokens", additional);
		return GSON.toJson(obj);
	}

	/**
	 * Parses an {@code additional_tokens} JSON array; missing or malformed entries
	 * yield no tokens.
	 */
	static List<LocatedToken> parseAdditionalTokens(JsonElement element) {
		List<LocatedToken> tokens = new ArrayList<>();
		if (element != null && element.isJsonArray()) {
			for (JsonElement item : element.getAsJsonArray()) {
				parseLocated(item).ifPresent(tokens::add);
			}
		}
		return tokens;
	}

	public static JsonElement locatedJson(LocatedToken token) {
		if (token == null) {
			return JsonNull.INSTANCE;
		}
		JsonObject obj = new JsonObject();
		obj.addProperty("kind", token.kind().name());
		obj.addProperty("name", token.name());
		obj.addProperty("value", token.value());
		obj.addProperty("bearer_expected", token.bearerExpected());
		return obj;
	}

	public static JsonArray headersJson(List<HttpHeader> headers) {
		JsonArray array = new JsonArray();
		if (headers != null) {
			for (HttpHeader header : headers) {
				if (header == null) {
					continue;
				}
				JsonArray pair = new JsonArray();
				pair.add(header.name());
				pair.add(header.value() == null ? "" : header.value());
				array.add(pair);
			}
		}
		return array;
	}

	public static Optional<LocatedToken> parseLocated(JsonElement element) {
		if (element == null || element.isJsonNull() || !element.isJsonObject()) {
			return Optional.empty();
		}
		JsonObject obj = element.getAsJsonObject();
		try {
			String name = stringValue(obj, "name");
			String value = stringValue(obj, "value");
			if (name == null || value == null) {
				return Optional.empty();
			}
			boolean bearer = booleanValue(obj, "bearer_expected");
			String kind = stringValue(obj, "kind");
			if (kind != null && kind.equalsIgnoreCase("COOKIE")) {
				return Optional.of(LocatedToken.cookie(name, value));
			}
			return Optional.of(LocatedToken.header(name, value, bearer));
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	public static Optional<AuthMaterial> parseMaterial(String json) {
		JsonObject obj = parseObject(json);
		if (obj == null) {
			return Optional.empty();
		}
		try {
			Optional<LocatedToken> auth = parseLocated(obj.get("auth_token"));
			if (auth.isEmpty() || stringValue(obj, "username") == null) {
				return Optional.empty();
			}
			return Optional.of(new AuthMaterial(stringValue(obj, "username"), auth.get(),
					parseLocated(obj.get("refresh_token")).orElse(null),
					parseLocated(obj.get("csrf_header")).orElse(null),
					parseLocated(obj.get("csrf_cookie")).orElse(null), null, null, null, null, null, null,
					parseAdditionalTokens(obj.get("additional_tokens"))));
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	public static Optional<ResponseAuthUpdate> parseResponseUpdate(String json,
			burp.api.montoya.http.message.HttpRequestResponse message) {
		JsonObject obj = parseObject(json);
		if (obj == null) {
			return Optional.empty();
		}
		try {
			LocatedToken refresh = parseLocated(obj.get("refresh_token")).orElse(null);
			LocatedToken csrfHeader = parseLocated(obj.get("csrf_header")).orElse(null);
			LocatedToken csrfCookie = parseLocated(obj.get("csrf_cookie")).orElse(null);
			LocatedToken authToken = parseLocated(obj.get("auth_token")).orElse(null);
			List<LocatedToken> additional = parseAdditionalTokens(obj.get("additional_tokens"));
			if (refresh == null && csrfHeader == null && csrfCookie == null && authToken == null
					&& additional.isEmpty()) {
				return Optional.empty();
			}
			HttpRequest request = message == null ? null : message.request();
			String path = stringValue(obj, "source_path");
			if (path == null && request != null) {
				try {
					path = request.pathWithoutQuery();
				} catch (Exception ignored) {
					// Leave null.
				}
			}
			return Optional
					.of(new ResponseAuthUpdate(refresh, csrfHeader, csrfCookie, path, request, authToken, additional));
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	public static List<String> parseStringArray(String json) {
		List<String> values = new ArrayList<>();
		try {
			JsonElement element = JsonParser.parseString(json);
			if (element != null && element.isJsonArray()) {
				for (JsonElement item : element.getAsJsonArray()) {
					if (item.isJsonPrimitive()) {
						values.add(item.getAsString());
					}
				}
			}
		} catch (Exception ignored) {
			// Malformed script output yields no paths.
		}
		return values;
	}

	public static boolean parseBoolean(String json) {
		if (json == null) {
			return false;
		}
		try {
			JsonElement element = JsonParser.parseString(json);
			return element.isJsonPrimitive() && element.getAsBoolean();
		} catch (Exception ignored) {
			return false;
		}
	}

	/** Rebuilds a Montoya request from the JSON form; null when unusable. */
	public static HttpRequest buildRequest(String requestJson) {
		JsonObject obj = parseObject(requestJson);
		if (obj == null) {
			return null;
		}
		String method = stringValue(obj, "method");
		String url = stringValue(obj, "url");
		if (method == null || url == null) {
			return null;
		}
		try {
			StringBuilder raw = new StringBuilder();
			raw.append(method).append(' ').append(pathFrom(obj, url)).append(" HTTP/1.1\r\n");
			if (obj.has("headers") && obj.get("headers").isJsonArray()) {
				for (JsonElement pair : obj.get("headers").getAsJsonArray()) {
					if (pair.isJsonArray() && pair.getAsJsonArray().size() >= 2) {
						raw.append(pair.getAsJsonArray().get(0).getAsString()).append(": ")
								.append(pair.getAsJsonArray().get(1).getAsString()).append("\r\n");
					}
				}
			}
			raw.append("\r\n");
			String body = stringValue(obj, "body");
			if (body != null) {
				raw.append(body);
			}
			if (obj.has("service") && obj.get("service").isJsonObject()) {
				JsonObject service = obj.get("service").getAsJsonObject();
				String host = stringValue(service, "host");
				if (host != null) {
					return HttpRequest.httpRequest(HttpService.httpService(host, numberValue(service, "port", 443),
							booleanValue(service, "secure")), raw.toString());
				}
			}
			return HttpRequest.httpRequestFromUrl(url).withMethod(method).withBody(body == null ? "" : body);
		} catch (Exception e) {
			return null;
		}
	}

	private static String pathFrom(JsonObject obj, String url) {
		String path = stringValue(obj, "path");
		return path != null ? path : url;
	}

	static JsonObject parseObject(String json) {
		if (json == null || json.isBlank()) {
			return null;
		}
		try {
			JsonElement element = JsonParser.parseString(json);
			return element != null && element.isJsonObject() ? element.getAsJsonObject() : null;
		} catch (Exception e) {
			return null;
		}
	}

	static String stringValue(JsonObject obj, String key) {
		try {
			JsonElement element = obj.get(key);
			if (element == null || element.isJsonNull() || !element.isJsonPrimitive()) {
				return null;
			}
			String value = element.getAsString();
			return value == null || value.isBlank() ? null : value;
		} catch (Exception e) {
			return null;
		}
	}

	static boolean booleanValue(JsonObject obj, String key) {
		try {
			JsonElement element = obj.get(key);
			return element != null && element.isJsonPrimitive() && element.getAsBoolean();
		} catch (Exception e) {
			return false;
		}
	}

	static int numberValue(JsonObject obj, String key, int fallback) {
		try {
			JsonElement element = obj.get(key);
			return element != null && element.isJsonPrimitive() ? element.getAsInt() : fallback;
		} catch (Exception e) {
			return fallback;
		}
	}

	private static String bodyToString(burp.api.montoya.http.message.HttpMessage message) {
		try {
			return message.bodyToString();
		} catch (Exception e) {
			try {
				return new String(message.body().getBytes(), StandardCharsets.UTF_8);
			} catch (Exception ignored) {
				return "";
			}
		}
	}

	private static String safe(java.util.function.Supplier<String> supplier) {
		try {
			String value = supplier.get();
			return value == null ? "" : value;
		} catch (Exception e) {
			return "";
		}
	}

	/**
	 * Builds a raw HTTP response string from a script response object (for
	 * tests/fallbacks).
	 */
	public static String responseRaw(JsonObject obj) {
		StringBuilder raw = new StringBuilder("HTTP/1.1 ");
		raw.append(numberValue(obj, "status", 200)).append(' ')
				.append(stringValue(obj, "reason") == null ? "OK" : stringValue(obj, "reason")).append("\r\n");
		if (obj.has("headers") && obj.get("headers").isJsonArray()) {
			for (JsonElement pair : obj.get("headers").getAsJsonArray()) {
				if (pair.isJsonArray() && pair.getAsJsonArray().size() >= 2) {
					raw.append(pair.getAsJsonArray().get(0).getAsString()).append(": ")
							.append(pair.getAsJsonArray().get(1).getAsString()).append("\r\n");
				}
			}
		}
		raw.append("\r\n").append(stringValue(obj, "body") == null ? "" : stringValue(obj, "body"));
		return raw.toString();
	}

	public static byte[] bodyBytes(String body) {
		return body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
	}

	public static ByteArray bodyByteArray(String body) {
		return ByteArray.byteArray(bodyBytes(body));
	}
}
