package com.protect7.authanalyzer.util;

import java.io.StringReader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Locale;

import com.google.gson.Strictness;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.stream.JsonReader;
import com.protect7.authanalyzer.entities.AutoExtractLocation;
import com.protect7.authanalyzer.entities.FromToExtractLocation;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class ExtractionHelper {

	private static final String[] MIME_LABEL_MAP_KEYS = {"HTML", "JSON", "XML", "TEXT", "SCRIPT", "CSS"};

	private static String mimeTypeLabel(MimeType mimeType) {
		if (mimeType == null) {
			return "";
		}
		return switch (mimeType) {
			case HTML -> "HTML";
			case JSON -> "JSON";
			case XML -> "XML";
			case PLAIN_TEXT -> "TEXT";
			case SCRIPT -> "SCRIPT";
			case CSS -> "CSS";
			default -> mimeType.name();
		};
	}

	public static boolean extractCurrentTokenValue(HttpResponse response, Token token) {
		if (token.doAutoExtractAtLocation(AutoExtractLocation.COOKIE)) {
			for (Cookie cookie : response.cookies()) {
				if (cookie.name().equals(token.getExtractName()) || (!token.isCaseSensitiveTokenName()
						&& cookie.name().equalsIgnoreCase(token.getExtractName()))) {
					token.setValue(cookie.value());
					return true;
				}
			}
		}
		String statedMimeLabel = mimeTypeLabel(response.statedMimeType());
		String inferredMimeLabel = mimeTypeLabel(response.inferredMimeType());
		if (token.doAutoExtractAtLocation(AutoExtractLocation.HTML)
				&& (statedMimeLabel.equals("HTML") || inferredMimeLabel.equals("HTML"))) {
			try {
				String bodyAsString = response.bodyToString();
				String value = getTokenValueFromInputField(bodyAsString, token.getExtractName(),
						token.isCaseSensitiveTokenName());
				if (value != null) {
					token.setValue(value);
					return true;
				}
			} catch (Exception e) {
				AuthAnalyzerExtension.api.logging()
						.logToError("Can not parse HTML Response. Error Message: " + e.getMessage());
			}
		}
		if (token.doAutoExtractAtLocation(AutoExtractLocation.JSON)
				&& (statedMimeLabel.equals("JSON") || inferredMimeLabel.equals("JSON"))) {
			JsonElement jsonElement = getBodyAsJson(response);
			if (jsonElement != null) {
				String value = getJsonTokenValue(jsonElement, token);
				if (value != null) {
					token.setValue(value);
					return true;
				}
			}
		}
		return false;
	}

	public static String getTokenValueFromInputField(String document, String name) {
		return getTokenValueFromInputField(document, name, true);
	}

	public static String getTokenValueFromInputField(String document, String name, boolean caseSensitive) {
		Document doc = Jsoup.parse(document);
		Elements csrfFields = caseSensitive ? doc.getElementsByAttributeValue("name", name) : doc.select("[name]");
		for (Element element : csrfFields) {
			if (!caseSensitive && !element.attr("name").equalsIgnoreCase(name)) {
				continue;
			}
			String value = fieldValue(element);
			if (value != null) {
				return value;
			}
		}
		return null;
	}

	private static String fieldValue(Element element) {
		String csrfValue = element.attr("value");
		if (csrfValue != null && !csrfValue.isEmpty()) {
			return csrfValue;
		}
		csrfValue = element.attr("content");
		if (csrfValue != null && !csrfValue.isEmpty()) {
			return csrfValue;
		}
		return null;
	}

	public static boolean extractTokenWithFromToString(HttpResponse response, Token token) {
		try {
			boolean doExtract = token.doFromToExtractAtLocation(FromToExtractLocation.ALL);
			for (FromToExtractLocation locationType : FromToExtractLocation.values()) {
				if (locationType != FromToExtractLocation.ALL && locationType != FromToExtractLocation.HEADER
						&& locationType != FromToExtractLocation.BODY) {
					String statedLabel = mimeTypeLabel(response.statedMimeType());
					String inferredLabel = mimeTypeLabel(response.inferredMimeType());
					if (token.doFromToExtractAtLocation(locationType)
							&& (statedLabel.toUpperCase().equals(locationType.toString())
									|| inferredLabel.toUpperCase().equals(locationType.toString()))) {
						doExtract = true;
						break;
					}
				}
			}
			// Do extract per default if stated and interfered MIME Type can not be
			// evaluated (e.g. redirect response without body content)
			if (response.inferredMimeType() == MimeType.NONE && response.statedMimeType() == MimeType.NONE) {
				doExtract = true;
			}
			if (doExtract) {
				String responseAsString = null;
				byte[] raw = response.toByteArray().getBytes();
				boolean header = token.doFromToExtractAtLocation(FromToExtractLocation.HEADER);
				boolean body = token.doFromToExtractAtLocation(FromToExtractLocation.BODY);
				if (header && body || !header && !body) {
					// Both scopes, or neither: with ALL (or a MIME-type-only
					// selection such as JSON) the marker may be anywhere in the
					// raw response, so search the whole thing instead of nothing.
					responseAsString = new String(raw, StandardCharsets.UTF_8);
				} else if (header) {
					responseAsString = new String(Arrays.copyOfRange(raw, 0, response.bodyOffset()),
							StandardCharsets.UTF_8);
				} else {
					responseAsString = new String(Arrays.copyOfRange(raw, response.bodyOffset(), raw.length),
							StandardCharsets.UTF_8);
				}
				if (responseAsString != null) {
					int beginIndex = responseAsString.indexOf(token.getGrepFromString());
					if (beginIndex != -1) {
						beginIndex = beginIndex + token.getGrepFromString().length();
						// Only single lines in extraction scope
						String lineWithValue = responseAsString.substring(beginIndex).split("\n")[0];
						String value = null;
						if (token.getGrepToString().isEmpty()) {
							value = lineWithValue;
						} else {
							if (lineWithValue.contains(token.getGrepToString())) {
								value = lineWithValue.substring(0, lineWithValue.indexOf(token.getGrepToString()));
							}
						}
						if (value != null) {
							token.setValue(value);
							return true;
						}
					}
				}
			}
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging()
					.logToError("Can not extract from to value. Error Message: " + e.getMessage());
		}
		return false;
	}

	private static String getJsonTokenValue(JsonElement jsonElement, Token token) {
		if (jsonElement == null) {
			return null;
		}
		if (jsonElement.isJsonObject()) {
			JsonObject jsonObject = jsonElement.getAsJsonObject();
			for (Map.Entry<String, JsonElement> entry : jsonObject.entrySet()) {
				if (entry.getValue().isJsonPrimitive()) {
					if (entry.getKey().equals(token.getExtractName()) || (!token.isCaseSensitiveTokenName()
							&& entry.getKey().equalsIgnoreCase(token.getExtractName()))) {
						return entry.getValue().getAsString();
					}
				} else if (entry.getValue().isJsonArray() || entry.getValue().isJsonObject()) {
					String value = getJsonTokenValue(entry.getValue(), token);
					if (value != null) {
						return value;
					}
				}
			}
			return null;
		}
		if (jsonElement.isJsonArray()) {
			for (JsonElement arrayJsonEl : jsonElement.getAsJsonArray()) {
				String value = getJsonTokenValue(arrayJsonEl, token);
				if (value != null) {
					return value;
				}
			}
			return null;
		}
		return null;
	}

	private static JsonElement getBodyAsJson(HttpResponse response) {
		try {
			String bodyAsString = response.bodyToString();
			JsonReader reader = new JsonReader(new StringReader(bodyAsString));
			reader.setStrictness(Strictness.LENIENT);
			return JsonParser.parseReader(reader);
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging()
					.logToError("Can not parse JSON Response. Error Message: " + e.getMessage());
		}
		return null;
	}

	public static ArrayList<Token> extractTokensFromMessages(HttpRequestResponse[] messages) {
		HashMap<String, Token> tokenMap = new HashMap<>();
		String[] staticPatterns = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		String[] dynamicPatterns = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_DYNAMIC_PATTERNS);
		for (HttpRequestResponse message : messages) {
			if (message.request() != null) {
				HttpRequest request = message.request();
				for (ParsedHttpParameter param : request.parameters()) {
					boolean process = false;
					boolean isDynamic = false;
					for (String pattern : staticPatterns) {
						if (matchesPattern(param.name(), pattern)) {
							process = true;
							break;
						}
					}
					for (String pattern : dynamicPatterns) {
						if (matchesPattern(param.name(), pattern)) {
							isDynamic = true;
							break;
						}
					}
					if (process || isDynamic) {
						boolean autoExtract = isDynamic;
						if (tokenMap.containsKey(param.name())) {
							autoExtract = tokenMap.get(param.name()).isAutoExtract();
						}
						Token token = null;
						String urlDecodedName = safeUrlDecode(param.name());
						String urlDecodedValue = safeUrlDecode(param.value());
						if (param.type() == HttpParameterType.COOKIE) {
							// Create Token with dynamic value
							token = new TokenBuilder().setName(urlDecodedName)
									.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE))
									.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE))
									.setValue(param.value()).setExtractName(param.name()).setIsAutoExtract(true)
									.build();
						}
						if (param.type() == HttpParameterType.URL) {
							// Create Token with static value
							token = new TokenBuilder().setName(urlDecodedName)
									.setTokenLocationSet(EnumSet.of(TokenLocation.URL))
									.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML))
									.setValue(urlDecodedValue).setExtractName(urlDecodedName)
									.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
						}
						if (param.type() == HttpParameterType.BODY) {
							// Create Token with static value
							token = new TokenBuilder().setName(urlDecodedName)
									.setTokenLocationSet(EnumSet.of(TokenLocation.BODY))
									.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML))
									.setValue(urlDecodedValue).setExtractName(urlDecodedName)
									.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
						}
						if (param.type() == HttpParameterType.JSON) {
							token = new TokenBuilder().setName(urlDecodedName)
									.setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
									.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON))
									.setValue(urlDecodedValue).setExtractName(urlDecodedName)
									.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
						}
						if (token != null) {
							tokenMap.put(token.getName(), token);
						}
					}
				}
			}
			if (message.response() != null) {
				HttpResponse response = message.response();
				for (Cookie cookie : response.cookies()) {
					Token token = new TokenBuilder().setName(cookie.name())
							.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE))
							.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE))
							.setExtractName(cookie.name()).setIsAutoExtract(true).build();
					tokenMap.put(token.getName(), token);
				}
				if (response.statedMimeType() == MimeType.JSON || response.inferredMimeType() == MimeType.JSON) {
					JsonElement jsonElement = getBodyAsJson(response);
					if (jsonElement != null) {
						createTokensFromJson(jsonElement, tokenMap);
					}
				}
			}
		}
		ArrayList<Token> tokenList = new ArrayList<>(tokenMap.values());
		tokenList.sort(Comparator.comparing(Token::sortString));
		return tokenList;
	}

	private static void createTokensFromJson(JsonElement jsonElement, HashMap<String, Token> tokenMap) {
		if (jsonElement.isJsonObject()) {
			JsonObject jsonObject = jsonElement.getAsJsonObject();
			for (Map.Entry<String, JsonElement> entry : jsonObject.entrySet()) {
				if (entry.getValue().isJsonArray() || entry.getValue().isJsonObject()) {
					createTokensFromJson(entry.getValue(), tokenMap);
				}
				if (entry.getValue().isJsonPrimitive()) {
					String[] staticPatterns = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
					for (String pattern : staticPatterns) {
						if (matchesPattern(entry.getKey(), pattern)) {
							Token token = new TokenBuilder().setName(entry.getKey())
									.setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
									.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON))
									.setExtractName(entry.getKey()).setIsAutoExtract(true).build();
							tokenMap.put(token.getName(), token);
							break;
						}
					}
				}
			}
		}
		if (jsonElement.isJsonArray()) {
			for (JsonElement arrayJsonEl : jsonElement.getAsJsonArray()) {
				createTokensFromJson(arrayJsonEl, tokenMap);
			}
		}
	}

	/** Decodes a form value, keeping it verbatim when it is not decodable. */
	private static String safeUrlDecode(String value) {
		if (value == null) {
			return null;
		}
		try {
			return URLDecoder.decode(value, StandardCharsets.UTF_8);
		} catch (IllegalArgumentException e) {
			return value;
		}
	}

	/** Case-insensitive substring match; null and empty patterns never match. */
	private static boolean matchesPattern(String name, String pattern) {
		return name != null && pattern != null && !pattern.isEmpty()
				&& name.toLowerCase(Locale.ROOT).contains(pattern.toLowerCase(Locale.ROOT));
	}
}
