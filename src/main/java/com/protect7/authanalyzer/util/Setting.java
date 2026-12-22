package com.protect7.authanalyzer.util;

import java.util.ArrayList;
import java.util.List;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.entities.Range;

public class Setting {

	private final static String DELIMITER = ",";

	public static String[] getValueAsArray(Item settingItem) {
		String value = getPersistentSetting(settingItem.toString());
		if (value == null) {
			value = settingItem.defaultValue;
		}
		if (settingItem.getType() != Type.ARRAY) {
			return new String[]{};
		}
		List<String> values = new ArrayList<>();
		for (String v : value == null ? new String[]{} : value.split(DELIMITER)) {
			String trimmed = v.trim();
			if (!trimmed.isEmpty()) {
				values.add(trimmed);
			}
		}
		return values.toArray(new String[0]);
	}

	public static boolean getValueAsBoolean(Item settingItem) {
		String value = getPersistentSetting(settingItem.toString());
		if (value == null) {
			value = settingItem.defaultValue;
		}
		if (settingItem.getType() == Type.BOOLEAN) {
			return Boolean.parseBoolean(value);
		}
		return false;
	}

	public static int getValueAsInteger(Item settingItem) {
		String value = getPersistentSetting(settingItem.toString());
		if (value == null) {
			value = settingItem.defaultValue;
		}
		if (settingItem.getType() == Type.INTEGER) {
			int parsed;
			try {
				parsed = Integer.parseInt(value.trim());
			} catch (NumberFormatException e) {
				try {
					parsed = Integer.parseInt(settingItem.getDefaultValue().trim());
				} catch (NumberFormatException ignored) {
					return -1;
				}
			}
			// Persisted values may predate a range or have been edited outside
			// the dialog; clamp so callers never see an out-of-range value
			// (e.g. 0 threads or a 0% deviation, both of which crash).
			if (settingItem.getRange() != null) {
				parsed = Math.max(settingItem.getRange().minimum(), Math.min(settingItem.getRange().maximum(), parsed));
			}
			return parsed;
		}
		return -1;
	}

	public static String getValueAsString(Item settingsItem) {
		String value = getPersistentSetting(settingsItem.toString());
		if (value == null) {
			value = settingsItem.getDefaultValue();
		}
		return value;
	}

	public static void setValue(Item settingItem, String value) {
		AuthAnalyzerExtension.api.persistence().preferences().setString(settingItem.toString(), value);
	}

	private static String getPersistentSetting(String name) {
		return AuthAnalyzerExtension.api.persistence().preferences().getString(name);
	}

	public enum Item {
		AUTOSET_PARAM_STATIC_PATTERNS("token,code,user,mail,pass,key,csrf,xsrf", Type.ARRAY,
				"Static Patterns (for Automatically Set Parameters)",
				null), AUTOSET_PARAM_DYNAMIC_PATTERNS("viewstate,eventvalidation,requestverificationtoken", Type.ARRAY,
						"Dynamic Patterns (for Automatically Set Parameters)", null), NUMBER_OF_THREADS("5",
								Type.INTEGER, "Number of Threads (for Request Processing)",
								new Range(1, 50)), DELAY_BETWEEN_REQUESTS("0", Type.INTEGER,
										"Delay between Requests in Milliseconds",
										new Range(0, 60000)), ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT("true", Type.BOOLEAN,
												"One Thread if a Prompt for Input Parameter is present",
												null), APPLY_FILTER_ON_MANUAL_REPEAT("false", Type.BOOLEAN,
														"Apply Filters on Manual Request Repetition",
														null), STATUS_SAME_RESPONSE_CODE("true", Type.BOOLEAN,
																"Respect Response Code to flag with Status SAME",
																null), STATUS_SIMILAR_RESPONSE_CODE("true",
																		Type.BOOLEAN,
																		"(Condition 1) Respect Response Code to flag with Status SIMILAR",
																		null), STATUS_SIMILAR_RESPONSE_LENGTH("5",
																				Type.INTEGER,
																				"(Condition 2) Deviation of Content-Length in percent to flag with Status SIMILAR",
																				new Range(1, 100)), PWNFOX_AUTO_SESSION(
																						"false", Type.BOOLEAN,
																						"Auto Create / Update Sessions per PwnFox Container (X-PwnFox-Color)",
																						null), PWNFOX_HEADERS_TO_EXTRACT(
																								"Authorization,Cookie",
																								Type.ARRAY,
																								"Header(s) to take over for PwnFox Sessions",
																								null), USERNAME_CLAIM(
																										"", Type.STRING,
																										"JWT claim used to identify the user (auth flow); blank enables auto-discovery",
																										null), JYTHON_AUTH_FLOW_FILE(
																												"",
																												Type.STRING,
																												"Path to the Jython auth flow file used by the Jython flow",
																												null), JYTHON_LOGIN_USERNAME(
																														"",
																														Type.STRING,
																														"Username for Jython login-based auth refresh (never logged)",
																														null), JYTHON_LOGIN_PASSWORD(
																																"",
																																Type.STRING,
																																"Password for Jython login-based auth refresh (never logged)",
																																null), SESSION_KEEPER_TOOLS(
																																		"REPEATER",
																																		Type.ARRAY,
																																		"Tools the session keeper rewrites / refresh-retries for",
																																		null);

		private final String defaultValue;
		private final Type type;
		private final String description;
		private final Range range;

		Item(String defaultValue, Type type, String description, Range range) {
			this.defaultValue = defaultValue;
			this.type = type;
			this.description = description;
			this.range = range;
		}

		public String getDefaultValue() {
			return defaultValue;
		}

		public Type getType() {
			return type;
		}

		public String getDescription() {
			return description;
		}

		public Range getRange() {
			return range;
		}
	}

	public enum Type {
		ARRAY(), STRING(), INTEGER(), BOOLEAN()
	}
}
