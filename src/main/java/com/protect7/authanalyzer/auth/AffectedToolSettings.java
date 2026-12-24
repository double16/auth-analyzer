package com.protect7.authanalyzer.auth;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import com.protect7.authanalyzer.util.Setting;

/** Which Burp tools the session keeper rewrites and refresh-retries. */
public final class AffectedToolSettings {

	public static final List<ToolType> TOOLS = List.of(ToolType.PROXY, ToolType.REPEATER, ToolType.SCANNER,
			ToolType.INTRUDER, ToolType.SEQUENCER);

	private static final EnumSet<ToolType> DEFAULT_TOOLS = EnumSet.of(ToolType.REPEATER);

	private static volatile EnumSet<ToolType> enabled = EnumSet.copyOf(DEFAULT_TOOLS);

	private AffectedToolSettings() {
	}

	public static synchronized EnumSet<ToolType> load() {
		EnumSet<ToolType> parsed = EnumSet.noneOf(ToolType.class);
		if (AuthAnalyzerExtension.api != null) {
			try {
				for (String name : Setting.getValueAsArray(Setting.Item.SESSION_KEEPER_TOOLS)) {
					TOOLS.stream().filter(t -> t.name().equalsIgnoreCase(name.trim())).findFirst()
							.ifPresent(parsed::add);
				}
			} catch (RuntimeException e) {
				parsed.addAll(DEFAULT_TOOLS);
			}
		} else {
			parsed.addAll(DEFAULT_TOOLS);
		}
		enabled = parsed;
		return EnumSet.copyOf(parsed);
	}

	public static boolean isEnabled(ToolType toolType) {
		return toolType != null && enabled.contains(toolType);
	}

	public static Set<ToolType> getEnabled() {
		return EnumSet.copyOf(enabled);
	}

	public static synchronized void setEnabled(ToolType toolType, boolean enabledValue) {
		if (toolType == null || !TOOLS.contains(toolType)) {
			throw new IllegalArgumentException("Unknown keeper tool: " + toolType);
		}
		EnumSet<ToolType> updated = EnumSet.copyOf(enabled);
		if (enabledValue) {
			updated.add(toolType);
		} else {
			updated.remove(toolType);
		}
		enabled = updated;
		try {
			String value = TOOLS.stream().filter(updated::contains).map(ToolType::name)
					.collect(Collectors.joining(","));
			Setting.setValue(Setting.Item.SESSION_KEEPER_TOOLS, value);
		} catch (RuntimeException e) {
			if (AuthAnalyzerExtension.api != null) {
				AuthAnalyzerExtension.api.logging().logToError("Could not persist keeper tools: " + e.getMessage());
			}
		}
	}
}
