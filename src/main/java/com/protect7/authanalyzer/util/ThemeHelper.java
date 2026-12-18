package com.protect7.authanalyzer.util;

import java.awt.Component;
import java.awt.Container;
import java.awt.Color;
import java.util.function.Supplier;

/**
 * Centralized light/dark theme detection and theme-aware colors for the UI.
 *
 * Burp Suite can run with a dark theme; this helper keeps the extension's
 * colors and images readable on both light and dark backgrounds.
 */
public final class ThemeHelper {

	private static volatile Supplier<Boolean> themeProvider;

	private ThemeHelper() {
	}

	/**
	 * Recursively refreshes the theme of a component tree starting at the given
	 * root. Every {@link ThemeAware} component in the tree has its
	 * {@code refreshTheme()} called; the root is revalidated and repainted
	 * afterwards.
	 *
	 * @param root
	 *            the root component of the tree, may be {@code null} (no-op)
	 */
	public static void refreshThemeTree(Component root) {
		if (root == null) {
			return;
		}
		refreshComponentTree(root);
		root.revalidate();
		root.repaint();
	}

	private static void refreshComponentTree(Component component) {
		if (component instanceof ThemeAware) {
			((ThemeAware) component).refreshTheme();
		}
		if (component instanceof Container) {
			for (Component child : ((Container) component).getComponents()) {
				refreshComponentTree(child);
			}
		}
	}

	/**
	 * Sets the provider for the current theme. The extension registers a provider
	 * backed by the Burp Suite API ({@code ui().currentTheme()}) so colors and
	 * images follow Burp's own theme setting.
	 *
	 * @param provider
	 *            supplier returning the dark-mode flag, or {@code null} to clear
	 */
	public static void setThemeProvider(Supplier<Boolean> provider) {
		themeProvider = provider;
	}

	/**
	 * Clears the theme provider.
	 */
	public static void resetThemeProvider() {
		themeProvider = null;
	}

	/**
	 * Returns true if the current theme renders a dark background, as reported by
	 * the registered theme provider. When the theme cannot be determined (no
	 * provider registered, provider returns {@code null} or throws), falls back to
	 * light mode.
	 */
	public static boolean isDarkMode() {
		Supplier<Boolean> provider = themeProvider;
		if (provider == null) {
			return false;
		}
		try {
			return Boolean.TRUE.equals(provider.get());
		} catch (RuntimeException exception) {
			return false;
		}
	}

	/**
	 * Error background used on fields with validation errors.
	 */
	public static Color getErrorBgColor() {
		if (isDarkMode()) {
			return new Color(0x7a, 0x2e, 0x2e);
		}
		return new Color(255, 102, 102);
	}

	/**
	 * Alternating row color for the results table.
	 */
	public static Color getBandingColor() {
		if (isDarkMode()) {
			return new Color(255, 255, 255, 30);
		}
		return new Color(200, 200, 200, 80);
	}

	/**
	 * Tint used for the bypass-status cells (SAME / SIMILAR / DIFFERENT).
	 */
	public static Color getStatusTint(int red, int green, int blue) {
		int alpha = isDarkMode() ? 110 : 80;
		return new Color(red, green, blue, alpha);
	}

	/**
	 * Marked row tint for the results table.
	 */
	public static Color getMarkedTint() {
		return new Color(255, 255, 0, 120);
	}

	/**
	 * Corner case: the marked row tint for the "marked + selected" state.
	 */
	public static Color getMarkedSelectedTint() {
		return new Color(210, 210, 0, 120);
	}

	/**
	 * Orange highlight color used when the analyzer state changes on the tab.
	 */
	public static Color getTabHighlightColor() {
		return new Color(240, 110, 0);
	}

	/**
	 * Text color used on top of the tab highlight color.
	 */
	public static Color getTabHighlightTextColor() {
		return Color.black;
	}

	/**
	 * Foreground color for the pending-requests label.
	 */
	public static Color getPendingRequestsColor() {
		if (isDarkMode()) {
			return new Color(255, 150, 60);
		}
		return new Color(240, 110, 0);
	}

	/**
	 * Foreground color used by the analyzer status flashes (green for success, red
	 * for errors).
	 */
	public static Color getStatusForegroundColor(String hue) {
		if (isDarkMode()) {
			switch (hue) {
				case "green" :
					return new Color(0x4a, 0xde, 0x80);
				case "red" :
					return new Color(0xff, 0x7b, 0x72);
				default :
					return new Color(0xff, 0xb4, 0x4a); // orange
			}
		}
		switch (hue) {
			case "green" :
				return new Color(0, 0x99, 0);
			case "red" :
				return Color.RED;
			default :
				return new Color(240, 110, 0);
		}
	}

	/**
	 * CSS color string used inside HTML status chips (e.g. analyzer running state).
	 */
	public static String getHtmlStatusColor(String hue) {
		if (isDarkMode()) {
			switch (hue) {
				case "green" :
					return "#4ade80";
				case "red" :
					return "#ff7b72";
				case "orange" :
					return "#ffb44a";
				case "blue" :
					return "#79b8ff";
				default :
					return hue;
			}
		}
		switch (hue) {
			case "green" :
				return "green";
			case "red" :
				return "red";
			case "orange" :
				return "orange";
			case "blue" :
				return "blue";
			default :
				return hue;
		}
	}

	/**
	 * Subtle border color for panels and placeholders.
	 */
	public static Color getBorderColor() {
		if (isDarkMode()) {
			return new Color(0x44, 0x44, 0x44);
		}
		return Color.LIGHT_GRAY;
	}

	/**
	 * Text color used inside placeholder text areas/fields.
	 */
	public static Color getPlaceholderColor() {
		if (isDarkMode()) {
			return new Color(0x99, 0x99, 0x99);
		}
		return Color.GRAY;
	}

	/**
	 * Returns true when a dark-mode variant asset exists on the classpath.
	 */
	public static boolean darkVariantExists(String resourceName) {
		String dark = darkVariantName(resourceName);
		return dark != null && ThemeHelper.class.getClassLoader().getResource(dark) != null;
	}

	/**
	 * Turns a resource name into the corresponding dark-mode variant name
	 * ("foo.png" -> "foo_dark.png").
	 */
	public static String darkVariantName(String resourceName) {
		if (resourceName == null) {
			return null;
		}
		int dot = resourceName.lastIndexOf('.');
		if (dot < 0) {
			return null;
		}
		return resourceName.substring(0, dot) + "_dark" + resourceName.substring(dot);
	}
}
