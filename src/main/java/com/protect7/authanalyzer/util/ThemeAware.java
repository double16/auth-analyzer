package com.protect7.authanalyzer.util;

/**
 * A Swing component that holds theme-dependent state (colors, icons, HTML
 * status chips) and can re-apply the current theme.
 */
public interface ThemeAware {

	/**
	 * Re-applies the current theme to the component and its theme-aware state.
	 */
	void refreshTheme();
}
